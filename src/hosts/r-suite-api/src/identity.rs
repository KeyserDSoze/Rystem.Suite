//! Native-only development HTTP transport. Do not expose over the internet.
//! Browser cookies, trusted ingress, TLS and production review follow #88.

use crate::Readiness;
use axum::{
    extract::{rejection::JsonRejection, ConnectInfo, DefaultBodyLimit, Request, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use r_i_infrastructure::{
    admission::{AdmissionError, AdmissionPolicies, GuardedIdentity, TrustedSource},
    authentication::{AuthError, PasswordEngine, SessionAudience},
};
use r_suite_cache::{Budget, RateLimiter, RatePolicy};
use r_suite_postgres::{CatalogPool, PoolConfig};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::PgPool;
use std::{env, io, net::SocketAddr, sync::Arc, time::Duration};

const TTL_SECONDS: u32 = 3600;
const LOGIN: &str = "/api/v1/identity/sessions";
const SESSION: &str = "/api/v1/identity/session";

/// Explicit development-only opt-in. The executable never enables this
/// plaintext transport on a non-loopback listener.
pub struct IdentityConfig;

impl IdentityConfig {
    pub fn parse(mode: Option<&str>, bind: SocketAddr) -> io::Result<Option<Self>> {
        match mode {
            None => Ok(None),
            Some("development-loopback") if bind.ip().is_loopback() => Ok(Some(Self)),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "identity mode requires development-loopback and a loopback listener",
            )),
        }
    }

    pub async fn load(self) -> io::Result<NativeIdentity> {
        let catalog_url = required("R_SUITE_IDENTITY_CATALOG_URL")?;
        let valkey_url = required("R_SUITE_IDENTITY_VALKEY_URL")?;
        let key = required("R_SUITE_IDENTITY_HMAC_KEY")?;
        let key = parse_key(&key)?;
        let catalog = CatalogPool::connect(
            &catalog_url,
            PoolConfig::new(4).map_err(|_| configuration())?,
        )
        .await
        .map_err(|_| unavailable())?;
        let limiter = RateLimiter::connect(&valkey_url, true, key)
            .await
            .map_err(|_| unavailable())?;
        // Development fixture policy, not production sizing. All replicas
        // must agree. No request parameter can change quotas or session TTL.
        let login = policy(1000, 60, 10)?;
        let recovery = policy(200, 20, 3)?;
        let policies =
            AdmissionPolicies::new(login, recovery, recovery, recovery, recovery, recovery);
        let engine = PasswordEngine::new(4).map_err(|_| configuration())?;
        let guarded = GuardedIdentity::new(&catalog, engine, limiter.clone(), policies);
        let identity = NativeIdentity::new(guarded, &catalog, limiter);
        if !identity.dependencies_ready().await {
            return Err(unavailable());
        }
        Ok(identity)
    }
}

fn required(name: &str) -> io::Result<String> {
    env::var(name)
        .map_err(|_| configuration())
        .and_then(|value| {
            if value.is_empty() {
                Err(configuration())
            } else {
                Ok(value)
            }
        })
}

fn parse_key(raw: &str) -> io::Result<[u8; 32]> {
    if raw.len() != 64 || !raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(configuration());
    }
    let mut key = [0u8; 32];
    for (i, byte) in key.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&raw[i * 2..i * 2 + 2], 16).map_err(|_| configuration())?;
    }
    if key == [0; 32] {
        return Err(configuration());
    }
    Ok(key)
}

fn policy(global: u32, source: u32, subject: u32) -> io::Result<RatePolicy> {
    let budget = |n| Budget::new(n, 60).map_err(|_| configuration());
    Ok(RatePolicy::new(
        budget(global)?,
        budget(source)?,
        budget(subject)?,
    ))
}

fn configuration() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "invalid identity configuration",
    )
}

fn unavailable() -> io::Error {
    io::Error::other("identity dependencies unavailable")
}

pub struct NativeIdentity {
    guarded: GuardedIdentity,
    catalog: PgPool,
    limiter: RateLimiter,
}

#[derive(Clone)]
struct HttpState {
    identity: Arc<NativeIdentity>,
    readiness: Readiness,
}

impl NativeIdentity {
    pub fn new(guarded: GuardedIdentity, catalog: &CatalogPool, limiter: RateLimiter) -> Self {
        Self {
            guarded,
            catalog: catalog.pool().clone(),
            limiter,
        }
    }

    pub async fn dependencies_ready(&self) -> bool {
        let (database, cache) = tokio::join!(
            tokio::time::timeout(Duration::from_secs(2),
                sqlx::query("SELECT audience FROM identity.sessions, identity.password_credentials, identity.principals LIMIT 0")
                    .execute(&self.catalog)),
            self.limiter.check_ready()
        );
        matches!(database, Ok(Ok(_))) && cache
    }

    pub fn router(self, readiness: Readiness) -> Router {
        let state = HttpState {
            identity: Arc::new(self),
            readiness,
        };
        let identity = Router::new()
            .route(LOGIN, post(login))
            .route(SESSION, get(session).delete(logout))
            .layer(DefaultBodyLimit::max(8192))
            .layer(middleware::from_fn(boundary));
        Router::new()
            .route("/healthz", get(crate::health))
            .route("/readyz", get(ready))
            .route("/openapi.json", get(openapi))
            .merge(identity)
            .with_state(state)
    }
}

async fn ready(State(state): State<HttpState>) -> Response {
    if state.readiness.is_ready() && state.identity.dependencies_ready().await {
        (StatusCode::OK, Json(json!({"status":"ready"}))).into_response()
    } else {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"status":"not_ready"})),
        )
            .into_response()
    }
}

// Native requests never use ambient cookie credentials. Browser and proxy
// contexts are rejected rather than trusting caller-supplied forwarding data.
async fn boundary(request: Request, next: Next) -> Response {
    let headers = request.headers();
    let mut response = if headers.contains_key(header::ORIGIN)
        || headers
            .keys()
            .any(|name| name.as_str().starts_with("sec-fetch-"))
    {
        error(StatusCode::FORBIDDEN)
    } else if request.uri().query().is_some()
        || headers.contains_key(header::COOKIE)
        || headers.keys().any(|name| {
            let name = name.as_str();
            name == "forwarded" || name == "x-real-ip" || name.starts_with("x-forwarded-")
        })
    {
        error(StatusCode::BAD_REQUEST)
    } else {
        next.run(request).await
    };
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
        .headers_mut()
        .insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    if response.status() == StatusCode::UNAUTHORIZED {
        response
            .headers_mut()
            .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
    }
    response
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LoginRequest {
    handle: String,
    password: String,
}

fn parse_login(
    body: Result<Json<LoginRequest>, JsonRejection>,
) -> Result<LoginRequest, StatusCode> {
    let Json(request) = body.map_err(|rejection| match rejection.status() {
        StatusCode::PAYLOAD_TOO_LARGE => StatusCode::PAYLOAD_TOO_LARGE,
        StatusCode::UNSUPPORTED_MEDIA_TYPE => StatusCode::UNSUPPORTED_MEDIA_TYPE,
        _ => StatusCode::BAD_REQUEST,
    })?;
    if request.handle.len() > 64 || request.password.len() > 1024 {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok(request)
}

async fn login(
    State(state): State<HttpState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Result<Json<LoginRequest>, JsonRejection>,
) -> Response {
    if headers.contains_key(header::AUTHORIZATION) {
        return error(StatusCode::BAD_REQUEST);
    }
    let LoginRequest { handle, password } = match parse_login(body) {
        Ok(request) => request,
        Err(status) => return error(status),
    };
    match state
        .identity
        .guarded
        .login_for(
            TrustedSource::direct_peer(peer),
            &handle,
            &password,
            TTL_SECONDS,
            SessionAudience::Native,
        )
        .await
    {
        Ok(issued) => (
            StatusCode::CREATED,
            Json(json!({
                "access_token":issued.token(),"token_type":"Bearer","expires_in":TTL_SECONDS
            })),
        )
            .into_response(),
        Err(failure) => admission_error(failure),
    }
}

fn bearer(headers: &HeaderMap) -> Result<&str, StatusCode> {
    let mut values = headers.get_all(header::AUTHORIZATION).iter();
    let value = values.next().ok_or(StatusCode::UNAUTHORIZED)?;
    if values.next().is_some() {
        return Err(StatusCode::BAD_REQUEST);
    }
    let (scheme, token) = value
        .to_str()
        .ok()
        .and_then(|value| value.split_once(' '))
        .ok_or(StatusCode::UNAUTHORIZED)?;
    if !scheme.eq_ignore_ascii_case("bearer")
        || token.len() != 43
        || !token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(StatusCode::UNAUTHORIZED);
    }
    Ok(token)
}

async fn session(State(state): State<HttpState>, headers: HeaderMap) -> Response {
    let token = match bearer(&headers) {
        Ok(token) => token,
        Err(status) => return error(status),
    };
    match state
        .identity
        .guarded
        .authenticate_for(token, SessionAudience::Native)
        .await
    {
        Ok(principal) => Json(json!({"principal_id":principal.to_string()})).into_response(),
        Err(failure) => admission_error(failure),
    }
}

async fn logout(State(state): State<HttpState>, headers: HeaderMap) -> Response {
    let token = match bearer(&headers) {
        Ok(token) => token,
        Err(status) => return error(status),
    };
    match state
        .identity
        .guarded
        .logout_for(token, SessionAudience::Native)
        .await
    {
        Ok(_) => StatusCode::NO_CONTENT.into_response(),
        Err(failure) => admission_error(failure),
    }
}

fn admission_error(failure: AdmissionError) -> Response {
    match failure {
        AdmissionError::Throttled { retry_after_ms } => {
            let mut response = error(StatusCode::TOO_MANY_REQUESTS);
            let seconds = retry_after_ms.div_ceil(1000).max(1);
            response.headers_mut().insert(
                header::RETRY_AFTER,
                HeaderValue::from_str(&seconds.to_string()).expect("integer header"),
            );
            response
        }
        AdmissionError::Auth(AuthError::InvalidCredentials | AuthError::InvalidSession) => {
            error(StatusCode::UNAUTHORIZED)
        }
        _ => error(StatusCode::SERVICE_UNAVAILABLE),
    }
}

fn error(status: StatusCode) -> Response {
    let code = match status {
        StatusCode::UNAUTHORIZED => "invalid_credentials_or_session",
        StatusCode::FORBIDDEN => "unsupported_client_context",
        StatusCode::TOO_MANY_REQUESTS => "rate_limited",
        StatusCode::PAYLOAD_TOO_LARGE => "request_too_large",
        StatusCode::UNSUPPORTED_MEDIA_TYPE => "unsupported_media_type",
        StatusCode::SERVICE_UNAVAILABLE => "unavailable",
        _ => "invalid_request",
    };
    (status, Json(json!({"error":code}))).into_response()
}

async fn openapi() -> Json<Value> {
    let mut doc = crate::openapi_document();
    doc["components"] = json!({"securitySchemes":{"nativeSession":{"type":"http","scheme":"bearer","bearerFormat":"opaque"}}});
    doc["paths"][LOGIN] = json!({"post":{
        "operationId":"nativeLogin","description":"Development loopback only. No cookie or browser/proxy context.",
        "requestBody":{"required":true,"content":{"application/json":{"schema":{"type":"object","additionalProperties":false,"required":["handle","password"],"properties":{"handle":{"type":"string","maxLength":64},"password":{"type":"string","maxLength":1024,"writeOnly":true}}}}}},
        "responses":{"201":{"description":"Opaque bearer token","content":{"application/json":{"schema":{"type":"object","required":["access_token","token_type","expires_in"],"properties":{"access_token":{"type":"string","minLength":43,"maxLength":43},"token_type":{"const":"Bearer"},"expires_in":{"const":3600}}}}}},"400":{"description":"Invalid request"},"401":{"description":"Invalid credentials"},"403":{"description":"Unsupported client context"},"413":{"description":"Body exceeds 8192 bytes"},"415":{"description":"Unsupported media type"},"429":{"description":"Rate limited","headers":{"Retry-After":{"schema":{"type":"integer"}}}},"503":{"description":"Unavailable"}}
    }});
    doc["paths"][SESSION] = json!({
        "get":{"operationId":"nativeSession","security":[{"nativeSession":[]}],"responses":{"200":{"description":"Global principal only","content":{"application/json":{"schema":{"type":"object","required":["principal_id"],"properties":{"principal_id":{"type":"string","format":"uuid"}}}}}},"400":{"description":"Invalid request"},"401":{"description":"Invalid session"},"403":{"description":"Unsupported client context"},"503":{"description":"Unavailable"}}},
        "delete":{"operationId":"nativeLogout","security":[{"nativeSession":[]}],"responses":{"204":{"description":"Session revoked or absent"},"400":{"description":"Invalid request"},"401":{"description":"Invalid bearer format"},"403":{"description":"Unsupported client context"},"503":{"description":"Unavailable"}}}
    });
    Json(doc)
}

pub mod web;
