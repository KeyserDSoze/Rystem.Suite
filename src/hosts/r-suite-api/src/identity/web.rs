//! Browser cookie transport, intentionally not mounted by the executable.
//! The caller must enforce verified TLS and trusted ingress before exposure.

use super::{
    admission_error, error, parse_login, HttpState, LoginRequest, NativeIdentity, TTL_SECONDS,
};
use crate::Readiness;
use axum::{
    extract::{rejection::JsonRejection, ConnectInfo, DefaultBodyLimit, Request, State},
    http::{header, uri::Authority, HeaderMap, HeaderValue, Method, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use r_i_infrastructure::{admission::TrustedSource, authentication::SessionAudience};
use serde_json::{json, Value};
use std::{io, net::SocketAddr, sync::Arc};

const LOGIN: &str = "/api/v1/identity/web/sessions";
const SESSION: &str = "/api/v1/identity/web/session";
const COOKIE: &str = "__Host-rsuite_session";
const CSRF: &str = "x-rsuite-csrf";

/// One explicitly configured serialized HTTPS origin. No wildcard, path,
/// userinfo, trailing slash or default-port alias. DNS-style host only in
/// this slice; TLS/ingress validation remains a deployment prerequisite.
#[derive(Clone)]
pub struct WebOrigin {
    origin: HeaderValue,
    host: HeaderValue,
}

impl WebOrigin {
    pub fn parse(raw: &str) -> io::Result<Self> {
        let invalid = || io::Error::new(io::ErrorKind::InvalidInput, "invalid web origin");
        let authority = raw.strip_prefix("https://").ok_or_else(invalid)?;
        if authority.len() > 259
            || authority.is_empty()
            || !authority.bytes().all(|b| {
                b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-' | b':')
            })
        {
            return Err(invalid());
        }
        let parsed: Authority = authority.parse().map_err(|_| invalid())?;
        let host = parsed.host();
        if host.len() > 253
            || !host.split('.').all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && label.as_bytes()[0].is_ascii_alphanumeric()
                    && label.as_bytes()[label.len() - 1].is_ascii_alphanumeric()
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
        {
            return Err(invalid());
        }
        if let Some((_, port)) = authority.split_once(':') {
            let number: u16 = port.parse().map_err(|_| invalid())?;
            if number == 0 || number == 443 || number.to_string() != port {
                return Err(invalid());
            }
        }
        Ok(Self {
            origin: HeaderValue::from_str(raw).map_err(|_| invalid())?,
            host: HeaderValue::from_str(authority).map_err(|_| invalid())?,
        })
    }
}

impl NativeIdentity {
    /// Build a separate browser-only router. Never attach it to a plaintext
    /// listener; the executable intentionally does not select this mode.
    pub fn web_router(self, readiness: Readiness, origin: WebOrigin) -> Router {
        let state = HttpState {
            identity: Arc::new(self),
            readiness,
        };
        let routes = Router::new()
            .route(LOGIN, post(login))
            .route(SESSION, get(session).delete(logout))
            .layer(DefaultBodyLimit::max(8192))
            .layer(middleware::from_fn_with_state(origin, boundary));
        Router::new()
            .route("/healthz", get(crate::health))
            .route("/readyz", get(super::ready))
            .route("/openapi.json", get(openapi))
            .merge(routes)
            .with_state(state)
    }
}

fn one<'a>(headers: &'a HeaderMap, name: &str) -> Result<Option<&'a HeaderValue>, StatusCode> {
    let mut values = headers.get_all(name).iter();
    let first = values.next();
    if values.next().is_some() {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok(first)
}

fn check_boundary(request: &Request, origin: &WebOrigin) -> Result<(), StatusCode> {
    let headers = request.headers();
    if request.uri().query().is_some()
        || request.uri().authority().is_some()
        || headers.contains_key(header::AUTHORIZATION)
        || headers.keys().any(|name| {
            let name = name.as_str();
            name == "forwarded" || name == "x-real-ip" || name.starts_with("x-forwarded-")
        })
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    if one(headers, "host")? != Some(&origin.host)
        || one(headers, CSRF)?.and_then(|v| v.to_str().ok()) != Some("1")
    {
        return Err(StatusCode::FORBIDDEN);
    }
    // Same-origin GET requests often omit Origin. Mutations never may.
    match one(headers, "origin")? {
        Some(value) if value == origin.origin => {}
        None if request.method() == Method::GET => {}
        _ => return Err(StatusCode::FORBIDDEN),
    }
    if one(headers, "sec-fetch-site")?.is_some_and(|v| v.as_bytes() != b"same-origin") {
        return Err(StatusCode::FORBIDDEN);
    }
    Ok(())
}

async fn boundary(State(origin): State<WebOrigin>, request: Request, next: Next) -> Response {
    let mut response = match check_boundary(&request, &origin) {
        Ok(()) => next.run(request).await,
        Err(status) => error(status),
    };
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
        .headers_mut()
        .insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    response.headers_mut().insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    response
}

fn session_cookie(headers: &HeaderMap) -> Result<Option<&str>, StatusCode> {
    let Some(value) = one(headers, "cookie")? else {
        return Ok(None);
    };
    let value = value.to_str().map_err(|_| StatusCode::BAD_REQUEST)?;
    if value.len() > 4096 {
        return Err(StatusCode::BAD_REQUEST);
    }
    let mut token = None;
    for pair in value.split(';') {
        let (name, value) = pair.trim().split_once('=').ok_or(StatusCode::BAD_REQUEST)?;
        if name.is_empty() || name.trim() != name {
            return Err(StatusCode::BAD_REQUEST);
        }
        if name == COOKIE {
            if token.is_some() {
                return Err(StatusCode::BAD_REQUEST);
            }
            if value.len() != 43
                || !value
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            {
                return Err(StatusCode::BAD_REQUEST);
            }
            token = Some(value);
        }
    }
    Ok(token)
}

fn set_cookie(response: &mut Response, token: &str, max_age: u32) {
    // Token is produced by the opaque session service (base64url only).
    let mut value = HeaderValue::from_str(&format!(
        "{COOKIE}={token}; Secure; HttpOnly; SameSite=Strict; Path=/; Max-Age={max_age}"
    ))
    .expect("validated opaque session cookie");
    value.set_sensitive(true);
    response.headers_mut().insert(header::SET_COOKIE, value);
}

async fn login(
    State(state): State<HttpState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Result<Json<LoginRequest>, JsonRejection>,
) -> Response {
    // Require explicit logout before a new login. Never adopt or overwrite
    // an existing session silently, including an attacker-supplied cookie.
    match session_cookie(&headers) {
        Ok(None) => {}
        _ => return error(StatusCode::BAD_REQUEST),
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
            SessionAudience::Web,
        )
        .await
    {
        Ok(issued) => {
            let mut response =
                (StatusCode::CREATED, Json(json!({"expires_in":TTL_SECONDS}))).into_response();
            set_cookie(&mut response, issued.token(), TTL_SECONDS);
            response
        }
        Err(failure) => admission_error(failure),
    }
}

async fn session(State(state): State<HttpState>, headers: HeaderMap) -> Response {
    let token = match session_cookie(&headers) {
        Ok(Some(token)) => token,
        Ok(None) => return error(StatusCode::UNAUTHORIZED),
        Err(status) => return error(status),
    };
    match state
        .identity
        .guarded
        .authenticate_for(token, SessionAudience::Web)
        .await
    {
        Ok(principal) => Json(json!({"principal_id":principal.to_string()})).into_response(),
        Err(failure) => admission_error(failure),
    }
}

async fn logout(State(state): State<HttpState>, headers: HeaderMap) -> Response {
    match session_cookie(&headers) {
        Ok(Some(token)) => {
            if let Err(failure) = state
                .identity
                .guarded
                .logout_for(token, SessionAudience::Web)
                .await
            {
                return admission_error(failure);
            }
        }
        Ok(None) => {}
        Err(status) => return error(status),
    }
    let mut response = StatusCode::NO_CONTENT.into_response();
    set_cookie(&mut response, "", 0);
    response
}

async fn openapi() -> Json<Value> {
    let mut doc = crate::openapi_document();
    doc["components"] =
        json!({"securitySchemes":{"webSession":{"type":"apiKey","in":"cookie","name":COOKIE}}});
    let csrf = json!({"name":CSRF,"in":"header","required":true,"schema":{"const":"1"}});
    doc["paths"][LOGIN] = json!({"post":{
        "operationId":"webLogin",
        "description":"Requires configured HTTPS origin and CSRF header. Internal router only; no native token in JSON.",
        "parameters":[csrf.clone()],
        "requestBody":{"required":true,"content":{"application/json":{"schema":{"type":"object","additionalProperties":false,"required":["handle","password"],"properties":{"handle":{"type":"string","maxLength":64},"password":{"type":"string","maxLength":1024,"writeOnly":true}}}}}},
        "responses":{"201":{"description":"Secure HttpOnly session cookie","content":{"application/json":{"schema":{"type":"object","required":["expires_in"],"properties":{"expires_in":{"const":3600}}}}}},"400":{"description":"Invalid request or existing session cookie"},"401":{"description":"Invalid credentials"},"403":{"description":"Origin or CSRF rejected"},"413":{"description":"Body exceeds 8192 bytes"},"415":{"description":"Unsupported media type"},"429":{"description":"Rate limited","headers":{"Retry-After":{"schema":{"type":"integer"}}}},"503":{"description":"Unavailable"}}
    }});
    doc["paths"][SESSION] = json!({
        "get":{"operationId":"webSession","parameters":[csrf.clone()],"security":[{"webSession":[]}],"responses":{"200":{"description":"Global principal only","content":{"application/json":{"schema":{"type":"object","required":["principal_id"],"properties":{"principal_id":{"type":"string","format":"uuid"}}}}}},"400":{"description":"Invalid cookie"},"401":{"description":"Invalid session"},"403":{"description":"Origin or CSRF rejected"},"503":{"description":"Unavailable"}}},
        "delete":{"operationId":"webLogout","parameters":[csrf],"security":[{"webSession":[]},{}],"responses":{"204":{"description":"Session revoked or absent; cookie cleared"},"400":{"description":"Invalid cookie"},"403":{"description":"Origin or CSRF rejected"},"503":{"description":"Unavailable"}}}
    });
    Json(doc)
}
