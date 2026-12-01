use axum::{
    body::{to_bytes, Body},
    extract::ConnectInfo,
    http::{Request, StatusCode},
    Router,
};
use r_i_domain::principals::PrincipalId;
use r_i_infrastructure::admission::{AdmissionPolicies, GuardedIdentity};
use r_i_infrastructure::authentication::{AuthService, PasswordEngine};
use r_suite_api::{
    app,
    identity::{IdentityConfig, NativeIdentity},
    Readiness,
};
use r_suite_cache::{Budget, RateLimiter, RatePolicy};
use r_suite_postgres::{CatalogPool, PoolConfig};
use serde_json::{json, Value};
use std::net::SocketAddr;
use tower::ServiceExt;

#[test]
fn identity_mode_is_explicit_and_loopback_only() {
    assert!(
        IdentityConfig::parse(None, "127.0.0.1:8080".parse().unwrap())
            .unwrap()
            .is_none()
    );
    assert!(IdentityConfig::parse(Some("production"), "127.0.0.1:8080".parse().unwrap()).is_err());
    assert!(IdentityConfig::parse(
        Some("development-loopback"),
        "0.0.0.0:8080".parse().unwrap()
    )
    .is_err());
    assert!(IdentityConfig::parse(
        Some("development-loopback"),
        "127.0.0.1:8080".parse().unwrap()
    )
    .unwrap()
    .is_some());
}

async fn call(
    router: &Router,
    method: &str,
    path: &str,
    body: &str,
    headers: &[(&str, &str)],
) -> (StatusCode, axum::http::HeaderMap, Value) {
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header("content-type", "application/json");
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    let mut request = request.body(Body::from(body.to_owned())).unwrap();
    request.extensions_mut().insert(ConnectInfo(
        "192.0.2.9:12345".parse::<SocketAddr>().unwrap(),
    ));
    let response = router.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    assert_eq!(headers["cache-control"], "no-store");
    let bytes = to_bytes(response.into_body(), 8192).await.unwrap();
    let value = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap()
    };
    (status, headers, value)
}

#[tokio::test]
#[ignore = "isolated PostgreSQL and Valkey fixture"]
async fn native_http_session_contract() {
    let catalog = CatalogPool::connect(
        &std::env::var("R_SUITE_TEST_CATALOG_URL").unwrap(),
        PoolConfig::new(4).unwrap(),
    )
    .await
    .unwrap();
    let url = std::env::var("R_SUITE_TEST_VALKEY_URL").unwrap();
    let engine = PasswordEngine::new(2).unwrap();
    let raw = AuthService::new(&catalog, engine.clone());
    let id = PrincipalId::from_bytes([171; 16]).unwrap();
    sqlx::query("INSERT INTO identity.principals(id,login_handle,display_name) VALUES($1::uuid,'http-alice','Alice')")
        .bind(id.to_string()).execute(catalog.pool()).await.unwrap();
    let passphrase = "fixture native long passphrase";
    raw.set_password(id, passphrase, id).await.unwrap();
    let policy = RatePolicy::new(
        Budget::new(100, 60).unwrap(),
        Budget::new(20, 60).unwrap(),
        Budget::new(2, 60).unwrap(),
    );
    let limiter = RateLimiter::connect(&url, true, [87; 32]).await.unwrap();
    let guarded = GuardedIdentity::new(
        &catalog,
        engine,
        limiter.clone(),
        AdmissionPolicies::new(policy, policy, policy, policy, policy, policy),
    );
    let state = NativeIdentity::new(guarded, &catalog, limiter);
    let router = state.router(Readiness::new(true));
    let login = "/api/v1/identity/sessions";
    let session = "/api/v1/identity/session";
    let payload = json!({"handle":"http-alice","password":passphrase}).to_string();
    assert_eq!(
        app(Readiness::new(true))
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(login)
                    .body(Body::empty())
                    .unwrap()
            )
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        call(
            &router,
            "POST",
            login,
            &payload,
            &[("origin", "https://evil.example")]
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        call(
            &router,
            "POST",
            login,
            &payload,
            &[("x-forwarded-for", "203.0.113.1")]
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        call(
            &router,
            "POST",
            login,
            &payload,
            &[("cookie", "session=attacker")]
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        call(&router, "POST", login, &"x".repeat(9000), &[]).await.0,
        StatusCode::PAYLOAD_TOO_LARGE
    );
    assert_eq!(
        call(&router, "POST", login, "{", &[]).await.0,
        StatusCode::BAD_REQUEST
    );
    for invalid in [
        r#"{"handle":"http-alice","handle":"other","password":"ignored"}"#,
        r#"{"handle":"http-alice","password":"ignored","ttl":86400}"#,
    ] {
        assert_eq!(
            call(&router, "POST", login, invalid, &[]).await.0,
            StatusCode::BAD_REQUEST
        );
    }
    assert_eq!(
        call(
            &router,
            "POST",
            login,
            &payload,
            &[("authorization", "Bearer invalid")]
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    let unknown = call(
        &router,
        "POST",
        login,
        &json!({"handle":"unknown-user","password":passphrase}).to_string(),
        &[],
    )
    .await;
    let wrong = call(
        &router,
        "POST",
        login,
        &json!({"handle":"HTTP-ALICE","password":"wrong"}).to_string(),
        &[],
    )
    .await;
    assert_eq!(unknown.0, StatusCode::UNAUTHORIZED);
    assert_eq!((wrong.0, wrong.2), (unknown.0, unknown.2));
    let issued = call(&router, "POST", login, &payload, &[]).await;
    assert_eq!(issued.0, StatusCode::CREATED);
    assert!(!issued.1.contains_key("set-cookie"));
    assert_eq!(issued.2["expires_in"], 3600);
    let token = issued.2["access_token"].as_str().unwrap();
    assert_eq!(token.len(), 43);
    let bearer = format!("Bearer {token}");
    let header = [("authorization", bearer.as_str())];
    let limited = call(&router, "POST", login, &payload, &[]).await;
    assert_eq!(limited.0, StatusCode::TOO_MANY_REQUESTS);
    assert!(
        limited.1["retry-after"]
            .to_str()
            .unwrap()
            .parse::<u64>()
            .unwrap()
            > 0
    );
    assert_eq!(
        call(&router, "GET", session, "", &[]).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        call(&router, "GET", session, "", &header).await.2,
        json!({"principal_id":id.to_string()})
    );
    assert_eq!(
        call(
            &router,
            "GET",
            session,
            "",
            &[("authorization", &bearer), ("cookie", "session=other")]
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        call(
            &router,
            "GET",
            session,
            "",
            &[("authorization", &bearer), ("authorization", &bearer)]
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    let doc = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/openapi.json")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let doc: Value =
        serde_json::from_slice(&to_bytes(doc.into_body(), 65536).await.unwrap()).unwrap();
    assert!(doc["paths"][login]["post"].is_object());
    assert!(doc["paths"][session]["delete"].is_object());
    assert!(doc["paths"]["/api/v1/identity/recovery"].is_null());
    let ready = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/readyz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ready.status(), StatusCode::OK);
    let client = redis::Client::open(url.as_str()).unwrap();
    let mut conn = client.get_multiplexed_async_connection().await.unwrap();
    let _: Result<(), _> = redis::cmd("SHUTDOWN")
        .arg("NOSAVE")
        .query_async(&mut conn)
        .await;
    assert_eq!(
        call(&router, "POST", login, &payload, &[]).await.0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    let ready = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/readyz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ready.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        call(&router, "GET", session, "", &header).await.0,
        StatusCode::OK
    );
    assert_eq!(
        call(&router, "DELETE", session, "", &header).await.0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        call(&router, "GET", session, "", &header).await.0,
        StatusCode::UNAUTHORIZED
    );
}
