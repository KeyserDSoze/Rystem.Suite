use axum::{
    body::{to_bytes, Body},
    extract::ConnectInfo,
    http::{Request, StatusCode},
    Router,
};
use r_i_domain::principals::PrincipalId;
use r_i_infrastructure::{
    admission::{AdmissionPolicies, GuardedIdentity},
    authentication::{AuthService, PasswordEngine, SessionAudience},
};
use r_suite_api::{
    identity::{web::WebOrigin, NativeIdentity},
    ingress::TrustedIngress,
    Readiness,
};
use r_suite_cache::{Budget, RateLimiter, RatePolicy};
use r_suite_postgres::{CatalogPool, PoolConfig};
use serde_json::{json, Value};
use std::net::SocketAddr;
use tower::ServiceExt;

const ORIGIN: &str = "https://identity.example.test";
const HOST: &str = "identity.example.test";
const LOGIN: &str = "/api/v1/identity/web/sessions";
const SESSION: &str = "/api/v1/identity/web/session";

#[test]
fn web_origin_requires_exact_https_authority() {
    assert!(WebOrigin::parse(ORIGIN).is_ok());
    assert!(WebOrigin::parse("https://identity.example.test:8443").is_ok());
    for invalid in [
        "http://identity.example.test",
        "https://identity.example.test/",
        "https://identity.example.test/path",
        "https://user@identity.example.test",
        "https://identity.example.test?x=1",
        "null",
        "*",
    ] {
        assert!(WebOrigin::parse(invalid).is_err());
    }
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
        "192.0.2.89:1234".parse::<SocketAddr>().unwrap(),
    ));
    let response = router.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    assert_eq!(headers["cache-control"], "no-store");
    assert!(!headers.contains_key("access-control-allow-origin"));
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
async fn browser_cookie_and_csrf_contract() {
    let catalog = CatalogPool::connect(
        &std::env::var("R_SUITE_TEST_CATALOG_URL").unwrap(),
        PoolConfig::new(4).unwrap(),
    )
    .await
    .unwrap();
    let url = std::env::var("R_SUITE_TEST_VALKEY_URL").unwrap();
    let engine = PasswordEngine::new(2).unwrap();
    let raw = AuthService::new(&catalog, engine.clone());
    let id = PrincipalId::from_bytes([181; 16]).unwrap();
    sqlx::query("INSERT INTO identity.principals(id,login_handle,display_name) VALUES($1::uuid,'web-alice','Alice')")
        .bind(id.to_string()).execute(catalog.pool()).await.unwrap();
    let phrase = "fixture web long passphrase";
    raw.set_password(id, phrase, id).await.unwrap();
    let policy = RatePolicy::new(
        Budget::new(100, 60).unwrap(),
        Budget::new(30, 60).unwrap(),
        Budget::new(3, 60).unwrap(),
    );
    let limiter = RateLimiter::connect(&url, true, [89; 32]).await.unwrap();
    let policies = AdmissionPolicies::new(policy, policy, policy, policy, policy, policy);
    let native = NativeIdentity::new(
        GuardedIdentity::new(&catalog, engine.clone(), limiter.clone(), policies),
        &catalog,
        limiter.clone(),
    )
    .router(Readiness::new(true));
    let guarded = GuardedIdentity::new(&catalog, engine, limiter.clone(), policies);
    let router = NativeIdentity::new(guarded, &catalog, limiter)
        .web_router(Readiness::new(true), WebOrigin::parse(ORIGIN).unwrap());
    let payload = json!({"handle":"web-alice","password":phrase}).to_string();
    let good = [("host", HOST), ("origin", ORIGIN), ("x-rsuite-csrf", "1")];
    assert_eq!(
        call(
            &router,
            "POST",
            LOGIN,
            &payload,
            &[("host", HOST), ("x-rsuite-csrf", "1")]
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        call(
            &router,
            "POST",
            LOGIN,
            &payload,
            &[("host", HOST), ("origin", ORIGIN)]
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        call(
            &router,
            "POST",
            LOGIN,
            &payload,
            &[
                ("host", HOST),
                ("origin", "https://evil.example"),
                ("x-rsuite-csrf", "1")
            ]
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        call(
            &router,
            "POST",
            LOGIN,
            &payload,
            &[
                ("host", "evil.example"),
                ("origin", ORIGIN),
                ("x-rsuite-csrf", "1")
            ]
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        call(
            &router,
            "POST",
            LOGIN,
            &payload,
            &[good[0], good[1], good[2], ("sec-fetch-site", "same-site")]
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        call(
            &router,
            "POST",
            LOGIN,
            &payload,
            &[
                good[0],
                good[1],
                good[2],
                ("x-forwarded-for", "203.0.113.1")
            ]
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        call(
            &router,
            "POST",
            LOGIN,
            &payload,
            &[
                good[0],
                good[1],
                good[2],
                ("authorization", "Bearer invalid")
            ]
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        call(&router, "POST", LOGIN, &"x".repeat(9000), &good)
            .await
            .0,
        StatusCode::PAYLOAD_TOO_LARGE
    );
    // The test transport peer is explicitly allowlisted. Proxy mode is an
    // internal composition only, not a claim that the peer is authenticated.
    let proxied = TrustedIngress::new(vec!["192.0.2.89".parse().unwrap()])
        .unwrap()
        .wrap(router.clone());
    let forwarded = [
        good[0],
        good[1],
        good[2],
        ("x-forwarded-for", "198.51.100.91"),
        ("x-forwarded-proto", "https"),
    ];
    let mut invalid_origin = forwarded;
    invalid_origin[1] = ("origin", "https://evil.example");
    assert_eq!(
        call(&proxied, "POST", LOGIN, &payload, &invalid_origin)
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    let issued = call(&proxied, "POST", LOGIN, &payload, &forwarded).await;
    assert_eq!(issued.0, StatusCode::CREATED);
    assert_eq!(issued.2, json!({"expires_in":3600}));
    let cookie = issued.1["set-cookie"].to_str().unwrap();
    assert!(cookie.starts_with("__Host-rsuite_session="));
    for attr in [
        "; Secure",
        "; HttpOnly",
        "; SameSite=Strict",
        "; Path=/",
        "; Max-Age=3600",
    ] {
        assert!(cookie.contains(attr));
    }
    assert!(!cookie.to_ascii_lowercase().contains("domain="));
    let pair = cookie.split(';').next().unwrap();
    let read = [("host", HOST), ("x-rsuite-csrf", "1"), ("cookie", pair)];
    assert_eq!(
        call(&router, "GET", SESSION, "", &read).await.2,
        json!({"principal_id":id.to_string()})
    );
    assert_eq!(
        call(
            &router,
            "GET",
            SESSION,
            "",
            &[("host", HOST), ("cookie", pair)]
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    // A cookie token cannot authenticate or revoke a session through the
    // native bearer API; logout remains idempotent for a foreign audience.
    let web_bearer = format!("Bearer {}", pair.split_once('=').unwrap().1);
    let native_session = "/api/v1/identity/session";
    let header = [("authorization", web_bearer.as_str())];
    assert_eq!(
        call(&native, "GET", native_session, "", &header).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        call(&native, "DELETE", native_session, "", &header).await.0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        call(&router, "GET", SESSION, "", &read).await.0,
        StatusCode::OK
    );
    let native_token = raw
        .login_for("web-alice", phrase, 3600, SessionAudience::Native)
        .await
        .unwrap();
    let foreign_cookie = format!("__Host-rsuite_session={}", native_token.token());
    let foreign_read = [read[0], read[1], ("cookie", foreign_cookie.as_str())];
    assert_eq!(
        call(&router, "GET", SESSION, "", &foreign_read).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        call(
            &router,
            "DELETE",
            SESSION,
            "",
            &[good[0], good[1], good[2], foreign_read[2]]
        )
        .await
        .0,
        StatusCode::NO_CONTENT
    );
    let native_bearer = format!("Bearer {}", native_token.token());
    assert_eq!(
        call(
            &native,
            "GET",
            native_session,
            "",
            &[("authorization", native_bearer.as_str())]
        )
        .await
        .0,
        StatusCode::OK
    );
    let legacy = raw.login("web-alice", phrase, 3600).await.unwrap();
    let legacy_bearer = format!("Bearer {}", legacy.token());
    assert_eq!(
        call(
            &native,
            "GET",
            native_session,
            "",
            &[("authorization", legacy_bearer.as_str())]
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );
    let legacy_cookie = format!("__Host-rsuite_session={}", legacy.token());
    assert_eq!(
        call(
            &router,
            "GET",
            SESSION,
            "",
            &[read[0], read[1], ("cookie", legacy_cookie.as_str())]
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );
    let duplicate = format!("{pair}; {pair}");
    assert_eq!(
        call(
            &router,
            "GET",
            SESSION,
            "",
            &[read[0], read[1], ("cookie", &duplicate)]
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        call(
            &router,
            "POST",
            LOGIN,
            &payload,
            &[good[0], good[1], good[2], ("cookie", pair)]
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        call(&router, "DELETE", SESSION, "", &read).await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        call(&router, "GET", SESSION, "", &read).await.0,
        StatusCode::OK
    );
    let logout = [good[0], good[1], good[2], ("cookie", pair)];
    let result = call(&router, "DELETE", SESSION, "", &logout).await;
    assert_eq!(result.0, StatusCode::NO_CONTENT);
    assert!(result.1["set-cookie"]
        .to_str()
        .unwrap()
        .contains("Max-Age=0"));
    assert_eq!(
        call(&router, "GET", SESSION, "", &read).await.0,
        StatusCode::UNAUTHORIZED
    );
    let fresh = call(&router, "POST", LOGIN, &payload, &good).await;
    assert_eq!(fresh.0, StatusCode::CREATED);
    assert_ne!(fresh.1["set-cookie"], issued.1["set-cookie"]);
    // Actual guarded login uses the forwarded client, not the proxy peer.
    // The direct request and proxied request must use two source counters.
    let client = redis::Client::open(url.as_str()).unwrap();
    let mut conn = client.get_multiplexed_async_connection().await.unwrap();
    let source_keys: Vec<String> = redis::cmd("KEYS")
        .arg("rsuite:security:v1:login:source:*")
        .query_async(&mut conn)
        .await
        .unwrap();
    assert_eq!(source_keys.len(), 2);
    for key in source_keys {
        let count: u32 = redis::cmd("GET")
            .arg(key)
            .query_async(&mut conn)
            .await
            .unwrap();
        assert_eq!(count, 1);
    }

    let fresh_pair = fresh.1["set-cookie"]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap();
    let fresh_read = [read[0], read[1], ("cookie", fresh_pair)];
    assert_eq!(
        call(&router, "GET", SESSION, "", &fresh_read).await.0,
        StatusCode::OK
    );
    let wrong = json!({"handle":"web-alice","password":"wrong"}).to_string();
    let denied = call(&router, "POST", LOGIN, &wrong, &good).await;
    assert_eq!(denied.0, StatusCode::UNAUTHORIZED);
    assert!(!denied.1.contains_key("set-cookie"));
    let limited = call(&router, "POST", LOGIN, &payload, &good).await;
    assert_eq!(limited.0, StatusCode::TOO_MANY_REQUESTS);
    assert!(
        limited.1["retry-after"]
            .to_str()
            .unwrap()
            .parse::<u64>()
            .unwrap()
            > 0
    );
    assert!(!limited.1.contains_key("set-cookie"));
    raw.set_password(id, "fixture rotated web passphrase", id)
        .await
        .unwrap();
    assert_eq!(
        call(&router, "GET", SESSION, "", &fresh_read).await.0,
        StatusCode::UNAUTHORIZED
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
    assert!(doc["paths"][LOGIN]["post"].is_object());
    assert!(doc["paths"]["/api/v1/identity/sessions"].is_null());
    let client = redis::Client::open(url.as_str()).unwrap();
    let mut conn = client.get_multiplexed_async_connection().await.unwrap();
    let _: Result<(), _> = redis::cmd("SHUTDOWN")
        .arg("NOSAVE")
        .query_async(&mut conn)
        .await;
    assert_eq!(
        call(&router, "POST", LOGIN, &payload, &good).await.0,
        StatusCode::SERVICE_UNAVAILABLE
    );
}
