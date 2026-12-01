use axum::{
    body::{to_bytes, Body},
    http::{Request, StatusCode},
    Router,
};
use r_suite_api::{app, Config, Readiness};
use serde_json::{json, Value};
use tower::ServiceExt;

async fn get(router: Router, path: &str) -> (StatusCode, Value) {
    let response = router
        .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = response.status();
    assert_eq!(response.headers()["content-type"], "application/json");
    let bytes = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
}

#[tokio::test]
async fn liveness_is_independent_of_readiness() {
    let readiness = Readiness::new(false);
    assert_eq!(
        get(app(readiness.clone()), "/healthz").await,
        (
            StatusCode::OK,
            json!({"status":"ok","service":"r-suite-api"})
        )
    );
    assert_eq!(
        get(app(readiness.clone()), "/readyz").await,
        (
            StatusCode::SERVICE_UNAVAILABLE,
            json!({"status":"not_ready"})
        )
    );
    readiness.set(true);
    assert_eq!(
        get(app(readiness.clone()), "/readyz").await,
        (StatusCode::OK, json!({"status":"ready"}))
    );
    readiness.set(false);
    assert_eq!(
        get(app(readiness), "/readyz").await.0,
        StatusCode::SERVICE_UNAVAILABLE
    );
}

#[tokio::test]
async fn openapi_exposes_only_implemented_routes() {
    let (status, doc) = get(app(Readiness::new(true)), "/openapi.json").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(doc["info"]["title"], "R-Suite API");
    assert!(doc["openapi"].as_str().unwrap().starts_with("3."));
    assert!(doc["paths"]["/healthz"]["get"]["responses"]["200"].is_object());
    assert!(doc["paths"]["/readyz"]["get"]["responses"]["503"].is_object());
    assert!(doc["paths"]["/openapi.json"]["get"]["responses"]["200"].is_object());
    assert!(doc["paths"]["/api/v1/organizations"].is_null());
}

#[test]
fn config_defaults_to_loopback_and_rejects_invalid_addresses() {
    assert_eq!(
        Config::parse(None).unwrap().bind.to_string(),
        "127.0.0.1:8080"
    );
    assert_eq!(
        Config::parse(Some("0.0.0.0:8081"))
            .unwrap()
            .bind
            .to_string(),
        "0.0.0.0:8081"
    );
    assert!(Config::parse(Some("bad")).is_err());
    assert!(Config::parse(Some("127.0.0.1:0")).is_err());
}
