//! R-Suite HTTP composition root. Domain services are added by later features.

use axum::{extract::State, http::StatusCode, routing::get, Json, Router};
use serde_json::{json, Value};
use std::{
    io,
    net::SocketAddr,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Config {
    pub bind: SocketAddr,
}

impl Config {
    pub fn parse(bind: Option<&str>) -> io::Result<Self> {
        let bind = bind
            .unwrap_or("127.0.0.1:8080")
            .parse::<SocketAddr>()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid R_SUITE_BIND"))?;
        if bind.port() == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "R_SUITE_BIND port must be nonzero",
            ));
        }
        Ok(Self { bind })
    }
}

#[derive(Clone, Debug)]
pub struct Readiness(Arc<AtomicBool>);

impl Readiness {
    pub fn new(ready: bool) -> Self {
        Self(Arc::new(AtomicBool::new(ready)))
    }

    pub fn set(&self, ready: bool) {
        self.0.store(ready, Ordering::Release);
    }

    pub fn is_ready(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
}

pub fn app(readiness: Readiness) -> Router {
    Router::new()
        .route("/healthz", get(health))
        .route("/readyz", get(ready))
        .route("/openapi.json", get(openapi))
        .with_state(readiness)
}

async fn health() -> Json<Value> {
    Json(json!({"status":"ok","service":"r-suite-api"}))
}

async fn ready(State(readiness): State<Readiness>) -> (StatusCode, Json<Value>) {
    if readiness.is_ready() {
        (StatusCode::OK, Json(json!({"status":"ready"})))
    } else {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"status":"not_ready"})),
        )
    }
}

async fn openapi() -> Json<Value> {
    Json(openapi_document())
}

fn openapi_document() -> Value {
    json!({
        "openapi": "3.1.0",
        "info": {"title": "R-Suite API", "version": env!("CARGO_PKG_VERSION")},
        "paths": {
            "/healthz": {"get": {"operationId": "liveness", "responses": {
                "200": {"description": "Process alive", "content": {"application/json": {
                    "schema": {"type": "object", "required": ["status", "service"], "properties": {
                        "status": {"const": "ok"}, "service": {"const": "r-suite-api"}
                    }}
                }}}
            }}},
            "/readyz": {"get": {"operationId": "readiness", "responses": {
                "200": {"description": "Host ready", "content": {"application/json": {
                    "schema": {"type": "object", "required": ["status"], "properties": {"status": {"const": "ready"}}}
                }}},
                "503": {"description": "Host not ready", "content": {"application/json": {
                    "schema": {"type": "object", "required": ["status"], "properties": {"status": {"const": "not_ready"}}}
                }}}
            }}},
            "/openapi.json": {"get": {"operationId": "openapi", "responses": {
                "200": {"description": "OpenAPI document", "content": {"application/json": {"schema": {"type": "object"}}}}
            }}}
        }
    })
}

pub mod identity;

pub mod tls;

pub mod ingress;
