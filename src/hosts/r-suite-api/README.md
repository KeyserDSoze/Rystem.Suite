# R-Suite API host

Run `cargo run --locked -p r-suite-api` (defaults to 127.0.0.1:8080).
Set R_SUITE_BIND to a numeric socket address for containers, e.g. 0.0.0.0:8080.

GET /healthz: process liveness.
GET /readyz: host readiness only, no database dependencies yet. 503 when false.
GET /openapi.json: OpenAPI 3.1 for actual routes.
SIGTERM on Unix and Ctrl+C on all platforms initiate graceful shutdown.
No authentication, organization management, mail or production exposure yet.
