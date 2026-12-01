# R-Suite API host

Run `cargo run --locked -p r-suite-api` (defaults to 127.0.0.1:8080).
Set R_SUITE_BIND to a numeric socket address for containers, e.g. 0.0.0.0:8080.

GET /healthz: process liveness.
GET /readyz: host readiness only, no database dependencies yet. 503 when false.
GET /openapi.json: OpenAPI 3.1 for actual routes.
SIGTERM on Unix and Ctrl+C on all platforms initiate graceful shutdown.
No authentication, organization management, mail or production exposure yet.

## Native identity HTTP (development loopback only)
Default host still exposes only health/readiness/OpenAPI. Set R_SUITE_IDENTITY_MODE=development-loopback and a loopback R_SUITE_BIND to enable native bearer routes. Set R_SUITE_IDENTITY_CATALOG_URL to checked catalog-runtime DSN, R_SUITE_IDENTITY_VALKEY_URL to dedicated authenticated security Valkey, R_SUITE_IDENTITY_HMAC_KEY to 64 hex characters (32 random bytes, shared across replicas). Keep secrets out of shell history/logs; development fixtures only. Startup fails if dependencies are not ready; /readyz probes PostgreSQL and the same Valkey connection. No TLS termination or proxy trust here; no production/public deployment. POST /api/v1/identity/sessions accepts exactly handle/password JSON, returns 201 opaque bearer token, fixed TTL 3600s. GET /api/v1/identity/session returns global principal, DELETE revokes bearer. Native routes reject cookie, origin, browser fetch metadata, forwarding headers and query strings; no-store, bounded 8192-byte login body, generic errors, Retry-After. No browser cookie mode, recovery routes, org authorization or MFA assurance yet (#88/#82/#18/#55). Do not use direct internal services for external login.

The catalog CI also starts the actual executable with isolated PostgreSQL and Valkey, tests rejected non-loopback/missing configuration, then performs native login/session/logout over TCP and graceful SIGTERM. Login JSON rejects unknown and duplicate fields, including caller-provided TTL.
