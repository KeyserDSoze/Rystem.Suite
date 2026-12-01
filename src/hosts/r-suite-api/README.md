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

## Browser router (internal only)
NativeIdentity::web_router composes a separate same-origin browser API with __Host-rsuite_session Secure, HttpOnly, SameSite=Strict, Path=/ cookies, fixed TTL, no token in JSON, exact configured HTTPS Host/Origin checks and required X-RSuite-CSRF: 1 header on every web route. No CORS. Mutations require Origin; GET may omit it. Reject non-same-origin fetch metadata, forwarding headers, Authorization, query strings and duplicate session cookies. Login requires no existing session cookie; logout revokes and clears cookie. The header is a non-simple request marker, not a secret CSRF token. Browser/native routers are distinct but underlying opaque session format is shared; #90 tracks explicit transport assurance/binding if required. The executable does not mount web routes until verified TLS/ingress and review. Tests exercise Axum router with real PG/Valkey, not a real browser or HTTPS. No production deployment.

## Direct HTTPS development mode
Set R_SUITE_IDENTITY_MODE=development-web-https, numeric loopback R_SUITE_BIND (e.g. 127.0.0.1:18443), R_SUITE_WEB_ORIGIN=https://localhost:18443 (exact port; 443 omitted), R_SUITE_TLS_CERT_DER and R_SUITE_TLS_KEY_DER to a DER leaf certificate and matching unencrypted PKCS#8 DER private key. Keep private key access restricted (Unix no group/other permission; Windows ACLs operator-managed). Set the same identity backend variables as native development mode. Browser router only, no native endpoints. rustls ring provider, TLS 1.2/1.3, HTTP/1.1 ALPN, no early data, 64 active connections, 5s handshake/header deadlines, 15s connection deadline, no keepalive, 10s bounded shutdown drain. Clients must trust and validate the certificate for localhost. CI uses an isolated explicitly trusted short-lived self-signed certificate, not a system trust-store change. No proxy forwarding or public bind. Prior browser-router-only instructions are historical; this mode mounts it only over TLS. Production ingress, certificate lifecycle/chain management, TLS backend config, browser E2E and review remain #90/#55. No production deployment.
