#!/usr/bin/env bash
# Isolated test PostgreSQL, never a user's database.
set -euo pipefail
cd "$(dirname "$0")/.."
cid="$(docker run --rm -d -e POSTGRES_PASSWORD=fixture-bootstrap-only   -e POSTGRES_INITDB_ARGS='--auth-host=scram-sha-256 --auth-local=scram-sha-256'   -p 127.0.0.1::5432 postgres:17.12-alpine)"
cleanup() {
  local status=$?
  if [ -n "${api_pid:-}" ]; then
    kill -TERM "$api_pid" 2>/dev/null || true
    if ! timeout 10 tail --pid="$api_pid" -f /dev/null; then
      kill -KILL "$api_pid" 2>/dev/null || true
    fi
    wait "$api_pid" 2>/dev/null || true
  fi
  if [ -n "${worker_pid:-}" ]; then
    kill -TERM "$worker_pid" 2>/dev/null || true
    if ! timeout 10 tail --pid="$worker_pid" -f /dev/null; then
      kill -KILL "$worker_pid" 2>/dev/null || true
    fi
    wait "$worker_pid" 2>/dev/null || true
  fi
  if [ "$status" -ne 0 ]; then docker logs "$cid" >&2 || true; fi
  docker rm -f "$cid" >/dev/null 2>&1 || true
  if [ -n "${valkey_cid:-}" ]; then docker rm -f "$valkey_cid" >/dev/null 2>&1 || true; fi
  if [ -n "${secret_dir:-}" ]; then rm -rf "$secret_dir"; fi
  if [ -n "${tls_dir:-}" ]; then rm -rf "$tls_dir"; fi
  return "$status"
}
trap cleanup EXIT
wait_pg() {
  for i in {1..60}; do
    if docker exec -e PGPASSWORD=fixture-bootstrap-only "$cid" psql -h 127.0.0.1 -U postgres -Atqc 'SELECT 1' >/dev/null 2>&1; then
      return 0
    fi
    sleep 1
  done
  return 1
}
wait_pg
docker exec -i -e PGPASSWORD=fixture-bootstrap-only "$cid" psql -h 127.0.0.1 -U postgres -v ON_ERROR_STOP=1 <<'SQL'
CREATE ROLE rsuite_catalog_owner LOGIN PASSWORD 'fixture-owner-only' NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE rsuite_catalog_runtime LOGIN PASSWORD 'fixture-runtime-only' NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE rsuite_catalog_worker LOGIN PASSWORD 'fixture-worker-only' NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE rsuite_provisioner LOGIN PASSWORD 'fixture-provisioner-only' NOSUPERUSER CREATEDB CREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE DATABASE r_suite_shared OWNER rsuite_catalog_owner;
REVOKE ALL ON DATABASE r_suite_shared FROM PUBLIC;
GRANT CONNECT ON DATABASE r_suite_shared TO rsuite_catalog_runtime, rsuite_catalog_worker;
REVOKE CONNECT ON DATABASE postgres FROM PUBLIC;
GRANT CONNECT ON DATABASE postgres TO rsuite_provisioner;
REVOKE CONNECT ON DATABASE template1 FROM PUBLIC;
SQL
set_connection_urls() {
  port="$(docker port "$cid" 5432/tcp | sed 's/.*://')"
  export R_SUITE_TEST_BOOTSTRAP_URL="postgres://postgres:fixture-bootstrap-only@127.0.0.1:$port/r_suite_shared?sslmode=disable"
  export R_SUITE_TEST_MIGRATION_URL="postgres://rsuite_catalog_owner:fixture-owner-only@127.0.0.1:$port/r_suite_shared?sslmode=disable"
  export R_SUITE_TEST_PROVISIONER_URL="postgres://rsuite_provisioner:fixture-provisioner-only@127.0.0.1:$port/postgres?sslmode=disable"
  export R_SUITE_TEST_WORKER_CATALOG_URL="postgres://rsuite_catalog_worker:fixture-worker-only@127.0.0.1:$port/r_suite_shared?sslmode=disable"
  export R_SUITE_TEST_CATALOG_URL="postgres://rsuite_catalog_runtime:fixture-runtime-only@127.0.0.1:$port/r_suite_shared?sslmode=disable"
}
set_connection_urls
cargo test --locked -p r-suite-postgres --test catalog_contract shared_catalog_migration_and_runtime_permissions -- --ignored --exact
docker restart "$cid" >/dev/null
wait_pg
# Docker may reassign ephemeral host ports across restarts. Resolve the current mapping.
set_connection_urls
cargo test --locked -p r-suite-postgres --test catalog_contract persisted_after_restart -- --ignored --exact
cargo test --locked -p r-suite-postgres --test catalog_contract catalog_rejects_role_and_ownership_drift -- --ignored --exact
cargo test --locked -p r-suite-postgres --test catalog_contract worker_catalog_permissions_are_separate -- --ignored --exact
cargo test --locked -p r-suite-postgres --test catalog_contract organization_readiness_is_worker_owned -- --ignored --exact
cargo test --locked -p r-suite-postgres --test catalog_contract subscription_transitions_are_role_scoped -- --ignored --exact
unset R_SUITE_TEST_BOOTSTRAP_URL

cargo test --locked -p r-suite-postgres --test provisioning_contract two_organizations_retry_and_isolate -- --ignored --exact

cargo test --locked -p r-suite-postgres --test router_contract bounded_router_reuses_evicts_and_fails_closed -- --ignored --exact

cargo test --locked -p r-i-infrastructure --test repository_contract real_repository_round_trip_conflicts_and_corrupt_state -- --ignored --exact

secret_dir="$(mktemp -d)"
chmod 700 "$secret_dir"
export R_SUITE_TEST_SECRET_DIR="$secret_dir"
cargo test --locked -p r-suite-postgres --test worker_contract worker_reconciles_and_recovers -- --ignored --exact
# Exercise the real process (not just the tick function) on the same isolated fixture.
cargo build --locked -p r-suite-postgres --bin r-suite-provisioning-worker --bin r-suite-schema-upgrade
export R_SUITE_WORKER_CATALOG_URL="$R_SUITE_TEST_WORKER_CATALOG_URL"
export R_SUITE_CATALOG_URL="$R_SUITE_TEST_CATALOG_URL"
export R_SUITE_PROVISIONER_URL="$R_SUITE_TEST_PROVISIONER_URL"
export R_SUITE_SECRET_DIR="$secret_dir"
export R_SUITE_SECRET_MODE=create
# Both control-plane executables must fail before work with missing or API DSNs.
for executable in r-suite-provisioning-worker r-suite-schema-upgrade; do
  rc=0
  timeout 10 env -u R_SUITE_WORKER_CATALOG_URL "target/debug/$executable" || rc=$?
  test "$rc" = 1
  rc=0
  timeout 10 env R_SUITE_WORKER_CATALOG_URL="$R_SUITE_TEST_CATALOG_URL" "target/debug/$executable" || rc=$?
  test "$rc" = 1
done
echo "Control-plane executables reject missing worker DSN and API credentials."
catalog_sql() {
  docker exec -e PGPASSWORD=fixture-runtime-only "$cid" psql -h 127.0.0.1 \
    -U rsuite_catalog_runtime -d r_suite_shared -v ON_ERROR_STOP=1 -Atqc "$1"
}
start_worker() {
  target/debug/r-suite-provisioning-worker &
  worker_pid=$!
}
stop_worker() {
  kill -TERM "$worker_pid"
  timeout 15 tail --pid="$worker_pid" -f /dev/null
  wait "$worker_pid"
  unset worker_pid
}
wait_ready() {
  local org="$1"
  for i in {1..45}; do
    kill -0 "$worker_pid" || return 1
    if [ "$(catalog_sql "SELECT last_result FROM identity.provisioning_schedule WHERE organization_id='$org'")" = ready ]; then
      return 0
    fi
    sleep 1
  done
  return 1
}
first=43434343-4343-4343-4343-434343434343
second=44444444-4444-4444-4444-444444444444
catalog_sql "INSERT INTO identity.organizations(id,slug,display_name) VALUES ('$first','process-first','First')"
start_worker
wait_ready "$first"
stop_worker
test -s "$secret_dir/$first.secret"
first_digest="$(sha256sum "$secret_dir/$first.secret")"
catalog_sql "INSERT INTO identity.organizations(id,slug,display_name) VALUES ('$second','process-second','Second')"
start_worker
wait_ready "$second"
stop_worker
test -s "$secret_dir/$second.secret"
test "$first_digest" = "$(sha256sum "$secret_dir/$first.secret")"
test "$(catalog_sql "SELECT count(*) FROM identity.provisioning_attempts WHERE organization_id='$first' AND outcome='ready'")" = 1
echo "Provisioning worker process restart and SIGTERM verified."
rm -rf "$secret_dir"

cargo test --locked -p r-suite-postgres --test schema_contract one_database_per_org_schema_upgrade_and_isolation -- --ignored --exact

cargo test --locked -p r-suite-postgres --test migration_registry_contract upgrade_v1_preserves_data_and_rejects_drift -- --ignored --exact

cargo test --locked -p r-suite-postgres --test application_access_contract application_roles_isolate_schemas_and_organizations -- --ignored --exact

# Inspect only a boolean in the disposable bootstrap fixture; never return
# verifier strings or grant pg_authid access to any service login.
scram_ok="$(docker exec -i -e PGPASSWORD=fixture-bootstrap-only "$cid" \
  psql -h 127.0.0.1 -U postgres -d r_suite_shared -v ON_ERROR_STOP=1 -Atq <<'SQL'
SELECT count(*) = 7
    AND COALESCE(bool_and(rolpassword ~
        '^SCRAM-SHA-256[$]32768:[A-Za-z0-9+/]{22}==[$][A-Za-z0-9+/]{43}=:[A-Za-z0-9+/]{43}=$'), false)
    AND count(DISTINCT split_part(split_part(rolpassword, '$', 2), ':', 2)) = 7
FROM pg_authid
WHERE rolname IN (
    'rs_app_51515151515151515151515151515151',
    'rs_app_52525252525252525252525252525252',
    'rs_ri_51515151515151515151515151515151',
    'rs_re_51515151515151515151515151515151',
    'rs_rd_51515151515151515151515151515151',
    'rs_rc_51515151515151515151515151515151',
    'rs_ri_52525252525252525252525252525252'
);
SQL
)"
test "$scram_ok" = t
echo "Stored SCRAM format and distinct salts verified for seven tenant logins."

secret_dir="$(mktemp -d)"
chmod 700 "$secret_dir"
export R_SUITE_TEST_SECRET_DIR="$secret_dir"
cargo test --locked -p r-suite-postgres --test subscription_contract free_purchase_reconciles_only_enabled_products -- --ignored --exact

# Real executable automatically reconciles an approved Free subscription.
# Fixture writes simulate the trusted purchase command; service contract above
# verifies the actual request path, audit, idempotency and Free approval.
export R_SUITE_SECRET_DIR="$secret_dir"
catalog_sql "UPDATE identity.organizations SET lifecycle_state='active' WHERE id='$second'"
catalog_sql "INSERT INTO subscriptions.organization_subscriptions(organization_id,product,plan_key,plan_version,price_minor,currency,billing_status,state,last_result,next_attempt_at) VALUES('$second','mail','free',1,0,'EUR','approved_free','pending','requested',now())"
start_worker
subscription_ready=false
for i in {1..45}; do
  kill -0 "$worker_pid" || exit 1
  if [ "$(catalog_sql "SELECT state FROM subscriptions.organization_subscriptions WHERE organization_id='$second' AND product='mail'")" = active ]; then
    subscription_ready=true
    break
  fi
  sleep 1
done
test "$subscription_ready" = true
stop_worker
suffix="${second//-/}"
test -s "$secret_dir/rs_re_$suffix.secret"
test ! -e "$secret_dir/rs_rd_$suffix.secret"
test "$(catalog_sql "SELECT count(*) FROM subscriptions.organization_subscriptions WHERE organization_id='$second' AND product='drive'")" = 0
test "$(catalog_sql "SELECT count(*) FROM subscriptions.activation_events WHERE organization_id='$second' AND product='mail' AND event='activated'")" = 1
test "$(catalog_sql "SELECT count(*) FROM pg_roles WHERE rolname='rs_rd_$suffix'")" = 0
echo "Real worker automatically provisioned only the approved Free mail product."
rm -rf "$secret_dir"

cargo test --locked -p r-i-infrastructure --test principal_repository_contract principals_memberships_and_selection_are_isolated -- --ignored --exact

cargo test --locked -p r-suite-postgres --test license_contract licenses_enforce_membership_subscription_and_concurrent_seats -- --ignored --exact

cargo test --locked -p r-i-infrastructure --test invitation_repository_contract invitation_expiry_recipient_race_and_atomic_membership -- --ignored --exact

cargo test --locked -p r-i-infrastructure --test authentication_contract credentials_and_sessions_fail_closed -- --ignored --exact

cargo test --locked -p r-i-infrastructure --test recovery_contract verified_binding_and_password_reset_are_atomic -- --ignored --exact

# Joint PostgreSQL/Valkey contract. The test shuts down only this fixture.
valkey_cid="$(docker run -d -p 127.0.0.1::6379 valkey/valkey:8.1.12-alpine valkey-server --requirepass admission-fixture-only --maxmemory 128mb --maxmemory-policy noeviction --appendonly yes --appendfsync always)"
for i in {1..30}; do
  if docker exec -e REDISCLI_AUTH=admission-fixture-only "$valkey_cid" valkey-cli PING | grep -qx PONG; then break; fi
  sleep 1
done
docker exec -e REDISCLI_AUTH=admission-fixture-only "$valkey_cid" valkey-cli PING | grep -qx PONG
valkey_port="$(docker port "$valkey_cid" 6379/tcp | sed 's/.*://')"
export R_SUITE_TEST_VALKEY_URL="redis://:admission-fixture-only@127.0.0.1:$valkey_port/0"
cargo test --locked -p r-i-infrastructure --test admission_contract admission_protects_login_and_recovery_before_side_effects -- --ignored --exact

# Start a fresh isolated security fixture for the HTTP contract; the previous
# admission test intentionally shut down its own Valkey container.
docker rm -f "$valkey_cid" >/dev/null 2>&1 || true
valkey_cid="$(docker run -d -p 127.0.0.1::6379 valkey/valkey:8.1.12-alpine valkey-server --requirepass native-http-fixture-only --maxmemory 128mb --maxmemory-policy noeviction --appendonly yes --appendfsync always)"
for i in {1..30}; do
  if docker exec -e REDISCLI_AUTH=native-http-fixture-only "$valkey_cid" valkey-cli PING | grep -qx PONG; then break; fi
  sleep 1
done
docker exec -e REDISCLI_AUTH=native-http-fixture-only "$valkey_cid" valkey-cli PING | grep -qx PONG
valkey_port="$(docker port "$valkey_cid" 6379/tcp | sed 's/.*://')"
export R_SUITE_TEST_VALKEY_URL="redis://:native-http-fixture-only@127.0.0.1:$valkey_port/0"
cargo test --locked -p r-suite-api --test native_identity_contract native_http_session_contract -- --ignored --exact

# Real executable and TCP transport smoke, with a new isolated Valkey.
docker rm -f "$valkey_cid" >/dev/null 2>&1 || true
valkey_cid="$(docker run -d -p 127.0.0.1::6379 valkey/valkey:8.1.12-alpine valkey-server --requirepass native-http-smoke-only --maxmemory 128mb --maxmemory-policy noeviction --appendonly yes --appendfsync always)"
for i in {1..30}; do
  if docker exec -e REDISCLI_AUTH=native-http-smoke-only "$valkey_cid" valkey-cli PING | grep -qx PONG; then break; fi
  sleep 1
done
docker exec -e REDISCLI_AUTH=native-http-smoke-only "$valkey_cid" valkey-cli PING | grep -qx PONG
valkey_port="$(docker port "$valkey_cid" 6379/tcp | sed 's/.*://')"
export R_SUITE_IDENTITY_MODE=development-loopback
export R_SUITE_IDENTITY_CATALOG_URL="$R_SUITE_TEST_CATALOG_URL"
export R_SUITE_IDENTITY_VALKEY_URL="redis://:native-http-smoke-only@127.0.0.1:$valkey_port/0"
export R_SUITE_IDENTITY_HMAC_KEY="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
cargo build --locked -p r-suite-api --bin r-suite-api
if R_SUITE_BIND=0.0.0.0:18789 target/debug/r-suite-api; then exit 1; fi
if env -u R_SUITE_IDENTITY_CATALOG_URL R_SUITE_BIND=127.0.0.1:18789 target/debug/r-suite-api; then exit 1; fi
R_SUITE_BIND=127.0.0.1:18789 target/debug/r-suite-api &
api_pid=$!
for i in {1..30}; do
  kill -0 "$api_pid" || exit 1
  if curl -fsS --max-time 3 http://127.0.0.1:18789/readyz >/dev/null; then break; fi
  sleep 1
done
python3 scripts/test_native_http.py
kill -TERM "$api_pid"
timeout 15 tail --pid="$api_pid" -f /dev/null
wait "$api_pid"
unset api_pid
echo "Native identity executable, real TCP session and graceful shutdown verified."

# Browser router contract on a fresh isolated Valkey; no plaintext browser
# listener is ever started. Actual TLS/browser ingress follows #90.
docker rm -f "$valkey_cid" >/dev/null 2>&1 || true
valkey_cid="$(docker run -d -p 127.0.0.1::6379 valkey/valkey:8.1.12-alpine valkey-server --requirepass web-http-fixture-only --maxmemory 128mb --maxmemory-policy noeviction --appendonly yes --appendfsync always)"
for i in {1..30}; do
  if docker exec -e REDISCLI_AUTH=web-http-fixture-only "$valkey_cid" valkey-cli PING | grep -qx PONG; then break; fi
  sleep 1
done
docker exec -e REDISCLI_AUTH=web-http-fixture-only "$valkey_cid" valkey-cli PING | grep -qx PONG
valkey_port="$(docker port "$valkey_cid" 6379/tcp | sed 's/.*://')"
export R_SUITE_TEST_VALKEY_URL="redis://:web-http-fixture-only@127.0.0.1:$valkey_port/0"
cargo test --locked -p r-suite-api --test web_identity_contract browser_cookie_and_csrf_contract -- --ignored --exact

cargo test --locked -p r-i-infrastructure --test session_audience_contract sessions_are_bound_to_the_issued_audience -- --ignored --exact

# Direct HTTPS executable: isolated self-signed localhost certificate, explicitly
# trusted by the test client. Never install this certificate into a trust store.
docker rm -f "$valkey_cid" >/dev/null 2>&1 || true
valkey_cid="$(docker run -d -p 127.0.0.1::6379 valkey/valkey:8.1.12-alpine valkey-server --requirepass https-fixture-only --maxmemory 128mb --maxmemory-policy noeviction --appendonly yes --appendfsync always)"
for i in {1..30}; do
  if docker exec -e REDISCLI_AUTH=https-fixture-only "$valkey_cid" valkey-cli PING | grep -qx PONG; then break; fi
  sleep 1
done
docker exec -e REDISCLI_AUTH=https-fixture-only "$valkey_cid" valkey-cli PING | grep -qx PONG
valkey_port="$(docker port "$valkey_cid" 6379/tcp | sed 's/.*://')"
tls_dir="$(mktemp -d)"
chmod 700 "$tls_dir"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost \
  -addext subjectAltName=DNS:localhost -keyout "$tls_dir/key.pem" -out "$tls_dir/cert.pem" 2>/dev/null
openssl x509 -in "$tls_dir/cert.pem" -outform DER -out "$tls_dir/cert.der"
openssl pkcs8 -topk8 -nocrypt -in "$tls_dir/key.pem" -outform DER -out "$tls_dir/key.der"
chmod 600 "$tls_dir/key.der"
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$tls_dir/other.pem" 2>/dev/null
openssl pkcs8 -topk8 -nocrypt -in "$tls_dir/other.pem" -outform DER -out "$tls_dir/other.der"
chmod 600 "$tls_dir/other.der"
export R_SUITE_IDENTITY_MODE=development-web-https
export R_SUITE_IDENTITY_VALKEY_URL="redis://:https-fixture-only@127.0.0.1:$valkey_port/0"
export R_SUITE_IDENTITY_HMAC_KEY="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
export R_SUITE_WEB_ORIGIN=https://localhost:18443
export R_SUITE_TLS_CERT_DER="$tls_dir/cert.der"
export R_SUITE_TLS_KEY_DER="$tls_dir/key.der"
export R_SUITE_BIND=127.0.0.1:18443
cargo build --locked -p r-suite-api --bin r-suite-api
reject_start() {
  local rc=0
  timeout 10 "$@" || rc=$?
  test "$rc" -ne 0 && test "$rc" -ne 124 && test "$rc" -ne 137
}
reject_start env R_SUITE_BIND=0.0.0.0:18443 target/debug/r-suite-api
reject_start env R_SUITE_WEB_ORIGIN=https://localhost:18444 target/debug/r-suite-api
reject_start env R_SUITE_TLS_KEY_DER="$tls_dir/other.der" target/debug/r-suite-api
reject_start env -u R_SUITE_TLS_CERT_DER target/debug/r-suite-api
chmod 644 "$tls_dir/key.der"
reject_start target/debug/r-suite-api
chmod 600 "$tls_dir/key.der"
target/debug/r-suite-api &
api_pid=$!
for i in {1..30}; do
  kill -0 "$api_pid" || exit 1
  if curl -fsS --noproxy '*' --cacert "$tls_dir/cert.pem" --max-time 3 https://localhost:18443/readyz >/dev/null; then break; fi
  sleep 1
done
python3 scripts/test_https_identity.py "$tls_dir/cert.pem"
kill -TERM "$api_pid"
timeout 15 tail --pid="$api_pid" -f /dev/null
wait "$api_pid"
unset api_pid
rm -rf "$tls_dir"
unset tls_dir
echo "Verified direct HTTPS identity executable and graceful SIGTERM."

# Isolated authenticated proxy hop. Reuse the HTTPS fixture backends;
# generate a dedicated CA, pinned client leaf, and a different valid leaf.
R_SUITE_TEST_VALKEY_CONTAINER="$valkey_cid" bash scripts/test_proxy_mtls.sh
), false)
    AND count(DISTINCT split_part(split_part(rolpassword, '
secret_dir="$(mktemp -d)"
chmod 700 "$secret_dir"
export R_SUITE_TEST_SECRET_DIR="$secret_dir"
cargo test --locked -p r-suite-postgres --test subscription_contract free_purchase_reconciles_only_enabled_products -- --ignored --exact

# Real executable automatically reconciles an approved Free subscription.
# Fixture writes simulate the trusted purchase command; service contract above
# verifies the actual request path, audit, idempotency and Free approval.
export R_SUITE_SECRET_DIR="$secret_dir"
catalog_sql "UPDATE identity.organizations SET lifecycle_state='active' WHERE id='$second'"
catalog_sql "INSERT INTO subscriptions.organization_subscriptions(organization_id,product,plan_key,plan_version,price_minor,currency,billing_status,state,last_result,next_attempt_at) VALUES('$second','mail','free',1,0,'EUR','approved_free','pending','requested',now())"
start_worker
subscription_ready=false
for i in {1..45}; do
  kill -0 "$worker_pid" || exit 1
  if [ "$(catalog_sql "SELECT state FROM subscriptions.organization_subscriptions WHERE organization_id='$second' AND product='mail'")" = active ]; then
    subscription_ready=true
    break
  fi
  sleep 1
done
test "$subscription_ready" = true
stop_worker
suffix="${second//-/}"
test -s "$secret_dir/rs_re_$suffix.secret"
test ! -e "$secret_dir/rs_rd_$suffix.secret"
test "$(catalog_sql "SELECT count(*) FROM subscriptions.organization_subscriptions WHERE organization_id='$second' AND product='drive'")" = 0
test "$(catalog_sql "SELECT count(*) FROM subscriptions.activation_events WHERE organization_id='$second' AND product='mail' AND event='activated'")" = 1
test "$(catalog_sql "SELECT count(*) FROM pg_roles WHERE rolname='rs_rd_$suffix'")" = 0
echo "Real worker automatically provisioned only the approved Free mail product."
rm -rf "$secret_dir"

cargo test --locked -p r-i-infrastructure --test principal_repository_contract principals_memberships_and_selection_are_isolated -- --ignored --exact

cargo test --locked -p r-suite-postgres --test license_contract licenses_enforce_membership_subscription_and_concurrent_seats -- --ignored --exact

cargo test --locked -p r-i-infrastructure --test invitation_repository_contract invitation_expiry_recipient_race_and_atomic_membership -- --ignored --exact

cargo test --locked -p r-i-infrastructure --test authentication_contract credentials_and_sessions_fail_closed -- --ignored --exact

cargo test --locked -p r-i-infrastructure --test recovery_contract verified_binding_and_password_reset_are_atomic -- --ignored --exact

# Joint PostgreSQL/Valkey contract. The test shuts down only this fixture.
valkey_cid="$(docker run -d -p 127.0.0.1::6379 valkey/valkey:8.1.12-alpine valkey-server --requirepass admission-fixture-only --maxmemory 128mb --maxmemory-policy noeviction --appendonly yes --appendfsync always)"
for i in {1..30}; do
  if docker exec -e REDISCLI_AUTH=admission-fixture-only "$valkey_cid" valkey-cli PING | grep -qx PONG; then break; fi
  sleep 1
done
docker exec -e REDISCLI_AUTH=admission-fixture-only "$valkey_cid" valkey-cli PING | grep -qx PONG
valkey_port="$(docker port "$valkey_cid" 6379/tcp | sed 's/.*://')"
export R_SUITE_TEST_VALKEY_URL="redis://:admission-fixture-only@127.0.0.1:$valkey_port/0"
cargo test --locked -p r-i-infrastructure --test admission_contract admission_protects_login_and_recovery_before_side_effects -- --ignored --exact

# Start a fresh isolated security fixture for the HTTP contract; the previous
# admission test intentionally shut down its own Valkey container.
docker rm -f "$valkey_cid" >/dev/null 2>&1 || true
valkey_cid="$(docker run -d -p 127.0.0.1::6379 valkey/valkey:8.1.12-alpine valkey-server --requirepass native-http-fixture-only --maxmemory 128mb --maxmemory-policy noeviction --appendonly yes --appendfsync always)"
for i in {1..30}; do
  if docker exec -e REDISCLI_AUTH=native-http-fixture-only "$valkey_cid" valkey-cli PING | grep -qx PONG; then break; fi
  sleep 1
done
docker exec -e REDISCLI_AUTH=native-http-fixture-only "$valkey_cid" valkey-cli PING | grep -qx PONG
valkey_port="$(docker port "$valkey_cid" 6379/tcp | sed 's/.*://')"
export R_SUITE_TEST_VALKEY_URL="redis://:native-http-fixture-only@127.0.0.1:$valkey_port/0"
cargo test --locked -p r-suite-api --test native_identity_contract native_http_session_contract -- --ignored --exact

# Real executable and TCP transport smoke, with a new isolated Valkey.
docker rm -f "$valkey_cid" >/dev/null 2>&1 || true
valkey_cid="$(docker run -d -p 127.0.0.1::6379 valkey/valkey:8.1.12-alpine valkey-server --requirepass native-http-smoke-only --maxmemory 128mb --maxmemory-policy noeviction --appendonly yes --appendfsync always)"
for i in {1..30}; do
  if docker exec -e REDISCLI_AUTH=native-http-smoke-only "$valkey_cid" valkey-cli PING | grep -qx PONG; then break; fi
  sleep 1
done
docker exec -e REDISCLI_AUTH=native-http-smoke-only "$valkey_cid" valkey-cli PING | grep -qx PONG
valkey_port="$(docker port "$valkey_cid" 6379/tcp | sed 's/.*://')"
export R_SUITE_IDENTITY_MODE=development-loopback
export R_SUITE_IDENTITY_CATALOG_URL="$R_SUITE_TEST_CATALOG_URL"
export R_SUITE_IDENTITY_VALKEY_URL="redis://:native-http-smoke-only@127.0.0.1:$valkey_port/0"
export R_SUITE_IDENTITY_HMAC_KEY="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
cargo build --locked -p r-suite-api --bin r-suite-api
if R_SUITE_BIND=0.0.0.0:18789 target/debug/r-suite-api; then exit 1; fi
if env -u R_SUITE_IDENTITY_CATALOG_URL R_SUITE_BIND=127.0.0.1:18789 target/debug/r-suite-api; then exit 1; fi
R_SUITE_BIND=127.0.0.1:18789 target/debug/r-suite-api &
api_pid=$!
for i in {1..30}; do
  kill -0 "$api_pid" || exit 1
  if curl -fsS --max-time 3 http://127.0.0.1:18789/readyz >/dev/null; then break; fi
  sleep 1
done
python3 scripts/test_native_http.py
kill -TERM "$api_pid"
timeout 15 tail --pid="$api_pid" -f /dev/null
wait "$api_pid"
unset api_pid
echo "Native identity executable, real TCP session and graceful shutdown verified."

# Browser router contract on a fresh isolated Valkey; no plaintext browser
# listener is ever started. Actual TLS/browser ingress follows #90.
docker rm -f "$valkey_cid" >/dev/null 2>&1 || true
valkey_cid="$(docker run -d -p 127.0.0.1::6379 valkey/valkey:8.1.12-alpine valkey-server --requirepass web-http-fixture-only --maxmemory 128mb --maxmemory-policy noeviction --appendonly yes --appendfsync always)"
for i in {1..30}; do
  if docker exec -e REDISCLI_AUTH=web-http-fixture-only "$valkey_cid" valkey-cli PING | grep -qx PONG; then break; fi
  sleep 1
done
docker exec -e REDISCLI_AUTH=web-http-fixture-only "$valkey_cid" valkey-cli PING | grep -qx PONG
valkey_port="$(docker port "$valkey_cid" 6379/tcp | sed 's/.*://')"
export R_SUITE_TEST_VALKEY_URL="redis://:web-http-fixture-only@127.0.0.1:$valkey_port/0"
cargo test --locked -p r-suite-api --test web_identity_contract browser_cookie_and_csrf_contract -- --ignored --exact

cargo test --locked -p r-i-infrastructure --test session_audience_contract sessions_are_bound_to_the_issued_audience -- --ignored --exact

# Direct HTTPS executable: isolated self-signed localhost certificate, explicitly
# trusted by the test client. Never install this certificate into a trust store.
docker rm -f "$valkey_cid" >/dev/null 2>&1 || true
valkey_cid="$(docker run -d -p 127.0.0.1::6379 valkey/valkey:8.1.12-alpine valkey-server --requirepass https-fixture-only --maxmemory 128mb --maxmemory-policy noeviction --appendonly yes --appendfsync always)"
for i in {1..30}; do
  if docker exec -e REDISCLI_AUTH=https-fixture-only "$valkey_cid" valkey-cli PING | grep -qx PONG; then break; fi
  sleep 1
done
docker exec -e REDISCLI_AUTH=https-fixture-only "$valkey_cid" valkey-cli PING | grep -qx PONG
valkey_port="$(docker port "$valkey_cid" 6379/tcp | sed 's/.*://')"
tls_dir="$(mktemp -d)"
chmod 700 "$tls_dir"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost \
  -addext subjectAltName=DNS:localhost -keyout "$tls_dir/key.pem" -out "$tls_dir/cert.pem" 2>/dev/null
openssl x509 -in "$tls_dir/cert.pem" -outform DER -out "$tls_dir/cert.der"
openssl pkcs8 -topk8 -nocrypt -in "$tls_dir/key.pem" -outform DER -out "$tls_dir/key.der"
chmod 600 "$tls_dir/key.der"
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$tls_dir/other.pem" 2>/dev/null
openssl pkcs8 -topk8 -nocrypt -in "$tls_dir/other.pem" -outform DER -out "$tls_dir/other.der"
chmod 600 "$tls_dir/other.der"
export R_SUITE_IDENTITY_MODE=development-web-https
export R_SUITE_IDENTITY_VALKEY_URL="redis://:https-fixture-only@127.0.0.1:$valkey_port/0"
export R_SUITE_IDENTITY_HMAC_KEY="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
export R_SUITE_WEB_ORIGIN=https://localhost:18443
export R_SUITE_TLS_CERT_DER="$tls_dir/cert.der"
export R_SUITE_TLS_KEY_DER="$tls_dir/key.der"
export R_SUITE_BIND=127.0.0.1:18443
cargo build --locked -p r-suite-api --bin r-suite-api
reject_start() {
  local rc=0
  timeout 10 "$@" || rc=$?
  test "$rc" -ne 0 && test "$rc" -ne 124 && test "$rc" -ne 137
}
reject_start env R_SUITE_BIND=0.0.0.0:18443 target/debug/r-suite-api
reject_start env R_SUITE_WEB_ORIGIN=https://localhost:18444 target/debug/r-suite-api
reject_start env R_SUITE_TLS_KEY_DER="$tls_dir/other.der" target/debug/r-suite-api
reject_start env -u R_SUITE_TLS_CERT_DER target/debug/r-suite-api
chmod 644 "$tls_dir/key.der"
reject_start target/debug/r-suite-api
chmod 600 "$tls_dir/key.der"
target/debug/r-suite-api &
api_pid=$!
for i in {1..30}; do
  kill -0 "$api_pid" || exit 1
  if curl -fsS --noproxy '*' --cacert "$tls_dir/cert.pem" --max-time 3 https://localhost:18443/readyz >/dev/null; then break; fi
  sleep 1
done
python3 scripts/test_https_identity.py "$tls_dir/cert.pem"
kill -TERM "$api_pid"
timeout 15 tail --pid="$api_pid" -f /dev/null
wait "$api_pid"
unset api_pid
rm -rf "$tls_dir"
unset tls_dir
echo "Verified direct HTTPS identity executable and graceful SIGTERM."

# Isolated authenticated proxy hop. Reuse the HTTPS fixture backends;
# generate a dedicated CA, pinned client leaf, and a different valid leaf.
R_SUITE_TEST_VALKEY_CONTAINER="$valkey_cid" bash scripts/test_proxy_mtls.sh
, 2), ':', 2)) = 7
FROM pg_authid
WHERE rolname IN (
    'rs_app_51515151515151515151515151515151',
    'rs_app_52525252525252525252525252525252',
    'rs_ri_51515151515151515151515151515151',
    'rs_re_51515151515151515151515151515151',
    'rs_rd_51515151515151515151515151515151',
    'rs_rc_51515151515151515151515151515151',
    'rs_ri_52525252525252525252525252525252'
);
SQL
)"
test "$scram_ok" = t
echo "Stored SCRAM format and distinct salts verified for seven tenant logins."

secret_dir="$(mktemp -d)"
chmod 700 "$secret_dir"
export R_SUITE_TEST_SECRET_DIR="$secret_dir"
cargo test --locked -p r-suite-postgres --test subscription_contract free_purchase_reconciles_only_enabled_products -- --ignored --exact

# Real executable automatically reconciles an approved Free subscription.
# Fixture writes simulate the trusted purchase command; service contract above
# verifies the actual request path, audit, idempotency and Free approval.
export R_SUITE_SECRET_DIR="$secret_dir"
catalog_sql "UPDATE identity.organizations SET lifecycle_state='active' WHERE id='$second'"
catalog_sql "INSERT INTO subscriptions.organization_subscriptions(organization_id,product,plan_key,plan_version,price_minor,currency,billing_status,state,last_result,next_attempt_at) VALUES('$second','mail','free',1,0,'EUR','approved_free','pending','requested',now())"
start_worker
subscription_ready=false
for i in {1..45}; do
  kill -0 "$worker_pid" || exit 1
  if [ "$(catalog_sql "SELECT state FROM subscriptions.organization_subscriptions WHERE organization_id='$second' AND product='mail'")" = active ]; then
    subscription_ready=true
    break
  fi
  sleep 1
done
test "$subscription_ready" = true
stop_worker
suffix="${second//-/}"
test -s "$secret_dir/rs_re_$suffix.secret"
test ! -e "$secret_dir/rs_rd_$suffix.secret"
test "$(catalog_sql "SELECT count(*) FROM subscriptions.organization_subscriptions WHERE organization_id='$second' AND product='drive'")" = 0
test "$(catalog_sql "SELECT count(*) FROM subscriptions.activation_events WHERE organization_id='$second' AND product='mail' AND event='activated'")" = 1
test "$(catalog_sql "SELECT count(*) FROM pg_roles WHERE rolname='rs_rd_$suffix'")" = 0
echo "Real worker automatically provisioned only the approved Free mail product."
rm -rf "$secret_dir"

cargo test --locked -p r-i-infrastructure --test principal_repository_contract principals_memberships_and_selection_are_isolated -- --ignored --exact

cargo test --locked -p r-suite-postgres --test license_contract licenses_enforce_membership_subscription_and_concurrent_seats -- --ignored --exact

cargo test --locked -p r-i-infrastructure --test invitation_repository_contract invitation_expiry_recipient_race_and_atomic_membership -- --ignored --exact

cargo test --locked -p r-i-infrastructure --test authentication_contract credentials_and_sessions_fail_closed -- --ignored --exact

cargo test --locked -p r-i-infrastructure --test recovery_contract verified_binding_and_password_reset_are_atomic -- --ignored --exact

# Joint PostgreSQL/Valkey contract. The test shuts down only this fixture.
valkey_cid="$(docker run -d -p 127.0.0.1::6379 valkey/valkey:8.1.12-alpine valkey-server --requirepass admission-fixture-only --maxmemory 128mb --maxmemory-policy noeviction --appendonly yes --appendfsync always)"
for i in {1..30}; do
  if docker exec -e REDISCLI_AUTH=admission-fixture-only "$valkey_cid" valkey-cli PING | grep -qx PONG; then break; fi
  sleep 1
done
docker exec -e REDISCLI_AUTH=admission-fixture-only "$valkey_cid" valkey-cli PING | grep -qx PONG
valkey_port="$(docker port "$valkey_cid" 6379/tcp | sed 's/.*://')"
export R_SUITE_TEST_VALKEY_URL="redis://:admission-fixture-only@127.0.0.1:$valkey_port/0"
cargo test --locked -p r-i-infrastructure --test admission_contract admission_protects_login_and_recovery_before_side_effects -- --ignored --exact

# Start a fresh isolated security fixture for the HTTP contract; the previous
# admission test intentionally shut down its own Valkey container.
docker rm -f "$valkey_cid" >/dev/null 2>&1 || true
valkey_cid="$(docker run -d -p 127.0.0.1::6379 valkey/valkey:8.1.12-alpine valkey-server --requirepass native-http-fixture-only --maxmemory 128mb --maxmemory-policy noeviction --appendonly yes --appendfsync always)"
for i in {1..30}; do
  if docker exec -e REDISCLI_AUTH=native-http-fixture-only "$valkey_cid" valkey-cli PING | grep -qx PONG; then break; fi
  sleep 1
done
docker exec -e REDISCLI_AUTH=native-http-fixture-only "$valkey_cid" valkey-cli PING | grep -qx PONG
valkey_port="$(docker port "$valkey_cid" 6379/tcp | sed 's/.*://')"
export R_SUITE_TEST_VALKEY_URL="redis://:native-http-fixture-only@127.0.0.1:$valkey_port/0"
cargo test --locked -p r-suite-api --test native_identity_contract native_http_session_contract -- --ignored --exact

# Real executable and TCP transport smoke, with a new isolated Valkey.
docker rm -f "$valkey_cid" >/dev/null 2>&1 || true
valkey_cid="$(docker run -d -p 127.0.0.1::6379 valkey/valkey:8.1.12-alpine valkey-server --requirepass native-http-smoke-only --maxmemory 128mb --maxmemory-policy noeviction --appendonly yes --appendfsync always)"
for i in {1..30}; do
  if docker exec -e REDISCLI_AUTH=native-http-smoke-only "$valkey_cid" valkey-cli PING | grep -qx PONG; then break; fi
  sleep 1
done
docker exec -e REDISCLI_AUTH=native-http-smoke-only "$valkey_cid" valkey-cli PING | grep -qx PONG
valkey_port="$(docker port "$valkey_cid" 6379/tcp | sed 's/.*://')"
export R_SUITE_IDENTITY_MODE=development-loopback
export R_SUITE_IDENTITY_CATALOG_URL="$R_SUITE_TEST_CATALOG_URL"
export R_SUITE_IDENTITY_VALKEY_URL="redis://:native-http-smoke-only@127.0.0.1:$valkey_port/0"
export R_SUITE_IDENTITY_HMAC_KEY="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
cargo build --locked -p r-suite-api --bin r-suite-api
if R_SUITE_BIND=0.0.0.0:18789 target/debug/r-suite-api; then exit 1; fi
if env -u R_SUITE_IDENTITY_CATALOG_URL R_SUITE_BIND=127.0.0.1:18789 target/debug/r-suite-api; then exit 1; fi
R_SUITE_BIND=127.0.0.1:18789 target/debug/r-suite-api &
api_pid=$!
for i in {1..30}; do
  kill -0 "$api_pid" || exit 1
  if curl -fsS --max-time 3 http://127.0.0.1:18789/readyz >/dev/null; then break; fi
  sleep 1
done
python3 scripts/test_native_http.py
kill -TERM "$api_pid"
timeout 15 tail --pid="$api_pid" -f /dev/null
wait "$api_pid"
unset api_pid
echo "Native identity executable, real TCP session and graceful shutdown verified."

# Browser router contract on a fresh isolated Valkey; no plaintext browser
# listener is ever started. Actual TLS/browser ingress follows #90.
docker rm -f "$valkey_cid" >/dev/null 2>&1 || true
valkey_cid="$(docker run -d -p 127.0.0.1::6379 valkey/valkey:8.1.12-alpine valkey-server --requirepass web-http-fixture-only --maxmemory 128mb --maxmemory-policy noeviction --appendonly yes --appendfsync always)"
for i in {1..30}; do
  if docker exec -e REDISCLI_AUTH=web-http-fixture-only "$valkey_cid" valkey-cli PING | grep -qx PONG; then break; fi
  sleep 1
done
docker exec -e REDISCLI_AUTH=web-http-fixture-only "$valkey_cid" valkey-cli PING | grep -qx PONG
valkey_port="$(docker port "$valkey_cid" 6379/tcp | sed 's/.*://')"
export R_SUITE_TEST_VALKEY_URL="redis://:web-http-fixture-only@127.0.0.1:$valkey_port/0"
cargo test --locked -p r-suite-api --test web_identity_contract browser_cookie_and_csrf_contract -- --ignored --exact

cargo test --locked -p r-i-infrastructure --test session_audience_contract sessions_are_bound_to_the_issued_audience -- --ignored --exact

# Direct HTTPS executable: isolated self-signed localhost certificate, explicitly
# trusted by the test client. Never install this certificate into a trust store.
docker rm -f "$valkey_cid" >/dev/null 2>&1 || true
valkey_cid="$(docker run -d -p 127.0.0.1::6379 valkey/valkey:8.1.12-alpine valkey-server --requirepass https-fixture-only --maxmemory 128mb --maxmemory-policy noeviction --appendonly yes --appendfsync always)"
for i in {1..30}; do
  if docker exec -e REDISCLI_AUTH=https-fixture-only "$valkey_cid" valkey-cli PING | grep -qx PONG; then break; fi
  sleep 1
done
docker exec -e REDISCLI_AUTH=https-fixture-only "$valkey_cid" valkey-cli PING | grep -qx PONG
valkey_port="$(docker port "$valkey_cid" 6379/tcp | sed 's/.*://')"
tls_dir="$(mktemp -d)"
chmod 700 "$tls_dir"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost \
  -addext subjectAltName=DNS:localhost -keyout "$tls_dir/key.pem" -out "$tls_dir/cert.pem" 2>/dev/null
openssl x509 -in "$tls_dir/cert.pem" -outform DER -out "$tls_dir/cert.der"
openssl pkcs8 -topk8 -nocrypt -in "$tls_dir/key.pem" -outform DER -out "$tls_dir/key.der"
chmod 600 "$tls_dir/key.der"
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$tls_dir/other.pem" 2>/dev/null
openssl pkcs8 -topk8 -nocrypt -in "$tls_dir/other.pem" -outform DER -out "$tls_dir/other.der"
chmod 600 "$tls_dir/other.der"
export R_SUITE_IDENTITY_MODE=development-web-https
export R_SUITE_IDENTITY_VALKEY_URL="redis://:https-fixture-only@127.0.0.1:$valkey_port/0"
export R_SUITE_IDENTITY_HMAC_KEY="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
export R_SUITE_WEB_ORIGIN=https://localhost:18443
export R_SUITE_TLS_CERT_DER="$tls_dir/cert.der"
export R_SUITE_TLS_KEY_DER="$tls_dir/key.der"
export R_SUITE_BIND=127.0.0.1:18443
cargo build --locked -p r-suite-api --bin r-suite-api
reject_start() {
  local rc=0
  timeout 10 "$@" || rc=$?
  test "$rc" -ne 0 && test "$rc" -ne 124 && test "$rc" -ne 137
}
reject_start env R_SUITE_BIND=0.0.0.0:18443 target/debug/r-suite-api
reject_start env R_SUITE_WEB_ORIGIN=https://localhost:18444 target/debug/r-suite-api
reject_start env R_SUITE_TLS_KEY_DER="$tls_dir/other.der" target/debug/r-suite-api
reject_start env -u R_SUITE_TLS_CERT_DER target/debug/r-suite-api
chmod 644 "$tls_dir/key.der"
reject_start target/debug/r-suite-api
chmod 600 "$tls_dir/key.der"
target/debug/r-suite-api &
api_pid=$!
for i in {1..30}; do
  kill -0 "$api_pid" || exit 1
  if curl -fsS --noproxy '*' --cacert "$tls_dir/cert.pem" --max-time 3 https://localhost:18443/readyz >/dev/null; then break; fi
  sleep 1
done
python3 scripts/test_https_identity.py "$tls_dir/cert.pem"
kill -TERM "$api_pid"
timeout 15 tail --pid="$api_pid" -f /dev/null
wait "$api_pid"
unset api_pid
rm -rf "$tls_dir"
unset tls_dir
echo "Verified direct HTTPS identity executable and graceful SIGTERM."

# Isolated authenticated proxy hop. Reuse the HTTPS fixture backends;
# generate a dedicated CA, pinned client leaf, and a different valid leaf.
R_SUITE_TEST_VALKEY_CONTAINER="$valkey_cid" bash scripts/test_proxy_mtls.sh
