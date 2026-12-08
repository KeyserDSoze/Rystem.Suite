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
  if [ -n "${valkey_cid:-}" ]; then
    docker unpause "$valkey_cid" >/dev/null 2>&1 || true
    docker rm -f "$valkey_cid" >/dev/null 2>&1 || true
  fi
  if [ -n "${secret_dir:-}" ]; then rm -rf "$secret_dir"; fi
  if [ -n "${maintenance_container:-}" ]; then docker rm -f "$maintenance_container" >/dev/null 2>&1 || true; fi
  if [ -n "${tls_dir:-}" ]; then rm -rf "$tls_dir"; fi
  if [ -n "${maintenance_dir:-}" ]; then rm -rf "$maintenance_dir"; fi
  if [ -n "${maintenance_image:-}" ]; then docker image rm "$maintenance_image" >/dev/null 2>&1 || true; fi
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
CREATE ROLE rsuite_catalog_admin LOGIN PASSWORD 'fixture-admin-only' NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT;
CREATE ROLE rsuite_catalog_issuer LOGIN PASSWORD 'fixture-issuer-only' NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT;
CREATE ROLE rsuite_catalog_grantor LOGIN PASSWORD 'fixture-grantor-only' NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT;
CREATE ROLE rsuite_catalog_maintenance LOGIN PASSWORD 'fixture-maintenance-only' NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT;
CREATE ROLE rsuite_provisioner LOGIN PASSWORD 'fixture-provisioner-only' NOSUPERUSER CREATEDB CREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE DATABASE r_suite_shared OWNER rsuite_catalog_owner;
REVOKE ALL ON DATABASE r_suite_shared FROM PUBLIC;
GRANT CONNECT ON DATABASE r_suite_shared TO rsuite_catalog_runtime, rsuite_catalog_worker, rsuite_catalog_admin, rsuite_catalog_issuer, rsuite_catalog_grantor;
GRANT CONNECT ON DATABASE r_suite_shared TO rsuite_catalog_maintenance;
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
  export R_SUITE_TEST_ADMIN_CATALOG_URL="postgres://rsuite_catalog_admin:fixture-admin-only@127.0.0.1:$port/r_suite_shared?sslmode=disable"
  export R_SUITE_TEST_ISSUER_CATALOG_URL="postgres://rsuite_catalog_issuer:fixture-issuer-only@127.0.0.1:$port/r_suite_shared?sslmode=disable"
  export R_SUITE_TEST_GRANTOR_CATALOG_URL="postgres://rsuite_catalog_grantor:fixture-grantor-only@127.0.0.1:$port/r_suite_shared?sslmode=disable"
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
# Fixture-only maintenance; production runtime cannot write lifecycle_state.
lifecycle_owner_sql() {
  docker exec -e PGPASSWORD=fixture-owner-only "$cid" psql -h 127.0.0.1 \
    -U rsuite_catalog_owner -d r_suite_shared -v ON_ERROR_STOP=1 -Atqc "$1"
}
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
lifecycle_owner_sql "UPDATE identity.organizations SET lifecycle_state='active' WHERE id='$second'"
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

# Real process must reconcile access intents with its existing worker identity.
worker_sql() {
  docker exec -e PGPASSWORD=fixture-worker-only "$cid" psql -h 127.0.0.1 \
    -U rsuite_catalog_worker -d r_suite_shared -v ON_ERROR_STOP=1 -Atqc "$1"
}
wait_access() {
  local org="$1" action="$2" generation="$3"
  for i in {1..45}; do
    kill -0 "$worker_pid" || return 1
    if [ "$(worker_sql "SELECT count(*) FROM identity.tenant_access_events e JOIN identity.tenant_access_intents i ON i.id=e.intent_id WHERE e.organization_id='$org' AND e.action='$action' AND i.lifecycle_generation=$generation")" = 1 ]; then
      return 0
    fi
    sleep 1
  done
  return 1
}
lifecycle_owner_sql "UPDATE identity.organizations SET lifecycle_state='active' WHERE id='$first'"
first_suffix="${first//-/}"
test "$(worker_sql "SELECT has_database_privilege('rs_app_$first_suffix','rs_org_$first_suffix','CONNECT')")" = t
# Initial activation is not a restoration; rollback must not leak a request.
test "$(worker_sql "SELECT count(*) FROM identity.lifecycle_access_outbox WHERE organization_id='$first'")" = 0
lifecycle_owner_sql "BEGIN; UPDATE identity.organizations SET lifecycle_state='suspended' WHERE id='$first'; ROLLBACK"
test "$(worker_sql "SELECT count(*) FROM identity.lifecycle_access_outbox WHERE organization_id='$first'")" = 0
lifecycle_owner_sql "UPDATE identity.organizations SET lifecycle_state='suspended' WHERE id='$first'"
generation="$(worker_sql "SELECT lifecycle_generation FROM identity.organizations WHERE id='$first'")"
lifecycle_owner_sql "UPDATE identity.organizations SET lifecycle_state='suspended' WHERE id='$first'"
test "$(worker_sql "SELECT count(*) FROM identity.lifecycle_access_outbox WHERE organization_id='$first' AND action='revoked' AND lifecycle_generation=$generation")" = 1
test "$(worker_sql "SELECT count(*) FROM identity.tenant_access_intents WHERE organization_id='$first'")" = 0
if catalog_sql "SELECT * FROM identity.lifecycle_access_outbox"; then exit 1; fi
if catalog_sql "INSERT INTO identity.lifecycle_access_outbox(organization_id,lifecycle_generation,action) VALUES('$first',$generation,'restored')"; then exit 1; fi
if worker_sql "UPDATE identity.lifecycle_access_outbox SET action='restored' WHERE organization_id='$first'"; then exit 1; fi
if worker_sql "DELETE FROM identity.lifecycle_access_outbox WHERE organization_id='$first'"; then exit 1; fi
start_worker
wait_access "$first" revoked "$generation"
test "$(worker_sql "SELECT has_database_privilege('rs_app_$first_suffix','rs_org_$first_suffix','CONNECT')")" = f
test "$(worker_sql "SELECT has_database_privilege('rs_app_$suffix','rs_org_$suffix','CONNECT')")" = t
stop_worker
lifecycle_owner_sql "UPDATE identity.organizations SET lifecycle_state='active' WHERE id='$first'"
generation="$(worker_sql "SELECT lifecycle_generation FROM identity.organizations WHERE id='$first'")"
test "$(worker_sql "SELECT count(*) FROM identity.lifecycle_access_outbox WHERE organization_id='$first' AND action='restored' AND lifecycle_generation=$generation")" = 1
test "$(worker_sql "SELECT count(*) FROM identity.lifecycle_access_outbox WHERE organization_id='$first'")" = 2
test "$(worker_sql "SELECT count(*) FROM identity.tenant_access_intents WHERE organization_id='$first' AND lifecycle_generation=$generation")" = 0
start_worker
wait_access "$first" restored "$generation"
test "$(worker_sql "SELECT has_database_privilege('rs_app_$first_suffix','rs_org_$first_suffix','CONNECT')")" = t
test "$(worker_sql "SELECT has_database_privilege('rs_re_$suffix','rs_org_$suffix','CONNECT')")" = t
stop_worker
echo "Real worker access reconciliation, restart and SIGTERM verified."

# Terminal archival supersedes a suspension that was never dispatched.
lifecycle_owner_sql "UPDATE identity.organizations SET lifecycle_state='suspended' WHERE id='$first'"
lifecycle_owner_sql "UPDATE identity.organizations SET lifecycle_state='archived' WHERE id='$first'"
generation="$(worker_sql "SELECT lifecycle_generation FROM identity.organizations WHERE id='$first'")"
test "$(worker_sql "SELECT count(*) FROM identity.lifecycle_access_outbox WHERE organization_id='$first' AND action='revoked' AND lifecycle_generation=$generation")" = 1
# A provisioned pending organization can also be archived directly.
third=c1c1c1c1-c1c1-c1c1-c1c1-c1c1c1c1c1c1
fourth=c2c2c2c2-c2c2-c2c2-c2c2-c2c2c2c2c2c2
catalog_sql "INSERT INTO identity.organizations(id,slug,display_name) VALUES ('$third','process-archive-ready','Archive ready')"
start_worker
wait_ready "$third"
wait_access "$first" revoked "$generation"
test "$(worker_sql "SELECT has_database_privilege('rs_app_$first_suffix','rs_org_$first_suffix','CONNECT')")" = f
stop_worker
third_suffix="${third//-/}"
test "$(worker_sql "SELECT has_database_privilege('rs_app_$third_suffix','rs_org_$third_suffix','CONNECT')")" = t
lifecycle_owner_sql "UPDATE identity.organizations SET lifecycle_state='archived' WHERE id='$third'"
third_generation="$(worker_sql "SELECT lifecycle_generation FROM identity.organizations WHERE id='$third'")"
catalog_sql "INSERT INTO identity.organizations(id,slug,display_name) VALUES ('$fourth','process-archive-unready','Archive unready')"
lifecycle_owner_sql "UPDATE identity.organizations SET lifecycle_state='archived' WHERE id='$fourth'"
test "$(worker_sql "SELECT count(*) FROM identity.lifecycle_access_outbox WHERE organization_id='$fourth'")" = 0
start_worker
wait_access "$third" revoked "$third_generation"
test "$(worker_sql "SELECT has_database_privilege('rs_app_$third_suffix','rs_org_$third_suffix','CONNECT')")" = f
test "$(worker_sql "SELECT count(*) FROM identity.tenant_access_intents WHERE organization_id='$fourth'")" = 0
test "$(worker_sql "SELECT count(*) FROM pg_database WHERE datname='rs_org_${fourth//-/}'")" = 0
test "$(worker_sql "SELECT has_database_privilege('rs_re_$suffix','rs_org_$suffix','CONNECT')")" = t
stop_worker
echo "Real worker terminal archival access reconciliation verified."

# Simulate historical ready denied organizations in this disposable fixture.
# Only the outbox trigger is disabled, transactionally, by its trusted owner.
historical_archive=d1d1d1d1-d1d1-d1d1-d1d1-d1d1d1d1d1d1
historical_suspend=d2d2d2d2-d2d2-d2d2-d2d2-d2d2d2d2d2d2
catalog_sql "INSERT INTO identity.organizations(id,slug,display_name) VALUES ('$historical_archive','legacy-archive','Legacy archive'),('$historical_suspend','legacy-suspend','Legacy suspend')"
start_worker
wait_ready "$historical_archive"
wait_ready "$historical_suspend"
stop_worker
lifecycle_owner_sql "UPDATE identity.organizations SET lifecycle_state='active' WHERE id='$historical_suspend'"
docker exec -e PGPASSWORD=fixture-owner-only "$cid" psql -h 127.0.0.1 \
  -U rsuite_catalog_owner -d r_suite_shared -v ON_ERROR_STOP=1 -Atqc "
    BEGIN;
    ALTER TABLE identity.organizations DISABLE TRIGGER enqueue_lifecycle_access;
    UPDATE identity.organizations SET lifecycle_state='archived' WHERE id='$historical_archive';
    UPDATE identity.organizations SET lifecycle_state='suspended' WHERE id='$historical_suspend';
    ALTER TABLE identity.organizations ENABLE TRIGGER enqueue_lifecycle_access;
    COMMIT;"
for historical in "$historical_archive" "$historical_suspend"; do
  test "$(worker_sql "SELECT count(*) FROM identity.lifecycle_access_outbox WHERE organization_id='$historical'")" = 0
  test "$(worker_sql "SELECT count(*) FROM identity.tenant_access_intents WHERE organization_id='$historical'")" = 0
  historical_suffix="${historical//-/}"
  test "$(worker_sql "SELECT has_database_privilege('rs_app_$historical_suffix','rs_org_$historical_suffix','CONNECT')")" = t
done
start_worker
for historical in "$historical_archive" "$historical_suspend"; do
  historical_generation="$(worker_sql "SELECT lifecycle_generation FROM identity.organizations WHERE id='$historical'")"
  wait_access "$historical" revoked "$historical_generation"
  historical_suffix="${historical//-/}"
  test "$(worker_sql "SELECT has_database_privilege('rs_app_$historical_suffix','rs_org_$historical_suffix','CONNECT')")" = f
  test "$(worker_sql "SELECT count(*) FROM identity.lifecycle_access_outbox WHERE organization_id='$historical'")" = 0
done
stop_worker
start_worker
# Wait for two further periodic ticks, then verify history remains unchanged.
sleep 5
stop_worker
for historical in "$historical_archive" "$historical_suspend"; do
  test "$(worker_sql "SELECT count(*) FROM identity.tenant_access_events WHERE organization_id='$historical' AND action='revoked'")" = 1
done
test "$(worker_sql "SELECT has_database_privilege('rs_re_$suffix','rs_org_$suffix','CONNECT')")" = t
test "$(worker_sql "SELECT count(*) FROM identity.tenant_access_intents WHERE organization_id='$fourth'")" = 0
echo "Real worker historical denied-tenant recovery and restart verified."
rm -rf "$secret_dir"

cargo test --locked -p r-i-infrastructure --test principal_repository_contract principals_memberships_and_selection_are_isolated -- --ignored --exact

cargo test --locked -p r-suite-postgres --test license_contract licenses_enforce_membership_subscription_and_concurrent_seats -- --ignored --exact

cargo test --locked -p r-i-infrastructure --test invitation_repository_contract invitation_expiry_recipient_race_and_atomic_membership -- --ignored --exact

cargo test --locked -p r-i-infrastructure --test authentication_contract credentials_and_sessions_fail_closed -- --ignored --exact

cargo test --locked -p r-i-infrastructure --test operator_registry_contract independent_enrollment_is_versioned_and_isolated -- --ignored --exact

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

# Run last: creates isolated pending organizations that must not enter earlier worker fixtures.
cargo test --locked -p r-suite-postgres --test cache_outbox_contract organization_summary_changes_enqueue_transactionally -- --ignored --exact

cargo test --locked -p r-suite-postgres --test cache_delivery_contract cache_delivery_leases_are_fenced_and_recoverable -- --ignored --exact

cargo test --locked -p r-suite-postgres --test cache_retention_contract cache_retention_is_bounded_and_preserves_pending -- --ignored --exact

# Dedicated disposable data cache, never reuse the security limiter fixture.
docker rm -f "$valkey_cid" >/dev/null 2>&1 || true
valkey_cid="$(docker run -d -p 127.0.0.1::6379 valkey/valkey:8.1.12-alpine valkey-server --requirepass dispatch-admin-fixture-only --maxmemory 64mb --maxmemory-policy allkeys-lru --save "" --appendonly no)"
for i in {1..30}; do
  if docker exec -e REDISCLI_AUTH=dispatch-admin-fixture-only "$valkey_cid" valkey-cli PING | grep -qx PONG; then break; fi
  sleep 1
done
docker exec -e REDISCLI_AUTH=dispatch-admin-fixture-only "$valkey_cid" valkey-cli PING | grep -qx PONG
docker exec -e REDISCLI_AUTH=dispatch-admin-fixture-only "$valkey_cid" valkey-cli ACL SETUSER \
  rsuite_data_cache reset on '>dispatch-data-fixture-only' '~rsuite:data:v1:*' \
  +ping +eval +exists +getrange +set +del '+client|setinfo' | grep -qx OK
valkey_port="$(docker port "$valkey_cid" 6379/tcp | sed 's/.*://')"
export R_SUITE_TEST_DATA_CACHE_URL="redis://rsuite_data_cache:dispatch-data-fixture-only@127.0.0.1:$valkey_port/0"
export R_SUITE_TEST_DATA_ADMIN_URL="redis://:dispatch-admin-fixture-only@127.0.0.1:$valkey_port/0"
cargo test --locked -p r-i-infrastructure --test cache_dispatch_contract dispatch_invalidates_exact_scope_and_recovers_after_failure -- --ignored --exact

# Real standalone cache worker: separate instance, credentials and process.
cargo build --locked -p r-i-infrastructure --bin r-suite-cache-worker
docker rm -f "$valkey_cid" >/dev/null 2>&1 || true
valkey_cid="$(docker run -d -p 127.0.0.1::6379 valkey/valkey:8.1.12-alpine valkey-server --requirepass worker-cache-admin-fixture --maxmemory 64mb --maxmemory-policy allkeys-lru --save "" --appendonly no)"
for i in {1..30}; do
  if docker exec -e REDISCLI_AUTH=worker-cache-admin-fixture "$valkey_cid" valkey-cli PING | grep -qx PONG; then break; fi
  sleep 1
done
docker exec -e REDISCLI_AUTH=worker-cache-admin-fixture "$valkey_cid" valkey-cli PING | grep -qx PONG
docker exec -e REDISCLI_AUTH=worker-cache-admin-fixture "$valkey_cid" valkey-cli ACL SETUSER \
  rsuite_data_cache reset on '>worker-cache-data-fixture' '~rsuite:data:v1:*' \
  +ping +eval +exists +getrange +set +del '+client|setinfo' | grep -qx OK
valkey_port="$(docker port "$valkey_cid" 6379/tcp | sed 's/.*://')"
export R_SUITE_CACHE_WORKER_CATALOG_URL="$R_SUITE_TEST_WORKER_CATALOG_URL"
export R_SUITE_CACHE_WORKER_VALKEY_URL="redis://rsuite_data_cache:worker-cache-data-fixture@127.0.0.1:$valkey_port/0"
export R_SUITE_CACHE_WORKER_MODE=development
cache_worker=target/debug/r-suite-cache-worker
reject_start env -u R_SUITE_CACHE_WORKER_CATALOG_URL "$cache_worker"
reject_start env R_SUITE_CACHE_WORKER_MODE=invalid "$cache_worker"
reject_start env R_SUITE_CACHE_WORKER_MODE=tls "$cache_worker"
reject_start env R_SUITE_CACHE_WORKER_CATALOG_URL="$R_SUITE_TEST_CATALOG_URL" "$cache_worker"
reject_start env R_SUITE_CACHE_WORKER_VALKEY_URL="redis://:worker-cache-admin-fixture@127.0.0.1:$valkey_port/0" "$cache_worker"
lifecycle_owner_sql "UPDATE identity.cache_invalidation_outbox SET delivered_at=clock_timestamp(),lease_until=NULL"
cache_org="b1b1b1b1-b1b1-b1b1-b1b1-b1b1b1b1b1b1"
cache_hex="${cache_org//-/}"
cache_key="rsuite:data:v1:$cache_hex:identity:organization-summary:$cache_hex"
cache_cli() {
  docker exec -e REDISCLI_AUTH=worker-cache-data-fixture "$valkey_cid" valkey-cli --user rsuite_data_cache "$@"
}
test "$(cache_cli SET "$cache_key" stale EX 120)" = OK
catalog_sql "INSERT INTO identity.organizations(id,slug,display_name) VALUES('$cache_org','cache-worker-fixture','Initial')"
"$cache_worker" &
worker_pid=$!
wait_cache_delivery() {
  local expected="$1"
  for i in {1..30}; do
    kill -0 "$worker_pid" || return 1
    if [ "$(worker_sql "SELECT count(*) FROM identity.cache_invalidation_outbox WHERE organization_id='$cache_org' AND delivered_at IS NOT NULL")" = "$expected" ]; then
      return 0
    fi
    sleep 1
  done
  return 1
}
wait_cache_delivery 1
test "$(cache_cli EXISTS "$cache_key")" = 0
test "$(cache_cli SET "$cache_key" stale-again EX 120)" = OK
docker pause "$valkey_cid" >/dev/null
catalog_sql "UPDATE identity.organizations SET display_name='Changed' WHERE id='$cache_org'"
retry_seen=0
for i in {1..20}; do
  kill -0 "$worker_pid"
  if [ "$(worker_sql "SELECT count(*) FROM identity.cache_invalidation_outbox WHERE organization_id='$cache_org' AND delivered_at IS NULL AND generation>0 AND lease_until IS NULL AND available_at>occurred_at")" = 1 ]; then
    retry_seen=1
    break
  fi
  sleep 1
done
test "$retry_seen" = 1
# Do not claim while the cache connection is unavailable.
sleep 6
test "$(worker_sql "SELECT generation FROM identity.cache_invalidation_outbox WHERE organization_id='$cache_org' AND delivered_at IS NULL")" = 1
docker unpause "$valkey_cid" >/dev/null
wait_cache_delivery 2
test "$(cache_cli EXISTS "$cache_key")" = 0
stop_worker
echo "Standalone cache worker configuration, outage recovery and graceful SIGTERM verified."


# Authoritative revision changes with display metadata, not with cache delivery.
revision_org="00000000-0000-4000-8000-00000000f165"
revision_other="00000000-0000-4000-8000-00000000f166"
test "$(catalog_sql "SELECT count(*) FROM identity.organizations WHERE summary_revision<=0 OR summary_revision IS NULL")" = 0
catalog_sql "INSERT INTO identity.organizations(id,slug,display_name) VALUES('$revision_org','cache-revision-fixture','Before'),('$revision_other','cache-revision-other','Other')"
revision() {
  catalog_sql "SELECT summary_revision FROM identity.organizations WHERE id='$1'"
}
original="$(revision "$revision_org")"
other="$(revision "$revision_other")"
test "$original" -gt 1
test "$other" -gt 1
test "$original" != "$other"
catalog_sql "UPDATE identity.organizations SET display_name=display_name,updated_at=clock_timestamp() WHERE id='$revision_org'"
test "$(revision "$revision_org")" = "$original"
catalog_sql "BEGIN; UPDATE identity.organizations SET display_name='Rollback' WHERE id='$revision_org'; ROLLBACK"
test "$(revision "$revision_org")" = "$original"
catalog_sql "UPDATE identity.organizations SET display_name='Changed' WHERE id='$revision_org'"
changed="$(revision "$revision_org")"
test "$changed" -gt "$original"
catalog_sql "UPDATE identity.organizations SET slug='cache-revision-renamed' WHERE id='$revision_org'"
renamed="$(revision "$revision_org")"
test "$renamed" -gt "$changed"
test "$(revision "$revision_other")" = "$other"
if catalog_sql "UPDATE identity.organizations SET summary_revision=1 WHERE id='$revision_org'"; then exit 1; fi
if catalog_sql "SELECT nextval('identity.organization_summary_revision_seq')"; then exit 1; fi
test "$(revision "$revision_org")" = "$renamed"
# The fixture has no cache reader; complete only its own events before backlog tests.
lifecycle_owner_sql "UPDATE identity.cache_invalidation_outbox SET delivered_at=clock_timestamp(),lease_until=NULL WHERE organization_id IN ('$revision_org','$revision_other')"
echo "Authoritative organization summary revision fence verified."

# Retry policy uses claim generation, including recovered expired leases.
# Owner-only fixture time travel avoids waiting minutes for capped retries.
retry_org="00000000-0000-4000-8000-00000000f163"
catalog_sql "INSERT INTO identity.organizations(id,slug,display_name) VALUES('$retry_org','cache-retry-policy-fixture','Retry')"
retry_event="$(worker_sql "SELECT event_id FROM identity.cache_invalidation_outbox WHERE organization_id='$retry_org'")"
for pair in 1:5 2:10 3:20 6:160 7:300 9223372036854775807:300; do
  generation="${pair%:*}"
  seconds="${pair#*:}"
  lifecycle_owner_sql "UPDATE identity.cache_invalidation_outbox SET generation=$generation,available_at=clock_timestamp(),lease_until=clock_timestamp()+interval '30 seconds' WHERE event_id=$retry_event"
  test "$(worker_sql "SELECT identity.finish_cache_invalidation($retry_event,$generation,false)")" = t
  # Database clock only; allow small elapsed command overhead.
  if [ "$(worker_sql "SELECT delivered_at IS NULL AND lease_until IS NULL AND available_at BETWEEN clock_timestamp()+make_interval(secs=>$seconds-2) AND clock_timestamp()+make_interval(secs=>$seconds) FROM identity.cache_invalidation_outbox WHERE event_id=$retry_event")" != t ]; then
    echo "Unexpected retry schedule for generation $generation (expected $seconds seconds)" >&2
    exit 1
  fi
  test "$(worker_sql "SELECT identity.finish_cache_invalidation($retry_event,$generation,true)")" = f
done
# Restore a normal generation for fixture completion; no production reset.
lifecycle_owner_sql "UPDATE identity.cache_invalidation_outbox SET generation=10,available_at=clock_timestamp(),lease_until=clock_timestamp()+interval '30 seconds' WHERE event_id=$retry_event"
test "$(worker_sql "SELECT identity.finish_cache_invalidation($retry_event,9,true)")" = f
test "$(worker_sql "SELECT identity.finish_cache_invalidation($retry_event,10,true)")" = t
test "$(worker_sql "SELECT delivered_at IS NOT NULL AND lease_until IS NULL FROM identity.cache_invalidation_outbox WHERE event_id=$retry_event")" = t
echo "Bounded exponential cache invalidation retry policy verified."


# Offline targeted recovery, no resets or acknowledgement by the operator.
remedy_org="$(lifecycle_owner_sql "SELECT gen_random_uuid()")"
remedy_other="$(lifecycle_owner_sql "SELECT gen_random_uuid()")"
catalog_sql "INSERT INTO identity.organizations(id,slug,display_name) VALUES('$remedy_org','cache-remedy-fixture','Recovery'),('$remedy_other','cache-remedy-other','Other')"
remedy_event="$(worker_sql "SELECT event_id FROM identity.cache_invalidation_outbox WHERE organization_id='$remedy_org'")"
other_event="$(worker_sql "SELECT event_id FROM identity.cache_invalidation_outbox WHERE organization_id='$remedy_other'")"
lifecycle_owner_sql "UPDATE identity.cache_invalidation_outbox SET generation=7,available_at=clock_timestamp()+interval '5 minutes' WHERE event_id IN ($remedy_event,$other_event)"
retry_now() {
  lifecycle_owner_sql "SELECT identity.expedite_cache_invalidation($1,$2)"
}
for pair in "$remedy_event:6" "$remedy_event:8" "$remedy_event:NULL" "-1:7" "NULL:7"; do
  test "$(retry_now "${pair%:*}" "${pair#*:}")" = f
done
# Deny a low generation, both active and expired leases, and delivered events.
for state in "generation=6" "generation=7,lease_until=clock_timestamp()+interval '1 minute'" "lease_until=clock_timestamp()-interval '1 second'" "lease_until=NULL,delivered_at=clock_timestamp()" "delivered_at=NULL,generation=9223372036854775807"; do
  lifecycle_owner_sql "UPDATE identity.cache_invalidation_outbox SET $state WHERE event_id=$remedy_event"
  observed="$(worker_sql "SELECT generation FROM identity.cache_invalidation_outbox WHERE event_id=$remedy_event")"
  test "$(retry_now "$remedy_event" "$observed")" = f
done
# Fixture reset only: production function never resets or increments generation.
lifecycle_owner_sql "UPDATE identity.cache_invalidation_outbox SET generation=7,available_at=clock_timestamp()+interval '5 minutes' WHERE event_id=$remedy_event"
for role in rsuite_catalog_runtime rsuite_catalog_worker rsuite_catalog_admin rsuite_catalog_issuer rsuite_catalog_grantor; do
  test "$(lifecycle_owner_sql "SELECT has_function_privilege('$role','identity.expedite_cache_invalidation(bigint,bigint)','EXECUTE')")" = f
done
if worker_sql "SELECT identity.expedite_cache_invalidation($remedy_event,7)"; then exit 1; fi
if catalog_sql "SELECT identity.expedite_cache_invalidation($remedy_event,7)"; then exit 1; fi
test "$(retry_now "$remedy_event" 7)" = t
test "$(retry_now "$remedy_event" 7)" = f
test "$(worker_sql "SELECT generation=7 AND delivered_at IS NULL AND lease_until IS NULL AND available_at<=clock_timestamp() FROM identity.cache_invalidation_outbox WHERE event_id=$remedy_event")" = t
test "$(worker_sql "SELECT generation=7 AND delivered_at IS NULL AND lease_until IS NULL AND available_at>clock_timestamp() FROM identity.cache_invalidation_outbox WHERE event_id=$other_event")" = t
test "$(worker_sql "SELECT event_id,generation FROM identity.claim_cache_invalidation()")" = "$remedy_event|8"
test "$(worker_sql "SELECT identity.finish_cache_invalidation($remedy_event,7,true)")" = f
test "$(worker_sql "SELECT identity.finish_cache_invalidation($remedy_event,8,true)")" = t
test "$(retry_now "$remedy_event" 8)" = f
# Successful acceleration is recorded transactionally, including the observed fence.
audit_table=identity.cache_invalidation_remediation_audit
test "$(lifecycle_owner_sql "SELECT count(*) FROM $audit_table WHERE event_id=$remedy_event AND generation=7 AND previous_available_at>expedited_at AND actor_role=session_user")" = 1
test "$(lifecycle_owner_sql "SELECT count(*) FROM $audit_table")" = 1
other_before="$(lifecycle_owner_sql "SELECT available_at FROM identity.cache_invalidation_outbox WHERE event_id=$other_event")"
# Assert the operation and audit both occurred inside the rolled-back transaction.
rollback_probe="$(lifecycle_owner_sql "BEGIN; SELECT identity.expedite_cache_invalidation($other_event,7); SELECT count(*) FROM $audit_table WHERE event_id=$other_event; ROLLBACK")"
test "$rollback_probe" = "$(printf 't\n1')"
test "$(lifecycle_owner_sql "SELECT available_at FROM identity.cache_invalidation_outbox WHERE event_id=$other_event")" = "$other_before"
test "$(lifecycle_owner_sql "SELECT count(*) FROM $audit_table")" = 1
for role in rsuite_catalog_runtime rsuite_catalog_worker rsuite_catalog_admin rsuite_catalog_issuer rsuite_catalog_grantor; do
  test "$(lifecycle_owner_sql "SELECT has_table_privilege('$role','$audit_table','SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER') OR has_sequence_privilege('$role','identity.cache_invalidation_remediation_audit_audit_id_seq','USAGE,SELECT,UPDATE')")" = f
done
if worker_sql "SELECT count(*) FROM $audit_table"; then exit 1; fi
if catalog_sql "SELECT count(*) FROM $audit_table"; then exit 1; fi
# Age the already delivered fixture, then prove retention leaves its audit intact.
lifecycle_owner_sql "UPDATE identity.cache_invalidation_outbox SET delivered_at=clock_timestamp()-interval '8 days' WHERE event_id=$remedy_event"
test "$(lifecycle_owner_sql "SELECT identity.prune_delivered_cache_invalidations()")" -ge 1
test "$(worker_sql "SELECT count(*) FROM identity.cache_invalidation_outbox WHERE event_id=$remedy_event")" = 0
test "$(lifecycle_owner_sql "SELECT count(*) FROM $audit_table WHERE event_id=$remedy_event")" = 1
echo "Transactional cache remediation audit and retention independence verified."
lifecycle_owner_sql "UPDATE identity.cache_invalidation_outbox SET delivered_at=clock_timestamp() WHERE event_id=$other_event"
echo "Fenced targeted cache invalidation recovery verified."

# Isolated optional maintenance identity, provisioned only by the fixture bootstrap.
# No role creation occurs in owner migrations.
maintenance_sql() {
  docker exec -e PGPASSWORD=fixture-maintenance-only "$cid" psql -h 127.0.0.1 \
    -U rsuite_catalog_maintenance -d r_suite_shared -v ON_ERROR_STOP=1 -Atqc "$1"
}
if maintenance_sql "SELECT identity.prune_delivered_cache_invalidations()"; then exit 1; fi
lifecycle_owner_sql "GRANT USAGE ON SCHEMA identity TO rsuite_catalog_maintenance; GRANT EXECUTE ON FUNCTION identity.prune_delivered_cache_invalidations() TO rsuite_catalog_maintenance"
maintenance_scope="$(lifecycle_owner_sql "SELECT gen_random_uuid()")"
catalog_sql "INSERT INTO identity.organizations(id,slug,display_name) VALUES('$maintenance_scope','retention-capability-fixture','Capability')"
lifecycle_owner_sql "INSERT INTO identity.cache_invalidation_outbox(organization_id,application,namespace,resource_id,generation,delivered_at)
VALUES('$maintenance_scope','identity','organization-summary','$maintenance_scope',1,clock_timestamp()-interval '8 days'),
('$maintenance_scope','identity','organization-summary','$maintenance_scope',1,clock_timestamp())"
test "$(maintenance_sql "SELECT identity.prune_delivered_cache_invalidations()")" = 1
test "$(maintenance_sql "SELECT identity.prune_delivered_cache_invalidations()")" = 0
test "$(worker_sql "SELECT count(*) FILTER(WHERE delivered_at IS NULL),count(*) FILTER(WHERE delivered_at IS NOT NULL) FROM identity.cache_invalidation_outbox WHERE organization_id='$maintenance_scope'")" = '1|1'
# Check all ordinary tables and sequences in identity, not only known examples.
test "$(lifecycle_owner_sql "SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='identity' AND ((c.relkind IN ('r','p','v','m','f') AND (has_table_privilege('rsuite_catalog_maintenance',c.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER') OR has_any_column_privilege('rsuite_catalog_maintenance',c.oid,'SELECT,INSERT,UPDATE,REFERENCES'))) OR (c.relkind='S' AND has_sequence_privilege('rsuite_catalog_maintenance',c.oid,'USAGE,SELECT,UPDATE')))")" = 0
# No identity routine except the fixed-bound retention entry point is executable.
unexpected_routines="$(lifecycle_owner_sql "SELECT p.oid::regprocedure FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='identity' AND p.oid<>'identity.prune_delivered_cache_invalidations()'::regprocedure AND has_function_privilege('rsuite_catalog_maintenance',p.oid,'EXECUTE') ORDER BY 1")"
if [ -n "$unexpected_routines" ]; then
  printf 'Unexpected maintenance routine privileges:\n%s\n' "$unexpected_routines" >&2
  exit 1
fi
for statement in "SELECT count(*) FROM identity.cache_invalidation_outbox" "DELETE FROM identity.cache_invalidation_outbox" "SELECT count(*) FROM identity.cache_invalidation_remediation_audit" "SELECT count(*) FROM identity.organizations" "SELECT count(*) FROM identity.sessions" "SELECT nextval('identity.cache_invalidation_outbox_event_id_seq')" "SELECT identity.claim_cache_invalidation()" "SELECT identity.finish_cache_invalidation(1,1,true)" "SELECT identity.expedite_cache_invalidation(1,7)" "SELECT identity.cache_invalidation_backlog()"; do
  if maintenance_sql "$statement"; then exit 1; fi
done
for role in rsuite_catalog_runtime rsuite_catalog_worker rsuite_catalog_admin rsuite_catalog_issuer rsuite_catalog_grantor; do
  test "$(lifecycle_owner_sql "SELECT has_function_privilege('$role','identity.prune_delivered_cache_invalidations()','EXECUTE')")" = f
done
lifecycle_owner_sql "UPDATE identity.cache_invalidation_outbox SET delivered_at=clock_timestamp() WHERE organization_id='$maintenance_scope' AND delivered_at IS NULL"
echo "Least-privilege cache retention capability verified."

# Standalone offline maintenance command, never run in the API/worker.
cargo build --locked -p r-suite-postgres --bin r-suite-cache-maintenance
maintenance_bin=target/debug/r-suite-cache-maintenance
maintenance_dir="$(mktemp -d)"
chmod 700 "$maintenance_dir"
owner_secret="$maintenance_dir/owner-url"
maintenance_secret="$maintenance_dir/maintenance-url"
runtime_secret="$maintenance_dir/runtime-url"
worker_secret="$maintenance_dir/worker-url"
(umask 077; printf '%s\n' "$R_SUITE_TEST_MIGRATION_URL" > "$owner_secret"; printf '%s\n' "$R_SUITE_TEST_CATALOG_URL" > "$runtime_secret"; printf '%s\n' "$R_SUITE_TEST_WORKER_CATALOG_URL" > "$worker_secret"; printf '%s\n' "postgres://rsuite_catalog_maintenance:fixture-maintenance-only@127.0.0.1:$port/r_suite_shared?sslmode=disable" > "$maintenance_secret")
export R_SUITE_CACHE_MAINTENANCE_MODE=development
reject_start env -u R_SUITE_CACHE_MAINTENANCE_URL_FILE "$maintenance_bin"
reject_start env R_SUITE_CACHE_MAINTENANCE_URL_FILE="$maintenance_dir" "$maintenance_bin"
reject_start env R_SUITE_CACHE_MAINTENANCE_URL_FILE="$runtime_secret" "$maintenance_bin"
reject_start env R_SUITE_CACHE_MAINTENANCE_URL_FILE="$worker_secret" "$maintenance_bin"
reject_start env R_SUITE_CACHE_MAINTENANCE_URL_FILE="$owner_secret" "$maintenance_bin"
reject_start env -u R_SUITE_CACHE_MAINTENANCE_URL_FILE R_SUITE_CACHE_MAINTENANCE_OWNER_URL_FILE="$owner_secret" "$maintenance_bin"
chmod 644 "$maintenance_secret"
reject_start env R_SUITE_CACHE_MAINTENANCE_URL_FILE="$maintenance_secret" "$maintenance_bin"
chmod 600 "$maintenance_secret"
# Production is fail-closed; the disposable fixture explicitly opts into loopback plaintext.
reject_start env -u R_SUITE_CACHE_MAINTENANCE_MODE R_SUITE_CACHE_MAINTENANCE_URL_FILE="$maintenance_secret" "$maintenance_bin"
reject_start env R_SUITE_CACHE_MAINTENANCE_MODE=unknown R_SUITE_CACHE_MAINTENANCE_URL_FILE="$maintenance_secret" "$maintenance_bin"
# A verified TLS request must not downgrade to the fixture's plaintext server.
tls_secret="$maintenance_dir/tls-url"
(umask 077; sed 's/sslmode=disable/sslmode=verify-full/' "$maintenance_secret" > "$tls_secret")
reject_start env R_SUITE_CACHE_MAINTENANCE_MODE=tls R_SUITE_CACHE_MAINTENANCE_URL_FILE="$tls_secret" "$maintenance_bin"
reject_start env R_SUITE_CACHE_MAINTENANCE_URL_FILE="$maintenance_secret" "$maintenance_bin" unexpected
maintenance_org="$(lifecycle_owner_sql "SELECT gen_random_uuid()")"
catalog_sql "INSERT INTO identity.organizations(id,slug,display_name) VALUES('$maintenance_org','cache-maintenance-fixture','Maintenance')"
lifecycle_owner_sql "INSERT INTO identity.cache_invalidation_outbox(organization_id,application,namespace,resource_id,generation,delivered_at)
SELECT '$maintenance_org','identity','organization-summary','$maintenance_org',1,clock_timestamp()-interval '8 days' FROM generate_series(1,1001)"
lifecycle_owner_sql "INSERT INTO identity.cache_invalidation_outbox(organization_id,application,namespace,resource_id,generation,delivered_at)
VALUES('$maintenance_org','identity','organization-summary','$maintenance_org',1,clock_timestamp())"
maintenance_run() {
  timeout 25 env R_SUITE_CACHE_MAINTENANCE_URL_FILE="$maintenance_secret" "$maintenance_bin"
}
# The command must fail before pruning when the capability is revoked or broadened.
lifecycle_owner_sql "REVOKE EXECUTE ON FUNCTION identity.prune_delivered_cache_invalidations() FROM rsuite_catalog_maintenance"
reject_start env R_SUITE_CACHE_MAINTENANCE_URL_FILE="$maintenance_secret" "$maintenance_bin"
lifecycle_owner_sql "GRANT EXECUTE ON FUNCTION identity.prune_delivered_cache_invalidations() TO rsuite_catalog_maintenance"
for privilege in "SELECT ON identity.organizations" "SELECT (slug) ON identity.organizations" "USAGE ON SEQUENCE identity.organization_summary_revision_seq" "EXECUTE ON FUNCTION identity.cache_invalidation_backlog()"; do
  lifecycle_owner_sql "GRANT $privilege TO rsuite_catalog_maintenance"
  reject_start env R_SUITE_CACHE_MAINTENANCE_URL_FILE="$maintenance_secret" "$maintenance_bin"
  lifecycle_owner_sql "REVOKE $privilege FROM rsuite_catalog_maintenance"
done
test "$(worker_sql "SELECT count(*) FROM identity.cache_invalidation_outbox WHERE organization_id='$maintenance_org'")" = 1003
test "$(maintenance_run)" = 'cache invalidations pruned: 1000'
test "$(worker_sql "SELECT count(*) FROM identity.cache_invalidation_outbox WHERE organization_id='$maintenance_org'")" = 3
test "$(maintenance_run)" = 'cache invalidations pruned: 1'
test "$(maintenance_run)" = 'cache invalidations pruned: 0'
test "$(worker_sql "SELECT count(*) FILTER(WHERE delivered_at IS NULL),count(*) FILTER(WHERE delivered_at IS NOT NULL) FROM identity.cache_invalidation_outbox WHERE organization_id='$maintenance_org'")" = '1|1'
test "$(lifecycle_owner_sql "SELECT count(*) FROM $audit_table WHERE event_id=$remedy_event")" = 1
lifecycle_owner_sql "UPDATE identity.cache_invalidation_outbox SET delivered_at=clock_timestamp() WHERE organization_id='$maintenance_org' AND delivered_at IS NULL"
echo "Bounded offline cache maintenance command verified."

# An exhausted generation must never overflow or starve unrelated deliveries.
exhausted_org="$(lifecycle_owner_sql 'SELECT gen_random_uuid()')"
healthy_org="$(lifecycle_owner_sql 'SELECT gen_random_uuid()')"
catalog_sql "INSERT INTO identity.organizations(id,slug,display_name) VALUES('$exhausted_org','cache-exhausted-fixture','Exhausted'),('$healthy_org','cache-final-fence-fixture','Final fence')"
exhausted_event="$(worker_sql "SELECT event_id FROM identity.cache_invalidation_outbox WHERE organization_id='$exhausted_org'")"
healthy_event="$(worker_sql "SELECT event_id FROM identity.cache_invalidation_outbox WHERE organization_id='$healthy_org'")"
lifecycle_owner_sql "UPDATE identity.cache_invalidation_outbox SET generation=9223372036854775807,available_at=clock_timestamp()-interval '10 minutes' WHERE event_id=$exhausted_event"
lifecycle_owner_sql "UPDATE identity.cache_invalidation_outbox SET generation=9223372036854775806 WHERE event_id=$healthy_event"
test "$(worker_sql 'SELECT event_id,generation FROM identity.claim_cache_invalidation()')" = "$healthy_event|9223372036854775807"
test -z "$(worker_sql 'SELECT event_id FROM identity.claim_cache_invalidation()')"
# A live last-generation lease can still be acknowledged, but never reclaimed.
test "$(lifecycle_owner_sql 'SELECT identity.cache_invalidation_exhausted_count()')" = 1
test "$(lifecycle_owner_sql 'SELECT pending_count,ready_count,delayed_count,active_lease_count FROM identity.cache_invalidation_backlog()')" = '2|0|0|1'
test "$(worker_sql "SELECT identity.finish_cache_invalidation($healthy_event,9223372036854775807,true)")" = t
test "$(worker_sql "SELECT identity.finish_cache_invalidation($healthy_event,9223372036854775807,true)")" = f
lifecycle_owner_sql "INSERT INTO identity.cache_invalidation_outbox(organization_id,application,namespace,resource_id,generation,lease_until)
VALUES('$exhausted_org','identity','organization-summary','$exhausted_org',9223372036854775807,clock_timestamp()+interval '30 seconds')"
failed_event="$(worker_sql "SELECT max(event_id) FROM identity.cache_invalidation_outbox WHERE organization_id='$exhausted_org'")"
test "$(worker_sql "SELECT identity.finish_cache_invalidation($failed_event,9223372036854775807,false)")" = t
test "$(lifecycle_owner_sql 'SELECT identity.cache_invalidation_exhausted_count()')" = 2
test "$(lifecycle_owner_sql 'SELECT delayed_count FROM identity.cache_invalidation_backlog()')" = 0
lifecycle_owner_sql "UPDATE identity.cache_invalidation_outbox SET available_at=clock_timestamp()-interval '1 minute' WHERE event_id=$failed_event"
lifecycle_owner_sql "INSERT INTO identity.cache_invalidation_outbox(organization_id,application,namespace,resource_id,generation,lease_until)
VALUES('$exhausted_org','identity','organization-summary','$exhausted_org',9223372036854775807,clock_timestamp()-interval '1 second')"
expired_event="$(worker_sql "SELECT max(event_id) FROM identity.cache_invalidation_outbox WHERE organization_id='$exhausted_org'")"
test "$(worker_sql "SELECT identity.finish_cache_invalidation($expired_event,9223372036854775807,true)")" = f
test -z "$(worker_sql 'SELECT event_id FROM identity.claim_cache_invalidation()')"
test "$(lifecycle_owner_sql 'SELECT pending_count,ready_count,delayed_count,active_lease_count,expired_lease_count,high_generation_count,max_generation FROM identity.cache_invalidation_backlog()')" = '3|0|0|0|1|3|9223372036854775807'
test "$(lifecycle_owner_sql 'SELECT identity.cache_invalidation_exhausted_count()')" = 3
for role in rsuite_catalog_runtime rsuite_catalog_worker rsuite_catalog_admin rsuite_catalog_issuer rsuite_catalog_grantor rsuite_catalog_maintenance; do
  test "$(lifecycle_owner_sql "SELECT has_function_privilege('$role','identity.cache_invalidation_exhausted_count()','EXECUTE')")" = f
done
if worker_sql 'SELECT identity.cache_invalidation_exhausted_count()'; then exit 1; fi
if catalog_sql 'SELECT identity.cache_invalidation_exhausted_count()'; then exit 1; fi
for event in "$exhausted_event" "$failed_event" "$expired_event"; do
  test "$(lifecycle_owner_sql "SELECT identity.expedite_cache_invalidation($event,9223372036854775807)")" = f
done
lifecycle_owner_sql "UPDATE identity.cache_invalidation_outbox SET occurred_at=clock_timestamp()-interval '8 days' WHERE organization_id='$exhausted_org'"
lifecycle_owner_sql 'SELECT identity.prune_delivered_cache_invalidations()' >/dev/null
test "$(worker_sql "SELECT count(*) FROM identity.cache_invalidation_outbox WHERE organization_id='$exhausted_org' AND delivered_at IS NULL AND generation=9223372036854775807")" = 3
# Fixture-only cleanup; never treat exhausted events as delivered in production.
lifecycle_owner_sql "DELETE FROM identity.cache_invalidation_outbox WHERE organization_id='$exhausted_org'"
test "$(lifecycle_owner_sql 'SELECT identity.cache_invalidation_exhausted_count()')" = 0
echo "Exhausted cache delivery fences isolated without dropping pending events."

# Aggregate diagnostics are offline owner-only, never tenant-facing.
# Earlier fixtures have completed all events; verify empty pending state first.
backlog_sql="SELECT pending_count,ready_count,delayed_count,active_lease_count,expired_lease_count,high_generation_count,oldest_pending_age_seconds IS NULL,max_generation FROM identity.cache_invalidation_backlog()"
test "$(lifecycle_owner_sql "$backlog_sql")" = '0|0|0|0|0|0|t|0'
backlog_org="00000000-0000-4000-8000-00000000f164"
catalog_sql "INSERT INTO identity.organizations(id,slug,display_name) VALUES('$backlog_org','cache-backlog-fixture','Backlog')"
lifecycle_owner_sql "UPDATE identity.cache_invalidation_outbox SET occurred_at=clock_timestamp()-interval '10 minutes' WHERE organization_id='$backlog_org'"
lifecycle_owner_sql "INSERT INTO identity.cache_invalidation_outbox(organization_id,application,namespace,resource_id,generation,available_at,lease_until,delivered_at)
SELECT '$backlog_org','identity','organization-summary','$backlog_org',v.generation,clock_timestamp()+v.delay,CASE WHEN v.lease IS NOT NULL THEN clock_timestamp()+v.lease END,CASE WHEN v.done THEN clock_timestamp() END
FROM (VALUES (7,interval '5 minutes',NULL::interval,false),(2,interval '0',interval '5 minutes',false),(8,interval '0',interval '-1 minute',false),(99,interval '0',NULL::interval,true)) v(generation,delay,lease,done)"
backlog_snapshot="$(lifecycle_owner_sql "$backlog_sql")"
if [ "$backlog_snapshot" != '4|2|1|1|1|2|f|8' ]; then
  echo "Unexpected aggregate backlog snapshot: $backlog_snapshot" >&2
  exit 1
fi
test "$(lifecycle_owner_sql "SELECT oldest_pending_age_seconds BETWEEN 599 AND 610 FROM identity.cache_invalidation_backlog()")" = t
# Snapshot must be read-only and role-restricted.
test "$(lifecycle_owner_sql "SELECT count(*) FROM identity.cache_invalidation_outbox WHERE organization_id='$backlog_org' AND delivered_at IS NULL")" = 4
for role in rsuite_catalog_runtime rsuite_catalog_worker rsuite_catalog_admin rsuite_catalog_issuer rsuite_catalog_grantor; do
  test "$(lifecycle_owner_sql "SELECT has_function_privilege('$role','identity.cache_invalidation_backlog()','EXECUTE')")" = f
done
if worker_sql "$backlog_sql"; then exit 1; fi
if catalog_sql "$backlog_sql"; then exit 1; fi
echo "Aggregate cache backlog diagnostics and role isolation verified."

# Deterministic cache hit race uses the same isolated catalog and data cache.
cargo test --locked -p r-i-infrastructure --lib principals::summary_race_contract::cache_hit_rechecks_committed_changes -- --ignored --exact

# The read-through fixture stops the dedicated cache; keep it last.
export R_SUITE_SUMMARY_TEST_ADMIN_URL="redis://:worker-cache-admin-fixture@127.0.0.1:$valkey_port/0"
cargo test --locked -p r-i-infrastructure --test summary_cache_contract member_summary_reads_are_revision_scoped_and_fail_closed -- --ignored --exact


# TLS trust matrix runs after all plaintext catalog and Valkey contracts.
# The certificates, URLs and passwords are disposable fixture material only.
tls_dir="$(mktemp -d)"
chmod 700 "$tls_dir"
for ca in trusted unrelated; do
  openssl req -x509 -newkey rsa:2048 -nodes -days 1 -sha256 \
    -subj "/CN=R-Suite fixture $ca CA" \
    -addext 'basicConstraints=critical,CA:TRUE' \
    -addext 'keyUsage=critical,keyCertSign,cRLSign' \
    -keyout "$tls_dir/$ca.key" -out "$tls_dir/$ca.pem" 2>/dev/null
done
openssl req -new -newkey rsa:2048 -nodes -subj /CN=localhost \
  -keyout "$tls_dir/server.key" -out "$tls_dir/server.csr" 2>/dev/null
printf '%s\n' 'basicConstraints=critical,CA:FALSE' 'keyUsage=critical,digitalSignature,keyEncipherment' 'extendedKeyUsage=serverAuth' 'subjectAltName=DNS:localhost' > "$tls_dir/server.ext"
openssl x509 -req -in "$tls_dir/server.csr" -CA "$tls_dir/trusted.pem" \
  -CAkey "$tls_dir/trusted.key" -CAcreateserial -days 1 -sha256 \
  -extfile "$tls_dir/server.ext" -out "$tls_dir/server.pem" 2>/dev/null
docker cp "$tls_dir/server.pem" "$cid:/var/lib/postgresql/data/maintenance.crt"
docker cp "$tls_dir/server.key" "$cid:/var/lib/postgresql/data/maintenance.key"
docker exec -u 0 "$cid" chown postgres:postgres /var/lib/postgresql/data/maintenance.crt /var/lib/postgresql/data/maintenance.key
docker exec -u 0 "$cid" chmod 600 /var/lib/postgresql/data/maintenance.key
tls_bootstrap_sql() {
  docker exec -e PGPASSWORD=fixture-bootstrap-only -e PGSSLMODE=disable "$cid" \
    psql -h 127.0.0.1 -U postgres -d r_suite_shared -v ON_ERROR_STOP=1 -Atqc "$1"
}
tls_bootstrap_sql "ALTER SYSTEM SET ssl_cert_file = 'maintenance.crt'"
tls_bootstrap_sql "ALTER SYSTEM SET ssl_key_file = 'maintenance.key'"
tls_bootstrap_sql "ALTER SYSTEM SET ssl = 'on'"
test "$(tls_bootstrap_sql 'SELECT pg_reload_conf()')" = t
for i in {1..20}; do
  if [ "$(tls_bootstrap_sql 'SHOW ssl')" = on ]; then break; fi
  sleep 1
done
test "$(tls_bootstrap_sql 'SHOW ssl')" = on

tls_org="$(lifecycle_owner_sql 'SELECT gen_random_uuid()')"
catalog_sql "INSERT INTO identity.organizations(id,slug,display_name) VALUES('$tls_org','maintenance-tls-fixture','TLS')"
lifecycle_owner_sql "INSERT INTO identity.cache_invalidation_outbox(organization_id,application,namespace,resource_id,generation,delivered_at)
VALUES('$tls_org','identity','organization-summary','$tls_org',1,clock_timestamp()-interval '8 days'),
('$tls_org','identity','organization-summary','$tls_org',1,clock_timestamp())"
tls_fixture_url="postgres://rsuite_catalog_maintenance:fixture-maintenance-only"
write_tls_url() {
  local name="$1" host="$2" mode="$3" ca="$4"
  (umask 077; printf '%s\n' "$tls_fixture_url@$host:$port/r_suite_shared?sslmode=$mode&sslrootcert=$ca" > "$tls_dir/$name.url")
}
write_tls_url valid localhost verify-full "$tls_dir/trusted.pem"
write_tls_url wrong-host 127.0.0.1 verify-full "$tls_dir/trusted.pem"
write_tls_url wrong-ca localhost verify-full "$tls_dir/unrelated.pem"
write_tls_url missing-ca localhost verify-full "$tls_dir/missing.pem"
write_tls_url plaintext localhost disable "$tls_dir/trusted.pem"
for name in wrong-host wrong-ca missing-ca plaintext; do
  reject_start env -u R_SUITE_CACHE_MAINTENANCE_MODE \
    R_SUITE_CACHE_MAINTENANCE_URL_FILE="$tls_dir/$name.url" "$maintenance_bin"
  test "$(worker_sql "SELECT count(*) FROM identity.cache_invalidation_outbox WHERE organization_id='$tls_org'")" = 3
done
tls_maintenance_run() {
  timeout 25 env -u R_SUITE_CACHE_MAINTENANCE_MODE \
    R_SUITE_CACHE_MAINTENANCE_URL_FILE="$tls_dir/valid.url" "$maintenance_bin"
}
test "$(tls_maintenance_run)" = 'cache invalidations pruned: 1'
test "$(tls_maintenance_run)" = 'cache invalidations pruned: 0'
test "$(worker_sql "SELECT count(*) FILTER(WHERE delivered_at IS NULL),count(*) FILTER(WHERE delivered_at IS NOT NULL) FROM identity.cache_invalidation_outbox WHERE organization_id='$tls_org'")" = '1|1'
test "$(lifecycle_owner_sql "SELECT count(*) FROM $audit_table WHERE event_id=$remedy_event")" = 1
echo "Real PostgreSQL verified TLS maintenance trust matrix passed."


# Exercise the release container against the same verified TLS fixture.
# Host networking is ONLY for this isolated Linux integration test.
maintenance_image="rsuite-cache-maintenance:ci-${GITHUB_RUN_ID:-$$}-${GITHUB_RUN_ATTEMPT:-1}"
maintenance_container="rsuite-cache-maintenance-ci-${GITHUB_RUN_ID:-$$}-${GITHUB_RUN_ATTEMPT:-1}"
docker build -f docker/Dockerfile.cache-maintenance -t "$maintenance_image" .
test "$(docker image inspect --format '{{.Config.User}}' "$maintenance_image")" = '10001:10001'
test "$(docker image inspect --format '{{json .Config.Entrypoint}}' "$maintenance_image")" = '["/usr/local/bin/r-suite-cache-maintenance"]'
test "$(docker image inspect --format '{{json .Config.ExposedPorts}}' "$maintenance_image")" = null
mount_dir="$tls_dir/container-secrets"
mkdir -m 755 "$mount_dir"
cp "$tls_dir/trusted.pem" "$mount_dir/ca.pem"
chmod 644 "$mount_dir/ca.pem"
(umask 077
  printf '%s\n' "$tls_fixture_url@localhost:$port/r_suite_shared?sslmode=verify-full&sslrootcert=/run/rsuite/ca.pem" > "$mount_dir/maintenance.url"
  printf '%s\n' "postgres://rsuite_catalog_owner:fixture-owner-only@localhost:$port/r_suite_shared?sslmode=verify-full&sslrootcert=/run/rsuite/ca.pem" > "$mount_dir/owner.url"
)
# Match the image's fixed numeric UID; the outer temporary directory is private.
sudo chown 10001:10001 "$mount_dir/maintenance.url" "$mount_dir/owner.url"
lifecycle_owner_sql "INSERT INTO identity.cache_invalidation_outbox(organization_id,application,namespace,resource_id,generation,delivered_at)
VALUES('$tls_org','identity','organization-summary','$tls_org',1,clock_timestamp()-interval '8 days')"
maintenance_docker() {
  timeout 30 docker run --rm --name "$maintenance_container" --network host \
    --read-only --cap-drop ALL --security-opt no-new-privileges:true \
    --pids-limit 32 --memory 128m --cpus 1 "$@"
}
# The successful container receives only its own DSN and CA, never the owner file.
maintenance_ca_mount=(--mount "type=bind,src=$mount_dir/ca.pem,dst=/run/rsuite/ca.pem,readonly")
for secret in missing.url owner.url; do
  rc=0
  credential_mount=()
  if [ "$secret" = owner.url ]; then
    credential_mount=(--mount "type=bind,src=$mount_dir/owner.url,dst=/run/rsuite/maintenance.url,readonly")
  fi
  maintenance_docker "${maintenance_ca_mount[@]}" "${credential_mount[@]}" \
    -e R_SUITE_CACHE_MAINTENANCE_URL_FILE=/run/rsuite/maintenance.url "$maintenance_image" || rc=$?
  test "$rc" = 1
  test "$(worker_sql "SELECT count(*) FROM identity.cache_invalidation_outbox WHERE organization_id='$tls_org'")" = 3
done
container_run() {
  maintenance_docker "${maintenance_ca_mount[@]}" \
    --mount "type=bind,src=$mount_dir/maintenance.url,dst=/run/rsuite/maintenance.url,readonly" \
    -e R_SUITE_CACHE_MAINTENANCE_URL_FILE=/run/rsuite/maintenance.url "$maintenance_image"
}
test "$(container_run)" = 'cache invalidations pruned: 1'
test "$(container_run)" = 'cache invalidations pruned: 0'
test "$(worker_sql "SELECT count(*) FILTER(WHERE delivered_at IS NULL),count(*) FILTER(WHERE delivered_at IS NOT NULL) FROM identity.cache_invalidation_outbox WHERE organization_id='$tls_org'")" = '1|1'
test "$(lifecycle_owner_sql "SELECT count(*) FROM $audit_table WHERE event_id=$remedy_event")" = 1
echo "Isolated least-privilege maintenance release container verified over TLS."
