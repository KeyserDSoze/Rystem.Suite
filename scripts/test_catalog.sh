#!/usr/bin/env bash
# Isolated test PostgreSQL, never a user's database.
set -euo pipefail
cd "$(dirname "$0")/.."
cid="$(docker run --rm -d -e POSTGRES_PASSWORD=fixture-bootstrap-only   -e POSTGRES_INITDB_ARGS='--auth-host=scram-sha-256 --auth-local=scram-sha-256'   -p 127.0.0.1::5432 postgres:17.12-alpine)"
cleanup() {
  local status=$?
  if [ "$status" -ne 0 ]; then docker logs "$cid" >&2 || true; fi
  docker rm -f "$cid" >/dev/null 2>&1 || true
  if [ -n "${secret_dir:-}" ]; then rm -rf "$secret_dir"; fi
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
CREATE ROLE rsuite_provisioner LOGIN PASSWORD 'fixture-provisioner-only' NOSUPERUSER CREATEDB CREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE DATABASE r_suite_shared OWNER rsuite_catalog_owner;
REVOKE ALL ON DATABASE r_suite_shared FROM PUBLIC;
GRANT CONNECT ON DATABASE r_suite_shared TO rsuite_catalog_runtime;
REVOKE CONNECT ON DATABASE postgres FROM PUBLIC;
GRANT CONNECT ON DATABASE postgres TO rsuite_provisioner;
REVOKE CONNECT ON DATABASE template1 FROM PUBLIC;
SQL
set_connection_urls() {
  port="$(docker port "$cid" 5432/tcp | sed 's/.*://')"
  export R_SUITE_TEST_MIGRATION_URL="postgres://rsuite_catalog_owner:fixture-owner-only@127.0.0.1:$port/r_suite_shared?sslmode=disable"
  export R_SUITE_TEST_PROVISIONER_URL="postgres://rsuite_provisioner:fixture-provisioner-only@127.0.0.1:$port/postgres?sslmode=disable"
  export R_SUITE_TEST_CATALOG_URL="postgres://rsuite_catalog_runtime:fixture-runtime-only@127.0.0.1:$port/r_suite_shared?sslmode=disable"
}
set_connection_urls
cargo test --locked -p r-suite-postgres --test catalog_contract shared_catalog_migration_and_runtime_permissions -- --ignored --exact
docker restart "$cid" >/dev/null
wait_pg
# Docker may reassign ephemeral host ports across restarts. Resolve the current mapping.
set_connection_urls
cargo test --locked -p r-suite-postgres --test catalog_contract persisted_after_restart -- --ignored --exact

cargo test --locked -p r-suite-postgres --test provisioning_contract two_organizations_retry_and_isolate -- --ignored --exact

cargo test --locked -p r-suite-postgres --test router_contract bounded_router_reuses_evicts_and_fails_closed -- --ignored --exact

cargo test --locked -p r-i-infrastructure --test repository_contract real_repository_round_trip_conflicts_and_corrupt_state -- --ignored --exact

secret_dir="$(mktemp -d)"
chmod 700 "$secret_dir"
export R_SUITE_TEST_SECRET_DIR="$secret_dir"
cargo test --locked -p r-suite-postgres --test worker_contract worker_reconciles_and_recovers -- --ignored --exact
rm -rf "$secret_dir"
