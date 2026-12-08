#!/usr/bin/env bash
# Bidirectional ledger compatibility, isolated fixture only.
set -euo pipefail
cd "$(dirname "$0")/.."
root="$PWD"
candidate="$(cd "$1" && pwd)"
test "$candidate" != "$root"
tmp="$(mktemp -d)"
cid=
cleanup() {
  local status=$?
  if [ -n "$cid" ]; then
    docker rm -f "$cid" >/dev/null 2>&1 || true
  fi
  rm -rf "$tmp"
  return "$status"
}
trap cleanup EXIT
# Build the actual original and candidate binaries, with separate target dirs.
cargo build --locked -p r-suite-postgres --bin r-suite-catalog-migrate --target-dir "$tmp/original"
(cd "$candidate"; cargo build --locked -p r-suite-postgres --bin r-suite-catalog-migrate --target-dir "$tmp/candidate")
original="$tmp/original/debug/r-suite-catalog-migrate"
replacement="$tmp/candidate/debug/r-suite-catalog-migrate"
cid="$(docker run --rm -d -e POSTGRES_PASSWORD=fixture-bootstrap-only -p 127.0.0.1::5432 postgres:17.12-alpine)"
bootstrap() {
  docker exec -i -e PGPASSWORD=fixture-bootstrap-only "$cid" psql -h 127.0.0.1 -U postgres -d postgres -v ON_ERROR_STOP=1 -At "$@"
}
for i in {1..60}; do
  if bootstrap -c 'SELECT 1' >/dev/null 2>&1; then break; fi
  sleep 1
done
test "$(bootstrap -c 'SELECT 1')" = 1
bootstrap <<'SQL'
CREATE ROLE rsuite_catalog_owner LOGIN PASSWORD 'fixture-owner-only' NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE rsuite_catalog_runtime LOGIN NOINHERIT;
CREATE ROLE rsuite_catalog_worker LOGIN NOINHERIT;
CREATE ROLE rsuite_catalog_admin LOGIN NOINHERIT;
CREATE ROLE rsuite_catalog_issuer LOGIN NOINHERIT;
CREATE ROLE rsuite_catalog_grantor LOGIN NOINHERIT;
CREATE ROLE rsuite_provisioner LOGIN CREATEDB CREATEROLE;
CREATE ROLE rsuite_catalog_maintenance LOGIN NOINHERIT;
SQL
fresh_catalog() {
  bootstrap -c 'DROP DATABASE IF EXISTS r_suite_shared'
  bootstrap -c 'CREATE DATABASE r_suite_shared OWNER rsuite_catalog_owner'
  bootstrap -c 'REVOKE ALL ON DATABASE r_suite_shared FROM PUBLIC'
  bootstrap -c 'GRANT CONNECT ON DATABASE r_suite_shared TO rsuite_catalog_runtime,rsuite_catalog_worker,rsuite_catalog_admin,rsuite_catalog_issuer,rsuite_catalog_grantor,rsuite_catalog_maintenance'
}
port="$(docker port "$cid" 5432/tcp | sed 's/.*://')"
export R_SUITE_MIGRATION_URL="postgres://rsuite_catalog_owner:fixture-owner-only@127.0.0.1:$port/r_suite_shared?sslmode=disable"
owner() {
  docker exec -e PGPASSWORD=fixture-owner-only "$cid" psql -h 127.0.0.1 -U rsuite_catalog_owner -d r_suite_shared -v ON_ERROR_STOP=1 -Atqc "$1"
}
snapshot() {
  owner 'SELECT jsonb_agg(to_jsonb(m) ORDER BY version) FROM _sqlx_migrations m'
}
# Compare exact ledger rows including timestamps and execution durations on
# replay. Compare only deterministic fields between independently created DBs.
expected="$(find src/platform/postgres/migrations -maxdepth 1 -type f -name '*.sql' | wc -l | tr -d '[:space:]')"
fresh_catalog
timeout 60 "$original"
test "$(owner 'SELECT count(*) FROM _sqlx_migrations WHERE success')" = "$expected"
snapshot > "$tmp/original-ledger"
owner "SELECT version,description,encode(checksum,'hex'),success FROM _sqlx_migrations ORDER BY version" > "$tmp/original-signature"
timeout 60 "$replacement"
snapshot > "$tmp/replayed-ledger"
cmp "$tmp/original-ledger" "$tmp/replayed-ledger"
fresh_catalog
timeout 60 "$replacement"
test "$(owner 'SELECT count(*) FROM _sqlx_migrations WHERE success')" = "$expected"
snapshot > "$tmp/candidate-ledger"
owner "SELECT version,description,encode(checksum,'hex'),success FROM _sqlx_migrations ORDER BY version" > "$tmp/candidate-signature"
cmp "$tmp/original-signature" "$tmp/candidate-signature"
timeout 60 "$original"
snapshot > "$tmp/replayed-ledger"
cmp "$tmp/candidate-ledger" "$tmp/replayed-ledger"
# Intentionally corrupt only this disposable ledger, then verify both fail.
owner "UPDATE _sqlx_migrations SET checksum=decode('00','hex') WHERE version=(SELECT min(version) FROM _sqlx_migrations)"
snapshot > "$tmp/corrupt-ledger"
for bin in "$original" "$replacement"; do
  rc=0
  timeout 60 "$bin" || rc=$?
  test "$rc" = 1
  snapshot > "$tmp/replayed-ledger"
  cmp "$tmp/corrupt-ledger" "$tmp/replayed-ledger"
done
echo "Original macro and direct PostgreSQL candidate ledgers are bidirectionally compatible; both reject drift."
