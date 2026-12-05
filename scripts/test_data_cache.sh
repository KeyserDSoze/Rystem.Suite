#!/usr/bin/env bash
# Separate, disposable non-security cache. Never target a real deployment.
set -euo pipefail
cd "$(dirname "$0")/.."
name="rsuite-data-${GITHUB_RUN_ID:-$$}-${GITHUB_RUN_ATTEMPT:-1}"
cleanup() {
  docker rm -f "$name" >/dev/null 2>&1 || true
}
trap cleanup EXIT
docker run -d --name "$name" -p 127.0.0.1::6379 valkey/valkey:8.1.12-alpine \
  valkey-server --requirepass data-admin-fixture-only --maxmemory 64mb \
  --maxmemory-policy allkeys-lru --save "" --appendonly no >/dev/null
for i in {1..30}; do
  if docker exec -e REDISCLI_AUTH=data-admin-fixture-only "$name" valkey-cli PING | grep -qx PONG; then break; fi
  sleep 1
done
docker exec -e REDISCLI_AUTH=data-admin-fixture-only "$name" valkey-cli PING | grep -qx PONG
docker exec -e REDISCLI_AUTH=data-admin-fixture-only "$name" valkey-cli ACL SETUSER \
  rsuite_data_cache reset on '>data-fixture-only' '~rsuite:data:v1:*' \
  +ping +eval +exists +getrange +set +del '+client|setinfo' | grep -qx OK
port=$(docker port "$name" 6379/tcp | sed 's/.*://')
export R_SUITE_TEST_DATA_CACHE_URL="redis://rsuite_data_cache:data-fixture-only@127.0.0.1:$port/0"
export R_SUITE_TEST_DATA_ADMIN_URL="redis://:data-admin-fixture-only@127.0.0.1:$port/0"
cargo test --locked -p r-suite-cache --test data_valkey_contract data_cache_is_scoped_bounded_and_disposable -- --ignored --exact
