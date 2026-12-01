#!/usr/bin/env bash
# Isolated authenticated Valkey, never target a development/production instance.
set -euo pipefail
cd "$(dirname "$0")/.."
name="rsuite-limits-${GITHUB_RUN_ID:-$$}-${GITHUB_RUN_ATTEMPT:-1}"
cleanup() {
  docker rm -f "$name" >/dev/null 2>&1 || true
}
trap cleanup EXIT
docker run -d --name "$name" -p 127.0.0.1::6379 valkey/valkey:8.1.12-alpine \
  valkey-server --requirepass limits-fixture-only --maxmemory 128mb --maxmemory-policy noeviction \
  --appendonly yes --appendfsync always >/dev/null
for i in {1..30}; do
  if docker exec -e REDISCLI_AUTH=limits-fixture-only "$name" valkey-cli PING | grep -qx PONG; then break; fi
  sleep 1
done
docker exec -e REDISCLI_AUTH=limits-fixture-only "$name" valkey-cli PING | grep -qx PONG
port=$(docker port "$name" 6379/tcp | sed 's/.*://')
export R_SUITE_TEST_VALKEY_URL="redis://:limits-fixture-only@127.0.0.1:$port/0"
cargo test --locked -p r-suite-cache --test limits_contract shared_limits_are_atomic_scoped_and_fail_closed -- --ignored --exact
