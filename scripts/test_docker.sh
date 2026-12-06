#!/usr/bin/env bash
# Run only against a fresh, isolated test project. Never delete a user's development volumes.
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/assert_valkey_denial.sh
project="rsuite-ci-${GITHUB_RUN_ID:-$$}-${GITHUB_RUN_ATTEMPT:-1}"
export COMPOSE_PROJECT_NAME="$project"
export R_SUITE_HTTP_PORT=0 POSTGRES_PASSWORD=rsuite-dev-postgres-secret NATS_TOKEN=rsuite-dev-nats-token VALKEY_PASSWORD=rsuite-dev-valkey-secret DATA_CACHE_PASSWORD=rsuite-dev-data-cache-secret S3_ACCESS_KEY=rsuite-dev-access S3_SECRET_KEY=rsuite-dev-object-secret
compose=(docker compose --env-file docker/.env.example -f docker/compose.yml)
test_compose=("${compose[@]}" -f docker/compose.test.yml)
tmp="$(mktemp -d)"
cleanup() {
  status=$?
  if [ "$status" -ne 0 ]; then
    "${test_compose[@]}" ps -a >&2 || true
    "${test_compose[@]}" logs --tail=80 valkey valkey-data-cache postgres nats object-storage api >&2 || true
  fi
  "${test_compose[@]}" down -v --remove-orphans >/dev/null 2>&1 || true
  rm -rf "$tmp"
  return "$status"
}
trap cleanup EXIT
"${compose[@]}" config --format json > "$tmp/config.json"
python3 - "$tmp/config.json" <<'PY'
import json, sys
c = json.load(open(sys.argv[1]))
s = c["services"]
assert set(s) == {"api", "postgres", "nats", "valkey", "valkey-data-cache", "object-storage"}, s.keys()
for name in s:
    assert s[name].get("healthcheck", {}).get("test"), name
for name in ("postgres", "nats", "valkey", "object-storage"):
    assert not s[name].get("ports"), name
    assert any(v["type"] == "volume" for v in s[name]["volumes"]), name
    assert ":latest" not in s[name]["image"], name
assert s["api"]["ports"][0]["host_ip"] == "127.0.0.1"
assert s["api"]["read_only"]
cache = s["valkey-data-cache"]
assert not cache.get("ports"), cache
assert cache["read_only"]
assert set(cache["networks"]) == {"data-cache"}
assert c["networks"]["data-cache"]["internal"]
assert all("data-cache" not in v.get("networks", {}) for k, v in s.items() if k != "valkey-data-cache")
assert not any(v["type"] == "volume" for v in cache.get("volumes", []))
assert any(v.startswith("/data:") for v in cache["tmpfs"]), cache["tmpfs"]
assert cache["user"] == "999:1000"
assert cache["environment"]["DATA_CACHE_PASSWORD"] != s["valkey"]["environment"]["VALKEY_PASSWORD"]
assert "VALKEY_PASSWORD" not in cache["environment"]
assert "DATA_CACHE_PASSWORD" not in s["valkey"]["environment"]
PY
"${test_compose[@]}" up --build --wait --wait-timeout 240
api_port=$("${test_compose[@]}" port api 8080 | sed 's/.*://')
nats_port=$("${test_compose[@]}" port nats 4222 | sed 's/.*://')
s3_port=$("${test_compose[@]}" port object-storage 8333 | sed 's/.*://')
curl -fsS "http://127.0.0.1:$api_port/healthz" | grep -q '"status":"ok"'
curl -fsS "http://127.0.0.1:$api_port/readyz" | grep -q '"status":"ready"'
# Fixture values are explicitly test-only. They never represent production credentials.
echo "Checking PostgreSQL and Valkey authentication"
pg() {
  "${test_compose[@]}" exec -T postgres sh -ec 'PGPASSWORD="$POSTGRES_PASSWORD" psql -h 127.0.0.1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -v ON_ERROR_STOP=1 -At' <<< "$1"
}
vk() {
  "${test_compose[@]}" exec -T valkey sh -ec 'REDISCLI_AUTH="$VALKEY_PASSWORD" valkey-cli "$@"' sh "$@"
}
dc() {
  "${test_compose[@]}" exec -T valkey-data-cache sh -ec 'REDISCLI_AUTH="$DATA_CACHE_PASSWORD" valkey-cli --user rsuite_data_cache "$@"' sh "$@"
}
cache_key="rsuite:data:v1:01010101010101010101010101010101:identity:profile:03030303030303030303030303030303"
test "$(pg "CREATE TABLE IF NOT EXISTS smoke (id text PRIMARY KEY); INSERT INTO smoke VALUES ('persisted'); SELECT count(*) FROM smoke;" | tail -1)" = 1
test "$(vk SET rsuite:smoke persisted)" = OK
test "$(dc SET "$cache_key" disposable EX 60)" = OK
test "$(dc GETRANGE "$cache_key" 0 65536)" = disposable
test "$(vk EXISTS "$cache_key")" = 0
echo "Checking data-cache ACL denials"
expect_valkey_denial NOPERM dc GETRANGE rsuite:security:v1:login:global 0 1
expect_valkey_denial NOPERM dc SET rsuite:security:v1:login:global forbidden
expect_valkey_denial NOPERM dc CONFIG GET maxmemory-policy
echo "Checking disabled default user and distinct credentials"
expect_valkey_denial NOAUTH "${test_compose[@]}" exec -T valkey-data-cache valkey-cli PING
expect_valkey_denial WRONGPASS "${test_compose[@]}" exec -T valkey-data-cache sh -ec 'REDISCLI_AUTH="$DATA_CACHE_PASSWORD" valkey-cli PING'
expect_valkey_denial WRONGPASS "${test_compose[@]}" exec -T valkey-data-cache sh -ec 'REDISCLI_AUTH=rsuite-dev-valkey-secret valkey-cli --user rsuite_data_cache PING'
# Data cache is intentionally disposable; security state is independent.
echo "Checking disposable cache recreation"
"${test_compose[@]}" up -d --force-recreate --no-deps --wait --wait-timeout 60 valkey-data-cache
test "$(dc EXISTS "$cache_key")" = 0
test "$(vk GET rsuite:smoke)" = persisted
if "${test_compose[@]}" exec -T postgres sh -ec 'PGPASSWORD=incorrect psql -h 127.0.0.1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -c "select 1"' >/dev/null 2>&1; then
  echo "unexpected PostgreSQL authentication success"; exit 1
fi
expect_valkey_denial NOAUTH "${test_compose[@]}" exec -T valkey valkey-cli PING
echo "Checking authenticated JetStream"
python3 scripts/nats_smoke.py "$nats_port" write
export AWS_ACCESS_KEY_ID=rsuite-dev-access AWS_SECRET_ACCESS_KEY=rsuite-dev-object-secret AWS_DEFAULT_REGION=us-east-1 AWS_EC2_METADATA_DISABLED=true AWS_PAGER="" AWS_REQUEST_CHECKSUM_CALCULATION=when_required AWS_RESPONSE_CHECKSUM_VALIDATION=when_required
aws_s3() { aws --endpoint-url "http://127.0.0.1:$s3_port" s3api "$@"; }
echo "Checking signed and anonymous S3 requests"
aws_s3 create-bucket --bucket rsuite-smoke >/dev/null
printf 'persistent object proof' > "$tmp/input"
aws_s3 put-object --bucket rsuite-smoke --key proof --body "$tmp/input" >/dev/null
if aws --no-sign-request --endpoint-url "http://127.0.0.1:$s3_port" s3api get-object --bucket rsuite-smoke --key proof "$tmp/unauthorized" >/dev/null 2>&1; then
  echo "unexpected anonymous object access"; exit 1
fi
# Re-create stateful services, not volumes. API stays up.
"${test_compose[@]}" up -d --force-recreate --no-deps --wait --wait-timeout 240 postgres nats valkey object-storage
nats_port=$("${test_compose[@]}" port nats 4222 | sed 's/.*://')
s3_port=$("${test_compose[@]}" port object-storage 8333 | sed 's/.*://')
test "$(pg "SELECT id FROM smoke;")" = persisted
test "$(vk GET rsuite:smoke)" = persisted
python3 scripts/nats_smoke.py "$nats_port" read
aws_s3 get-object --bucket rsuite-smoke --key proof "$tmp/output" >/dev/null
cmp "$tmp/input" "$tmp/output"
echo "All local infrastructure persistence contracts passed."
