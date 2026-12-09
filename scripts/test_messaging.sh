#!/usr/bin/env bash
# Test-only broker, unique volume and loopback port. Never touch Compose state.
set -euo pipefail
cd "$(dirname "$0")/.."
name="rsuite-events-${GITHUB_RUN_ID:-$$}-${GITHUB_RUN_ATTEMPT:-1}"
volume="$name-data"
config="$PWD/tests/fixtures/nats-events.conf"
test -f "$config"
cleanup() {
  local status=$?
  if [ "$status" -ne 0 ]; then docker logs "$name" >&2 || true; fi
  docker rm -f "$name" >/dev/null 2>&1 || true
  docker volume rm "$volume" >/dev/null 2>&1 || true
  return "$status"
}
trap cleanup EXIT
docker volume create "$volume" >/dev/null
start() {
  docker run -d --name "$name" -p 127.0.0.1::4222 \
    --mount "type=volume,source=$volume,target=/data" \
    --mount "type=bind,source=$config,target=/etc/nats/events.conf,readonly" \
    nats:2.12.15-alpine -c /etc/nats/events.conf >/dev/null
  port="$(docker port "$name" 4222/tcp | sed 's/.*://')"
  for i in {1..30}; do
    if python3 scripts/nats_events_contract.py "$port" ready; then return; fi
    sleep 1
  done
  return 1
}
start
python3 scripts/nats_events_contract.py "$port" write
docker stop "$name" >/dev/null
docker rm "$name" >/dev/null
start
python3 scripts/nats_events_contract.py "$port" replay
echo "Scoped JetStream producer ACL, bounded retention, deduplication and persistence verified."

# Exhaustion requires an independent fresh broker/volume; existing event
# streams are deliberately full and already acknowledged.
docker stop "$name" >/dev/null
docker rm "$name" >/dev/null
docker volume rm "$volume" >/dev/null
docker volume create "$volume" >/dev/null
start
python3 scripts/nats_exhaustion_contract.py "$port" write
docker stop "$name" >/dev/null
docker rm "$name" >/dev/null
start
python3 scripts/nats_exhaustion_contract.py "$port" replay
