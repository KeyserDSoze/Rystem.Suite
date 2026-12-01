#!/usr/bin/env bash
# Sourced by test_proxy_mtls.sh after the initial Nginx edge smoke.
# Real PostgreSQL, Valkey and TLS; never print cookies or private keys.
rotation_edge_name="rsuite-rotation-${GITHUB_RUN_ID:-$$}-${GITHUB_RUN_ATTEMPT:-1}"
rotation_edge_start() {
  docker run -d --name "$rotation_edge_name" --network host \
    -v "$PWD/docker/edge/nginx.development.conf:/etc/nginx/nginx.conf:ro" \
    -v "$tmp/edge:/run/rsuite-edge:ro" nginx:1.28.0-alpine >/dev/null
}
rotation_edge_stop() {
  docker rm -f "$rotation_edge_name" >/dev/null
}
rotation_request() {
  local path="$1"
  shift
  curl -sS --noproxy '*' --cacert "$tmp/edge.pem" --max-time 5 \
    -o /dev/null -w '%{http_code}' "$@" "https://localhost:18445$path"
}
rotation_edge_ready() {
  local i
  for i in {1..30}; do
    if [ "$(rotation_request /readyz 2>/dev/null || true)" = 200 ]; then return 0; fi
    sleep 1
  done
  echo "Rotation edge did not become ready" >&2
  return 1
}
rotation_backend_probe() {
  local leaf="$1"
  curl -sS --noproxy '*' --cacert "$tmp/server.pem" \
    --cert "$tmp/$leaf.pem" --key "$tmp/$leaf.key" \
    --header 'Host: localhost:18445' \
    --header 'X-Forwarded-For: 192.0.2.100' --header 'X-Forwarded-Proto: https' \
    --max-time 3 -o /dev/null -w '%{http_code}' https://localhost:18444/readyz 2>/dev/null
}

# Both leaves chain to the same CA, but only the original is initially pinned.
test "$(rotation_backend_probe proxy)" = 200
test "$(rotation_backend_probe other || true)" = 000
openssl x509 -in "$tmp/other.pem" -outform DER -out "$tmp/other.der"
rotation_edge_start
rotation_edge_ready
rotation_cookie="$tmp/rotation.cookies"
install -m 600 /dev/null "$rotation_cookie"
test "$(rotation_request /api/v1/identity/web/sessions \
  -X POST -H 'Origin: https://localhost:18445' -H 'X-RSuite-CSRF: 1' \
  -H 'Content-Type: application/json' \
  --data '{"handle":"web-alice","password":"fixture rotated web passphrase"}' \
  --cookie-jar "$rotation_cookie")" = 201
test "$(rotation_request /api/v1/identity/web/session --cookie "$rotation_cookie")" = 200

# The local rotation procedure restarts only the
# backend with the new exact leaf pin, preserving its database and HMAC config.
source scripts/rotate_proxy_leaf.sh
restart_proxy_with_leaf "$tmp/other.der"
for i in {1..30}; do
  kill -0 "$pid" || exit 1
  if [ "$(rotation_backend_probe other || true)" = 200 ]; then break; fi
  sleep 1
done

# The old leaf is still valid under the CA but must no longer reach HTTP.
test "$(rotation_backend_probe other)" = 200
test "$(rotation_backend_probe proxy || true)" = 000
# The edge still presents the retired leaf: it must fail closed, not bypass TLS.
test "$(rotation_request /readyz)" = 502
test "$(rotation_request /api/v1/identity/web/session --cookie "$rotation_cookie")" = 502

# Replace the edge credential pair only while the edge is stopped.
rotation_edge_stop
install -m 600 "$tmp/other.pem" "$tmp/edge/proxy.pem"
install -m 600 "$tmp/other.key" "$tmp/edge/proxy.key"
rotation_edge_start
rotation_edge_ready
test "$(rotation_request /api/v1/identity/web/session --cookie "$rotation_cookie")" = 200
test "$(rotation_request /api/v1/identity/web/session -X DELETE \
  -H 'Origin: https://localhost:18445' -H 'X-RSuite-CSRF: 1' \
  --cookie "$rotation_cookie")" = 204
# Replay the original cookie, not an already-cleared client cookie.
test "$(rotation_request /api/v1/identity/web/session --cookie "$rotation_cookie")" = 401
rotation_edge_stop
rotation_edge_name=""
rm -f "$rotation_cookie"
echo "Verified exact proxy leaf rotation, stale edge denial and session continuity."
