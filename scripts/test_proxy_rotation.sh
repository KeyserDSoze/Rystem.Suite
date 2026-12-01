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
  curl -sS --noproxy '*' --cacert "$tmp/edge-ca.pem" --max-time 5 \
    -H "${ROTATION_CSRF_HEADER-X-RSuite-CSRF: 1}" -o /dev/null -w '%{http_code}' "$@" "https://localhost:18445$path"
}
rotation_request_without_csrf() {
  ROTATION_CSRF_HEADER="X-RSuite-CSRF:" rotation_request "$@"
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

# Report only the contract label and HTTP status; never trace request headers,
# credentials or the cookie jar. A transport failure is allowed only for a
# deliberately rejected TLS leaf, where curl reports 000.
expect_rotation_status() {
  local label="$1" expected="$2" actual rc=0
  shift 2
  actual="$("$@")" || rc=$?
  if [ "$actual" != "$expected" ] ||
     { [ "$expected" != 000 ] && [ "$rc" -ne 0 ]; } ||
     { [ "$expected" = 000 ] && [ "$rc" -eq 0 ]; }; then
    printf 'Rotation contract failed: %s (expected %s, got %s, curl exit %s)\n' \
      "$label" "$expected" "$actual" "$rc" >&2
    return 1
  fi
  printf 'Rotation contract passed: %s (%s)\n' "$label" "$expected"
}

# Both leaves chain to the same CA, but only the original is initially pinned.
expect_rotation_status "original leaf before rotation" 200 rotation_backend_probe proxy
expect_rotation_status "alternate leaf before rotation" 000 rotation_backend_probe other
openssl x509 -in "$tmp/other.pem" -outform DER -out "$tmp/other.der"
rotation_edge_start
rotation_edge_ready
rotation_cookie="$tmp/rotation.cookies"
install -m 600 /dev/null "$rotation_cookie"
expect_rotation_status "session issuance before rotation" 201 rotation_request /api/v1/identity/web/sessions \
  -X POST -H 'Origin: https://localhost:18445' \
  -H 'Content-Type: application/json' \
  --data '{"handle":"web-alice","password":"fixture rotated web passphrase"}' \
  --cookie-jar "$rotation_cookie"
expect_rotation_status "session before rotation" 200 rotation_request /api/v1/identity/web/session --cookie "$rotation_cookie"
expect_rotation_status "GET without CSRF rejected" 403 rotation_request_without_csrf /api/v1/identity/web/session --cookie "$rotation_cookie"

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
expect_rotation_status "new leaf after rotation" 200 rotation_backend_probe other
expect_rotation_status "retired leaf after rotation" 000 rotation_backend_probe proxy
# The edge still presents the retired leaf: it must fail closed, not bypass TLS.
expect_rotation_status "stale edge readiness" 502 rotation_request /readyz
expect_rotation_status "stale edge session" 502 rotation_request /api/v1/identity/web/session --cookie "$rotation_cookie"

# Replace the edge credential pair only while the edge is stopped.
rotation_edge_stop
install -m 600 "$tmp/other.pem" "$tmp/edge/proxy.pem"
install -m 600 "$tmp/other.key" "$tmp/edge/proxy.key"
rotation_edge_start
rotation_edge_ready
expect_rotation_status "existing session after rotation" 200 rotation_request /api/v1/identity/web/session --cookie "$rotation_cookie"
expect_rotation_status "logout after rotation" 204 rotation_request /api/v1/identity/web/session -X DELETE \
  -H 'Origin: https://localhost:18445' \
  --cookie "$rotation_cookie"
# Replay the original cookie, not an already-cleared client cookie.
expect_rotation_status "original cookie replay after logout" 401 rotation_request /api/v1/identity/web/session --cookie "$rotation_cookie"
rotation_edge_stop
rotation_edge_name=""
rm -f "$rotation_cookie"
echo "Verified exact proxy leaf rotation, stale edge denial and session continuity."
