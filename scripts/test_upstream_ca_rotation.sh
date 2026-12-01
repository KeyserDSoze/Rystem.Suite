#!/usr/bin/env bash
# Sourced after browser-facing CA rotation in the disposable Linux fixture.
rotation_edge_name="rsuite-upstream-rotation-${GITHUB_RUN_ID:-$$}-${GITHUB_RUN_ATTEMPT:-1}"
upstream="$tmp/upstream-next"
mkdir -m 700 "$upstream"
(
  umask 077
  openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost \
    -addext subjectAltName=DNS:localhost -addext basicConstraints=critical,CA:FALSE \
    -addext extendedKeyUsage=serverAuth \
    -keyout "$upstream/server.key" -out "$upstream/server.pem" 2>/dev/null
  openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=ReplacementProxyCA \
    -addext basicConstraints=critical,CA:TRUE \
    -addext keyUsage=critical,keyCertSign,cRLSign \
    -keyout "$upstream/ca.key" -out "$upstream/ca.pem" 2>/dev/null
  for leaf in proxy sibling wrong-purpose; do
    purpose=clientAuth
    if [ "$leaf" = wrong-purpose ]; then purpose=serverAuth; fi
    openssl req -new -newkey rsa:2048 -nodes -subj "/CN=$leaf" \
      -keyout "$upstream/$leaf.key" -out "$upstream/$leaf.csr" 2>/dev/null
    printf '%s\n' 'basicConstraints=critical,CA:FALSE' \
      'keyUsage=critical,digitalSignature' "extendedKeyUsage=$purpose" > "$upstream/$leaf.ext"
    openssl x509 -req -in "$upstream/$leaf.csr" -CA "$upstream/ca.pem" \
      -CAkey "$upstream/ca.key" -CAcreateserial -days 1 \
      -extfile "$upstream/$leaf.ext" -out "$upstream/$leaf.pem" 2>/dev/null
  done
)
# The outer edge already serves the replacement browser CA from #102.
browser_ca="$tmp/edge-next/ca.pem"
upstream_probe() {
  local trust="$1" cert="$2" key="$3"
  curl -sS --noproxy '*' --cacert "$trust" --cert "$cert" --key "$key" \
    -H 'Host: localhost:18445' -H 'X-Forwarded-For: 192.0.2.101' \
    -H 'X-Forwarded-Proto: https' --max-time 5 \
    -o /dev/null -w '%{http_code}' https://localhost:18444/readyz 2>/dev/null
}
rotation_edge_start
for i in {1..30}; do
  if [ "$(edge_ca_request "$browser_ca" /readyz 2>/dev/null || true)" = 200 ]; then break; fi
  sleep 1
done
expect_rotation_status "original upstream available" 200 edge_ca_request "$browser_ca" /readyz
expect_rotation_status "original pinned client" 200 upstream_probe "$tmp/server.pem" "$tmp/other.pem" "$tmp/other.key"
expect_rotation_status "replacement client before upstream rotation" 000 upstream_probe "$tmp/server.pem" "$upstream/proxy.pem" "$upstream/proxy.key"
upstream_cookie="$tmp/upstream.cookies"
install -m 600 /dev/null "$upstream_cookie"
expect_rotation_status "session issuance before upstream rotation" 201 edge_ca_request "$browser_ca" /api/v1/identity/web/sessions \
  -X POST -H 'Origin: https://localhost:18445' -H 'Content-Type: application/json' \
  --data '{"handle":"web-alice","password":"fixture rotated web passphrase"}' \
  --cookie-jar "$upstream_cookie"
expect_rotation_status "session before upstream rotation" 200 edge_ca_request "$browser_ca" /api/v1/identity/web/session --cookie "$upstream_cookie"
old_pid="$pid"
# RED: mandatory helper is introduced in the implementation commit.
source scripts/rotate_upstream_ca.sh
expect_invalid_upstream() {
  local label="$1"
  shift
  if restart_local_upstream "$@"; then
    printf 'Upstream contract failed: accepted invalid replacement (%s)\n' "$label" >&2
    return 1
  fi
  test "$pid" = "$old_pid"
  kill -0 "$pid"
  expect_rotation_status "$label leaves backend available" 200 edge_ca_request "$browser_ca" /readyz
}
expect_invalid_upstream "mismatched server key" "$upstream/server.pem" "$upstream/proxy.key" "$upstream/ca.pem" "$upstream/proxy.pem" "$upstream/proxy.key"
expect_invalid_upstream "wrong client CA" "$upstream/server.pem" "$upstream/server.key" "$tmp/ca.pem" "$upstream/proxy.pem" "$upstream/proxy.key"
expect_invalid_upstream "wrong client purpose" "$upstream/server.pem" "$upstream/server.key" "$upstream/ca.pem" "$upstream/wrong-purpose.pem" "$upstream/wrong-purpose.key"
expect_invalid_upstream "mismatched client key" "$upstream/server.pem" "$upstream/server.key" "$upstream/ca.pem" "$upstream/proxy.pem" "$upstream/sibling.key"

restart_local_upstream "$upstream/server.pem" "$upstream/server.key" "$upstream/ca.pem" "$upstream/proxy.pem" "$upstream/proxy.key"
test "$pid" != "$old_pid"
for i in {1..30}; do
  kill -0 "$pid"
  if [ "$(upstream_probe "$upstream/server.pem" "$upstream/proxy.pem" "$upstream/proxy.key" || true)" = 200 ]; then break; fi
  sleep 1
done
expect_rotation_status "new exact upstream client" 200 upstream_probe "$upstream/server.pem" "$upstream/proxy.pem" "$upstream/proxy.key"
# Distinguish the old server trust failure from an unavailable listener.
rc=0
actual="$(upstream_probe "$tmp/server.pem" "$upstream/proxy.pem" "$upstream/proxy.key")" || rc=$?
test "$rc" = 60 && test "$actual" = 000
echo "Upstream contract passed: retired server trust rejected (curl 60)"
expect_rotation_status "retired upstream client" 000 upstream_probe "$upstream/server.pem" "$tmp/other.pem" "$tmp/other.key"
expect_rotation_status "new CA unpinned sibling" 000 upstream_probe "$upstream/server.pem" "$upstream/sibling.pem" "$upstream/sibling.key"
expect_rotation_status "stale upstream edge readiness" 502 edge_ca_request "$browser_ca" /readyz
expect_rotation_status "stale upstream edge session" 502 edge_ca_request "$browser_ca" /api/v1/identity/web/session --cookie "$upstream_cookie"

# Change only the internal trust and client keypair while Nginx is stopped.
rotation_edge_stop
install -m 600 "$upstream/server.pem" "$tmp/edge/server.pem"
install -m 600 "$upstream/proxy.pem" "$tmp/edge/proxy.pem"
install -m 600 "$upstream/proxy.key" "$tmp/edge/proxy.key"
rotation_edge_start
for i in {1..30}; do
  if [ "$(edge_ca_request "$browser_ca" /readyz 2>/dev/null || true)" = 200 ]; then break; fi
  sleep 1
done
expect_rotation_status "new upstream edge ready" 200 edge_ca_request "$browser_ca" /readyz
expect_rotation_status "session survives upstream CA rotation" 200 edge_ca_request "$browser_ca" /api/v1/identity/web/session --cookie "$upstream_cookie"
expect_rotation_status "logout after upstream CA rotation" 204 edge_ca_request "$browser_ca" /api/v1/identity/web/session \
  -X DELETE -H 'Origin: https://localhost:18445' --cookie "$upstream_cookie"
expect_rotation_status "revoked cookie after upstream CA rotation" 401 edge_ca_request "$browser_ca" /api/v1/identity/web/session --cookie "$upstream_cookie"
rotation_edge_stop
rotation_edge_name=""
rm -f "$upstream_cookie"
echo "Verified local upstream server trust and client CA rotation, fail-closed edge and session continuity."
