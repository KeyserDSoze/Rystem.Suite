#!/usr/bin/env bash
# Sourced after the upstream client-leaf rotation; disposable Linux fixture.
# Uses real Nginx, PostgreSQL and Valkey and explicit certificate verification.
rotation_edge_name="rsuite-ca-rotation-${GITHUB_RUN_ID:-$$}-${GITHUB_RUN_ATTEMPT:-1}"
next="$tmp/edge-next"
mkdir -m 700 "$next"
(
  umask 077
  openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=RSuiteReplacementBrowserCA \
    -addext basicConstraints=critical,CA:TRUE \
    -addext keyUsage=critical,keyCertSign,cRLSign \
    -keyout "$next/ca.key" -out "$next/ca.pem" 2>/dev/null
  for leaf in valid wrong-name; do
    dns=localhost
    if [ "$leaf" = wrong-name ]; then dns=wrong.invalid; fi
    openssl req -new -newkey rsa:2048 -nodes -subj "/CN=$dns" \
      -keyout "$next/$leaf.key" -out "$next/$leaf.csr" 2>/dev/null
    printf '%s\n' 'basicConstraints=critical,CA:FALSE' \
      'keyUsage=critical,digitalSignature,keyEncipherment' \
      'extendedKeyUsage=serverAuth' "subjectAltName=DNS:$dns" > "$next/$leaf.ext"
    openssl x509 -req -in "$next/$leaf.csr" -CA "$next/ca.pem" \
      -CAkey "$next/ca.key" -CAcreateserial -days 1 \
      -extfile "$next/$leaf.ext" -out "$next/$leaf.pem" 2>/dev/null
  done
)
edge_ca_request() {
  local ca="$1" path="$2"
  shift 2
  curl -sS --noproxy '*' --cacert "$ca" --max-time 5 \
    -H 'X-RSuite-CSRF: 1' -o /dev/null -w '%{http_code}' \
    "$@" "https://localhost:18445$path"
}
expect_untrusted_edge_ca() {
  local label="$1" ca="$2" actual rc=0
  actual="$(edge_ca_request "$ca" /readyz 2>/dev/null)" || rc=$?
  # curl 60 means peer certificate verification failed, not merely an outage.
  if [ "$rc" -ne 60 ] || [ "$actual" != 000 ]; then
    printf 'CA contract failed: %s (HTTP %s, curl exit %s)\n' "$label" "$actual" "$rc" >&2
    return 1
  fi
  printf 'CA contract passed: %s (certificate verification denied)\n' "$label"
}
rotation_edge_start
rotation_edge_ready
old_edge_id="$(docker inspect --format '{{.Id}}' "$rotation_edge_name")"
old_ca="$tmp/edge-ca.pem"
new_ca="$next/ca.pem"
expect_rotation_status "old CA before edge rotation" 200 edge_ca_request "$old_ca" /readyz
expect_untrusted_edge_ca "new CA before edge rotation" "$new_ca"
cookie_jar="$tmp/edge-ca-rotation.cookies"
install -m 600 /dev/null "$cookie_jar"
expect_rotation_status "session issuance before CA rotation" 201 edge_ca_request "$old_ca" /api/v1/identity/web/sessions \
  -X POST -H 'Origin: https://localhost:18445' -H 'Content-Type: application/json' \
  --data '{"handle":"web-alice","password":"fixture rotated web passphrase"}' \
  --cookie-jar "$cookie_jar"
expect_rotation_status "session before CA rotation" 200 edge_ca_request "$old_ca" /api/v1/identity/web/session --cookie "$cookie_jar"

# RED: a missing replacement procedure must fail this mandatory contract.
source scripts/rotate_edge_ca.sh
expect_invalid_replacement() {
  local label="$1"
  shift
  if rotate_local_edge_ca "$@"; then
    printf 'CA contract failed: invalid replacement accepted (%s)\n' "$label" >&2
    return 1
  fi
  test "$(docker inspect --format '{{.Id}}' "$rotation_edge_name")" = "$old_edge_id"
  expect_rotation_status "$label leaves original edge available" 200 edge_ca_request "$old_ca" /readyz
}
expect_invalid_replacement "wrong signing CA" "$old_ca" "$next/valid.pem" "$next/valid.key"
expect_invalid_replacement "wrong hostname" "$new_ca" "$next/wrong-name.pem" "$next/wrong-name.key"
expect_invalid_replacement "wrong private key" "$new_ca" "$next/valid.pem" "$next/wrong-name.key"
expect_invalid_replacement "missing certificate" "$new_ca" "$next/absent.pem" "$next/valid.key"

source scripts/test_browser_ca_migration.sh
browser_ca_prepare "$old_ca"
rotate_local_edge_ca "$new_ca" "$next/valid.pem" "$next/valid.key"
test "$(docker inspect --format '{{.Id}}' "$rotation_edge_name")" != "$old_edge_id"
for i in {1..30}; do
  if [ "$(edge_ca_request "$new_ca" /readyz 2>/dev/null || true)" = 200 ]; then break; fi
  sleep 1
done
expect_rotation_status "replacement CA trusted" 200 edge_ca_request "$new_ca" /readyz
expect_untrusted_edge_ca "retired CA no longer trusted" "$old_ca"
browser_ca_finish "$new_ca"
# Old cookie survives only on a verified connection using the new trust root.
expect_rotation_status "session survives edge CA rotation" 200 edge_ca_request "$new_ca" /api/v1/identity/web/session --cookie "$cookie_jar"
expect_rotation_status "logout after edge CA rotation" 204 edge_ca_request "$new_ca" /api/v1/identity/web/session \
  -X DELETE -H 'Origin: https://localhost:18445' --cookie "$cookie_jar"
expect_rotation_status "old cookie replay after edge CA rotation" 401 edge_ca_request "$new_ca" /api/v1/identity/web/session --cookie "$cookie_jar"
rotation_edge_stop
rotation_edge_name=""
rm -f "$cookie_jar"
echo "Verified local edge HTTPS CA/key rotation, trust cutover and session continuity."
