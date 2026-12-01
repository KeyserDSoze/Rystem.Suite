#!/usr/bin/env bash
# Called only by isolated catalog CI; no system trust store changes.
set -euo pipefail
tmp="$(mktemp -d)"
pid=""
rotation_edge_name=""
cleanup() {
  if [ -n "$rotation_edge_name" ]; then docker rm -f "$rotation_edge_name" >/dev/null 2>&1 || true; fi
  if [ -n "$pid" ]; then kill -TERM "$pid" 2>/dev/null || true; if ! timeout 12 tail --pid="$pid" -f /dev/null; then kill -KILL "$pid" 2>/dev/null || true; fi; wait "$pid" 2>/dev/null || true; fi
  rm -rf "$tmp"
}
trap cleanup EXIT
chmod 700 "$tmp"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost -addext subjectAltName=DNS:localhost -keyout "$tmp/server.key" -out "$tmp/server.pem" 2>/dev/null
openssl x509 -in "$tmp/server.pem" -outform DER -out "$tmp/server.der"
openssl pkcs8 -topk8 -nocrypt -in "$tmp/server.key" -outform DER -out "$tmp/server-key.der"
chmod 600 "$tmp/server-key.der"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=FixtureProxyCA -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign -keyout "$tmp/ca.key" -out "$tmp/ca.pem" 2>/dev/null
openssl x509 -in "$tmp/ca.pem" -outform DER -out "$tmp/ca.der"
printf '%s\n' 'basicConstraints=critical,CA:FALSE' 'keyUsage=critical,digitalSignature' 'extendedKeyUsage=clientAuth' > "$tmp/client.ext"
for name in proxy other; do
  openssl req -new -newkey rsa:2048 -nodes -subj "/CN=$name" -keyout "$tmp/$name.key" -out "$tmp/$name.csr" 2>/dev/null
  openssl x509 -req -in "$tmp/$name.csr" -CA "$tmp/ca.pem" -CAkey "$tmp/ca.key" -CAcreateserial -days 1 -extfile "$tmp/client.ext" -out "$tmp/$name.pem" 2>/dev/null
done
openssl x509 -in "$tmp/proxy.pem" -outform DER -out "$tmp/proxy.der"
export R_SUITE_IDENTITY_MODE=development-proxy-mtls R_SUITE_BIND=127.0.0.1:18444
export R_SUITE_WEB_ORIGIN=https://localhost:18445 R_SUITE_PROXY_PEERS=127.0.0.1
export R_SUITE_TLS_CERT_DER="$tmp/server.der" R_SUITE_TLS_KEY_DER="$tmp/server-key.der"
export R_SUITE_PROXY_CA_DER="$tmp/ca.der" R_SUITE_PROXY_LEAF_DER="$tmp/proxy.der"
export R_SUITE_IDENTITY_HMAC_KEY="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
cargo build --locked -p r-suite-api --bin r-suite-api
reject_start() {
  local rc=0
  timeout 10 "$@" || rc=$?
  test "$rc" -ne 0 && test "$rc" -ne 124 && test "$rc" -ne 137
}
reject_start env -u R_SUITE_PROXY_CA_DER target/debug/r-suite-api
reject_start env -u R_SUITE_PROXY_LEAF_DER target/debug/r-suite-api
reject_start env R_SUITE_PROXY_PEERS=10.0.0.1 target/debug/r-suite-api
reject_start env R_SUITE_BIND=0.0.0.0:18444 target/debug/r-suite-api
target/debug/r-suite-api &
pid=$!
for i in {1..30}; do
  kill -0 "$pid" || exit 1
  if curl -fsS --noproxy '*' --cacert "$tmp/server.pem" --cert "$tmp/proxy.pem" --key "$tmp/proxy.key" --header 'X-Forwarded-For: 192.0.2.96' --header 'X-Forwarded-Proto: https' --max-time 3 https://localhost:18444/readyz >/dev/null; then break; fi
  sleep 1
done
python3 scripts/test_proxy_mtls.py "$tmp"
bash scripts/test_nginx_edge.sh "$tmp"
# Sourced so the fixture retains ownership of the backend child process.
source scripts/test_proxy_rotation.sh
# Rotate the browser-facing CA separately, with the upstream pin unchanged.
source scripts/test_edge_ca_rotation.sh
# Rotate both internal trust directions, preserving the browser-facing CA.
source scripts/test_upstream_ca_rotation.sh
kill -TERM "$pid"
timeout 15 tail --pid="$pid" -f /dev/null
wait "$pid"
pid=""
echo "Verified pinned mTLS proxy hop, forwarded browser login and graceful SIGTERM."
