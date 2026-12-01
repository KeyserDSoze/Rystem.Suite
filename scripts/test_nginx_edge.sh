#!/usr/bin/env bash
# Called only from the isolated mTLS fixture with its disposable certs.
set -euo pipefail
tmp="$1"
test -f docker/edge/nginx.development.conf
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost \
  -addext subjectAltName=DNS:localhost -keyout "$tmp/edge.key" -out "$tmp/edge.pem" 2>/dev/null
mkdir -m 700 "$tmp/edge"
# Mount only the five files the edge needs, never the CA signing key,
# backend private key, or other client private keys.
for file in edge.pem edge.key server.pem proxy.pem proxy.key; do
  install -m 600 "$tmp/$file" "$tmp/edge/$file"
done
name="rsuite-edge-${GITHUB_RUN_ID:-$$}-${GITHUB_RUN_ATTEMPT:-1}"
cleanup() { docker rm -f "$name" >/dev/null 2>&1 || true; }
trap cleanup EXIT
docker run -d --name "$name" --network host \
  -v "$PWD/docker/edge/nginx.development.conf:/etc/nginx/nginx.conf:ro" \
  -v "$tmp/edge:/run/rsuite-edge:ro" nginx:1.28.0-alpine >/dev/null
for i in {1..30}; do
  if curl -fsS --noproxy '*' --cacert "$tmp/edge.pem" --max-time 3 https://localhost:18445/readyz >/dev/null; then break; fi
  sleep 1
done
test "$(curl -fsS --http2 --noproxy '*' --cacert "$tmp/edge.pem" --max-time 5 -o /dev/null -w '%{http_version}' https://localhost:18445/readyz)" = 2
python3 scripts/test_nginx_edge.py "$tmp/edge.pem"
echo "Verified HTTPS/HTTP2 Nginx edge and authenticated mTLS upstream."
# Mandatory real browser contract, using the same edge and backend.
bash scripts/test_browser_edge.sh "$tmp"
