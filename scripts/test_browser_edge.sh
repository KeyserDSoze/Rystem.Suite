#!/usr/bin/env bash
# Called only by the disposable Linux Nginx fixture. Never alter system trust.
set -euo pipefail
tmp="$1"
chrome="$(command -v google-chrome || command -v chromium || command -v chromium-browser)"
command -v certutil >/dev/null
command -v node >/dev/null
test -f "$tmp/edge-ca.pem"
# A fresh HOME for both browser processes and both historical NSS paths.
# No Chrome preferences or certificate overrides from the runner's user.
home="$(mktemp -d "$tmp/browser-home.XXXXXX")"
chmod 700 "$home"
for db in "$home/.pki/nssdb" "$home/.local/share/pki/nssdb"; do
  mkdir -p -m 700 "$db"
  certutil -N --empty-password -d "sql:$db"
done
"$chrome" --version
# Negative control before adding the trust anchor.
timeout --kill-after=5s 150 node scripts/test_browser_edge.mjs "$chrome" "$home" "$home/untrusted-profile" untrusted "$tmp"
for db in "$home/.pki/nssdb" "$home/.local/share/pki/nssdb"; do
  certutil -A -d "sql:$db" -n RSuiteBrowserFixtureCA -t 'C,,' -i "$tmp/edge-ca.pem"
done
timeout --kill-after=5s 150 node scripts/test_browser_edge.mjs "$chrome" "$home" "$home/trusted-profile" trusted "$tmp"
echo "Verified real browser HTTPS trust, cookies, CSRF, logout and replay denial."
