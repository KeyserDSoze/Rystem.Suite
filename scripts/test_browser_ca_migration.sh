#!/usr/bin/env bash
# Sourced only by the disposable edge CA rotation fixture.
# One isolated HOME and browser profile are reused across all three runs.
browser_ca_prepare() {
  local ca="$1" db
  browser_ca_chrome="$(command -v google-chrome || command -v chromium || command -v chromium-browser)"
  browser_ca_home="$(mktemp -d "$tmp/browser-ca-home.XXXXXX")"
  chmod 700 "$browser_ca_home"
  browser_ca_profile="$browser_ca_home/profile"
  for db in "$browser_ca_home/.pki/nssdb" "$browser_ca_home/.local/share/pki/nssdb"; do
    mkdir -p -m 700 "$db"
    certutil -N --empty-password -d "sql:$db"
    certutil -A -d "sql:$db" -n RSuiteOriginalCA -t 'C,,' -i "$ca"
  done
  browser_ca_run rotation-login
}
browser_ca_run() {
  timeout --kill-after=5s 150 node scripts/test_browser_edge.mjs \
    "$browser_ca_chrome" "$browser_ca_home" "$browser_ca_profile" "$1" "$tmp"
}
browser_ca_finish() {
  local ca="$1" db
  # The actual saved profile still trusts only the old CA.
  browser_ca_run rotation-untrusted
  # Chrome must have exited cleanly before NSS changes or profile reuse.
  for db in "$browser_ca_home/.pki/nssdb" "$browser_ca_home/.local/share/pki/nssdb"; do
    certutil -D -d "sql:$db" -n RSuiteOriginalCA
    if certutil -L -d "sql:$db" -n RSuiteOriginalCA >/dev/null 2>&1; then
      echo "Retired browser CA still present" >&2
      return 1
    fi
    certutil -A -d "sql:$db" -n RSuiteReplacementCA -t 'C,,' -i "$ca"
  done
  browser_ca_run rotation-resume
  echo "Verified Chromium trust migration with persisted session and no new login."
}
