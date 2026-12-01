#!/usr/bin/env bash
# Source only in the isolated local mTLS test harness, never in production.
# The caller owns the child process (pid), its cleanup and readiness checks.
restart_proxy_with_leaf() {
  local new_leaf="$1"
  # Do not stop a running fixture on an absent/malformed replacement.
  # Restrict the helper to the exact disposable listener and its child.
  if [ "${R_SUITE_IDENTITY_MODE:-}" != development-proxy-mtls ] ||
     [ "${R_SUITE_BIND:-}" != 127.0.0.1:18444 ] ||
     [[ ! "${pid:-}" =~ ^[1-9][0-9]*$ ]] ||
     [ ! -f "$new_leaf" ] ||
     [ "$new_leaf" = "$R_SUITE_PROXY_LEAF_DER" ] ||
     ! openssl x509 -inform DER -in "$new_leaf" -noout 2>/dev/null; then
    echo "Invalid local proxy rotation configuration" >&2
    return 1
  fi
  # The fixture CA remains unchanged. Validate the candidate client purpose
  # and chain before disrupting service; the backend still enforces exact DER.
  if ! openssl x509 -inform DER -in "$new_leaf" -outform PEM |
      openssl verify -purpose sslclient -CAfile "$tmp/ca.pem" >/dev/null 2>&1; then
    echo "Invalid local proxy client certificate" >&2
    return 1
  fi
  kill -TERM "$pid" || return 1
  timeout 15 tail --pid="$pid" -f /dev/null || return 1
  wait "$pid" || return 1
  pid=""
  # Preserve the listener, server TLS identity, CA, database, Valkey and HMAC
  # policy. There is intentionally no overlap or fallback to the retired pin.
  export R_SUITE_PROXY_LEAF_DER="$new_leaf"
  target/debug/r-suite-api &
  pid=$!
}
