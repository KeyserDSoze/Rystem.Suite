#!/usr/bin/env bash
# Source only in the disposable integration fixture. Never deploy this helper.
# Owns no process: the caller retains pid, readiness, and EXIT cleanup.
validate_local_upstream_client() {
  local ca="$1" cert="$2" key="$3" cert_pub key_pub
  [ -f "$ca" ] && [ -f "$cert" ] && [ -f "$key" ] || return 1
  openssl x509 -in "$ca" -noout -checkend 60 >/dev/null 2>&1 || return 1
  openssl x509 -in "$cert" -noout -checkend 60 >/dev/null 2>&1 || return 1
  openssl verify -no-CApath -no-CAstore -CAfile "$ca" \
    -purpose sslclient "$cert" >/dev/null 2>&1 || return 1
  cert_pub="$(openssl x509 -in "$cert" -pubkey -noout 2>/dev/null)" || return 1
  key_pub="$(openssl pkey -in "$key" -passin pass: -pubout 2>/dev/null)" || return 1
  [ -n "$cert_pub" ] && [ "$cert_pub" = "$key_pub" ] || return 1
  openssl pkey -in "$key" -passin pass: -check -noout >/dev/null 2>&1 || return 1
}
restart_local_upstream() {
  local server_cert="$1" server_key="$2" ca="$3" client_cert="$4" client_key="$5" staged
  if [ "${R_SUITE_IDENTITY_MODE:-}" != development-proxy-mtls ] ||
     [ "${R_SUITE_BIND:-}" != 127.0.0.1:18444 ] ||
     [ "${R_SUITE_WEB_ORIGIN:-}" != https://localhost:18445 ] ||
     [[ "${rotation_edge_name:-}" != rsuite-upstream-rotation-* ]] ||
     [[ ! "${pid:-}" =~ ^[1-9][0-9]*$ ]] ||
     [ ! -d "${tmp:-}/edge" ] ||
     ! validate_local_edge_certificate "$server_cert" "$server_cert" "$server_key" ||
     ! validate_local_upstream_client "$ca" "$client_cert" "$client_key"; then
    echo "Invalid local upstream certificate replacement" >&2
    return 1
  fi
  # The local backend serves a single directly trusted self-signed leaf.
  # Stage the exact DER inputs under the fixture's private temporary root.
  # Convert and restrict permissions before the running backend is touched.
  staged="$(mktemp -d "$tmp/upstream-der.XXXXXX")" || return 1
  (
    umask 077
    openssl x509 -in "$server_cert" -outform DER -out "$staged/server.der" &&
    openssl pkcs8 -topk8 -nocrypt -in "$server_key" -passin pass: \
      -outform DER -out "$staged/server-key.der" &&
    openssl x509 -in "$ca" -outform DER -out "$staged/ca.der" &&
    openssl x509 -in "$client_cert" -outform DER -out "$staged/client.der"
  ) 2>/dev/null || return 1
  # Require each trust direction and the exact pin to actually change.
  if cmp -s "$staged/server.der" "$R_SUITE_TLS_CERT_DER" ||
     cmp -s "$staged/ca.der" "$R_SUITE_PROXY_CA_DER" ||
     cmp -s "$staged/client.der" "$R_SUITE_PROXY_LEAF_DER"; then
    echo "Upstream replacement must change server trust, client CA and pin" >&2
    return 1
  fi
  kill -TERM "$pid" || return 1
  timeout 15 tail --pid="$pid" -f /dev/null || return 1
  wait "$pid" || return 1
  pid=""
  # No dual roots or pins, no fallback on failure. Preserve the remaining
  # environment including the browser origin, DB, Valkey and HMAC policy.
  export R_SUITE_TLS_CERT_DER="$staged/server.der"
  export R_SUITE_TLS_KEY_DER="$staged/server-key.der"
  export R_SUITE_PROXY_CA_DER="$staged/ca.der"
  export R_SUITE_PROXY_LEAF_DER="$staged/client.der"
  target/debug/r-suite-api &
  pid=$!
}
