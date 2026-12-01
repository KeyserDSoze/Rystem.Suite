#!/usr/bin/env bash
# Source only in the disposable Linux integration harness, not production.
# The caller owns the Nginx container name, process lifecycle and cleanup.
validate_local_edge_certificate() {
  local ca="$1" cert="$2" key="$3" cert_pub key_pub
  [ -f "$ca" ] && [ -f "$cert" ] && [ -f "$key" ] || return 1
  # The candidate must chain to the explicit fixture trust root, be valid
  # for TLS server use and localhost, and not be about to expire.
  openssl x509 -in "$ca" -noout -checkend 60 >/dev/null 2>&1 || return 1
  openssl x509 -in "$cert" -noout -checkend 60 >/dev/null 2>&1 || return 1
  openssl verify -no-CApath -no-CAstore -CAfile "$ca" \
    -purpose sslserver -verify_hostname localhost "$cert" >/dev/null 2>&1 || return 1
  # Compare only public keys, and never prompt for a private-key passphrase.
  cert_pub="$(openssl x509 -in "$cert" -pubkey -noout 2>/dev/null)" || return 1
  key_pub="$(openssl pkey -in "$key" -passin pass: -pubout 2>/dev/null)" || return 1
  [ -n "$cert_pub" ] && [ "$cert_pub" = "$key_pub" ] || return 1
  openssl pkey -in "$key" -passin pass: -check -noout >/dev/null 2>&1 || return 1
}
rotate_local_edge_ca() {
  local ca="$1" cert="$2" key="$3"
  if [ "${R_SUITE_IDENTITY_MODE:-}" != development-proxy-mtls ] ||
     [ "${R_SUITE_BIND:-}" != 127.0.0.1:18444 ] ||
     [ "${R_SUITE_WEB_ORIGIN:-}" != https://localhost:18445 ] ||
     [[ "${rotation_edge_name:-}" != rsuite-ca-rotation-* ]] ||
     [ ! -d "${tmp:-}/edge" ] ||
     ! validate_local_edge_certificate "$ca" "$cert" "$key"; then
    echo "Invalid local edge certificate replacement" >&2
    return 1
  fi
  # Complete validation before touching the running edge. Replace the pair
  # only while stopped; do not modify backend trust or client credentials.
  # On restart failure remain unavailable; no fallback to retired keys.
  rotation_edge_stop || return 1
  install -m 600 "$cert" "$tmp/edge/edge.pem" || return 1
  install -m 600 "$key" "$tmp/edge/edge.key" || return 1
  rotation_edge_start || return 1
}
