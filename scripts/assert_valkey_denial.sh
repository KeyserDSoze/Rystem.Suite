#!/usr/bin/env bash
# Assert a protocol-level denial, even when the CLI exits nonzero.
# Do not print raw output (it may contain sensitive server diagnostics).
expect_valkey_denial() {
  local expected=$1 output status=0
  shift
  case "$expected" in NOPERM|NOAUTH|WRONGPASS) ;; *) return 1 ;; esac
  output=$("$@" 2>&1) || status=$?
  case "$status" in 0|1|255) ;; *) echo "Unexpected Valkey CLI status: $status" >&2; return 1 ;; esac
  if grep -Eq '^(PONG|OK)[[:space:]]*$' <<< "$output"; then
    echo "Unexpected Valkey command success" >&2
    return 1
  fi
  if ! grep -Eq "^(\(error\) |AUTH failed: )?$expected([[:space:]]|$)" <<< "$output"; then
    echo "Expected Valkey denial $expected not observed (status $status)" >&2
    return 1
  fi
}
