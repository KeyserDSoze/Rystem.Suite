#!/usr/bin/env bash
# Shared launcher for initial edge and every local certificate rotation.
# Host networking is intentionally local CI only, not a production boundary.
start_local_edge() {
  local name="$1" fixture="$2" uid gid
  uid="$(id -u)" || return 1
  gid="$(id -g)" || return 1
  if [ "$uid" = 0 ] || [[ "$name" != rsuite-* ]] ||
     [ ! -d "$fixture" ]; then
    echo "Local edge requires a non-root fixture owner and isolated name" >&2
    return 1
  fi
  # The host fixture owner can read its 0600 TLS files; no root/chown
  # or privilege escalation is needed. Skip image entrypoint mutation.
  docker run -d --name "$name" --network host \
    --user "$uid:$gid" --read-only --cap-drop ALL \
    --security-opt no-new-privileges --pids-limit 64 \
    --tmpfs /tmp:rw,noexec,nosuid,nodev,size=16m,mode=1777 \
    -v "$PWD/docker/edge/nginx.development.conf:/etc/nginx/nginx.conf:ro" \
    -v "$fixture:/run/rsuite-edge:ro" \
    --entrypoint nginx nginx:1.28.0-alpine -g 'daemon off;' >/dev/null
}
