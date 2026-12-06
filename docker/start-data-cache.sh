#!/bin/sh
# Local development only. ACL is rebuilt on every container start.
set -eu
password=${DATA_CACHE_PASSWORD:?Set a dedicated local data-cache password}
# Restrict the local URL-compatible password alphabet and reject short values.
case "$password" in
  *[!A-Za-z0-9_-]*) echo "invalid data-cache password format" >&2; exit 1 ;;
esac
if [ "${#password}" -lt 24 ] || [ "${#password}" -gt 128 ]; then
  echo "invalid data-cache password length" >&2
  exit 1
fi
umask 077
acl=$(mktemp /data/cache-acl.XXXXXX)
hash=$(printf '%s' "$password" | sha256sum)
hash=${hash%% *}
printf '%s\n' 'user default off' \
  "user rsuite_data_cache on #$hash ~rsuite:data:v1:* +ping +eval +exists +getrange +set +del +client|setinfo" > "$acl"
unset password hash DATA_CACHE_PASSWORD
exec valkey-server --aclfile "$acl" --maxmemory 64mb --maxmemory-policy allkeys-lru \
  --save "" --appendonly no
