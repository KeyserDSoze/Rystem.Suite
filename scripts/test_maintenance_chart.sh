#!/usr/bin/env bash
# Render-only contract; no cluster access or credential material.
set -euo pipefail
cd "$(dirname "$0")/.."
chart=infra/kubernetes/charts/cache-maintenance
helm lint "$chart"
test -z "$(helm template retention "$chart")"
opts=(--set enabled=true --set-string image.repository=registry.example.invalid/rsuite/cache-maintenance --set-string image.digest=sha256:$(printf 'a%.0s' {1..64}) --set-string secretName=retention-credential --set-string postgres.namespace=database --set-string 'postgres.podLabels.cnpg\.io/cluster=shared' --set-string dns.namespace=kube-system --set-string dns.podLabels.k8s-app=kube-dns)
reject() {
  if helm template retention "$chart" "$@" >/dev/null 2>&1; then
    echo "Unexpected maintenance chart render success" >&2
    exit 1
  fi
}
reject --set enabled=true
reject "${opts[@]}" --set-string image.digest=latest
reject "${opts[@]}" --set-string secretName=
reject "${opts[@]}" --set postgres.podLabels=null
reject "${opts[@]}" --set dns.podLabels=null
reject "${opts[@]}" --set suspend=false
# Explicit opt-in is required separately for unsuspending the candidate.
helm template retention "$chart" "${opts[@]}" > /dev/null
rendered="$(helm template retention "$chart" "${opts[@]}")"
printf '%s\n' "$rendered" | grep -q '^kind: CronJob$'
printf '%s\n' "$rendered" | grep -q '^kind: NetworkPolicy$'
printf '%s\n' "$rendered" | grep -q 'suspend: true'
printf '%s\n' "$rendered" | grep -q 'concurrencyPolicy: Forbid'
printf '%s\n' "$rendered" | grep -q 'automountServiceAccountToken: false'
printf '%s\n' "$rendered" | grep -q 'activeDeadlineSeconds: 30'
printf '%s\n' "$rendered" | grep -q 'medium: Memory'
printf '%s\n' "$rendered" | grep -q 'defaultMode: 288'
printf '%s\n' "$rendered" | grep -q 'chmod 600'
printf '%s\n' "$rendered" | grep -q 'readOnlyRootFilesystem: true'
printf '%s\n' "$rendered" | grep -q 'runAsUser: 10001'
printf '%s\n' "$rendered" | grep -q 'ingress: \[\]'
printf '%s\n' "$rendered" | grep -q 'cnpg.io/cluster: shared'
printf '%s\n' "$rendered" | grep -q 'port: 5432'
printf '%s\n' "$rendered" | grep -q 'port: 53'
printf '%s\n' "$(helm template retention "$chart" "${opts[@]}" --set suspend=false --set activationApproved=true)" | grep -q 'suspend: false'
echo "Suspended maintenance Helm chart render and negative configuration contracts verified."
