#!/usr/bin/env bash
# Real policy enforcement on a disposable Linux cluster, not a production CNI.
set -euo pipefail
cd "$(dirname "$0")/.."
tmp="$(mktemp -d)"
cluster="rsuite-network-${GITHUB_RUN_ID:-$$}-${GITHUB_RUN_ATTEMPT:-1}"
export KUBECONFIG="$tmp/kubeconfig"
mkdir -p "$tmp/bin"
export PATH="$tmp/bin:$PATH"
cleanup() {
  local status=$?
  if [ "$status" -ne 0 ] && [ -f "$KUBECONFIG" ]; then
    kubectl --request-timeout=5s get pods -A -o wide >&2 || true
    kubectl --request-timeout=5s -n retention get networkpolicy -o yaml >&2 || true
  fi
  if command -v kind >/dev/null; then kind delete cluster --name "$cluster" --kubeconfig "$KUBECONFIG" >/dev/null 2>&1 || true; fi
  rm -rf "$tmp"
  return "$status"
}
trap cleanup EXIT
GOBIN="$tmp/bin" go install sigs.k8s.io/kind@v0.29.0
cat > "$tmp/kind.yaml" <<'YAML'
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
networking:
  disableDefaultCNI: true
  podSubnet: 192.168.0.0/16
YAML
kind create cluster --name "$cluster" --image kindest/node:v1.33.1 --config "$tmp/kind.yaml" --kubeconfig "$KUBECONFIG" --wait 0s
# v3.30.3 release commit, not a moving branch/tag. This privileged test CNI
# is installed only inside the disposable runner cluster.
curl --fail --silent --show-error --location --max-time 60 \
  https://raw.githubusercontent.com/projectcalico/calico/3302e8bfd48e6375013d1d79ccb2c693306400a9/manifests/calico.yaml \
  -o "$tmp/calico.yaml"
kubectl apply --server-side -f "$tmp/calico.yaml"
kubectl -n kube-system rollout status daemonset/calico-node --timeout=240s
kubectl wait --for=condition=Ready node --all --timeout=120s
kubectl -n kube-system rollout status deployment/calico-kube-controllers --timeout=120s
kubectl -n kube-system rollout status deployment/coredns --timeout=120s

for namespace in database retention unrelated; do
  kubectl create namespace "$namespace"
done
# Synthetic TCP listeners, no real data or credentials. Two ports on each
# listener distinguish wrong-port denial from wrong peer/namespace denial.
run_probe() {
  local namespace="$1" pod="$2" labels="$3"
  kubectl -n "$namespace" run "$pod" --restart=Never --image=python:3.13.11-alpine \
    --labels="$labels" --overrides='{"spec":{"automountServiceAccountToken":false,"securityContext":{"runAsNonRoot":true,"runAsUser":10001,"runAsGroup":10001}}}' \
    --command -- sh -ec 'python -m http.server 5432 --bind 0.0.0.0 >/dev/null 2>&1 & exec python -m http.server 8080 --bind 0.0.0.0'
}
run_probe database allowed app=fixture-postgres
run_probe database wrong-label app=other
run_probe unrelated wrong-namespace app=fixture-postgres
run_probe retention selected app.kubernetes.io/name=rsuite-cache-maintenance,app.kubernetes.io/instance=retention
run_probe retention control app=unrestricted-control
for entry in database/allowed database/wrong-label unrelated/wrong-namespace retention/selected retention/control; do
  kubectl -n "${entry%/*}" wait --for=condition=Ready "pod/${entry#*/}" --timeout=120s
done
pod_ip() {
  kubectl -n "$1" get pod "$2" -o jsonpath='{.status.podIP}'
}
allowed_ip="$(pod_ip database allowed)"
wrong_label_ip="$(pod_ip database wrong-label)"
wrong_namespace_ip="$(pod_ip unrelated wrong-namespace)"
selected_ip="$(pod_ip retention selected)"
dns_ip="$(kubectl -n kube-system get service kube-dns -o jsonpath='{.spec.clusterIP}')"
# Only a socket result from inside the pod counts; kubectl transport errors
# are not treated as policy denial.
probe() {
  kubectl --request-timeout=10s -n retention exec "$1" -- python -c '
import socket, sys
try:
    with socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=2):
        print("open")
except OSError:
    print("blocked")
' "$2" "$3"
}
dns_probe() {
  kubectl --request-timeout=10s -n retention exec selected -- python -c '
import socket
assert socket.getaddrinfo("kubernetes.default.svc.cluster.local", 443)
print("resolved")
'
}
all_open() {
  test "$(probe selected "$allowed_ip" 5432)" = open &&
  test "$(probe selected "$allowed_ip" 8080)" = open &&
  test "$(probe selected "$wrong_label_ip" 5432)" = open &&
  test "$(probe selected "$wrong_namespace_ip" 5432)" = open &&
  test "$(probe control "$selected_ip" 8080)" = open &&
  test "$(probe selected "$dns_ip" 53)" = open &&
  test "$(dns_probe)" = resolved
}
# Wait until all listeners and DNS are actually reachable before policy.
for i in {1..15}; do
  if all_open; then break; fi
  sleep 2
done
all_open
echo "Pre-policy positive reachability controls verified."

# Render the real chart policy only. The placeholder image is never pulled,
# no CronJob or Secret is created in this network-only fixture.
helm template retention infra/kubernetes/charts/cache-maintenance --namespace retention \
  --show-only templates/networkpolicy.yaml --set enabled=true \
  --set-string image.repository=registry.example.invalid/rsuite/cache-maintenance \
  --set-string image.digest=sha256:$(printf 'a%.0s' {1..64}) --set-string secretName=unused-fixture \
  --set-string postgres.namespace=database --set-string postgres.podLabels.app=fixture-postgres \
  --set-string dns.namespace=kube-system --set-string dns.podLabels.k8s-app=kube-dns > "$tmp/policy.yaml"
kubectl -n retention apply -f "$tmp/policy.yaml"
policy_enforced() {
  test "$(probe selected "$allowed_ip" 5432)" = open &&
  test "$(probe selected "$allowed_ip" 8080)" = blocked &&
  test "$(probe selected "$wrong_label_ip" 5432)" = blocked &&
  test "$(probe selected "$wrong_namespace_ip" 5432)" = blocked &&
  test "$(probe control "$selected_ip" 8080)" = blocked &&
  test "$(probe selected "$dns_ip" 53)" = open &&
  test "$(dns_probe)" = resolved &&
  test "$(probe control "$allowed_ip" 8080)" = open &&
  test "$(probe control "$wrong_label_ip" 5432)" = open &&
  test "$(probe control "$wrong_namespace_ip" 5432)" = open
}
for i in {1..10}; do
  if policy_enforced; then break; fi
  sleep 2
done
policy_enforced
echo "Rendered maintenance NetworkPolicy enforced: database port and DNS allowed, unrelated egress and ingress blocked."

# Verify the negative results disappear when the policy is removed.
kubectl -n retention delete -f "$tmp/policy.yaml"
for i in {1..15}; do
  if all_open; then break; fi
  sleep 2
done
all_open
echo "Post-policy positive reachability controls verified."
