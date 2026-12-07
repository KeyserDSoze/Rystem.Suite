#!/usr/bin/env bash
# Disposable Linux Docker/kind fixture only. Never uses the caller's kubeconfig.
set -euo pipefail
cd "$(dirname "$0")/.."
tmp="$(mktemp -d)"
cluster="rsuite-maint-${GITHUB_RUN_ID:-$$}-${GITHUB_RUN_ATTEMPT:-1}"
registry="$cluster-registry"
export KUBECONFIG="$tmp/kubeconfig"
mkdir -p "$tmp/bin"
export PATH="$tmp/bin:$PATH"
cleanup() {
  local status=$?
  if [ "$status" -ne 0 ] && [ -f "$KUBECONFIG" ]; then
    kubectl --request-timeout=5s -n retention get pods,jobs -o wide >&2 || true
    kubectl --request-timeout=5s -n retention get events --sort-by=.lastTimestamp >&2 || true
  fi
  if command -v kind >/dev/null; then kind delete cluster --name "$cluster" --kubeconfig "$KUBECONFIG" >/dev/null 2>&1 || true; fi
  docker rm -f "$registry" >/dev/null 2>&1 || true
  if [ -n "${image_repo:-}" ]; then docker image rm "$image_repo:fixture" >/dev/null 2>&1 || true; fi
  rm -rf "$tmp"
  return "$status"
}
trap cleanup EXIT
GOBIN="$tmp/bin" go install sigs.k8s.io/kind@v0.29.0
kind create cluster --name "$cluster" --image kindest/node:v1.33.1 --kubeconfig "$KUBECONFIG" --wait 120s

# Loopback-only host registry, reachable from the node over its private
# Docker network. Avoid relying on containerd's localhost mirror discovery.
docker run -d --name "$registry" --network kind -p 127.0.0.1::5000 registry:2.8.3 >/dev/null
reg_port="$(docker port "$registry" 5000/tcp | sed 's/.*://')"
registry_ip="$(docker inspect --format '{{(index .NetworkSettings.Networks "kind").IPAddress}}' "$registry")"
test -n "$registry_ip"
node="$cluster-control-plane"
image_repo="localhost:$reg_port/rsuite/cache-maintenance"
cluster_image_repo="$registry_ip:5000/rsuite/cache-maintenance"
docker build -f docker/Dockerfile.cache-maintenance -t "$image_repo:fixture" .
docker push "$image_repo:fixture"
image_ref="$(docker image inspect --format '{{index .RepoDigests 0}}' "$image_repo:fixture")"
digest="${image_ref##*@}"
[[ "$digest" =~ ^sha256:[a-f0-9]{64}$ ]]
# Pre-pull the exact manifest into the Kubernetes runtime namespace via the
# private HTTP registry; this is fixture-only. The chart uses IfNotPresent.
docker exec "$node" ctr --namespace k8s.io images pull --plain-http "$cluster_image_repo@$digest"
docker exec "$node" crictl inspecti "$cluster_image_repo@$digest" >/dev/null

kubectl create namespace database
kubectl create namespace retention
kubectl label namespace retention pod-security.kubernetes.io/enforce=restricted pod-security.kubernetes.io/enforce-version=v1.33
kubectl -n database run pg --image=postgres:17.12-alpine --restart=Never \
  --labels=app=fixture-postgres --env=POSTGRES_PASSWORD=fixture-bootstrap-only \
  --env=POSTGRES_INITDB_ARGS='--auth-host=scram-sha-256 --auth-local=scram-sha-256'
kubectl -n database expose pod pg --name=pg --port=5432
kubectl -n database wait --for=condition=Ready pod/pg --timeout=120s
bootstrap() {
  kubectl -n database exec -i pg -- env PGPASSWORD=fixture-bootstrap-only PGSSLMODE=disable \
    psql -h 127.0.0.1 -U postgres -d "$1" -v ON_ERROR_STOP=1 -At "${@:2}"
}
for i in {1..30}; do
  if bootstrap postgres -c 'SELECT 1' >/dev/null 2>&1; then break; fi
  sleep 1
done
test "$(bootstrap postgres -c 'SELECT 1')" = 1
bootstrap postgres <<'SQL'
CREATE ROLE rsuite_catalog_owner LOGIN PASSWORD 'fixture-owner-only' NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE rsuite_catalog_runtime LOGIN PASSWORD 'fixture-runtime-only' NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT;
CREATE ROLE rsuite_catalog_worker LOGIN PASSWORD 'fixture-worker-only' NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT;
CREATE ROLE rsuite_catalog_admin LOGIN NOINHERIT;
CREATE ROLE rsuite_catalog_issuer LOGIN NOINHERIT;
CREATE ROLE rsuite_catalog_grantor LOGIN NOINHERIT;
CREATE ROLE rsuite_catalog_maintenance LOGIN PASSWORD 'fixture-maintenance-only' NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT;
CREATE ROLE rsuite_provisioner LOGIN CREATEDB CREATEROLE;
CREATE DATABASE r_suite_shared OWNER rsuite_catalog_owner;
REVOKE ALL ON DATABASE r_suite_shared FROM PUBLIC;
GRANT CONNECT ON DATABASE r_suite_shared TO rsuite_catalog_runtime,rsuite_catalog_worker,rsuite_catalog_admin,rsuite_catalog_issuer,rsuite_catalog_grantor,rsuite_catalog_maintenance;
REVOKE CONNECT ON DATABASE postgres FROM PUBLIC;
REVOKE CONNECT ON DATABASE template1 FROM PUBLIC;
SQL
owner() {
  kubectl -n database exec -i pg -- env PGPASSWORD=fixture-owner-only PGSSLMODE=disable \
    psql -h 127.0.0.1 -U rsuite_catalog_owner -d r_suite_shared -v ON_ERROR_STOP=1 -At "$@"
}
# Apply the actual immutable SQL migrations as the catalog owner. SQLx's
# migration ledger is covered by the separate catalog CI job, not this fixture.
for migration in src/platform/postgres/migrations/*.sql; do
  owner -1 -f - < "$migration" >/dev/null
done
owner -c 'GRANT USAGE ON SCHEMA identity TO rsuite_catalog_maintenance; GRANT EXECUTE ON FUNCTION identity.prune_delivered_cache_invalidations() TO rsuite_catalog_maintenance'
org="$(owner -c 'SELECT gen_random_uuid()')"
owner <<SQL
INSERT INTO identity.organizations(id,slug,display_name) VALUES('$org','kube-maintenance-fixture','Kubernetes');
INSERT INTO identity.cache_invalidation_outbox(organization_id,application,namespace,resource_id,generation,delivered_at)
VALUES('$org','identity','organization-summary','$org',1,clock_timestamp()-interval '8 days'),
('$org','identity','organization-summary','$org',1,clock_timestamp());
SQL
count_rows() {
  owner -c "SELECT count(*) FROM identity.cache_invalidation_outbox WHERE organization_id='$org'"
}
test "$(count_rows)" = 3

# A fixture CA and service-DNS certificate; no production trust material.
host=pg.database.svc.cluster.local
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -sha256 -subj '/CN=R-Suite Kubernetes fixture CA' \
  -addext 'basicConstraints=critical,CA:TRUE' -addext 'keyUsage=critical,keyCertSign,cRLSign' \
  -keyout "$tmp/ca.key" -out "$tmp/ca.pem" 2>/dev/null
openssl req -new -newkey rsa:2048 -nodes -subj "/CN=$host" \
  -keyout "$tmp/server.key" -out "$tmp/server.csr" 2>/dev/null
printf '%s\n' 'basicConstraints=critical,CA:FALSE' 'keyUsage=critical,digitalSignature,keyEncipherment' 'extendedKeyUsage=serverAuth' "subjectAltName=DNS:$host" > "$tmp/server.ext"
openssl x509 -req -in "$tmp/server.csr" -CA "$tmp/ca.pem" -CAkey "$tmp/ca.key" \
  -CAcreateserial -days 1 -sha256 -extfile "$tmp/server.ext" -out "$tmp/server.pem" 2>/dev/null
kubectl -n database exec -i pg -- sh -ec 'cat > "$PGDATA/maintenance.crt"; chown postgres:postgres "$PGDATA/maintenance.crt"' < "$tmp/server.pem"
kubectl -n database exec -i pg -- sh -ec 'umask 077; cat > "$PGDATA/maintenance.key"; chown postgres:postgres "$PGDATA/maintenance.key"; chmod 600 "$PGDATA/maintenance.key"' < "$tmp/server.key"
bootstrap r_suite_shared -c "ALTER SYSTEM SET ssl_cert_file = 'maintenance.crt'"
bootstrap r_suite_shared -c "ALTER SYSTEM SET ssl_key_file = 'maintenance.key'"
bootstrap r_suite_shared -c "ALTER SYSTEM SET ssl = 'on'"
test "$(bootstrap r_suite_shared -c 'SELECT pg_reload_conf()')" = t
for i in {1..20}; do
  if [ "$(bootstrap r_suite_shared -c 'SHOW ssl')" = on ]; then break; fi
  sleep 1
done
test "$(bootstrap r_suite_shared -c 'SHOW ssl')" = on

# Deliberately keep the CronJob suspended throughout. Only manually create
# disposable jobs in the isolated cluster.
chart=infra/kubernetes/charts/cache-maintenance
helm upgrade --install retention "$chart" --namespace retention \
  --set enabled=true --set-string image.repository="$cluster_image_repo" --set-string image.digest="$digest" \
  --set-string secretName=retention-credential --set-string postgres.namespace=database \
  --set-string postgres.podLabels.app=fixture-postgres --set-string dns.namespace=kube-system \
  --set-string dns.podLabels.k8s-app=kube-dns
test "$(kubectl -n retention get cronjob retention -o jsonpath='{.spec.suspend}')" = true
kubectl -n retention get networkpolicy retention >/dev/null
printf '%s\n' "postgres://rsuite_catalog_maintenance:fixture-maintenance-only@$host/r_suite_shared?sslmode=verify-full&sslrootcert=/run/rsuite/ca.pem" > "$tmp/maintenance.url"
printf '%s\n' "postgres://rsuite_catalog_owner:fixture-owner-only@$host/r_suite_shared?sslmode=verify-full&sslrootcert=/run/rsuite/ca.pem" > "$tmp/owner.url"
chmod 600 "$tmp/maintenance.url" "$tmp/owner.url"
install_secret() {
  kubectl -n retention create secret generic retention-credential "$@" --dry-run=client -o yaml | kubectl -n retention apply -f -
}
create_job() {
  kubectl -n retention create job "$1" --from=cronjob/retention
}
wait_failed() {
  kubectl -n retention wait --for=condition=Failed "job/$1" --timeout=90s
  test "$(count_rows)" = 3
}
# Missing URL prevents volume projection; then wrong identity reaches the real binary.
install_secret --from-file=ca.pem="$tmp/ca.pem"
create_job missing-url
wait_failed missing-url
kubectl -n retention delete job missing-url --wait=true --timeout=60s
install_secret --from-file=ca.pem="$tmp/ca.pem" --from-file=maintenance.url="$tmp/owner.url"
create_job owner-denied
wait_failed owner-denied
kubectl -n retention logs job/owner-denied -c maintenance | grep -q 'Cache maintenance configuration or operation failed.'
kubectl -n retention delete job owner-denied --wait=true --timeout=60s
install_secret --from-file=ca.pem="$tmp/ca.pem" --from-file=maintenance.url="$tmp/maintenance.url"
for pair in first:1 repeat:0; do
  job="${pair%:*}"
  create_job "$job"
  kubectl -n retention wait --for=condition=Complete "job/$job" --timeout=90s
  test "$(kubectl -n retention logs "job/$job" -c maintenance)" = "cache invalidations pruned: ${pair#*:}"
  pod="$(kubectl -n retention get pod -l "job-name=$job" -o jsonpath='{.items[0].metadata.name}')"
  test "$(kubectl -n retention get pod "$pod" -o jsonpath='{.status.initContainerStatuses[0].state.terminated.exitCode}')" = 0
done
test "$(owner -c "SELECT count(*) FILTER(WHERE delivered_at IS NULL),count(*) FILTER(WHERE delivered_at IS NOT NULL) FROM identity.cache_invalidation_outbox WHERE organization_id='$org'")" = '1|1'
test "$(kubectl -n retention get cronjob retention -o jsonpath='{.spec.suspend}')" = true
echo "Restricted Kubernetes maintenance jobs verified against real PostgreSQL TLS."
# Default kind CNI does not enforce NetworkPolicy. Do not claim egress isolation.
