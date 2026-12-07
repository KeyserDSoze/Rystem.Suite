# R-Suite cache maintenance Helm chart

This chart is a deployment candidate, not an installed service. By default it
renders no resources. With `enabled: true`, it renders a CronJob suspended by
default and an ingress-deny NetworkPolicy. Do not unsuspend before the independent
security review and a real target-cluster test. Both `suspend: false` and
`activationApproved: true` are required for an active schedule; the flag is a
configuration guard, not proof of approval.

## Configuration

Supply reviewed values in a deployment-specific file (no credentials in Git):

```yaml
enabled: true
suspend: true
image:
  repository: registry.example.invalid/rsuite/cache-maintenance
  digest: "" # required: actual reviewed sha256 digest, not a tag
secretName: retention-credential
postgres:
  namespace: database
  podLabels:
    cnpg.io/cluster: shared
dns:
  namespace: kube-system
  podLabels:
    k8s-app: kube-dns
```

The example names and labels are illustrative, not discovered infrastructure.
The digest must be supplied before rendering. Select only the actual database
and DNS peers in the target cluster. The NetworkPolicy permits TCP 5432 to the
database selectors and TCP/UDP 53 to the DNS selectors, denies ingress and
permits no other egress in this policy. Policies are additive; verify the CNI
enforces them, other policies do not widen access, and DNS/service routing
actually matches the selected peers. Node-local DNS, external databases and
alternate ports need separately reviewed policy changes.

An existing dedicated Secret in the release namespace must contain precisely
the required keys `maintenance.url` and `ca.pem` (only those keys are projected).
Use the least-privilege maintenance login, never the catalog owner. The URL
must require `sslmode=verify-full` and reference the CA at
`/run/rsuite/ca.pem`. The Secret is managed externally; this chart does not
create it. Source files are projected with mode 0440 and fsGroup 10001.
The non-root init container uses the same immutable maintenance image and
copies the two files into a memory-backed emptyDir with mode 0600. The main
container receives only the staged files mounted read-only and the URL file
path; the raw Secret mount is absent from it. Both containers drop all
capabilities, use RuntimeDefault seccomp, run without privilege escalation
and have read-only root filesystems. No service-account token is mounted.
Validate kubelet fsGroup behavior and UID ownership on the actual cluster;
do not weaken the binary's file-mode check if staging fails.

## Operation

One daily batch at 02:17 UTC is a conservative initial schedule, not an SLA.
ConcurrencyPolicy Forbid, backoffLimit 0, 30-second job deadline, 300-second
starting deadline, bounded CPU/memory, limited job history and one-day job
TTL constrain execution. The job deadline includes startup and staging;
pre-pull images or review the budget if image pulls exceed it. Forbid prevents
overlap only for jobs created by this CronJob, not other releases/manual jobs.
The underlying database batch remains generation-independent and bounded.
No owner or worker credentials should be mounted.

Run `bash scripts/test_maintenance_chart.sh` (Helm required) to verify positive
and negative render contracts without a cluster. No cluster provisioning,
image publication, actual Secret installation, schedule activation or production
deployment is performed by CI. Admission, secret-provider integration,
network enforcement, actual pod startup/permissions, image review and
operational alerting remain separate gates.


## Disposable Kubernetes integration (#179)

The `maintenance-kubernetes` CI job invokes
`bash scripts/test_maintenance_kubernetes.sh`. It creates a uniquely named
kind v0.29.0 cluster with Kubernetes v1.33.1, a private temporary kubeconfig
and a fixture registry published only on host loopback. It builds and
pushes only to that disposable registry; the kind node pre-pulls the exact
manifest digest using the registry's private Docker-network address and
checks that CRI recognizes it before the bounded job runs. The local HTTP
registry is fixture-only, not a production registry configuration. Go, Docker, kubectl,
Helm and OpenSSL are runner prerequisites.

A fixture PostgreSQL 17.12 pod applies the repository's immutable shared
SQL migrations as catalog owner, explicitly enrolls the maintenance role,
and enables TLS with a short-lived CA and a service DNS certificate. The
separate catalog CI covers SQLx migration bookkeeping. No real credentials
or production certificate material are used. The chart is installed in a
namespace enforcing Kubernetes Pod Security Restricted. It stays suspended;
manual disposable jobs test missing Secret key, owner identity rejection,
successful one-row retention and a repeat no-op. Success requires real
init-container exit status, main-container success, retained pending/recent
rows and the still-suspended CronJob. Cleanup removes only the named fixture
cluster, local registry, fixture image and temporary files.

The default kind CNI does not enforce NetworkPolicy. This test exercises
manifest admission, actual Secret projection/staging and runtime TLS, not
network-policy enforcement or target AKS behavior. A CNI-specific network
test, actual secret provider, signed/reviewed images and target-cluster
activation remain separate deployment gates. No external registry push,
cloud resource or production deployment is performed.


## Actual NetworkPolicy enforcement fixture (#180)

A separate `maintenance-network` CI job invokes
`bash scripts/test_maintenance_network.sh`. It creates an isolated kind
v0.29.0 / Kubernetes v1.33.1 cluster with the default CNI disabled and
installs the Calico v3.30.3 release manifest pinned to commit
`3302e8bfd48e6375013d1d79ccb2c693306400a9`. This is a privileged
test-only CNI, not the selection of a production networking stack.
The script renders only the chart NetworkPolicy (no CronJob, Secret,
or real database), with explicit fixture namespaces and pod labels.

Synthetic listeners are reachable on TCP 5432 and 8080 before policy.
After convergence, selected maintenance-label pods must reach only the
database-label peer on TCP 5432 and cluster DNS (resolution and TCP 53).
The same peer's TCP 8080, wrong label, wrong namespace and ingress from
an unrestricted control pod must be blocked. The control pod must still
reach the denied egress targets. Deleting the policy must restore all
baseline connections. Tests distinguish a socket result from a failed
kubectl exec; no broken endpoint is accepted as evidence of denial.
No cloud resources, real credentials or target-cluster configuration are
used. This demonstrates behavior only on the tested CNI; production
network-policy enforcement and additive policies still require separate
review and target-cluster testing.
