# Infrastructure

Planned parity between local Compose and AKS Helm deployments. Same service contracts/configuration, not identical orchestration.
- terraform/modules: network, AKS, registry, managed identity/OIDC, DNS, storage; environments dev/stage/prod; remote state protected, plan review, explicit apply approval.
- kubernetes/charts: stateless APIs/workers, CloudNativePG, S3, NATS, Valkey, observability, ingress and network policy. Azure Disk CSI Premium SSD PVC per replica, backup/restore and retention. Use workload identity and secret injection, no secrets in Git.
- Docker single-node dev is not HA. Production requires replication, recovery drills and SMTP egress/PTR verification.
References: https://learn.microsoft.com/en-us/azure/aks/azure-disk-volume and https://learn.microsoft.com/en-us/troubleshoot/azure/virtual-network/troubleshoot-outbound-smtp-connectivity

