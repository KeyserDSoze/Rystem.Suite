# Docker — local single-host foundation

Docker Desktop (Linux containers) or Docker Engine + Compose v2. From repository root:

```sh
cp docker/.env.example docker/.env
docker compose --env-file docker/.env -f docker/compose.yml up --build --wait
curl http://127.0.0.1:8080/healthz
```

On PowerShell use Copy-Item docker/.env.example docker/.env. Replace sample secrets if sharing the development host; these are not production credentials. Only the API is published, on loopback. Postgres bootstrap account is development-only; future runtime users will be scoped in #4/#5. Service-to-service endpoints are postgres:5432, nats:4222, valkey:6379 and object-storage:8333 on the Compose network. No production SMTP ports. API readiness currently means HTTP host readiness only; application dependency probes are later features.

PostgreSQL 17.12, NATS 2.12.15 with JetStream file store, Valkey 8.1.12 with AOF and SeaweedFS 4.56 mini mode are version-tagged dev candidates; immutable image digests, scanning and license policies are tracked in #10/#47. SeaweedFS is an S3-compatible candidate, not final production selection (#8). Observability and AKS remain #9/#39/#40. All data services have named volumes and local health checks. Named volumes live in Docker-managed storage (Docker Desktop VM disk; Linux daemon data-root). Configure Docker's data-root/disk image to use an SSD as appropriate; do not bind production state to arbitrary host paths. Do not copy live database files as backups. #42 covers backup/restore.

Stop and retain data:
```sh
docker compose --env-file docker/.env -f docker/compose.yml down
```

Explicit destructive reset (only disposable data; removes the four volumes):
```sh
docker compose --env-file docker/.env -f docker/compose.yml down -v
```

Isolated smoke suite (bash, Python 3, AWS CLI v2, Docker Compose v2): `bash scripts/test_docker.sh`. Uses a unique project, sample-only credentials, ephemeral loopback test ports and cleans up its own volumes. It validates topology, authentication, durable JetStream and PostgreSQL state, Valkey AOF and S3 object bytes across recreation. A single host is not HA or a production-ready deployment.

PostgreSQL initializes new data volumes with SCRAM authentication for both host and local connections. Existing volumes retain their original pg_hba.conf; inspect and migrate the rules explicitly with a backup and verified administrator access rather than deleting the volume. SeaweedFS mini exposes internal management endpoints on the Compose network: keep this environment trusted and local; production network isolation and S3-only access are required in #8/#40.
