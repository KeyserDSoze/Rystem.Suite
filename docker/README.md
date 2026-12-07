# Docker — local single-host foundation

Docker Desktop (Linux containers) or Docker Engine + Compose v2. From repository root:

```sh
cp docker/.env.example docker/.env
docker compose --env-file docker/.env -f docker/compose.yml up --build --wait
curl http://127.0.0.1:8080/healthz
```

On PowerShell use Copy-Item docker/.env.example docker/.env. Replace sample secrets if sharing the development host; these are not production credentials. Only the API is published, on loopback. Postgres bootstrap account is development-only; future runtime users will be scoped in #4/#5. Service-to-service endpoints are postgres:5432, nats:4222, valkey:6379 and object-storage:8333 on the Compose network. No production SMTP ports. API readiness currently means HTTP host readiness only; application dependency probes are later features.

PostgreSQL 17.12, NATS 2.12.15 with JetStream file store, Valkey 8.1.12 with AOF and SeaweedFS 4.56 mini mode are version-tagged dev candidates; immutable image digests, scanning and license policies are tracked in #10/#47. SeaweedFS is an S3-compatible candidate, not final production selection (#8). Observability and AKS remain #9/#39/#40. The four durable data services have named volumes and local health checks; the separate data cache is intentionally disposable. Named volumes live in Docker-managed storage (Docker Desktop VM disk; Linux daemon data-root). Configure Docker's data-root/disk image to use an SSD as appropriate; do not bind production state to arbitrary host paths. Do not copy live database files as backups. #42 covers backup/restore.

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

## Separate disposable data cache (#157)

`valkey-data-cache` is a local-only, non-root service on the private internal `data-cache` network, with no published port or named volume. It uses 64 MiB allkeys-lru, no AOF or snapshots, and a tmpfs for its generated ACL. The bootstrap disables the default user and grants only the required commands and `rsuite:data:v1:*` keys to `rsuite_data_cache`. Set `DATA_CACHE_PASSWORD` to a separate random URL-safe 24–128 character secret (ASCII letters, digits, underscore or hyphen); never reuse `VALKEY_PASSWORD`. The bootstrap hashes it before constructing the ACL and does not place the raw secret in server arguments. Local Compose environment values are still visible to Docker administrators; this is not production secret handling. Recreating the data cache discards cached values. The existing `valkey` service retains noeviction and AOF with its own volume and password. The API is not yet attached to the cache network, and no application fallback or authorization changes are made. Production TLS, secret distribution, Kubernetes policies and durable invalidation remain open.

The smoke suite checks restricted credentials, denied security namespace and configuration access, private network, and disposable data-cache recreation while security Valkey retains its state.

Negative ACL/authentication smoke checks use `scripts/assert_valkey_denial.sh`: the CLI can return 0, 1 or 255 for protocol denials, so the helper checks the expected protocol error (`NOPERM`, `NOAUTH`, `WRONGPASS`) independently of these exit statuses, rejects successful replies and unexpected failures, and avoids logging raw diagnostic output. Python scaffold tests cover this behavior. An earlier smoke run stopped during the denial checks despite both Valkey services being healthy; the corrected real Compose smoke is still required before closing #157.


## Isolated cache retention maintenance image (#177)

Build from the repository root:

```sh
docker build -f docker/Dockerfile.cache-maintenance -t rsuite-cache-maintenance:local .
```

The independent multi-stage image builds the locked release maintenance binary with the pinned Rust toolchain, copies only that R-Suite executable into a Debian slim runtime with CA certificates, and runs as numeric UID/GID 10001:10001. It has no exposed ports, default credentials or development-mode override. It is not part of the default development Compose topology and is not an API/worker sidecar.

A separately supervised invocation must use a read-only root filesystem, no Linux capabilities, no-new-privileges, bounded CPU/memory/PIDs and an external deadline. Mount only the dedicated maintenance URL secret and the required trusted CA read-only. The URL file must be accessible by UID 10001 and have no group/other permission bits; set `R_SUITE_CACHE_MAINTENANCE_URL_FILE` to the mounted path. The default TLS policy requires verify-full and the configured database hostname must match the certificate. Never mount catalog-owner credentials in the scheduled job. The command performs one bounded batch and exits. See the PostgreSQL README for role enrollment and operation semantics.

The isolated Linux catalog CI builds this exact release image and runs it against the real TLS fixture. It checks non-root identity, entrypoint, no published ports, missing/owner credential denial, successful bounded retention, repeat execution and preservation of pending/recent rows and remediation audit. Host networking and synthetic fixture credentials are used only by the disposable test, not a recommended deployment configuration. Production image publication, immutable digest pinning, scheduler, network policy and secret-provider integration remain separate security-reviewed work.
