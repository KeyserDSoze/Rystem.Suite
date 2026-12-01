# Shared PostgreSQL catalog

First R-I persistence primitive. Dedicated shared database `r_suite_shared`, schema `identity`, embedded SQLx migrations, bounded pool (1–64 connections, 5-second acquire timeout). Role names are explicit: `rsuite_catalog_owner` (non-superuser database owner, migration only) `rsuite_catalog_runtime` (non-superuser runtime; CONNECT, USAGE and selected table DML, no DELETE or ID changes) and `rsuite_catalog_worker` (separate non-DDL control-plane login). Bootstrap by a separate privileged operator; create those login roles with independently generated secrets, create the database owned by the migration role, revoke PUBLIC database privileges, grant runtime and worker CONNECT. Do not assign these roles privileged memberships. Production connections must use verified TLS; isolated fixture uses sslmode=disable. The public schema migration ledger is not accessible to runtime.

Apply migrations with `R_SUITE_MIGRATION_URL` injected securely, then `cargo run --locked -p r-suite-postgres --bin r-suite-catalog-migrate`. No DSN or underlying SQL errors printed by the migrator. The API does not yet use this catalog; no organization HTTP endpoints; the provisioning worker can create databases from the catalog. #12 defines domain behavior; #5 implements provisioning; #13 adds authorized management endpoints. This migration's constraints do not implement lifecycle transitions.

Run real database integration tests with `bash scripts/test_catalog.sh` (isolated Docker fixture with test-only credentials). Unit tests, lint and release builds run on all three supported operating systems; live PostgreSQL contracts run on Linux. For actual production migration/backup and credential rotation see upcoming #42 and #10.


## Local provisioning worker

After secure role bootstrap and catalog migrations, supply the following environment variables from a trusted source (never commit passwords):
- R_SUITE_WORKER_CATALOG_URL: dedicated rsuite_catalog_worker DSN (no runtime DSN fallback).
- R_SUITE_PROVISIONER_URL: separate rsuite_provisioner DSN to the same trusted cluster.
- R_SUITE_SECRET_DIR: absolute private directory with mode 0700, writable only by the worker.
- R_SUITE_SECRET_MODE: create for local durable generation; read-only (default) for existing private files.

Run `cargo run --locked -p r-suite-postgres --bin r-suite-provisioning-worker`. It reconciles pending organizations automatically, schedules capped retries in the shared catalog, and drains an in-flight tick on SIGTERM. Provisioning readiness does not activate the organization. File credentials are not encrypted by the adapter; use a protected encrypted volume and secure backups. Native Windows file generation is intentionally unsupported. Docker/AKS wiring and external shared secret backend are tracked in #57; permission hardening and distributed revocation in #55. The integration script also launches, stops and restarts the actual binary against its disposable PostgreSQL fixture.

## Organization schema upgrades

Exactly one logical database per organization; private schemas identity (R-I), mail (R-E), drive and connect (reserved), plus r_suite for platform metadata. New databases apply the current release manifest before ready. Apply shared migration first, then run `cargo run --locked -p r-suite-postgres --bin r-suite-schema-upgrade` with trusted R_SUITE_WORKER_CATALOG_URL and R_SUITE_PROVISIONER_URL. The command scans ready non-archived organizations in bounded pages, one upgrade at a time; it exits nonzero if any fails. Rerun after correcting failures. Existing databases default to schema version 0 and are not routable until upgraded. Existing cached/borrowed connections require draining during deployment; distributed revocation is #55. Release 2 adds private identity.settings and mail.settings tables; drive/connect remain on version 1. No application runtime grants yet. Future features must add versioned migrations and least-privilege app grants. Keep migration files immutable.

## Multi-version release registry

The embedded migration registry validates consecutive versions per application and checks every installed checksum and predecessor before DDL. All pending scripts for one organization commit in one transaction. Unknown versions or holes are refused, not repaired automatically. Shared schema_version is a release compatibility marker (CURRENT_VERSION=2), not the version of every application. Older catalog releases cannot route using a newer binary until the upgrade; older binaries must be stopped before upgrade. Fleet upgrades are serialized across invocations sharing the catalog via a dedicated advisory transaction lock. Existing connections must be drained before maintenance. Role separation and rolling compatibility beyond exact version gating remain open. No automatic downgrade.

## Free product activation

Trusted SubscriptionService requests a Free plan for an organization from the subscriptions schema in the shared catalog. The current simulated approval accepts only 0 EUR. Pending requests are reconciled by r-suite-provisioning-worker after the organization is active, provisioned and schema-compatible. FileSecrets creates a distinct file named by the immutable organization/application role; no payment credentials or app passwords in catalog. ApplicationRouter requires an active product subscription in addition to verified schema ACLs. Admin source and actor UUID are trusted internal inputs, not authentication. No HTTP endpoints; paid billing and authenticated admin/self-service, user license seats, quotas and production secret/connection revocation remain #67/#68/#65/#55. R-D/R-C namespaces are preview foundations only.

## Direct product licenses
LicenseService in the shared catalog provides trusted direct grant/revoke, seat limit override, usage and current eligibility. Free defaults to NULL (unlimited); zero blocks new assignments. Actor IDs are internal audit metadata. No hard delete, no group-derived assignment yet, no HTTP API. The current catalog runtime has broad grants, so quota serialization is an internal contract rather than a database boundary against arbitrary SQL. Narrow roles and authenticated enforcement follow #55/#74.

## Worker catalog role cutover (#107)

Before migration 0012, stop old worker/schema-upgrade processes; bootstrap `rsuite_catalog_worker` as LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS, with an independent secret and CONNECT on `r_suite_shared`, no memberships or ownership. Revoke PUBLIC database privileges as before. Apply the migration with the catalog owner, then inject only `R_SUITE_WORKER_CATALOG_URL` and the separate provisioner DSN into the control-plane processes. The worker role has no user credential/session/recovery grants and cannot insert organizations or change lifecycle. The API runtime retains read-only provisioning audit/schedule access; worker-only writes are enforced by PostgreSQL. Runtime readiness column writes and subscription request/outcome grants remain shared pending a separate transition boundary; do not treat this as protection from all forged catalog state. No production rollout or downgrade is authorized.
