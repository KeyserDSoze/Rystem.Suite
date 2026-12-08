# Isolated direct PostgreSQL driver proof (#183)

This experiment evaluates removing the umbrella SQLx dependency and SQLx
macros without changing the production workspace. Both direct crates are
pinned to 0.8.6; Tokio and rustls are retained, and Rust 1.89 remains pinned.
The upstream crates are implementation components, not recommended stable
public entrypoints; Migrator's public construction fields are explicitly
semver-exempt. This is a feasibility proof, not an adoption decision.

Run the dedicated PostgreSQL-only dependency proof workflow. It copies the
candidate into a temporary directory, copies the actual shared migration
files and baseline lock, resolves only the candidate, then runs locked tests.
The inventory rejects the umbrella crate, SQLx macro crates, SQLite and
MySQL backends, libsqlite3-sys and RSA anywhere in the candidate lock.
Evidence includes the exact lock, SHA-256 fingerprints, package delta and
Cargo tree. It is not a full workspace graph or strict RustSec audit.

The build-time embedding experiment supports only the repository's existing
simple SQL migrations, fails on unsupported names/types or duplicate IDs,
and compares all versions, descriptions, types, SQL bytes, checksums and
transaction flags with SQLx's own runtime directory resolver. A disposable
PostgreSQL database applies the actual migration set using that resolver,
replays the embedded set against the same ledger, and checks rejection of
checksum drift. No migration bytes or existing ledger semantics are changed
in the real workspace. The fixture intentionally corrupts its own ledger
only. No deployment, live schema change or advisory suppression occurs.

Remaining gates: positive proof results, full workspace compatibility
(including all used SQLx API types and the original embedded macro ledger),
exact full candidate lock, cross-platform locked CI, fresh strict RustSec
and owner-reviewed dependency/license policy before adoption. The WebAuthn
candidate-specific findings remain separate.
