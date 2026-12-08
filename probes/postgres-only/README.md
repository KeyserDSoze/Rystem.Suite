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


## Full workspace experiment (#184)

The separate PostgreSQL-only workspace candidate workflow materializes a
disposable copy of the complete Rust workspace, replaces only the umbrella
SQLx workspace dependency with a narrow local facade of the exact 0.8.6
core/PostgreSQL APIs, and replaces the shared migration macro with the
already-proved build-time embedding. The original source tree and lock
are unchanged. No domain/application API or SQL migration is rewritten.
The transformation fails on unexpected anchors and package additions;
the candidate must contain all six original workspace packages, the new
internal facade, and no forbidden backend/RSA package anywhere in its lock.
The candidate lock is resolved once from the baseline and its fingerprint
and package delta are recorded in an artifact. Three OS jobs replay those
exact bytes using locked check/test; Linux also runs the existing real
catalog contract suite including TLS and maintenance container.
No public database driver interface or deployment is changed by the probe.
A clean full candidate and strict RustSec evidence, original macro ledger
compatibility, license/owner review and separate adoption remain gates.


The initial successful full-workspace resolver (run 47953541117, artifact
16120396435) produced 203 packages from the 227-package baseline, removing
25 packages and adding only the local facade. Its exact candidate lock
SHA-256 was
`0cba0cb1d5b283b13c39a968f0e6a3cdef525a543d9c32be5d89f54fc4ae91a1`.
This establishes absence of the forbidden packages in that candidate lock,
not a clean audit or completed adoption. Windows replay initially rejected
the baseline fingerprint. Replay now reads committed Git blobs rather than
platform-dependent checkout bytes and restores the committed SQL bytes;
a regression fixture verifies a CRLF working-tree lock does not alter the
baseline fingerprint. The candidate lock itself remains byte-exact.

## Candidate security and migration upgrade gates (#185)

The candidate workflow now has separate ledger and strict RustSec jobs
using the resolver's exact lock artifact and fingerprint. The ledger job
builds the original macro-based and candidate migration executables with
separate target directories, runs both directions of replay on disposable
PostgreSQL 17.12 catalogs, compares all ledger rows before and after replay,
compares deterministic migration signatures across fresh databases, and
requires both binaries to reject an intentionally corrupted fixture checksum
without changing the ledger. It does not operate on a real deployment.

The audit job installs pinned cargo-audit 0.22.2 using Rust 1.89 outside
the checkout. It scans only the exact candidate lock in an isolated
directory with `--deny warnings`, verifies successful structured results
with no vulnerabilities or warnings, and preserves fingerprint-bound JSON
and scanner exit status/stdout/stderr even if the scanner reports findings.
The live workspace remains unchanged. A passed scan is evidence for this
particular lock and advisory database snapshot, not an exemption from
future review. No WebAuthn dependency or production deployment is enabled.
