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
the candidate must contain all current original workspace packages, the new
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


## Candidate license evidence and fresh advisory remediation (#186, #187)

The full workspace candidate now publishes license-review.json with the
committed source identity, transformed manifest/source fingerprints,
exact dependency inventory (registry source, checksum, declared license,
license-file presence and declared minimum Rust version) and license delta.
All replay jobs compare that evidence. Removed packages are identified by
their old lock entries; metadata for removed/inactive packages is not
inferred. Retained external licenses must be present. The existing WebAuthn
helper still requires its exact WebAuthn candidate by default. This is a
technical inventory, not license approval (#47).

The initial strict candidate audit (47953962933, job 147099471728,
artifact 16119872292, lock SHA-256 0cba0cb1d5b283b13c39a968f0e6a3cdef525a543d9c32be5d89f54fc4ae91a1)
found two newly published advisories on serde_json 1.0.154:
RUSTSEC-2026-0649 and RUSTSEC-2026-0650 (2026-12-06). No warnings were
reported. The ledger job 147099471665 confirmed bidirectional compatibility
with the original macro, including drift rejection. These are historical
results for the old fingerprint, not a clean audit.

Issue #187 updates the existing workspace serde_json minimum and exact lock
entry to 1.0.157. Official crates.io index metadata lists the version as
non-yanked with Rust 1.71 minimum; normal dependencies and feature
declarations are unchanged from 1.0.154. Only its lock version/checksum
change; locked CI must verify the resolution on Rust 1.89. The new
candidate and WebAuthn probes must resolve from the updated baseline and
repeat strict audit, without suppressing any finding. No exploitation or
runtime exposure claim is inferred from lockfile findings.


## Validated direct PostgreSQL candidate and combined WebAuthn proof (#188)

Candidate workflow 47955302542 passed all six jobs, and normal CI
47955302530 passed all ten, on da17e6268c96d74aacb6edaba337332b76254053.
Exact candidate lock SHA-256:
`7f9c9b6cd27b8bc4f726e3337b3b6dc518b8156694482b9462a1c56409264d61`.
Artifact 16119469454 contains the 203-package lock and complete declared
license inventory; audit artifact 16120964367 records zero vulnerabilities
and warnings. Ledger replay in both directions passed. Issues #184–187
are complete; owner-reviewed coordinated adoption is still required.

The separately resolved WebAuthn-only candidate (47955302546, audit artifact
16119539201) still reports the SQLx lock-only RSA 0.9.10 and SQLite findings
and the chrono 0.4.45 unmaintained warning RUSTSEC-2026-0543.

The combined proof resolves the direct PostgreSQL seed in a disposable
workspace, then adds exact WebAuthn 0.6.2. It retains all seed package
identities/checksums, rejects SQLx umbrella/macro/MySQL/SQLite packages,
records lock and selected graph reachability plus chrono lock parents,
and publishes exact lock/manifest/license evidence. Its first resolver
(47958364484) rejected RSA 0.10.0, newly selected by the WebAuthn graph,
rather than the old vulnerable RSA 0.9.10. The isolated combined guard
now permits only exact registry RSA 0.10.0 for evaluation (not any other
RSA version); the PostgreSQL-only seed guard remains RSA-free. This is
not an audit exception: strict RustSec scans the entire combined lock,
including RSA and chrono, and blocks any finding. Rejected resolutions
also retain their exact lock and reason. No live dependency changes or
WebAuthn verifier adoption occur in this experiment.


## Chrono lock-only mechanism diagnostic (#189)

Combined resolver 47958764930, job 147115393058, passed on the exact
203-package PostgreSQL seed. The combined lock has 349 packages,
SHA-256 `f0c86db8b90f5a9385aed03ffbb421e3c7d91770b32c8f255b746967166efac6`.
The all-target/all-feature selected graph has no known advisory-bearing
package; chrono 0.4.45 is lock-only, with serde_with 3.25.0 its sole
lockfile parent. This is reachability evidence, not a clean RustSec scan.

The crates.io index versions compatible with WebAuthn's serde_with
constraint (3.16.1 through 3.25.0) all declare optional chrono_0_4 and
weak std feature edges chrono_0_4?/clock and chrono_0_4?/std. A direct
consumer cannot disable features another dependency enables. There is
no demonstrated registry-only fix among these releases.

The separate chrono-mechanism job downloads the official serde_with
3.25.0 crate and verifies SHA-256
`56cb1ca7c93ae63d6439b5250f6b6b040f7e121f32e5dd2f5d523dd4149b3204`
against the exact combined lock. It edits only those two weak std feature
references in the normalized manifest of an extracted temporary crate,
retaining the optional chrono dependency and explicit feature declarations.
The semantic manifest comparison fails on any other change. A temporary
Cargo path patch resolves from the exact combined lock; tests require
unchanged retained package identities/checksums and selected package
name/version set, then run locked workspace checks/tests. The evidence
records both locks, selected graphs, manifest diff and source fingerprints,
including whether chrono actually disappeared. A negative mechanism result
is also useful.

This experiment may change the behavior of downstream consumers that
explicitly enable chrono together with std; it is not proposed as a
generally compatible upstream patch. The diagnostic uses a local source,
which cannot establish registry package identity or a clean registry
RustSec audit. No source fork, local patch, alternative license,
advisory waiver or dependency adoption is approved or committed to
the operational manifests. Upstream-maintained published resolution and
fresh strict audit, or a separately documented owner/security decision,
remain required. The independent combined audit remains fail-closed.


### Diagnostic result (2026-12-08)

Exact combined audit 47958764930, job 147116570430, artifact 16122997558:
zero vulnerabilities, one unmaintained warning RUSTSEC-2026-0543 on
chrono 0.4.45, exit 1. No finding was suppressed. The separate manifest
diagnostic in 47959568002, job 147118915024, artifact 16121899483,
completed locked checks/tests with unchanged selected package identities,
but reported `chrono_removed: false`. Removing the weak std edges
eliminates several timezone-related lock entries, not chrono itself.
This disproves that edit as a sufficient remediation. Do not adopt it.
The supported-release or explicit independent security/owner review
gate remains open. Work on unrelated messaging contracts (#190) proceeds
without requiring WebAuthn or a driver adoption.
