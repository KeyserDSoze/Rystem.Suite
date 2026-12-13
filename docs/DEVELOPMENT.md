# Development — issue-first TDD on main

Follow [RystemDatabase](https://github.com/KeyserDSoze/RystemDatabase/blob/main/docs/DEVELOPMENT.md).
1. Open a feature issue with observable behavior, dependencies, RED tests and GREEN criteria.
2. RED: commit/run failing contract test first; record command and evidence in issue. Never release a red SHA.
3. GREEN: minimal implementation and full affected checks.
4. REFACTOR: preserve tests, update ADR/docs, add security and failure-mode regressions.
5. Close only after final main SHA passes GitHub CI; record SHA and evidence.

Domain unit tests must not use a network or DB; application tests use fakes; integration tests use real PostgreSQL/NATS/S3/Valkey with isolated fixtures. Add API contracts, authorization negatives, migration/restore/restart tests, UI accessibility/i18n/theme tests, and end-to-end flows. Use deterministic data; never log tokens, mail content or secrets.
Commit lockfiles, pin CI actions by SHA, scan dependencies and images, publish SBOMs; release only green immutable builds.

## Current development checks
```sh
python3 -m unittest discover -s tests -p 'test_*.py'
cargo fmt --all -- --check
cargo test --workspace --locked --all-targets
cargo clippy --workspace --locked --all-targets --all-features -- -D warnings
cargo build --workspace --release --locked
```
Rust toolchain pinned to 1.89.0; CI tests Linux, Windows and macOS. Live HTTP/SIGTERM smoke on Linux. See issue #2 for RED/GREEN evidence.

## Exact-lock candidate audit diagnostics

The shared RustSec report gate rejects nonzero scanner status, malformed structured
reports, non-integer vulnerability counts, nonempty vulnerability lists and any
nonempty warning category. Rejection messages summarize observed list lengths as
`vulnerability_rows` and `warning_rows` (capped at `999+`, or `unknown` when
the relevant structure is malformed). These are diagnostic row counts, not a
security verdict or a replacement for the fingerprint-bound JSON audit artifact.
Do not echo advisory text or arbitrary warning category names into CI logs.
Invalid JSON still fails parsing. No warning exceptions, scanner bypass or live
dependency adoption are authorized by this diagnostic change (#235).

## Combined WebAuthn remediation candidate (#236)

The combined registry WebAuthn probe now resolves from the disposable
PostgreSQL-only / Serde 1.0.228 seed used by the remediation proof. The explicit
`--serde-seed` mode is required consistently for resolution, audit and the
separate chrono mechanism diagnostic. The original PostgreSQL-only mode remains
available without that flag. Resolution compares observed seed source and license
metadata with the recorded review and requires the committed WebAuthn manifest.
Audit and chrono replay verify the seed mode, exact nested seed chain, commit,
review fingerprint and combined candidate identity; chrono replay also applies
only the reviewed host Serde pin transformation in its disposable checkout.
The candidate's strict registry audit remains mandatory; the local chrono
manifest experiment is not a registry audit or approval. No live lock, manifests,
production verifier, security exceptions or dependency adoption are changed.

## Isolated candidate compiler failure diagnostics (#240)

The combined NATS fixture captures Cargo JSON to locate the exact test
executable for the crash contract. If compilation fails, it now emits
at most eight escaped, length-bounded compiler error summaries to stderr
before propagating the original nonzero subprocess failure. Malformed
records, warnings, artifacts and rendered source are not echoed. On
success the JSON artifact stream is unchanged. This improves RED evidence
without weakening compilation, lock identity, runtime tests or the
strict audit gate; it is not a full compiler log archive.
