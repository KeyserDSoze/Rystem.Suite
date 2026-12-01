# Development — issue-first TDD on main

Follow [RystemDatabase](https://github.com/KeyserDSoze/RystemDatabase/blob/main/docs/DEVELOPMENT.md).
1. Open a feature issue with observable behavior, dependencies, RED tests and GREEN criteria.
2. RED: commit/run failing contract test first; record command and evidence in issue. Never release a red SHA.
3. GREEN: minimal implementation and full affected checks.
4. REFACTOR: preserve tests, update ADR/docs, add security and failure-mode regressions.
5. Close only after final main SHA passes GitHub CI; record SHA and evidence.

Domain unit tests must not use a network or DB; application tests use fakes; integration tests use real PostgreSQL/NATS/S3/Valkey with isolated fixtures. Add API contracts, authorization negatives, migration/restore/restart tests, UI accessibility/i18n/theme tests, and end-to-end flows. Use deterministic data; never log tokens, mail content or secrets.
Current scaffold check: python3 -m unittest discover -s tests -p 'test_*.py'. Rust and frontend runtime gates arrive with first executable features. Commit lockfiles, pin CI actions by SHA, scan dependencies and images, publish SBOMs; release only green immutable builds.

