# Messaging — FND-06

The dependency-free `r-suite-messaging` crate establishes the canonical
organization-scoped event envelope (#190). It does not connect to NATS,
persist events, authorize producers/consumers or promise exactly-once
processing. The transport and durable outbox/inbox will be separate adapters.

## Event contract v1

An event has a globally unique, nonzero 128-bit ID assigned by the trusted
producer, nonzero organization ID, typed application (identity, mail, drive,
connect), stable lowercase ASCII event kind (1–48 bytes, first character a
letter, single hyphens between alphanumeric segments), positive u16 schema
version, positive Unix seconds bounded by signed bigint, and opaque payload
of 0–65,536 bytes. Payload schemas and authorization belong to each bounded
context. Never put customer text or secrets in event kinds.

The subject is
`rsuite.events.v1.<organization-lowercase-hex>.<application>.<kind>.v<schema-version>`.
The deduplication ID is the lowercase 32-character event ID. Producers must
persist the assigned ID and envelope atomically with the domain mutation;
retries must reuse both. Future broker deduplication is bounded by the
broker window and does not replace durable consumer idempotency.

Wire format (no padding, integers big-endian):

| Field | Bytes |
| --- | ---: |
| Magic and envelope format version, RSE + 0x01 | 4 |
| Event ID | 16 |
| Organization ID | 16 |
| Application tag (1 identity, 2 mail, 3 drive, 4 connect) | 1 |
| Event kind byte length | 1 |
| Schema version | 2 |
| Occurrence Unix seconds | 8 |
| Payload byte length | 4 |
| Event kind ASCII | variable |
| Payload | variable |

Unknown formats/application tags, invalid IDs/kinds/version/time,
truncated/extra data and excessive lengths fail closed. Maximum frame
length is 65,636 bytes. Decode verifies declared and actual length before
allocating payload. Decode-for-subject verifies exact equality to the
canonical route, but this is not authentication: an attacker could forge
both a matching subject and body. Broker ACL, producer trust and consumer
authorization must independently enforce scope. The envelope Debug
implementation hides all fields; identifier Debug hides ID bytes.
Payloads, subjects and IDs must not be logged indiscriminately.

## Tests

```sh
cargo test --locked -p r-suite-messaging
```

Pure Rust contracts pin golden wire bytes, routing, version/application
tags, cross-scope mismatch rejection, malformed frames, boundary lengths
and debug redaction. No network or database is used.

Next: JetStream topology and transport, per-database transactional outbox,
durable inbox, bounded retries/dead-letter and real crash/replay tests (#6).


## Scoped JetStream topology fixture (#191)

Run `bash scripts/test_messaging.sh` (Linux Docker and Python 3).
A disposable NATS 2.12.15 server uses two independent accounts with
JetStream enabled, separate fixture admin/producer identities, loopback-only
host access and a uniquely named volume. It is not part of development
Compose and its credentials must never be reused. Each account owns its
own EVENTS stream and sees only its own data. Producers may publish only
to their explicit organization/application subject prefix and subscribe
only to their own reply inbox; they cannot manage streams or read event
subjects. The account administrator provisions the stream, not the producer.

The fixture uses file storage, limits retention, discard-new on capacity,
a 120-second duplicate window, single replica, no automatic age expiry,
two messages, 256 KiB and a 66,660-byte message ceiling (including header
headroom). These small limits are test values, not production capacity
guidance. A publisher must receive a successful JetStream ACK, not just
a TCP write or NATS flush. The test publishes an envelope with
Nats-Msg-Id and Nats-Expected-Stream, verifies duplicate ACK and unchanged
sequence, rejects an oversized message and a distinct event when full,
and verifies exact retained subject/payloads. It checks cross-tenant,
cross-application, subscription and management denials and anonymous
connection rejection. Recreating the broker with its original volume
must preserve accepted events and the full-stream rejection.

This topology evaluates account isolation and producer ACL with synthetic
tenant IDs. Broker permissions do not enforce the envelope's body scope,
schema, ID uniqueness or durable idempotency; trusted producer code and
consumer validation remain required. No runtime client, pull consumer,
outbox/inbox, retention cleanup, TLS, HA, dynamic account enrollment or
production provisioning is introduced here. The Python wire code is
bounded test infrastructure only, not a replacement for a reviewed client.


## Scoped durable pull consumer fixture (#192)

The same disposable broker contract provisions an admin-managed durable
pull consumer named IDENTITY in each independent tenant account. It is
filtered to that account's identity event subjects. Dedicated consumer
credentials permit only the exact durable pull API, ACK subjects for that
stream/durable and the consumer's own reply inbox. Producer and consumer
permissions are distinct; consumers cannot publish domain events, manage
the stream or consumer, pull another durable, subscribe to event subjects
or another principal's inbox. Each account has its own durable state even
when stream and consumer names coincide.

The fixture uses explicit ACKs, a two-second acknowledgement wait, five
delivery attempts, one pending ACK, one waiting pull, a one-message batch
and a four-second maximum pull expiry. These are integration values, not
production tuning. The contract requests one message at a time and
requires a server response to the ACK request. It confirms the first
event, deliberately leaves the second unacknowledged, restarts the
broker with its original volume, and requires redelivery of the second
event without replaying the confirmed event. It also checks the other
tenant's independent payload and ACK floor. Acknowledging a message does
not delete it from a limits-retention stream.

An ACK confirms broker delivery state, not the domain transaction.
Consumers sharing the same scoped credential can acknowledge messages
for that durable; credentials and deployment isolation remain critical.
The consumer must commit an idempotent inbox/domain transaction before
acknowledging the event. Delivery remains at-least-once. A bounded
delivery count alone does not provide a dead-letter workflow. The
fixture does not implement that workflow, production TLS/authentication,
a Rust transport, a durable inbox or application authorization.


## Rust JetStream scope and acknowledgement boundary (#193)

The dependency-free `r_suite_messaging::jetstream::JetStreamBoundary`
binds one trusted organization/application scope. It prepares an
immutable publish request with the canonical subject, envelope bytes,
`Nats-Msg-Id` and `Nats-Expected-Stream` (EVENTS, matching the isolated
fixture). Foreign scopes are rejected before creating a request.
Reconstructing a request from the same immutable persisted event
produces the same subject, message ID and bytes.

A publish receipt requires a successful broker acknowledgement already
correlated to the request by the future client, the exact expected
stream and a nonzero sequence; a duplicate acknowledgement is still
broker acceptance. No confirmed response is an uncertain outcome,
not proof of rejection. The client must reject explicit broker errors,
bound its waits, and retry using the original event. Debug output
does not expose subject, payload or event identifier.

On receive, the canonical envelope and route must match, and both must
also belong to the independently configured scope. This is consistency
checking, not authentication or domain authorization. The future client
must use scoped broker credentials, bind acknowledgements to deliveries
and acknowledge only after the durable inbox/domain transaction.
There is no network client, automatic retry, production wiring or
exactly-once guarantee in this module.

Run `cargo test --locked -p r-suite-messaging`. The messaging CI job
runs focused formatting, locked unit/contract tests and Clippy before
the real NATS fixture; the existing full workspace matrix remains.
The reviewed client dependency/lock/security/license proof is a
separate adoption gate.


## Isolated client dependency probe (#194)

The upstream [async-nats v0.53.0 manifest](https://github.com/nats-io/nats.rs/blob/async-nats/v0.53.0/async-nats/Cargo.toml)
declares Rust 1.89.0 and Apache-2.0. The probe pins this version exactly
with defaults disabled and only `jetstream`, `ring` and `server_2_12`
enabled. No optional chrono, WebSocket, KV or object store feature is
requested. Transitive features and compatibility still require evidence.

Run from the tracked checkout with Python 3.12+ and pinned Rust:

```sh
python3 -m unittest discover -s tests -p test_nats_probe.py
python3 scripts/probe_nats.py --bundle /tmp/rsuite-nats-candidate
```

The output directory must be new and outside the checkout. The probe
uses a disposable Git archive, patches only its messaging manifest,
resolves and checks the messaging package, rejects unexpected sources,
changed seed checksums, removed/replaced seed packages and extra local
packages, and rechecks with `--locked`. The bundle preserves the
candidate manifest, lock, SHA-256 fingerprints and declared dependency
license/MSRV metadata (or rejection evidence). The separate NATS client
candidate workflow preserves this bundle even on a failed resolution.
It never changes the live Cargo manifests or lockfile.

This is not a full-workspace security proof. An exact cross-platform
replay, selected dependency graph, strict RustSec audit (including the
existing baseline blockers #153), coordinated PostgreSQL-only seed
compatibility and owner-approved license review (#47) must precede
adoption. A failed gate does not authorize upgrading the pinned Rust
toolchain, dropping lock checks or waiving advisories. No runtime
connection or deployment is introduced by this probe.


## Exact client candidate replay and security gate (#195)

The NATS candidate workflow resolves once on Linux and publishes the
candidate lock fingerprint as a job output. All three OS runners download
the same manifest/lock/report artifact; each verifies the source commit,
baseline lock hash, expected manifest bytes, candidate SHA-256, registry
package identities and complete declared license inventory before running
locked messaging checks and tests in a disposable archive. Fresh Cargo
metadata must match the recorded inventory and license delta. No runner
may re-resolve the candidate or alter the checkout.

The audit job consumes the same fingerprint and lock bytes, runs pinned
cargo-audit 0.22.2 with `--deny warnings` outside the checkout, and preserves
the scanner exit code and JSON output even when the gate fails. Baseline
findings from #153 are not exempted. A successful replay is independent
of a successful security audit; neither grants license approval.

For a new bundle from the same commit:
```sh
python3 scripts/probe_nats.py --validate-bundle /tmp/rsuite-nats-candidate --fingerprint <sha256>
python3 scripts/probe_nats.py --audit-bundle /tmp/rsuite-nats-candidate --fingerprint <sha256> --evidence /tmp/nats-audit.json
```

The audit requires the pinned scanner on PATH. The artifact and fingerprint
must come from the same resolve job; never substitute a newly generated
lock. This proof targets the messaging package, not the combined
PostgreSQL-only workspace adoption; that remains a separate gate.


## Combined PostgreSQL-only/NATS proof (#196)

The separate combined workflow reproduces the disposable PostgreSQL-only
workspace seed (#184–187), checks the seed lock, source commit, transformed
source hashes and metadata against its recorded evidence, and adds only
the pinned minimal async-nats candidate to its messaging manifest.
The combined guard rejects forbidden SQLx backends and RSA, any removed
seed package, changed retained checksum, unexpected local package or
non-registry dependency. It checks the full workspace with all targets
and features under `--locked`, records the all-target selected graph
and checks that async-nats 0.53.0 is selected.

Artifacts preserve exact seed/candidate lock bytes, seed review,
candidate manifest, graph, dependency and declared license/MSRV inventory,
fingerprints and rejection evidence. A separate pinned RustSec scan
consumes the exact combined lock and fails on vulnerabilities or warnings.
No advisory exemption is allowed. The original workspace is untouched.
This candidate does not include WebAuthn, is not a production client and
does not establish license approval or authorization to adopt either
dependency. The owner-reviewed adoption gate (#47/#153) remains distinct.


## Scoped real Rust producer candidate (#197)

The combined proof first resolves the full disposable PostgreSQL/NATS
workspace and uploads its exact lock and metadata. The producer fixture
then adds only a local Tokio development dependency edge (Tokio is already
locked); offline Cargo metadata must leave every other lock entry and
edge unchanged. The derived test lock is preserved separately and never
substituted for the combined audit input.

The candidate adapter in `probes/nats-producer/producer.rs` accepts a
client authenticated by its caller and one trusted scope, uses the typed
boundary to construct the canonical request, supplies the message ID and
expected stream headers, and requires a correlated broker acknowledgement.
A three-second outer timeout bounds send and acknowledgement together.
Errors are redacted and treated as unconfirmed, not proof of rejection.
The adapter does not retry, provision streams or authorize the connection
itself. The test uses only dedicated loopback fixture credentials.

The real test verifies accepted and duplicate receipts, cross-scope
rejection, full-stream rejection, wrong-tenant credentials and the
administrator-observed exact retained event bytes in both accounts.
The Rust sources are copied into the disposable candidate only; the
ordinary messaging crate and runtime manifests remain dependency-free.
This is not a production connection policy or deployment. Consumer,
outbox, inbox, authentication/TLS provisioning and owner-approved
dependency adoption remain separate.


The pinned client uses a multiplexed response subject of the form
`_INBOX.<producer>.<connection-token>.<request-token>`. The test-only
producer ACL permits both the original one-token replies and this exact
two-token depth, only under that producer's own prefix. An explicit deny
on deeper descendants is necessary: NATS can accept an overlapping
wildcard subscription and deliver outside the positive allow patterns.
The integration regression subscribes to the overlapping wildcard and
checks actual delivery of an allowed message and suppression of the
deeper message. Other producer prefixes and global inbox subscriptions
remain forbidden.


## Scoped real Rust consumer candidate (#198)

The candidate consumer uses the admin-created EVENTS/IDENTITY durable
and a single explicit response inbox per no-wait pull, avoiding the
multiplexed subscription and consumer management permissions. It validates
the envelope, subject and independent configured scope before returning
a delivery. The private ACK target must match the fixture's legacy
no-domain ACK subject and contain valid numeric delivery metadata.
A delivery retains the originating client and may be explicitly consumed
by `acknowledge` only after a durable domain/inbox transaction. Drop never
sends an ACK. A bounded request must receive an empty, status-free ACK
confirmation on the exact reply inbox; failures are uncertain outcomes.
A no-wait 404 is distinct from other failures.

The isolated test uses the producer's persisted events, provisions the
durable through fixture admin credentials, explicitly confirms the first
delivery, leaves the second unacknowledged, verifies its redelivery with
the same event ID and higher delivery count, rejects a mismatched scope,
and checks the actual durable ACK floor and pending counts. The fixture
does not establish an inbox transaction or exactly-once processing;
there is no automatic polling/retry, production deployment, or support
for domain/account-hash ACK formats yet.


## Pure transactional outbox lifecycle (#199)

The dependency-free `outbox` module models a single immutable scoped
event. A new record is pending until its due time. A claim grants an
exclusive lease for 1–300 seconds, advances a monotonically increasing
signed-bigint-compatible generation and returns a private scope/event/
generation token. An expired lease can be reclaimed at its exact expiry;
stale or foreign tokens cannot release or complete a newer claim.
The caller supplies trusted positive epoch seconds bounded by signed
bigint; time before claim and invalid durations are refused without
mutation. Release sets an explicit retry due time no earlier than now.
Completion requires a current unexpired claim and a successful correlated
broker receipt matching both event ID and scope; a duplicate receipt
also confirms broker acceptance. Published is terminal. Event bytes
remain unchanged through retries and debug output redacts identifiers
and payloads.

This is a pure state contract, not durable storage or a worker. A future
PostgreSQL adapter must insert the immutable envelope in the same
transaction as the domain change, preserve generation across restart,
claim atomically using a trusted database clock, fence every update by
scope/event/generation and expiry, and reject reused IDs. Never hold a
database transaction open during network publication. An expired or
unconfirmed publish can be retried with the same event bytes and ID;
broker deduplication has a finite window, so the durable inbox remains
necessary. Bounded retry/DLQ, durable state rehydration, role-specific
database privileges and real crash/concurrency tests are subsequent
increments.


## Isolated PostgreSQL outbox candidate (#200)

The reviewed SQL experiment in `probes/postgres-outbox/schema.sql`
runs in two disposable organization databases, each with a single
organization marker and an identity-schema outbox. The frame constraints
check bounded size, magic, event ID, organization ID and identity app
tag; full canonical decoding and scope-bound receipt validation remain
Rust adapter responsibilities. The immutable event ID is unique within
the database. The domain change and insertion must share a transaction.

Claim uses a database clock, one due row and
`FOR UPDATE SKIP LOCKED`. Each claim increments a signed bigint fencing
generation and leases for 1–300 seconds. Expired claims can be recovered
without changing the original bytes. Release and completion are
conditional on organization, ID, current generation, leased state and
unexpired deadline. Completion records a positive bigint broker sequence;
published events cannot be claimed again. Release accepts an explicit
0–86400 second delay; this is a fixture bound, not a retry policy.
An adapter must reject broker sequences outside PostgreSQL bigint range
and must not hold its claim transaction across network I/O.

Run `python3 scripts/test_outbox_postgres_candidate.py` against its own
disposable PostgreSQL 17.12 Docker container. The contract checks atomic
rollback and commit, wrong tenant/application and duplicate ID rejection,
concurrent claims, expiry recovery, stale lease rejection, exact retained
bytes and terminal completion. The fixture owner is trusted and can
simulate expiry by changing the deadline; the test does not assert
immutable columns or state against arbitrary owner SQL.

The candidate is deliberately outside the production migration registry.
No existing migration, runtime role grants, live Cargo manifest or lock
is changed. A subsequent increment must review application/relay role
ACLs and immutable column boundaries, durable Rust transaction adapter,
organization schema release and crash/restart contracts. No worker or
durable inbox is deployed.


## Outbox writer and relay privilege boundary (#201)

The separate fixture-only `probes/postgres-outbox/roles.sql` installs
distinct per-database writer, relay and no-login routine-owner roles
using the disposable bootstrap administrator. Only the writer has
INSERT on the three immutable outbox columns (organization ID, event ID
and frame). It can insert the fixture domain change in the same
transaction, but cannot select, update, delete, truncate or supply
publication state, and cannot execute relay routines. Domain permissions
in a real application require their own review.

The relay has schema USAGE and EXECUTE on exactly the three reviewed
claim/release/complete functions, not direct table or domain privileges.
Those routines are SECURITY DEFINER with fixed pg_catalog search_path
and qualified table references. Their per-database non-login owner has
SELECT and UPDATE on the six mutable lifecycle columns only, no
immutable-column UPDATE, schema CREATE or table ownership; neither
service role may SET ROLE to it. PUBLIC execution is revoked. The
existing trusted fixture owner retains maintenance access. Each login
is granted CONNECT only on its own organization database among the
two fixture databases; this is not a production cluster-wide CONNECT
policy.

The real contract runs transactions and forbidden SQL as the actual
separate logins, verifies SQLSTATE 42501 for rejected operations, checks
cross-database denial, runs the relay lifecycle and verifies exact
published frame and catalog routine security metadata. The relay is
trusted to validate the correlated broker receipt before invoking
completion; the database does not authenticate broker acknowledgements.
No live role provisioning, router ACL allowlist, migration registry
change or production SECURITY DEFINER deployment is introduced. Review
of the production role hierarchy, credential lifecycle and Rust
repository remains required.


## Scoped SQLx outbox repository candidate (#202)

The candidate in `probes/postgres-outbox/repository.rs` uses the existing
SQLx PostgreSQL API and typed messaging envelope/receipt. It accepts a
trusted identity application scope and separate caller-authenticated
writer/relay connections. Enqueue binds the canonical envelope and IDs
to parameterized SQL in the caller's existing transaction; the caller
must roll back on failure. Duplicate IDs are rejected, not overwritten.
The adapter does not independently verify the connection's database role,
marker or ACL; production routing must supply those guarantees.

Claim opens a short transaction, calls the scoped claim function and
checks the row organization, event ID, positive generation and full
canonical frame before committing. A corrupt row rolls the claim back;
it needs operator remediation or a future quarantine policy rather than
silent loss. No database transaction spans network I/O. A private
claimed-event handle carries the persisted frame and generation.
Release validates the scope and delay; completion requires a correlated
receipt with the same scope and event ID and a positive signed-bigint
sequence. Conditional SQL rejects stale or expired leases. Neither
completion nor broker acceptance guarantees consumer processing.

The real test uses the distinct writer and relay logins, proves
rollback and commit of both domain effect and event, duplicate rejection,
expiry recovery with identical bytes, stale lease and mismatched receipt
rejection, terminal completion and rollback on a malformed persisted
frame. The fixture owner alone simulates expiry and corruption.
The runner copies the source into a disposable Git archive, adds only
the local messaging development dependency to the PostgreSQL crate and
checks the parsed lock against the original plus exactly that edge.
The ordinary Cargo manifests and lock remain unchanged. The messaging
CI job has a longer deadline for compilation of the SQLx test.
No live migration, pool identity policy, relay worker or durable inbox
is introduced.


## Organization schema release 3 (#203)

The reviewed outbox schema is now registered as immutable identity migration 0003 in the PostgreSQL platform. The migration adds uniqueness to the singleton organization marker so the outbox foreign key is enforceable, and installs only owner-controlled table and SECURITY INVOKER functions. The prior fixture remains separate, including its experimental role ACLs and SQLx adapter. Runtime grants, SECURITY DEFINER deployment, pool verification, and relay wiring are not adopted. Existing organization upgrade compatibility requires stopping/draining older binaries and applying the fleet upgrade before routing on release 3. No production migration has been executed by this change.


## Combined remediated PostgreSQL + Serde + NATS candidate (#209)

The Serde remediation under #208 resolved the exact triplet at 1.0.228
in a disposable PostgreSQL-only workspace (204 packages, candidate
SHA-256 7772dd60349d7f74c5c4b3081a1b93138ca0f2d5909d7cfbfaa859386106a38f).
Run 48185957641 audit job 147901578836 passed strict RustSec; Windows
and macOS replay passed. Linux real catalog replay was still running
when this evidence was recorded.

The combined NATS workflow now starts with the remediated Serde seed.
The explicit --serde-seed mode validates the original committed lock,
PostgreSQL transformation, exact three-package Serde delta, commit and
source/license metadata, including the candidate API manifest. It
preserves the full seed bundle with the combined artifact and rechecks
that chain before strict audit. The original seed mode remains available
for historical diagnostics, not as a substitute for this gate.
The existing pinned async-nats 0.53.0 graph checks and real scoped
producer/consumer contracts are retained. The candidate must preserve
all remediated seed identities/checksums and exclude unrelated database
drivers. The combined audit must independently pass on that exact lock.
No production dependency, manifest, role or migration change is made.
Owner-reviewed coordinated adoption (#47/#153) remains required.


## Isolated durable inbox transaction contract (#210)

The owner-only candidate `probes/postgres-inbox/schema.sql` stores
an immutable receipt keyed by organization, identity application
(the private schema and frame tag), stable consumer name and event ID.
A caller begins a READ COMMITTED transaction, registers the exact
canonical frame, applies its local domain effect only when the routine
returns 'new', and commits both. 'duplicate' means the same persisted
frame and no additional effect; a changed frame with the same key
raises an identity collision. Broker acknowledgement belongs strictly
after commit, outside the database transaction.

The VOLATILE invoker routine inserts with ON CONFLICT DO NOTHING and
reads the existing row in a subsequent statement. The unique constraint
serializes duplicate deliveries: after a winner commits, a concurrent
delivery sees the same receipt; after rollback, a contender can insert
and apply the effect. Other isolation modes fail closed. The integration
fixture observes the contender's actual lock wait, tests both commit
and rollback outcomes and checks independent handlers/organizations,
lost-ACK replay, invalid scope and immutable frame collision. Existing
outbox writer/relay roles have neither inbox table access nor function
execution. The fixture uses disposable PostgreSQL 17.12 and no real
broker ACK; a future adapter must bind the trusted consumer identity,
fully decode the canonical frame and commit before sending confirmed
ACK. SQL checks only the bounded frame header and identity, not all
canonical encoding. This contract does not cover external side effects,
retention/cleanup, poison handling, production grants or schema release.
Receipts must not be pruned while replay can still occur.


## Scoped Rust inbox repository candidate (#211)

The isolated SQLx repository validates the complete canonical envelope,
exact subject, trusted Identity scope and stable consumer name before
opening a database transaction. It checks the organization marker on
the actual connection, invokes register_inbox, and calls the supplied
DB-local effect only for a new receipt. An identical duplicate returns
a separate disposition without executing the handler. A conflicting
frame, malformed route/frame, wrong organization, database failure or
handler failure does not yield a receipt. A final SQL health check
also rejects a transaction aborted by an ignored handler statement error.
The transaction is rolled back on failure; a committed receipt is
constructed only after successful commit. Its debug output omits IDs,
consumer name and frame.

The callback is trusted application code and must not manage the
transaction, change connection privileges or perform external effects.
The marker check is not a full role/ACL or catalog admission verifier.
The isolated fixture uses owner connections and a denied writer login;
production enrollment, per-connection pool validation, and confirmed
broker ACK remain separate gates. The fixture verifies the external
dependency graph is unchanged except for one local test dependency
edge in a disposable checkout. No production schema, manifest or lock
is modified. A receipt can inform a later ACK boundary but is not
itself an acknowledgement.


## Combined PostgreSQL inbox / JetStream commit-before-ACK (#212)

The isolated coordinator accepts an actual scoped delivery, a trusted
DB-local handler and the inbox repository bound to the fixture durable
IDENTITY (receipt consumer name identity). A different consumer binding
is rejected before any transaction. It invokes the inbox repository
with the delivery's canonical subject/frame; only a successfully
committed receipt matching the actual delivery scope, event ID and
consumer yields a private PendingAck handle. A confirmed ACK consumes
that handle. Dropping it performs no acknowledgement; transaction
errors return no handle and leave the delivery unacknowledged.

The combined fixture uses actual PostgreSQL and JetStream with two
isolated tenant databases and NATS accounts. It rejects a wrong tenant
database, rolls back a failed handler, commits the next delivery,
drops the ACK handle (simulated commit/ACK crash window), then confirms
the redelivered duplicate without invoking the handler. It also tests
a mismatched consumer binding and identical event IDs in independent
tenant databases, counts exact durable effects/receipts, and verifies
broker ACK floors and no pending messages. The combined fixture lock
adds only local Tokio and PostgreSQL facade test dependency edges;
external package records must be unchanged. The production workspace
manifest and lock, schema and roles remain unchanged. This is not a
process-kill test, a guarantee of external effects, a production pool
authorization boundary, or the final retry/DLQ policy. The existing
low-level candidate consumer still exposes its ACK method; callers
must use the coordinator for this transaction contract.


### Combined fixture isolation correction (#212)

The initial combined GREEN attempt failed on producer publish, before
the inbox contract, because the earlier producer fixture had filled the
two-message discard-new stream. The inbox test now uses a fresh broker
with the same limits and permissions. Both independent tenant streams
start at sequence 1. No capacity, retention, deduplication or ACL
restriction is weakened. Both broker containers and the database are
removed in the fixture cleanup path.

## Bounded failure decisions (#213)

The dependency-free retry module matches the reviewed durable maximum
of five deliveries. Only trusted counts 1 through 5 are accepted;
zero and greater counts fail closed. Transient failures on deliveries
1–4 yield delays of 1, 2, 4 and 8 seconds. Permanent failures require
quarantine immediately; a transient failure at the last delivery
requires quarantine with reason Exhausted. An uncertain commit may
be retried only through the durable inbox; at the final delivery it
requires reconciliation instead of automatic discard. This is a
decision contract, not a transport operation. No decision authorizes
an ACK or TERM before durable handling or quarantine has succeeded.

The delay schedule is a deterministic initial policy, not operational
SLA tuning. No actual delayed NAK, quarantine schema, advisory handling,
retention policy or external effect guarantee is implemented here.
JetStream's max-deliver limit alone does not establish a durable DLQ;
the exhausted/uncertain cases must remain discoverable for recovery.


## Durable quarantine and exclusive terminal decisions (#214)

The disposable identity inbox candidate now includes an owner-only
event_quarantine table. It retains the bounded original frame, tenant,
consumer, event ID, positive broker stream sequence, first delivery
attempt (1–5), terminal reason and database timestamp. Permanent
failures may be quarantined on any valid attempt; exhaustion is
accepted only on attempt five. A commit-uncertain decision must
instead be reconciled, not automatically quarantined.

The registration routine is idempotent on the same scoped event,
frame and stream sequence. It preserves the first classification and
attempt even if a later valid delivery receives a different terminal
classification. A changed frame or stream sequence with the same
key is rejected rather than silently overwritten. No delete, reset,
or replay operation is introduced.

Inbox and quarantine registration share the same transaction-scoped
PostgreSQL advisory lock derived from the canonical scoped key. In
READ COMMITTED, each checks the opposite table after acquiring the
lock. An opposing committed terminal outcome is rejected; rollback
allows the contender to proceed. Hash collisions only serialize
unrelated keys. The integration contract observes actual lock waits
for both directions and commit/rollback outcomes. The earlier inbox
duplicate and atomic effect tests remain in the suite.

This is an isolated SQL routine boundary, not a database-wide
constraint against a trusted owner bypassing the routines with
direct DML. Existing outbox roles receive no quarantine permissions.
The candidate still requires trusted broker metadata, full Rust
canonical decoding, a production privilege boundary, durable
quarantine receipt integration and confirmed terminal ACK. Invalid
raw frames and exhausted broker deliveries that never reach this
routine require a separate recovery path. No operational migration
or dependency changes are introduced.


### SQL candidate correction (#214)

The first quarantine schema failed to load with SQLSTATE 42601 due
to a malformed text replacement at the consumer regex anchor. The
corrected source contains exactly one inbox registration routine,
one quarantine registration routine and the shared key lock. Both
terminal routines check the opposite table after acquiring the lock.
The real PostgreSQL and combined broker contracts must pass again.

## Rust quarantine commit receipt (#215)

The candidate InboxRepository exposes quarantine alongside process.
It accepts only a Quarantine action derived from the typed delivery
attempt and failure policy; retry and uncertain-commit reconciliation
are rejected. Positive stream sequence must fit PostgreSQL bigint.
Both paths validate the canonical envelope, subject, trusted scope
and actual database organization marker. Unique violations map to
Collision; opposing terminal outcomes map to TerminalConflict.
Quarantine never invokes the domain handler. It returns a private
QuarantineReceipt only after commit, distinguishing Stored from
Duplicate, retaining scoped event identity, consumer and stream
sequence; debug output hides those values and the payload. Original
reason and attempt remain in the SQL row, not overwritten by retry.

Broker sequence and attempt are still trusted inputs to this
repository, not authenticated by it. A future coordinator must bind
them to the actual delivery before a terminal acknowledgement.
No malformed-frame recovery, delayed NAK, exhaustion reconciler,
production grant or operational migration is included.


## Quarantine commit-before-terminal-ACK (#216)

The candidate coordinator exposes quarantine_delivery for the fixed
IDENTITY durable. It derives the bounded attempt and stream sequence
from the actual scoped Delivery and passes its canonical envelope
to the quarantine repository. A trusted caller classifies the
failure; the repository rejects retry or reconciliation decisions.
Only a committed quarantine receipt matching the event, scope,
consumer and actual stream sequence yields a private
PendingQuarantineAck. Its acknowledgement consumes the handle and
uses the existing confirmed +ACK protocol, not TERM. Dropping the
handle leaves the delivery unacknowledged.

The real combined contract fills the remaining slot in each bounded
tenant stream. Tenant A rejects a nonterminal decision, wrong database
and wrong durable binding, commits a permanent quarantine on delivery
four, drops the ACK handle and confirms the duplicate on delivery
five without overwriting the first reason or attempt. Tenant B
rejects quarantine on the first four transient failures and records
exhaustion on delivery five. The fixture checks the exact persisted
frame and broker sequence, unchanged inbox effects, confirmed ACK
floors and no outstanding deliveries. Stream limits and ACLs are
unchanged.

This does not implement delayed NAK, automatic failure classification,
automatic reconciliation of an already quarantined delivery,
malformed-frame recovery, stream recreation identity, or recovery
when the last delivery expires before a durable outcome. A trusted
caller must select the correct terminal path and use the coordinator
instead of the low-level ACK API. No production migration, grant,
dependency or operational configuration changes are introduced.


## Policy-bound delayed NAK (#217)

The candidate Delivery::retry consumes the actual broker delivery and
derives the delay from its trusted delivery count and the pure retry
policy. For a retryable decision it sends the JetStream delayed NAK
payload with a bounded delay in nanoseconds (1, 2, 4, 8 seconds).
Publish and flush share a three-second timeout. Successful flush
does not establish JetStream acknowledgement of the NAK; transport
failure is uncertain, and the caller must await broker redelivery.
There is no terminal ACK, implicit retry loop or database effect.

A permanent, exhausted, uncertain-final or invalid attempt decision
returns NotRetryable with the original delivery and sends nothing,
allowing the caller to choose the appropriate durable terminal path.
Commit uncertainty must be replayed through the inbox, never by
blindly repeating an external effect.

The combined fixture measures elapsed time across real delayed
redeliveries, verifies the same frame and stream sequence, exact
delivery counts, no extra inbox effects or quarantine records, and
rejects terminal retries before committing final quarantine. The
five-delivery and two-message stream bounds and existing ACLs are
unchanged. This remains an isolated candidate: failure classification,
automatic reconciliation, durable recovery after final delivery
expiry, and production transport/pool admission remain separate.


## Scoped terminal outcome reconciliation (#218)

An exhausted or uncertain delivery must not imply that its domain
effect failed. The isolated reconcile_inbox routine and typed
InboxRepository::reconcile observe Missing, Applied or Quarantined
under the same transaction key lock used by both terminal writers.
They validate the canonical key and frame, tenant marker and positive
signed stream sequence. An applied receipt attests exact frame bytes;
it does not store or attest broker sequence. A quarantine receipt
requires both exact frame and exact sequence. Conflicting bytes or
quarantine sequence are collisions; simultaneous applied and
quarantined rows are a terminal conflict rather than success.

The observer waits for any in-flight terminal writer, then sees the
committed result or absence after rollback, using READ COMMITTED and
a volatile invoker routine. It writes no terminal receipt and invokes
no domain handler. Missing is an observation at the lock boundary,
not a reservation, proof of permanent failure or permission to ACK.
Future recovery must use the existing exclusive terminal routines
when creating an outcome. No new privileges are granted; the
owner-only fixture checks denied existing outbox roles.

This is the database reconciliation primitive, not an exhausted
JetStream message discovery mechanism. Durable advisory capture,
authenticated retained message fetch, stream incarnation identity,
malformed-frame recovery and the actual final-delivery expiry
recovery contract remain separate. No operational migration,
dependency, ACK or broker configuration changes are introduced.


## Persisted exhaustion discovery (#219)

The isolated broker fixture now captures the exact
$JS.EVENT.ADVISORY.CONSUMER.MAX_DELIVERIES.EVENTS.IDENTITY subject
in a separate file-backed EXHAUSTION stream per tenant account.
It retains at most eight advisories, 64 KiB total, 4 KiB per
message, discard-new and no age-based expiry. The existing EVENTS
stream and five-delivery limit are unchanged. The recovery identity
can request retained messages only from EVENTS and EXHAUSTION and
subscribe only to its own response inbox; it cannot publish
events/advisories, pull, ACK, delete, purge or administer streams.

The fixture lets five real deliveries expire without ACK, captures
the resulting advisory, restarts the broker on the same volume and
discovers the exact retained source frame via the stream sequence.
The discovery helper checks the advisory subject, type, stream,
durable, delivery count and positive signed sequence, verifies the
retained response sequence and bounded base64 data, and validates
canonical frame/route and trusted tenant scope. Both accounts have
independent sequence spaces. Missing evidence and mismatched scope
fail closed. No terminal decision, acknowledgement or write is made.

This is a Python integration discovery candidate, not an operational
recovery worker or a proof that every advisory is retained. The
bounded advisory stream can fill; retention/checkpointing, stream
incarnation binding, trusted administrative configuration, recovery
after missing advisory or source data, and reconciliation into a
durable terminal outcome remain required. Fixture credentials
and permissions are not production grants. No live dependency or
configuration changes are introduced.


### Exhaustion fixture correction (#219)

The initial GREEN attempt stopped on malformed negative PUB commands:
a zero-length payload still requires its terminating CRLF before
PING. The fixture now emits the complete wire frame and continues
to require an actual permissions violation, without weakening ACLs.

## Atomic exhausted event resolution (#220)

The isolated resolve_exhausted routine composes reconciliation and
quarantine registration inside one transaction. The reconciliation
key lock stays held until the transaction ends. Exact existing inbox
or quarantine evidence is preserved; only Missing registers a new
exhausted quarantine (attempt five). A conflicting frame, mismatched
quarantine sequence or ambiguous terminal state fails closed. The
Rust repository validates the canonical frame and actual tenant
marker and returns AlreadyApplied, AlreadyQuarantined or Stored
only after successful commit. There is no domain handler invocation,
broker ACK, requeue or deletion.

The real SQL contract checks rollback and competing terminal
writer commit/rollback; the Rust contract checks repeated resolution,
first classification preservation and wrong tenant/role rejection.
The caller must supply trusted retained exhaustion evidence: this
method alone does not authenticate advisory provenance or the stream
incarnation, and must not be used for a mere transient failure or
unproven missing receipt. Connecting the discovery helper to this
repository, durable advisory checkpointing, retention saturation and
process-crash recovery are still required. No operational migration,
dependency, configuration or grants are changed.


## Rust discovery-to-resolution candidate (#221)

ScopedRecovery uses an authenticated fixture account's GET-only
client to retrieve the exact retained max-delivery advisory and
source message. It checks the fixed subject, type, stream, durable,
five-delivery count, positive signed sequence, exact response
sequence, bounded JSON/base64 and complete canonical envelope.
Only discovery constructs RetainedEvidence, which binds the event
and stream sequence and accepts only the identity repository
consumer. Resolution reuses the atomic PostgreSQL exhaustion
routine; it cannot ACK, requeue, delete or invoke a domain handler.

The combined fixture uses a separate exhausted broker and both
tenant databases, exercises wrong scope/pool, wrong durable,
missing evidence and repeated discovery, and verifies that a
missing outcome becomes quarantined while a simulated prior
committed effect remains applied. It checks retained broker
messages and advisories are not deleted. The earlier #219 test
separately verifies broker restart on the same volume; this new
Rust contract does not itself simulate a process crash. Existing
locked base64 and serde_json packages are added only as local
fixture test edges alongside Tokio and the PostgreSQL facade.
The original production manifest and exact combined external
dependency graph remain unchanged.

Account authentication and reviewed fixed stream configuration are
trusted fixture assumptions, not a production TLS/credential or
stream-incarnation attestation. A retained advisory does not
identify a stream recreated under the same name. Durable checkpoint,
saturation handling, stream incarnation binding and actual crash
recovery remain open. No operational configuration, privileges or
migrations are introduced.


## Pinned recovery topology (#222)

ScopedRecovery now requires the trusted administrator's expected
creation identities for EVENTS, EXHAUSTION and the IDENTITY durable.
It checks exact server-created values, stream subjects, consumer
filter, explicit ACK and five-delivery limit before and after
discovery and immediately before resolving retained evidence.
Evidence is bound to the same pin and scope; the standalone
RetainedEvidence::resolve entrypoint is removed. Only the scoped
recovery instance can pass it to the repository. The fixture
recovery account receives exactly three additional read-only INFO
subjects and no mutation authority.

The combined fixture records expected pins through a separate
trusted administrator connection. After the ordinary recovery test,
the administrator recreates the durable, then the source stream
with a different frame at sequence one, then the advisory stream.
The old pin must be rejected in each isolated case. Refreshed
partial pins in these negative tests are test-only, not an
operational repinning procedure.

Creation timestamps are server identity markers, not cryptographic
proofs. The administrator must persist reviewed pins at provisioning,
serialize replacement against all active discovery/resolution,
and rotate or drain the advisory stream with the source/durable.
Never repin a replacement while old advisories are still eligible.
The INFO checks and PostgreSQL commit are not a cross-system atomic
fence; concurrent administrative mutation or restore of the same
creation metadata is outside this proof. A durable checkpoint tied
to an approved incarnation, explicit rotation protocol and
process-crash recovery are still required. No operational
configuration, migration or dependency changes are introduced.


## Atomic incarnation-bound recovery checkpoint (#223)

The owner-only candidate adds recovery_checkpoint and recovery_journal.
The checkpoint must be explicitly enrolled for a tenant and consumer
with the three approved creation identities and initial cursor zero.
No implicit enrollment or automatic repinning is performed. A new
advisory must be exactly last_advisory + 1; gaps, missing enrollment
and stale pins are rejected. The journal stores the exact advisory
sequence, source sequence, event ID, original frame and first
resolution outcome. Historical replay is accepted only when the
journal and current terminal evidence match; a collision or missing
terminal evidence fails closed.

resolve_checkpointed locks the checkpoint row before calling the
existing terminal resolution routine. The terminal outcome, journal
record and cursor advance commit or roll back together. The checkpoint
row serializes competing workers; the existing event lock protects
against competing normal inbox/quarantine writers. Callers must acquire
locks in this order and not enter the checkpoint routine while holding
an event key lock. The integration contract covers rollback, gaps,
pin and frame collisions, cross-tenant scope, denied roles and
actual concurrent commit/rollback contention.

The journal is append-only through the reviewed routine, not against
direct trusted owner DML. It intentionally retains a full frame for
exact replay validation and is not yet a bounded operational retention
scheme. The SQL caller supplies trusted broker evidence; Rust
discovery-to-checkpoint wiring, durable provisioning/rotation, advisory
cleanup/saturation and process crash proof remain separate. No broker
ACK, deletion, automatic topology rotation or live migration/ACL
change is introduced.


## Rust recovery checkpoint integration (#224)

The scoped recovery worker now binds the actual retained advisory
sequence to private RetainedEvidence alongside the source event
sequence, canonical envelope and administrator-approved incarnation.
ScopedRecovery::resolve uses only InboxRepository::resolve_checkpointed
for authenticated discovery evidence. It does not use the older
uncheckpointed resolution primitive, which remains a lower-level
isolated repository contract. The terminal result and cursor commit
together, and an exact historical replay returns Duplicate.

ScopedRecovery::next_advisory checks the reviewed broker incarnation,
repository scope, actual database marker and enrolled checkpoint pin.
It reads the next contiguous sequence from durable state with checked
arithmetic. The returned sequence is not a reservation: the resolving
transaction rechecks the cursor. Missing broker evidence cannot advance
it. The real combined fixture explicitly enrolls both tenant cursors,
rejects missing enrollment, mismatched pins and wrong tenant pools,
resolves a missing outcome and preserves an already-applied outcome,
and constructs a fresh worker to verify restart from sequence two
without additional effects or journal entries.

This tests a fresh worker instance, not a killed operating-system
process. Trusted owner SQL in the isolated test deliberately tampers
with the pin to verify refusal; production enrollment and rotation are
not implemented. The worker has no broker ACK/delete/requeue authority.
No live migration, dependency or operational grants are introduced.
Bounded retention, topology rotation and actual process-crash proof
remain separate.


## Actual recovery process crash window (#225)

ScopedRecovery::recover_next performs a single bounded recovery step:
read the durable next advisory, discover the exact retained evidence,
and resolve through the atomic checkpoint transaction. It keeps no
in-memory cursor and never ACKs or mutates the broker. Missing evidence
returns an error without advancing progress; competing workers still
rely on the checkpoint row and exact replay journal.

The Linux combined fixture exhausts a second real event in tenant A's
remaining source stream slot. A separately compiled Rust test
executable is launched directly as a child (not killed through Cargo).
A fixture-only AFTER UPDATE trigger blocks the transaction after the
checkpoint update on a held PostgreSQL advisory lock. The parent
observes an actual backend lock wait, sends SIGKILL to the child,
releases the barrier, waits for the database connection to disappear
and checks the original cursor, journal, quarantine and effect count.
The backend may notice socket loss only after the lock is released;
no client COMMIT can follow the killed process.

A new child then runs the same recovery step, writes a fixture marker
only after successful commit, and is killed while waiting. A third
fresh process resumes from the next committed sequence, verifies the
exact historical duplicate and refuses to advance on missing evidence.
The fixture checks exactly one new journal/quarantine row, unchanged
application effects, unaffected tenant B and retained broker evidence.
The trigger and marker are fixture-only, not production fault hooks.

This proof covers worker process death around PostgreSQL commit, not
database/broker host failure, power loss, arbitrary network partitions,
administrative replacement races or production enrollment. Topology
rotation, bounded retention and operational privileges remain separate.
No live migration, dependency or operational configuration is changed.


## Sealed recovery generation rotation (#226)

The owner-only checkpoint candidate now records a positive generation
and a sealed flag. The journal key includes the generation; historical
rows are retained. The administrator must stop admissions, drain all
old broker evidence, verify the final advisory watermark and commit
seal_recovery_checkpoint with the exact current creation markers.
The routine locks the checkpoint row and checks its watermark and
contiguous journal count. Sealed checkpoints reject both historical
replays and new resolutions; Rust cursor reads also refuse them.
The seal is idempotent for the same identity and watermark.

After stopping all old workers and provisioning a fresh empty EVENTS
stream, EXHAUSTION stream and IDENTITY durable, the administrator may
call rotate_recovery_checkpoint with the exact sealed pin and watermark
and the three new creation markers. All three corresponding markers
must differ from both current and retired markers. Rotation archives
the old pin and final watermark in recovery_retired, increments the
generation and activates cursor zero atomically. Old evidence cannot
advance the new cursor. Historical journal and terminal receipts are
not deleted. Rotation rollback leaves the sealed generation intact.

The real SQL and Rust tests cover wrong watermark, premature rotation,
rollback, partial/reused pins, sealed read/write refusal, exact replay
in the new generation, old pin refusal and retained history. The
database fence is not a distributed lock: broker drain, empty fresh
topology, and serialization of administrative actions remain trusted
administrative preconditions, and the seal must be committed separately
before changing broker topology. The SQL routines cannot enforce that
external order or certify broker drain. No live migrations, production
ACLs, automated topology replacement or journal pruning are introduced.
Terminal event IDs remain scoped across generations; a replacement
stream must not reuse event identities for different payloads.


## Bounded recovery journal suffix (#227)

This supersedes the earlier full-history journal retention candidate.
The owner-only fixture retains at most eight full journal frames per
active tenant/consumer generation. The checkpoint stores a monotonic
pruned_through watermark. Resolving the next contiguous advisory,
recording its outcome, pruning the oldest journal prefix and advancing
both watermarks are one transaction under the existing checkpoint
lock. A replay at or below pruned_through fails closed, not Duplicate;
a retained replay still requires exact event ID, frame and source
sequence and matching terminal evidence. A failed or rolled-back
resolution must not advance or prune anything.

Sealing validates the remaining contiguous suffix by count and exact
minimum/maximum sequence. Rotation records the old generation, pin,
final watermark and fully pruned watermark in recovery_retired, then
removes its journal rows and activates the new generation at zero in
one transaction. Inbox and quarantine receipts are never removed by
these operations. This is bounded full-frame journal retention, not
an audit archive; deployments needing historical full advisory evidence
must arrange separate archival before enabling pruning. Eight is a
fixture policy, not a production sizing recommendation.

The tests cover the eight-to-nine-entry boundary, rollback of pruning,
old replay refusal, exact retained replay and collision, gap refusal,
seal and rotation rollback, retained terminal evidence and generation
identity metadata. Retired identity summaries still grow with the
number of rotations so old pins cannot be reused; inbox and quarantine
retention is separate. This does not free broker storage, detect lost
advisories or prevent broker saturation. Broker drain and cleanup,
operational retention policy and production enrollment remain open.
No live migration, dependency or production ACL changes.


## Checkpoint-gated advisory maintenance (#228)

The isolated Python maintenance candidate uses a separate tenant-scoped
identity with the exact recovery INFO/GET subjects and only one
additional mutation subject: STREAM.MSG.DELETE.EXHAUSTION. It never
deletes source events, purges streams, acknowledges deliveries or
changes topology. Recovery clients remain read-only.

cleanup_committed obtains the actual committed checkpoint from the
tenant database and checks its organization marker, identity consumer,
active state and exact approved incarnation. It refuses sequences
beyond the cursor, invalid sequences, regressed broker watermarks and
mismatched topology. Retained advisory and source evidence are
validated before a single-message deletion; the boundary and pin are
rechecked immediately before mutation. An explicit broker message-not-
found response for a committed sequence allows idempotent retry, not
an arbitrary transport or authorization error. A successful response
and observed absence confirm deletion in this fixture.

inspect_next distinguishes ready (exact next advisory and source
evidence), gap (explicitly missing next advisory within the observed
high watermark), and idle (next cursor beyond that watermark). Idle
is a snapshot, not proof that all advisories were durably captured.
A discard-new rejection before sequence allocation can be invisible
to these checks; broker saturation telemetry, admission control and
lost-advisory reconciliation remain necessary.

The combined fixture tests refusal of an actual retained unprocessed
advisory, successful deletion after durable resolution, repeated
cleanup, preservation of both source frames and tenant B, denied
mutation subjects and a deliberate missing unprocessed advisory in
tenant B. Its administrator-only fault injection is not a recovery
operation. The separate maintenance identity is trusted: its broker
ACL restricts subjects but cannot enforce the SQL cursor on a raw
DELETE request. Do not expose its credentials to recovery workers.
Admin operations must serialize topology replacement against cleanup;
the SQL/NATS checks are not a distributed atomic fence. No production
grants, live migrations, automatic deletion schedule or source event
retention policy are introduced.


## Advisory capacity telemetry and admission signal (#229)

The isolated read-only capacity_snapshot reuses the three reviewed
broker incarnation and scope checks. It requires finite message
limits, limits retention, discard-new, file storage, no age expiry
and the single source consumer. It exposes source retained count
and count headroom, advisory retained count, sequence high watermark,
message headroom, bytes used, byte headroom and an estimated
maximum-size advisory budget (max_msg_size + 512 fixture overhead).
A zero effective budget closes the admission signal. Even with
headroom, the signal permits another source event only if a source
message slot exists and the estimated advisory budget exceeds the
entire current retained source count. Already resolved retained
events are deliberately included in that conservative count.

The combined proof uses a separate broker. After real exhaustion
of one event per tenant, the test administrator reduces tenant A's
advisory count limit to one. The read-only snapshot reports saturation
and refuses admission. The fixture deliberately bypasses the signal
and exhausts a second real event. A separate live subscription
observes its actual MAX_DELIVERIES advisory while the full retained
stream still has just one message and high watermark one. The
source frame remains retained; tenant B is unaffected. An independent
byte-pressure case checks the estimated byte budget boundary.

This is a point-in-time admission signal, not a reservation or
enforced producer/consumer gate. The estimated byte allowance is
not exact server accounting and source byte capacity is not part
of this signal. The separate INFO responses are not an atomic
snapshot; concurrent producers, deliveries or administrative
changes can invalidate it. It cannot certify that an earlier
advisory was stored, nor reconstruct a lost advisory, even after
cleanup frees capacity. Durable incident tracking, serialized
admission, lost-advisory reconciliation and broker drain orchestration
remain separate. No runtime configuration, dependency, production
ACL or migration changes are introduced.


## Durable recovery incident latch (#230)

The owner-only recovery_incident table records the first observed
saturation or advisory gap per tenant/consumer generation and reason,
including the exact observed committed cursor, broker high watermark
and timestamp. The record routine locks the same checkpoint row used
by recovery and verifies the active incarnation and expected cursor.
A stale observation is rejected rather than silently attributed to a
different generation. The first observation is preserved on repetition.
No incident operation creates a terminal receipt or advances the cursor.

The trusted maintenance observer checks the scoped broker snapshot and
records saturation or an explicitly missing next advisory within its
high watermark. AdmissionStatus combines the capacity signal with the
durable incident latch; an incident denies admission even after
capacity is restored. Observations must commit before being reported
as latched. On errors, callers must deny admission. Existing recovery
and committed advisory cleanup may continue; seal and rotation refuse
any unresolved incident in the current generation.

Real SQL tests cover rollback, invalid observations, exact pin and
cursor checks, first observation preservation, denied roles and
independent tenant state. Combined tests deliberately reduce capacity,
restore it while a source slot remains, confirm the latch still denies
admission, then continue fixture recovery and observe a real gap.
There is intentionally no clearing routine yet. Administrative
reconciliation and explicit audited incident resolution must precede
rotation; deleting incident rows directly is not a supported recovery
procedure. This latch is evidence of observed risk, not proof of a
particular lost event. It does not detect unobserved short saturation
or create a serialized producer reservation. The external admin fence
and trusted maintenance credentials remain required. No operational
migration, dependency, grant or production admission change.


## Durable exclusive producer admission reservation (#231)

The isolated owner-only checkpoint now carries a single outstanding
admission reservation and a monotonic confirmed source-sequence floor.
reserve_recovery_admission locks the checkpoint row and requires the
exact active incarnation, expected committed advisory cursor, no
unresolved incident, no pending reservation and a trusted capacity
observation with a free source slot and sufficient estimated advisory
budget. The predicted next source sequence and exact event ID/frame
are persisted before any publication. A stale source high watermark
below the confirmed floor is rejected even after the prior reservation
has completed. The routine checks the canonical frame header and scope;
the future producer adapter must validate the complete envelope.

confirm_recovery_admission requires the same incarnation, pending
event ID, exact frame and predicted source sequence. It clears the
reservation and advances the source floor atomically. The trusted
caller must first verify actual retained broker publication evidence;
SQL alone cannot establish that publication occurred. An uncertain
publication leaves its reservation intact, including after process
disconnect. No expiry, unconditional cancel or automatic resend
exists. Confirmation of an already admitted event remains possible
while an incident is latched. New reservations are denied, and pending
reservations prevent sealing or rotation. A fresh generation resets
the source floor only through the reviewed rotation routine.

The SQL fixture tests concurrent sessions contending on the same row,
rollback of reservation and confirmation, disconnect with a durable
pending reservation, mismatched evidence, stale snapshots, tenant and
role isolation, incident refusal and rotation reset. These are database
serialization primitives, not an enforced broker admission protocol.
The caller must validate fresh capacity and topology, exclude bypass
publishers and coordinate administrative mutations. Actual Rust/NATS
publisher integration, duplicate/uncertain publication reconciliation,
safe administrative cancellation and incident resolution remain open.
No live migration, dependency or production ACL changes.


## Checkpoint-bound admitted Rust publication (#232)

ScopedRecovery::publish_admitted checks the trusted pinned topology,
repository scope and enrolled durable cursor, observes finite source
and advisory capacity, and commits the exclusive admission reservation
before invoking the scoped producer. Admission conservatively requires
the advisory high watermark to equal the committed cursor, a free
source slot and estimated byte headroom, one consumer and sufficient
estimated advisory budget for all retained source events. The SQL
reservation also rejects an active incident, pending admission and
regressed source watermark. The producer uses the existing message ID
and expected stream headers plus Nats-Expected-Last-Sequence to fence
the predicted sequence. Any failed or uncertain send leaves the
reservation pending.

A publish acknowledgement alone cannot release the reservation.
reconcile_publication reads the exact pending event ID, frame and
sequence, fetches the retained source message through the authenticated
read-only client, checks the exact subject and canonical bytes, and
rechecks the pinned topology before confirming in PostgreSQL. It
does not publish, retry, ACK or delete anything. A missing message or
collision leaves the reservation intact. The original persisted
envelope is required as input; this is not yet a general pending
admission scanner or safe cancellation procedure.

The combined test uses a fresh broker and independent database. It
exercises wrong tenant scope/pool, a normal admitted publication,
a committed reservation with no retained message, conflicting
reservation, broker rejection of an incorrect expected sequence,
a deliberately split publication/confirmation and fresh adapter
reconciliation without resend. The broker must retain exactly two
source messages. The split path is a fixture simulation of uncertainty,
not an actual network failure or producer process kill.

Capacity is a conservative estimate (including fixed fixture overhead),
not a distributed reservation of broker bytes. All publishers must use
the reviewed admission boundary; lower-level candidate methods still
exist for fixture tests and must not be exposed as bypasses. Authenticated
producer and reader account pairing and serialized topology changes are
trusted preconditions. Neither INFO reads nor PostgreSQL commit are a
cross-system atomic fence. No production configuration, migration,
dependency or ACL changes are introduced.


## Durable pending admission discovery (#233)

InboxRepository::load_pending_admission reads the active enrolled
checkpoint with the expected tenant marker and exact incarnation.
An empty reservation is distinct from a missing or sealed checkpoint
or stale pin. A pending row must contain a complete canonical
envelope, matching event ID and scope, and a positive source sequence
above the confirmed floor. Malformed or conflicting evidence is
rejected rather than silently treated as an empty slot.

ScopedRecovery::reconcile_pending needs no producer credentials
or caller-supplied event. It reads the stored reservation, verifies
the exact retained source subject and frame using the read-only
broker client, rechecks the incarnation, and confirms only the
observed event and sequence via the locked SQL routine. It returns
Idle or Confirmed only after the relevant durable read or commit.
Concurrent modification may cause a conflict; it never substitutes
a different reservation, retries publication or clears an uncertain
reservation when broker evidence is unavailable.

The combined fixture covers empty and missing enrollment, wrong
tenant pool, stale database pin, malformed stored frame, event ID
collision and missing retained evidence. After publication without
database confirmation, a fresh recovery adapter reconciles directly
from the durable frame and observes an empty slot on repetition.
No cancellation, actual producer process-kill test, cross-system
atomic fence, or live migration/ACL/dependency change is introduced.
Trusted topology replacement and prevention of bypass publishers
remain prerequisites. A pending reservation without retained evidence
still needs an explicit safe administrative resolution protocol.


## Audited occupied-sequence admission cancellation (#234)

Cancellation is an explicit trusted administrative action, not an
automatic fallback for uncertain publication. An absent source
message, timeout, high watermark alone, or a retained message with
the same event ID is never sufficient. The read-only recovery
adapter loads the exact pending reservation, verifies the pinned
topology, and requires a different canonical event in the same
tenant at the reserved sequence. It rechecks the pin before calling
cancel_fenced_admission.

The SQL routine locks the checkpoint row and matches the exact
pending ID, frame, sequence and active incarnation. It records both
full frames and IDs, generation, occupied sequence and timestamp in
the owner-only admission_cancellation audit, advances the admission
floor to that occupied sequence, and clears the reservation in one
transaction. A rollback preserves the original reservation. It does
not create an inbox receipt, quarantine, outbox delivery confirmation
or authority to discard the original event. The audit is independent
of recovery journal pruning; an operational retention policy is not
yet implemented.

The combined fixture uses the second tenant of the isolated admission
broker to deliberately inject a conflicting publication at the reserved
sequence. It requires refusal while the sequence is empty, refusal to
cancel an exact successful publication, audited cancellation on the
different retained frame, rejection of a delayed original publish
using its original expected-last-sequence header, and subsequent
admission at the next sequence. SQL tests cover rollback, same-ID
collision, wrong scope/pin, stale reservation and denied roles.

The proof is conditional on the original publication using the
expected-last-sequence header, the same stream incarnation remaining
active, and trusted administration serializing topology replacement
and source deletion against this operation. It does not prove that
an arbitrary bypass publisher has not published the original event
elsewhere, prevent future unfenced sends, or fence old clients after
stream recreation. The deliberate conflicting publisher is a fixture
fault injection, not a supported production path. No new fence event
is published by cancellation; if the sequence remains empty, the
reservation remains pending. Operator authorization, production
admission enforcement, audit retention and broader lost-advisory
reconciliation remain separate. No live migration, dependency or
production ACL changes.

## Read-only pending admission inspection (#237)

ScopedRecovery::inspect_pending reports a scoped snapshot of the
enrolled reservation: Idle, MissingRetainedEvidence,
ExactRetainedPublication or DistinctRetainedOccupant. It validates
the tenant database marker, active pin, canonical stored envelope,
exact retained sequence, subject, frame and tenant. Only the broker's
explicit message-not-found error (404/10037, without a message)
is classified as missing; other broker errors remain failures.
A retained frame with the same event ID but different bytes is
invalid evidence, never a distinct occupant.

The adapter rechecks the broker incarnation and rereads the exact
pending tuple after observation. A changed tuple is rejected.
No inspection writes a checkpoint, creates a cancellation audit,
confirms, publishes, acknowledges or deletes anything. The result
contains only a classification and sequence, not event contents.

MissingRetainedEvidence is not proof of an empty sequence, of
non-publication, or of permission to cancel or resend. Retained
evidence may change after the observation; the SQL/NATS reads are
not an atomic fence and externally serialized topology changes
remain a precondition. Existing explicit confirmation/cancellation
must independently revalidate evidence. No live migration,
dependency, ACL or production changes.

## Read-only retained source terminal-state inspection (#238)

ScopedRecovery::inspect_source observes one exact positive source
sequence independently of advisory storage. It requires the enrolled
identity consumer, matching tenant marker and active pinned topology
before the GET. The retained subject and canonical frame must match
the scope. It uses the existing locked terminal reconciliation
routine, which verifies the exact frame and the quarantine source
sequence when applicable. It rechecks the pin and durable advisory
cursor before returning.

MissingRetainedEvidence, NoTerminalReceipt, Applied and Quarantined
are diagnostic states only. Missing source evidence does not establish
non-publication. A retained frame with no terminal receipt may still
be in flight, pending delivery or exhausted: this is not evidence of
exhaustion. No receipt is created, no cursor or journal advanced, no
handler invoked, no ACK sent and no incident cleared by inspection.
Identity collisions fail closed. The result is a snapshot, not an
atomic cross-system fence or reservation of the receipt key.

The real isolated contract compares both tenants before and after
terminal resolution, tests wrong scope/pool, stale/missing enrollment,
invalid sequence and a deliberately conflicting stored receipt, and
checks the cursor and journal remain unchanged by inspection. No
production migration, dependency or ACL changes. Bounded scanning and
independent evidence of actual exhaustion remain separate work.

## Bounded pinned source scan pages (#239)

ScopedRecovery::start_source_scan fixes a source sequence high watermark
for the enrolled tenant, pinned stream/consumer incarnation and committed
advisory cursor. Its opaque in-process cursor starts at sequence one
and cannot be extended by callers. inspect_source_page accepts 1–32
sequence positions and returns ordered terminal observations, the original
high watermark and an optional continuation. Missing retained evidence
occupies a position too; new publications beyond the original boundary
are excluded until a new scan. Empty streams return an empty final page.

The adapter verifies the tenant/pin, durable advisory cursor and nonregressed
broker high watermark around every page, and reuses the exact single-source
inspection. Any failure discards the page and leaves the supplied cursor
unchanged. A continuation can be consumed or replayed in the same pinned
scope; no durable scanner checkpoint or exactly-once scan is provided.
The scan is bounded per page, not a simultaneous snapshot of all messages
or receipts. Missing evidence is not proof of non-publication or exhaustion.
No terminal receipt, recovery journal, ACK, incident state or broker message
is changed. Trusted topology serialization remains required. No production
dependencies, migrations or ACL changes.

## Typed next-advisory inspection (#241)

ScopedRecovery::inspect_next_advisory checks the enrolled tenant,
pinned stream/consumer incarnation and durable next advisory cursor.
It reads the bounded advisory high watermark, refuses a regressed
watermark, and distinguishes Idle (next beyond the observed high),
Gap (explicit message-not-found within that high), and Ready (validated
retained advisory and canonical source frame). Ready reports only
the two sequence numbers. It uses the same evidence decoder as
discover, and rechecks the high watermark, pin and cursor before
returning. A changed watermark or cursor fails closed.

This is a non-authorizing diagnostic observation, not an atomic
distributed snapshot. Idle does not establish that no advisory was
lost before sequence allocation. A missing retained source or malformed
advisory cannot become Ready. Gap does not identify a particular
exhausted event, and never authorizes synthetic advisory creation,
quarantine, ACK, cursor advance or incident clearance.

The isolated contract checks Ready before resolution and Idle after
it, then reuses the real administrator-injected gap fixture to check
Gap in tenant B while A remains Idle after committed cleanup. It checks
that the terminal state, journal and incident latch are not modified
by inspection. No production dependencies, migrations or ACL changes.

## Durable Rust gap incident latch (#242)

ScopedRecovery::latch_next_gap performs a fresh typed advisory inspection
and persists only a Gap through the existing owner-only incident routine.
The repository binds the observed missing sequence minus one as the
expected committed cursor, the observed high watermark and the active
incarnation. The routine locks the checkpoint row and refuses stale
observations; the adapter reports Recorded or Existing only after commit.
Repeated observations preserve the original incident timestamp and values.
Ready and Idle return NotObserved, which does not certify that an earlier
incident is absent. Errors must not be interpreted as permission to admit.

The real isolated gap fixture now invokes the Rust adapter before the
Python maintenance observer, proving first insertion, idempotent repeat,
scope rejection, stale cursor refusal and identical durable incident
visibility across both adapters. It checks that terminal state, journal,
cursor and the other tenant's gap state are unchanged. Existing incident
admission and rotation fences remain in force.

A gap does not identify a particular exhausted source event. No synthetic
advisory, quarantine, ACK, cursor advance or incident clearance is
authorized by this operation. The broker observation and SQL transaction
are not atomic across systems; trusted topology serialization remains
required. No production dependencies, migrations or ACL changes.

## Active-generation incident snapshot (#243)

ScopedRecovery::inspect_incidents reads the active enrolled generation,
current advisory cursor and first recorded cursor/high for each of the
two supported incident reasons (Gap and Saturated). It checks the
trusted broker incarnation before and after the database observation.
The repository uses one scoped LEFT JOIN, binding the exact active
pin, so an empty enrolled generation is distinct from an absent or
sealed checkpoint. It rejects malformed or duplicate evidence and
bounds the result to two incident rows. No history is deleted or
updated by inspection.

Current Idle does not erase a recorded saturation or gap. The
snapshot is diagnostic only: it is not an authorization to admit,
clear an incident, certify drain or rotate. It is not a distributed
atomic snapshot, and current broker state may change. The first
observation timestamp remains in PostgreSQL; this typed projection
does not expose it. The isolated test checks empty enrollment, both
reason types across tenants, repeated observations, stale pin and
missing enrollment refusal. No production dependencies, migration
or ACL changes.

## Durable Rust advisory saturation latch (#244)

ScopedRecovery::latch_saturation observes the pinned finite discard-new
topology and current enrolled advisory cursor. Advisory count or
conservative byte headroom (maximum advisory message plus 512 bytes
of storage allowance) can independently signal saturation. The
adapter rejects malformed limits, out-of-range values and changing
capacity observations, then rechecks the cursor and pin. The existing
owner-only incident routine persists the observed cursor/high under
the checkpoint row lock before returning Recorded or Existing.

NotObserved means only that this observation did not detect saturation.
It does not clear an existing incident or authorize publication. The
Rust and Python maintenance paths share the same first-observation
latch; the estimate is not an exact broker storage reservation.
The real isolated fixture exercises healthy capacity, byte pressure,
count pressure and restored capacity, preserving the original incident
and terminal state. No production dependency, migration or ACL changes.

## Bounded saturation resolution preflight (#245)

ScopedRecovery::review_saturation is a read-only diagnostic preflight
for an explicit saturation-only incident review. It rejects a latched
gap, remaining saturation, unprocessed or retained advisory messages,
a pending producer admission, and unsupported source ranges. A
nonempty contiguous source range from sequence one through a maximum
of 32 is required. Each exact retained canonical frame must have an
existing applied or quarantined terminal receipt. Missing source
evidence and missing receipts are distinct blockers, never inferred
terminal outcomes.

The adapter rechecks the active generation and incident observations,
advisory capacity, source high watermark, and pending admission before
reporting EvidenceComplete. This is not a distributed atomic snapshot,
proof of external producer/consumer fencing, or an authorization to
clear the incident. A later owner-reviewed resolution operation must
independently fence concurrent operations, revalidate durable evidence
and record an immutable audit before any release. A gap requires
independent reconciliation and cannot use this saturation-only path.

The real isolated contract exercises healthy, byte/count pressure,
restored but undrained capacity, fully reconciled retained sources,
a separate tenant's gap, nonterminal sources and pending admission.
No incident, journal, checkpoint or terminal state is changed by
review. No production dependencies, migrations or ACL changes.

## Append-only saturation review evidence receipt (#246)

ScopedRecovery::record_saturation_review requires a nonzero caller-selected
review UUID and a fresh complete saturation-only preflight. It gathers
the exact retained canonical source frames in sequence order, repeats
the preflight, and submits the bounded evidence to the repository.
The isolated owner-only PostgreSQL routine locks the active checkpoint,
rechecks its pin, generation, cursor, original saturation observation,
absence of a gap and absence of pending admission, then reconciles each
of the 1–32 ordered frames with its durable terminal receipt under the
existing event-key locks. The review header retains the first incident
timestamp, the exact source evidence and the corresponding outcomes.

A successful commit returns Recorded; retrying the same UUID with
identical current evidence returns Duplicate. Conflicting evidence for
that UUID is rejected. The audit table denies PUBLIC access and rejects
ordinary UPDATE, DELETE and TRUNCATE statements. This is append-only
within the trusted database-owner boundary, not tamper-proof against
an administrator who can change the schema. The original incident,
checkpoint, terminal receipts and recovery journal remain unchanged.

A review receipt is not an authorization to clear a latch, publish,
rotate or synthesize an advisory. PostgreSQL cannot independently attest
the broker range or external maintenance fence. A later explicit
resolution must revalidate both the receipt and independently fenced
broker state; no production schema, ACL or dependencies are changed.

## Audited saturation resolution and atomic generation seal (#247)

The isolated owner-only SQL routine identity.resolve_saturation_and_seal
accepts an exact recorded review UUID and a nonzero external maintenance
fence reference. The trusted operator must independently establish and
maintain producer/consumer and topology fencing, verify current retained
broker evidence and drain, and keep that fence through the transaction.
The UUID is only an attestation reference, not proof of those conditions.
No Rust release adapter or automatic operational workflow is exposed.

Under the checkpoint row lock, the routine rechecks generation, pin,
cursor, absence of pending admission and gap, exact original saturation
observation (including timestamp), the reviewed source range against
the admission floor, and each persisted terminal outcome. It appends a
resolution audit linked to the immutable review, removes only the
active saturation latch and calls the existing journal-checked seal in
the same transaction. Failure rolls back all three operations. Admission
cannot reopen between latch removal and sealing; an explicit fresh
topology rotation remains a separate trusted operation.

Identical retries against the same sealed generation return Duplicate;
conflicting review/fence references or stale generation are refused.
Original review and terminal receipts survive rotation. The audit
rejects ordinary UPDATE, DELETE and TRUNCATE under the trusted owner
boundary, not administrator schema changes. The independent SQL contract
covers rollback, drift, privilege, gap/pending denial, replay, producer
fence and explicit rotation. No production migration, ACL or dependency
changes.

## Current-generation resolution receipt inspection (#248)

InboxRepository::inspect_resolution is a database-only diagnostic for
the exact enrolled pin, including a sealed generation. A single scoped
statement joins the checkpoint, generation resolution and original
review. It distinguishes Unsealed, SealedWithoutResolution and
Resolved with the reviewed source high, review UUID and external fence
reference. An inconsistent sealed state, missing enrollment, mismatched
review or stale pin fails closed. It does not silently substitute an
older resolution after rotation; the historical audit remains stored.

This projection is useful after an uncertain commit or restart. It
does not check live broker state, establish an operational fence,
authorize rotation or permit publication. The real SQLx fixture tests
ordinary seal, recorded resolution, repeated observation, wrong pool,
stale pin, deliberate inconsistent state and fresh rotation. No
production migration, ACL or dependency changes.

## Trusted Rust saturation resolution command (#249)

InboxRepository::resolve_saturation_and_seal accepts a typed
SaturationResolutionCommand carrying the reviewed UUID, external
maintenance fence reference, generation and expected cursor, with the
exact enrolled pin. It refuses zero identities, zero generation and
out-of-range counters before storage access. The scoped transaction
verifies the tenant marker and invokes the existing owner-only SQL
resolution routine. A private-field CommittedSealReceipt is constructed
only after successful commit, binding scope, consumer, command and
Sealed or Duplicate disposition.

The caller is a trusted maintenance operator and must independently
establish and maintain the external producer/consumer/topology fence
and revalidate current broker drain and retained evidence. The command
and receipt do not establish that fence, authorize rotation or reopen
admission. There is no automatic retry after uncertain commit: inspect
the exact current-generation resolution receipt first (#248).

The real SQLx contract exercises invalid/stale requests, wrong tenant,
exact duplicate and conflicting fence, successful committed receipt
and stale retry after rotation. No production migration, ACL or
dependency changes; no public recovery orchestration is exposed.

## Exact stored saturation review revalidation (#250)

ScopedRecovery::revalidate_saturation_review collects fresh bounded
canonical source evidence and repeats the existing saturation preflight.
Unlike record_saturation_review, it requires the specified review UUID
to exist already. The shared owner-only SQL routine has an explicit
existing-only mode that performs the same checkpoint and event-key
locking and exact review/incident/frame/outcome comparison, but rejects
missing reviews instead of inserting them. The original SQL calling
convention retains its recording default in the isolated candidate.

The successful diagnostic reports EvidenceComplete for the exact
reviewed generation, cursor and source range. It neither creates a
receipt nor clears an incident, seals a generation or authorizes
publication. External operational fencing and independently validated
broker drain remain prerequisites for a subsequent trusted resolution.
The real NATS/SQLx and independent SQL tests cover missing and stale
reviews, changed ranges, wrong scope, gap refusal and repeatability.
No production migrations, ACL or dependencies are changed.

## Stable pinned broker drain (#251)

ScopedRecovery::inspect_drain compares two consecutive pinned stream and
durable consumer observations. The finite non-expiring discard-new
topology, source/advisory counts and watermarks, pending deliveries,
unacknowledged deliveries, waiting pulls, delivered source sequence and
ACK floor must be valid and stable. The conservative drained predicate
requires the contiguous retained source range, zero retained advisories
and pending/waiting work, and both delivered and ACK floor equal to the
source high. It deliberately refuses exhausted but not fully acknowledged
source ranges; those need a separate reviewed reconciliation procedure.
The diagnostic neither ACKs nor deletes evidence and is not a fence.

## Trusted reviewed seal orchestration (#252)

ScopedRecovery::resolve_reviewed_saturation accepts an explicit trusted
operator command, checks the exact active generation/cursor and stable
drain, revalidates the already persisted review against fresh source
evidence, repeats drain observation, and calls the atomic SQL seal.
A matching previously committed resolution is returned as a read-only
AlreadyCommitted observation, without retrying the mutation or
consulting a broker that may no longer exist. Conflicting references and
stale generations fail closed. No implicit review, topology mutation
or independent external fence assertion.

## Fresh pinned topology rotation (#253)

ScopedRecovery::rotate_resolved_generation uses the exact old resolution
and fence references and an independently replaced broker with all
three creation pins fresh. The new broker must be empty, stable, drained
and have healthy advisory capacity. The repository locks the exact
audited seal and invokes the existing rotation routine; its private
CommittedRotationReceipt binds the new generation and pin only after
commit. The old broker need not be available. The trusted administrator,
not the adapter, performs the broker replacement. The receipt is not
authority to publish; see the durable activation hold below.

## Historical resolution inspection (#254)

InboxRepository::inspect_retired_resolution reads one explicitly
requested retired generation and its exact old pin. It verifies the
retirement boundary, absence of retired journal/incident rows and
consistency of the linked original review and resolution. A normal
retirement without a resolution is distinct from an audited saturation
resolution. No older receipt is silently substituted for current
state and no historical observation authorizes mutation or release.

## Durable post-rotation activation hold (#255)

After an audited saturation seal is rotated, the new checkpoint is
unsealed but database admission remains held. The prior generation's
immutable resolution requires an exact matching activation audit for the
new generation. Admission, ordinary seal and rotation check that hold
under the checkpoint lock. This prevents a second rotation from
bypassing the unactivated generation. Ordinary rotations without an
audited saturation resolution retain their existing contract.

The owner-only activation routine rechecks the exact retired
resolution/review/fence, fresh generation/pins and empty durable
checkpoint, with no pending admission, journal or incident. It records
a generation-scoped append-only activation and lifts the database hold
in one transaction. Rollback preserves the hold; exact repeated
activation is idempotent and conflicting references fail closed.
ScopedRecovery::activate_rotated_generation independently repeats fresh
empty/drained healthy broker observations before invoking this routine.
Both Rust and Python diagnostic admission status expose the hold; absence
of a hold is not a reservation or independent authorization to publish.

The full isolated real fixture exercises confirmed ACK drain, exact
reviewed seal, refusal of nonempty replacement, fresh rotation,
persistent admission denial, explicit activation and first admitted
publication at sequence one. Historical receipts remain stored.
The trusted operator must independently establish and maintain the
external producer/consumer/topology fence throughout these steps and
release that fence separately only after reviewing the committed
activation. The code does not change broker ACLs or establish that
external fence. No production migration, ACL or dependencies changed.

## Exact activation receipt inspection (#256)

InboxRepository::inspect_activation reads one current pinned generation
without consulting the broker. Ordinary, Held and Activated are distinct
states. The audited states bind the previous retired generation, exact
resolution and review, and current creation pins. A missing or
inconsistent linked record fails closed rather than authorizing release.
Unlike the mutating activation command, this read remains useful after
the new generation has accepted publications. It does not establish,
release or attest an external maintenance fence.

## Reserved sequence allocation observation (#257)

ScopedRecovery::inspect_pending_sequence augments the existing exact
pending inspection with a stable pinned source high watermark. A missing
retained frame at or below the high watermark is AllocatedMissing; a
reservation exactly one beyond the high is Unallocated. Exact publication
and distinct retained occupant remain separate observations. Scope,
canonical evidence and the exact durable pending tuple are rechecked.
Neither absence classification proves nonpublication or authorizes
cancellation or resend. A real fault-injection fixture allocates and
deletes a reserved sequence and confirms that the reservation remains.

## Bounded gap evidence preflight (#258)

ScopedRecovery::review_gap evaluates the original active gap latch
against the exact next allocated missing advisory. It requires the
current cursor to equal the first observed gap cursor, no outstanding
producer admission, and a complete bounded contiguous source range
of 1–32 positions with exact terminal receipts. Missing source evidence
and missing terminal receipts remain distinct blockers. Stable source
and advisory high watermarks, incident and pending state are rechecked.
TerminalEvidenceComplete does not identify which event emitted the
missing advisory, advance the cursor, certify drain or authorize repair.

## Isolated credential revocation fence proof (#259)

The combined candidate fixture exercises a separate disposable NATS
broker using a temporary copy of the reviewed fixture configuration.
It removes the tenant A producer and consumer principals, reloads the
broker, requires explicit rejection of fresh old-credential sessions
and checks that existing old connections are unusable. Tenant B and
read-only recovery remain functional, and source/consumer creation pins
are preserved. The fresh configuration uses distinct fixture principals
and inbox prefixes; old credentials must remain denied. The reviewed
config transform is scoped to the known test tenant and refuses unexpected
fixture shapes. No live credentials, production configuration or
production ACLs are changed.

This is a candidate proof of a credential revocation mechanism, not a
production fence or evidence that all previously accepted operations
have finished. Operators must independently control all write-capable
principals, establish a broker/worker barrier and verify drain before
any maintenance transition. The test is not wired into the production
activation or resolution APIs.

## Immutable gap terminal evidence receipt (#260)

ScopedRecovery::record_gap_review gathers exact bounded retained
canonical frames after a complete gap preflight, repeats the preflight
and submits the review to the trusted owner-only SQL transaction.
The separate append-only recovery_gap_review receipt preserves the
missing advisory position and observed high, original gap observation
including timestamp, ordered exact source frames and terminal outcomes.
The checkpoint and event-key locks enforce the exact current pinned
generation, gap cursor, source range at least as large as the admission
floor, absence of pending admission and durable terminal receipts.
Same UUID and exact evidence is idempotent; conflicting evidence
fails closed. Ordinary UPDATE, DELETE and TRUNCATE are rejected.
A gap review neither manufactures a missing advisory identity nor
clears an incident, advances the checkpoint, changes the recovery
journal or authorizes a seal or publication. All changes remain in the
isolated candidate; no production migration, ACL or dependency changes.

## Bounded credential fence proof artifact (#261)

Only after the real isolated credential reload contract succeeds and
the derived candidate lock remains byte-identical, the runner publishes
credential-fence.json atomically in the existing producer evidence
artifact. The versioned bounded record binds the combined candidate
lock, derived fixture lock and original/fenced/fresh configuration
SHA-256 digests, exact unchanged source and consumer pins for both
tenants and successful fixed observations. It excludes configuration
text and credentials and explicitly denies production fence attestation.
Missing, malformed or changed pins and invalid digests fail closed.
The artifact is test evidence, not an operator authorization or proof
of a complete in-flight work barrier.

## Existing-only gap review revalidation (#262)

ScopedRecovery::revalidate_gap_review reuses the bounded fresh gap
evidence collection and exact checkpoint/event-key comparison, but
requires an existing review UUID. The owner-only SQL routine refuses
a missing review instead of inserting one in existing-only mode;
the original recording default remains available in the isolated
candidate. A successful comparison neither clears the gap nor
authorizes a synthetic advisory, seal or release.

## Durable gap receipt inspection (#263)

InboxRepository::inspect_gap_review reads the exact current pinned
generation and requested gap review UUID without consulting the
broker. It distinguishes absence from a stored receipt and rejects
stale pins, inconsistent original incident observations or malformed
bounded outcomes. The receipt exposes the generation, missing advisory
position, reviewed watermarks and ordered terminal outcomes, not the
raw event frames. It remains observable after retained source evidence
is lost, but does not certify fresh broker state or authorize repair.

## Pending reservation terminal observation (#264)

ScopedRecovery::inspect_pending_terminal combines the stable reserved
sequence classification with the exact reserved frame's terminal
receipt (Missing, Applied or Quarantined). It rechecks the durable
reservation and repeated broker/terminal observations. Even an Applied
receipt with an allocated missing source position does not prove that
the reserved publication occurred or authorize cancellation, resend or
release. This is diagnostic only.

## Immutable admission finalization receipts (#265–266)

The confirmation routine now records the exact event, canonical frame,
generation, source sequence and three incarnation pins in an append-only
admission_confirmation receipt in the same transaction that advances
the admission floor and clears the pending reservation. Rollback
preserves the reservation and does not leave a receipt. The existing
occupied-sequence cancellation audit likewise retains the exact pins
and denies ordinary UPDATE, DELETE and TRUNCATE. Both remain owner-only
in the isolated candidate.

The repository exposes separate current-generation inspection methods
for exact confirmation and cancellation; the latter also returns the
canonical distinct retained occupant from the durable audit. These reads
recover an uncertain database response without accessing the broker or
retrying a mutation. Absence, conflicting frames and stale topology
remain distinct outcomes. Neither receipt is a handler terminal outcome
or permission to discard or resend an event. Cancellation still requires
the occupied-sequence fence; absence alone is never sufficient.

## Retired admission receipts and final source floor (#267)

Rotation preserves the final admission floor alongside the original
retired generation and incarnation. InboxRepository::inspect_retired_admission
checks the exact retired pin, generation, original envelope and source
sequence in one scoped statement. Confirmed, Cancelled (with exact
occupant) and NoReceipt are separate historical observations. Existing
receipts must fall within the retired floor; contradictory or malformed
evidence fails closed. No historical observation substitutes current
generation state or authorizes a new broker side effect.

## Admission finalization mutual exclusion (#268)

Under the existing checkpoint lock, the trusted confirmation and
cancellation routines reject an opposite receipt for the same
generation and source position. Current and retired receipt inspection
refuses contradictory audit records instead of selecting one. Tests
inject inconsistencies only in disposable owner-controlled fixtures;
ordinary application roles cannot mutate the audit. This does not claim
tamper-proof storage against a database administrator, or repair any
inconsistent evidence automatically.

These changes are isolated candidate contracts. No production
migrations, dependencies or ACL changes are introduced. A safe policy
for an unallocated reservation without exact retained evidence remains
an explicit open design question; the current implementation preserves
the reservation rather than assuming nonpublication.

## Unified admission finalization projection (#269)

InboxRepository::inspect_admission_finalization observes confirmation and
occupied-sequence cancellation together in one scoped database statement.
The current and explicitly retired projections share canonical receipt
validation. Confirmed, Cancelled and NoReceipt remain distinct, and
contradictory records, stale pins or mismatched envelopes fail closed.
This is not authorization to publish or discard an event.

## Operator maintenance hold and explicit release (#270–271)

A trusted maintenance operator can open an explicit durable admission
hold before independently revoking worker credentials. The checkpoint
pointer and immutable opening receipt commit together under its row lock.
The exact scoped hold UUID identifies this operation, not a broker fence.
New admission reservations are refused while the hold is active, including
after seal and rotation; already reserved work may still be reconciled.
The hold is not cleared by rotation or by activation of the replacement
generation.

An independent owner-only release operation verifies the same hold UUID
and the exact current generation and pins, the original opening boundary,
no pending reservation, no active incident, an unsealed checkpoint and
no outstanding activation hold. It records an immutable release receipt
and clears the checkpoint pointer in one transaction. Rollback preserves
the hold. An exact repeated release is recognized, but cannot release a
different current hold. The original hold identifier cannot be reused.
Neither operation changes broker credentials or proves that in-flight
worker operations are stopped.

## Rust maintenance orchestration (#272)

ScopedRecovery exposes typed opening, inspection and release. Opening
checks the pinned broker and commits the database barrier; release also
requires stable conservative drain, healthy advisory capacity and exact
current checkpoint observations. The trusted operator must independently
maintain the external producer/consumer/topology barrier throughout this
process and release it separately. The real isolated lifecycle extends
the reviewed seal and rotation fixture: activation of the new generation
does not bypass an outstanding maintenance hold, and publication is
permitted only after explicit release. Database routines remain the
authoritative admission gate.

## Administrative admission blockers (#273)

Python candidate maintenance diagnostics read the current incident,
activation hold, operator maintenance hold and pending reservation
together in one scoped pinned statement. A healthy capacity observation
does not override any of these blockers. Malformed or missing database
evidence fails closed; the result remains diagnostic, not a reservation
or external barrier. Incident observation retains its existing latching
behavior.

## Maintenance receipt inspection (#274)

InboxRepository::inspect_maintenance_receipt reads an exact named hold
against the current pin, with immutable opening and release references
validated against their current or retired generation boundaries.
Absent, Open and Released are distinct. A released receipt remains
readable after later publications or rotation; it cannot release a new
hold, authorize publication or establish an external fence.

## Concurrent maintenance admission boundary (#275)

The independent PostgreSQL contract tests three real two-session
interleavings: opening commit, release rollback and release commit.
The reservation must wait for the checkpoint row lock, and an independent
observer sees only the committed hold. Only a committed release permits
the waiting reservation in the healthy fixture. The test rolls back the
successful test reservation and checks the durable release receipt.

All of these changes remain isolated candidate contracts. No production
migrations, dependencies or ACL changes are introduced. A safe policy for
an unallocated reservation without exact retained evidence and a complete
audited gap-resolution/retirement policy remain open. No absence-based
cancellation or synthetic advisory is introduced.


## Typed durable admission blockers and maintenance consistency (#276–278)

InboxRepository::inspect_admission_blockers projects the generation, advisory
cursor, sealed state, incident latch, activation hold, operator hold and pending
reservation in one pinned database statement. A clear snapshot is not a broker
capacity check, a reservation or authorization. Sealed generations remain
observable; foreign pools and stale pins are refused.

The candidate-only owner-readable maintenance consistency predicate requires
every unreleased opening to match the checkpoint pointer and a non-null pointer
to identify an unreleased opening bound to the exact current or retired
generation. Exact named receipts (even unrelated or absent references), current
hold inspection and Rust/Python admission diagnostics refuse contradictory
openings instead of reporting a false clear. The Python blocker query also binds
the requested organization in the same statement. Fixture corruption tests
temporarily remove the pointer and restore it before normal maintenance proceeds.
No repair, production migration, dependency change or external fence authority
is introduced.


## Authoritative maintenance invariant (#279)

Reservation, opening and release now check the same maintenance opening
invariant after locking the exact checkpoint, before accepting new work or
returning an idempotent result. An orphan opening or inconsistent active
pointer denies the command rather than silently bypassing the barrier.
Independent PostgreSQL regressions inject pointer loss and an additional
unreleased opening inside rollback-only transactions. Existing pending
publication confirmation remains available; this is not automatic repair
or proof of external worker fencing.


## Explicit held pending replay and gap retirement preflight (#280–282)

A trusted isolated operator can explicitly replay the exact durable pending
frame only under the matching current maintenance hold, with no seal,
incident or activation hold. The command binds generation, hold UUID,
original event ID and reserved sequence. Read-only preflight requires a
stable unallocated position exactly one beyond source high, a missing
terminal receipt and repeated healthy capacity/DB observations. The same
capacity policy is shared with new admission. No new reservation is made.
The actual command repeats preflight, uses the original event ID and bytes
and the reserved expected-last-sequence header, then confirms only exact
retained evidence. Uncertain transport leaves the reservation intact;
no automatic retry, cancellation or release occurs. The external exclusive
producer/topology barrier must independently remain in force.

Gap retirement readiness requires the exact active hold and existing
review, one gap incident, no pending admission or activation, stable
terminal evidence and conservative drain. Only one allocated missing
advisory beyond the cursor with no retained advisory suffix is eligible.
Readiness does not clear a latch, advance the cursor, create an advisory,
seal or authorize rotation. No production dependencies, migrations or
ACLs are changed.


## One-shot durable replay intent (#283–284)

Before any explicit replay send, the owner-only candidate transaction locks
the exact checkpoint, checks the hold, cursor, original pending tuple, pins,
absence of other blockers and the exact missing terminal receipt under the
event key lock. It commits one immutable replay intent per generation and
source position, bound to the hold and original frame. Any prior intent or
finalization denies a second authorization. The intent is not proof of send:
a failed or uncertain intent/transport response preserves pending state,
and subsequent absence does not authorize another replay.

The exact current-generation intent can be inspected without broker access,
including after finalization, with foreign pools, stale pins and collisions
refused. No repair, repeat authorization or production enrollment is added.


## Historical replay intent inspection (#285)

The current and retired intent reads share exact boundary validation.
Retired reads require an older fully pruned generation and the original
pin; an existing intent must fall within the preserved source floor.
The referenced maintenance opening must match its own current or retired
generation boundary. A historical receipt remains evidence of intent only,
never a current reservation, confirmed publication or permission to replay.


## Audited single-gap seal, rotation and activation (#286–289)

A trusted operator may resolve only the reviewed single allocated missing
advisory with no retained suffix, under the exact durable maintenance hold
and an independently established producer/consumer/topology barrier.
ScopedRecovery::resolve_reviewed_gap requires repeated existing-only gap
review and conservative drain readiness. The owner SQL transaction locks
the checkpoint, revalidates the existing exact terminal evidence under
the event-key locks, records a separate immutable gap resolution receipt,
removes only the gap latch and seals. The cursor and journal remain at the
last genuinely processed advisory; no synthetic advisory, inferred lost
event identity or cursor advancement occurs. Failure rolls back the seal,
receipt and latch removal.

The gap resolution receipt binds the review, fence reference, hold,
original generation/cursor, missing position and bounded source high.
Rotation preserves the original cursor in the retired generation and
requires the same active hold and valid gap audit. Gap activation has its
own immutable receipt; the shared activation-pending predicate refuses
admission and maintenance release until exact gap activation commits.
Saturation activation cannot substitute for gap activation.

The typed repository exposes separate current/retired gap resolution
and current gap activation inspection. Saturation-only projections refuse
gap audit boundaries rather than misclassifying them as ordinary.
ScopedRecovery verifies the fresh pinned empty topology and stable drain
before rotation and first activation. A committed activation does not
release the original maintenance hold or external barrier.

The independent PostgreSQL/SQLx contracts exercise seal rollback,
immutable receipts, generation retirement and activation gates. The NATS
fixture adds refusal checks where the independent broker evidence is
missing. A full real-broker positive gap rotation lifecycle still needs
its own controlled drained fixture. These remain isolated candidate
contracts: no production migrations, ACL changes or dependency adoption.


## Retired gap boundary drift (#290)

The exact retired gap predicate additionally requires absence of old
journal entries and active incidents. The activation command, activation
receipt projection and shared admission gate use that same predicate:
even a previously committed activation no longer permits admission or
maintenance release if its retired boundary becomes inconsistent.
A current sealed gap receipt also requires its exact active hold.
The isolated regression injects stale rows inside rollback and restores
fixture-only pointer corruption. No automatic repair is performed.


## Interrupted replay lifecycle reconciliation (#291–293)

The exact current/retired intent inspection now joins the immutable
intent, pending reservation and both finalization receipts in one pinned
database statement. An intent is absent, pending, confirmed or cancelled;
a contradictory receipt, mismatched pending tuple, lost hold or invalid
occupant cannot be reported as a successful lifecycle. Pending requires
the exact original active hold. Retired intent evidence must be finalized.

Both finalization routines recheck the original intent, frame, pin and
hold under the existing checkpoint lock, before updating the reservation.
Ordinary admissions without replay intents retain the existing contract.
The scoped interrupted-replay inspection adds stable broker and terminal
observations only for a still-pending intent. Explicit reconciliation
may confirm exact retained evidence, or return an already committed
confirmation without accessing the broker. An unallocated position,
allocated hole, different occupant, missing intent or cancelled intent
does not authorize a retry or a confirmation. No producer capability,
synthetic receipt or automatic repair is introduced.

The disposable fixture records an intent before simulated process loss
and exercises both unallocated and allocated-missing observations.
SQLx and rollback-only SQL contracts cover lifecycle states, scope,
historical receipts, contradictory evidence and original hold/frame drift.


## Current replay lifecycle invariant (#294–295)

Every committed intent in the current generation must still have one
consistent lifecycle: the exact pending held reservation, or one exact
confirmation or occupied-sequence cancellation within the source floor.
The shared predicate rejects missing or shifted pending pointers, duplicate
finalizations, inconsistent pins and malformed occupied frame identity.
It is checked under the checkpoint lock before new admission, replay
authorization, finalization, maintenance release, seal and rotation.
Rust and Python blocker queries and the Rust pending lookup use it in
their pinned statement. Corruption is denied, never repaired implicitly.

The invariant is scoped to the current generation, not a full historical
audit scan. Historical per-intent reads retain exact boundary validation.
These are disposable candidate contracts, not production migrations.


## Process-separated replay recovery proof (#296)

An independent disposable broker/database runs four Rust process
invocations: durable intent without send, one exact expected-sequence
send without confirmation, recovery-only exact confirmation followed by
real consumer drain and explicit maintenance release, and database-only
confirmation after replacement of the old source incarnation. The
fixture asserts one intent, one confirmation, one domain effect, and no
additional publication. This is a controlled process-exit simulation,
not an assertion that arbitrary real-world failures are resolved.


## Restart-safe reviewed rotation (#297–300)

A new typed reviewed rotation reference distinguishes saturation and gap
commands. The database-only observation binds the old generation, cursor,
review/fence (and gap hold), original creation markers and proposed fresh
markers to either the exact current seal or its immediate current successor.
The result is Sealed, RotatedHeld or Activated. Unknown, contradictory,
nonempty unactivated, stale and wrong-reference boundaries fail closed.

The explicit recovery adapter returns a new committed rotation only when
the old seal is still current and the independently fenced fresh empty
broker passes the existing strict checks. An exact previously committed
rotation is returned as an observation, without touching either broker
or implicitly activating or releasing maintenance. The existing strict
rotation APIs are unchanged. This is not a new rotation authorization.

Saturation activation and admission now also require the exact retired
audit boundary: original pins, source floor, fully pruned journal and
absence of old incidents. An exact committed saturation activation is
reconcilable without a fresh broker drain after publication has resumed;
a new activation still requires the fresh empty topology. Independent
SQL rollback, SQLx and NATS fixture contracts exercise these boundaries.
No production migrations, ACL changes or dependency adoption.


## Historical reviewed rotation after a later retirement (#301–302)

The separate historical projection binds the exact original reviewed
seal and its now-retired immediate successor to the matching immutable
activation receipt. Both retired generation boundaries, their original
creation markers, cursor and review/fence/hold references must match.
The successor must have no residual journal or incident; the original
resolution uses the corresponding saturation/gap retired predicate.
An active successor is intentionally refused by this historical read,
and a stale retired successor is refused by the current recovery API.
The typed receipt carries no live admission or topology authority.

The SQLx fixtures now rotate both a gap and a saturation successor again,
verify the historical receipt, inject retired-boundary drift and refuse
reuse of each individual creation marker from an earlier generation.


## Real gap lifecycle and bounded suffix diagnostics (#303–305)

The independent gap lifecycle fixture uses a real max-delivery advisory,
removes that one advisory as an administrator fault injection, and
requires real terminal evidence and a subsequent real consumer ACK to
demonstrate the broker drain. The reviewed seal keeps cursor zero and
creates no journal row for the missing position. Separate process
invocations replace the topology, recover the committed rotation,
activate under the original hold, release it and publish once.
No fake ACK floor, synthetic advisory or deployment fence is used.

The read-only gap suffix diagnostic enumerates at most 32 allocated
positions, from the latched missing position through the stable advisory
high watermark. It distinguishes missing positions (no event identity)
from retained advisory/source pairs (validated canonical exact frame and
scope). It compares two exact scans and durable incident/cursor, source
high and advisory capacity. The independent tenant B fixture observes a
real retained suffix, then two missing positions after administrator
deletion. This is diagnostic only: a multi-gap suffix still cannot be
sealed by the existing single-gap resolution policy.

The gap review append-only regression separately checks plain TRUNCATE
foreign-key rejection (0A000) and TRUNCATE CASCADE trigger rejection
(55000); neither deletion nor mutation is permitted.


## Gap suffix consistency and broker-loss activation regression (#306–307)

The diagnostic additionally rejects noncontiguous positions, duplicate
retained source sequence or event identity, source positions outside the
observed high watermark and a retained suffix count larger than the total
broker advisory count. Earlier committed advisories may still be retained,
so equality with that total is not required. The fixture provides exact
terminal evidence for both source events but still verifies that a suffix
containing multiple allocated positions cannot be sealed by the single-gap
policy, including after both advisory positions become missing.

The saturation lifecycle fixture replaces the actual source stream and
consumer after activation and publication, without repinning the database.
Exact activation and rotation duplicates remain database-only observations;
wrong cursor or fence references still fail, and no new audit is inserted.


## Explicit all-missing interval retirement (#308–311)

The single-gap command retains its previous signature and single-position
policy. The new GapRangeSealCommand explicitly binds an inclusive missing
high watermark to the original reviewed seal command. The new SQL owner
operation accepts 2..32 missing positions only; the original cursor never
advances. The immutable gap resolution receipt records both the first and
last missing advisory number. Its review, original incident observation,
source floor, hold, fence and generation must match under the existing
checkpoint/event locks. No missing identity, terminal event or journal row
is synthesized. Exact range duplicates are separate from single-gap
duplicates. Rotation, activation and historical receipt checks reuse the
same immutable gap audit with its exact bound.

The scoped adapter requires a single gap incident, exact active hold,
no pending reservation or activation, complete existing terminal source
review, stable pinned suffix scans showing every allocated position
absent, and a real drained broker. Retained suffixes are explicitly
refused even if their source events are already terminal. The external
producer/topology fence remains the caller's independent responsibility.

The tenant B disposable fixture retains three actual source events,
causes two real max-delivery advisories, and ACKs the third after durable
terminal evidence. It verifies retained-suffix refusal, then deletes the
remaining advisory only through the fixture administrator. The explicit
range seal must preserve cursor zero and an empty journal. Separate
processes replace and rotate the topology, activate and release the same
hold, publish once, and inspect the exact retired interval. No synthetic
ACK floor or production migration is introduced.


## Exact interval reference through the full lifecycle (#312–313)

The typed ReviewedRotation::GapRange and explicit range rotation and
activation methods carry the same inclusive bound as the range seal.
A single-gap command implicitly expects exactly cursor+1; it cannot
rotate, activate, or observe a committed multi-position range through
the reviewed command interface. A mismatched explicit high is a
reference collision. The repository checks the high under the existing
rotation row lock and activation transaction. Database-only current
and historical reviewed rotation projections require the exact bound;
the activation receipt exposes it as well. The generic low-level
trusted-owner checkpoint rotation retains its existing shared audit
gate; it is not an untrusted broker command.

The SQLx fixture rotates the activated successor a second time and
requires exact original and successor pins plus the original range
reference. Single-gap and wrong-range references fail in both current
and historical observations. The real tenant B fixture uses the
explicit typed range path for its complete lifecycle.


## Mixed advisory suffix retirement (#314–319)

A mixed suffix must be captured before removing any retained advisory.
The immutable mixed manifest binds the exact review, original cursor,
inclusive high, generation, maintenance hold and fence to up to 32 ordered
positions. An originally missing slot has no source identity; each
retained slot carries the original advisory bytes and its exact source
index into the existing complete terminal source review. Duplicate
source indices/event identities, invalid advisory fields and changed
review references are refused. The scoped read-only recovery client
requires stable repeated full suffix observations, complete exact
terminal source evidence, a drained source consumer, no other pending
work and the exact durable hold. It never deletes an advisory.

The isolated maintenance helper performs one explicitly requested
cleanup of an originally retained slot. It revalidates the manifest
and terminal review under the checkpoint lock, checks the fixed pin,
all source frames and all still-present advisory bytes against the
original evidence, verifies source drain and repeats the observation
before deletion and after the broker response. Originally missing
slots, unknown references, changed topology and unreviewed retained
positions are refused. An already-absent observation does not prove
which process deleted the message. An independently serialized
external barrier is required throughout; there is no cross-system
atomic delete and no automatic retry, seal, ACK or cursor movement.

The original mixed provenance persists in the gap resolution receipt.
A subsequent range seal still requires all positions absent, actual
broker drain and the exact original manifest reference; its original
cursor is unchanged. The manifest itself blocks new advancement,
admission and hold release, even if an incident row disappears. Generic
seal/rotation requires the exact matching mixed resolution and hold;
exact prior journal replay remains available. The next generation
continues to require explicit activation before release.

The disposable tenant B lifecycle now removes the reviewed retained
advisory with maintenance credentials after the manifest commit,
checks duplicate absence and negative references, then seals, rotates,
activates and publishes once. The SQL rollback fixture independently
checks immutable evidence, malformed slots, scope, reference collisions,
lost incident and attempted bypass. This does not deploy a production
cleanup service, establish external fencing, or modify production ACLs.


## Restart-safe mixed cleanup and historical progress (#320–323)

A separate immutable absence observation is required for every originally
retained mixed-manifest position before the mixed range can be sealed.
It binds the original advisory sequence, source index and exact reviewed
advisory/source bytes; an originally missing position cannot receive one.
The trusted owner records the observation only after independently
fenced broker verification. It is not a deletion receipt and does not
identify the actor that removed the message. Exact duplicates are
idempotent while held; sealed and retired history is read-only.
The seal, rotation and activation audit requires complete exact
observations, not just a count.

The database-only progress projection names the original generation,
pin, cursor, high and exact review/fence/hold. Held, sealed and retired
boundaries are distinct; a stale active query cannot select history.
Original positions, bytes and absence flags are preserved after rotation.

The isolated maintenance planner compares current durable progress,
terminal evidence and the full pinned broker snapshot twice. It suggests
one next action: observe a previously unrecorded absence, clean one
retained position, or perform a separate seal readiness check. It never
executes a deletion or seal. Explicit absence recording does not delete;
it verifies the original bytes and broker drain and reconciles the
committed receipt. Existing cleanup remains separate and never claims
who deleted an already absent message. A previously observed absent
position becoming retained fails closed.

The real fixture injects loss of the delete response after the broker
has performed the deletion, restarts using a new maintenance connection,
records only the exact observed absence, verifies duplicate behavior,
then seals, rotates and reads historical progress after replacement.
This models response loss and connection restart, not an actual
process kill. Cross-system serialization is still an external
operator responsibility. No production migration or ACL change.


## Typed mixed progress and range readiness (#324–325)

The Rust repository exposes a bounded typed current/retired manifest
projection with original source indices and durable absence flags.
Missing manifest, held, sealed and retired are distinct; scope, pin,
exact references and receipt consistency are validated in the database
and the returned slot shape is validated by the adapter. Range readiness
does not report evidence-ready while any required mixed cleanup
observation remains unrecorded, even if all broker positions are absent.
The existing all-missing path without a mixed manifest is unchanged.
An originally missing or already observed-absent slot becoming retained
is rejected. The real fixture exercises the interval between a lost
delete response and its eventual durable absence observation.


## Unified reviewed maintenance orchestration (#326–330)

The typed reviewed maintenance command names the exact original reviewed
rotation and original maintenance hold, including for saturation. Its
database-only boundary selection accepts only the original generation and
cursor at the expected pin, or the immediate current successor at an
explicitly supplied distinct fresh pin. It never interprets a failed query
as a different generation or discovers a replacement pin automatically.

The read-only planner repeats its observation and delegates to the existing
pinned readiness and receipt APIs. It distinguishes hold required, pending
admission, durable blockers, undrained broker, mixed manifest capture,
separate maintenance cleanup, outstanding durable absence observations,
seal readiness, preparation of the fresh topology, rotation, activation,
release and completion. Completion means the named workflow's exact
release receipt is committed; it does not mean that current admission
is open, that other holds are absent, or that the external fence has
been released.

The explicit one-step executor accepts only seal, rotation, activation or
release, re-observes the requested next action and delegates to the
existing strict scoped operation. It never opens a hold, creates or
replaces a topology, deletes advisories or chains subsequent actions.
The independent operational producer/topology barrier must remain in
force until the selected mutation commits. Cleanup remains the separate
maintenance role's responsibility.

A separate release recovery entrypoint recognizes the exact committed
release from the current pinned database without contacting the broker.
An uncommitted release retains the strict existing live drain
requirements. A stale generation, wrong hold or foreign pool cannot
substitute for the exact release. The original strict release API
remains unchanged. The real fixtures exercise single-gap one-step
transitions, mixed range blockers and saturation state before and after
activation, release, publication and topology replacement. No production
deployment or external fencing capability is introduced.


## Held pending admission recovery planner (#331–332)

The separate exact held-reservation planner combines the durable
generation, original frame/sequence, named hold, replay intent and
mutually exclusive finalization receipt with repeated live source and
terminal observations only while a reservation remains pending.
An unallocated sequence with no intent and no terminal receipt may
be reviewed for an explicit first replay only after the existing
strict replay preflight. A committed intent with unallocated source
is ambiguous; an allocated hole remains missing evidence, even if a
terminal receipt exists. A distinct retained occupant requires a
separate independently fenced review and cannot trigger automatic
cancellation. An exact retained publication can be explicitly
confirmed, never resent by this API.

The confirmation-only entrypoint repeats the exact plan before
delegating to the existing commit path. It has no producer capability,
cancellation or release. A committed intent confirmation remains
observable without the broker, after release or replacement of the
old topology. Ordinary finalization without intent is deliberately
not attributed to the hold and is not an idempotent confirmation
authorization in this interface. The independent external serialization
requirement remains in force. The real process-separated replay fixture
exercises the ambiguous intent, later exact publication, explicit
confirmation and receipt recovery after broker replacement; a pure
bounded classification contract runs before starting the broker.


## Exact held confirmation lock boundary (#333)

Held confirmation now uses a separate owner-only SQL operation that
locks the checkpoint, checks the exact active named hold, generation,
pin, pending reservation and consistency predicates, then invokes the
existing confirmation within the same transaction. The scoped recovery
checks exact retained subject and frame before this commit. No ordinary
producer confirmation signature changes; no implicit retry, release or
cancel is introduced. The SQL rollback and SQLx fixtures exercise no
hold, wrong hold/generation/scope/pin/frame, correct rollback and
committed confirmation without replay intent, and the existing replay
intent path. External broker serialization is still required.

## Unified held replay confirmation (#334)

The first held replay after a send, interrupted replay reconciliation and
explicit held confirmation now share a single retained-frame/subject and
incarnation check followed by the exact held checkpoint-lock operation
introduced in #333. Ordinary publication reconciliation remains separate.
The process-separated fixture uses the interrupted replay entrypoint for
initial confirmation and the explicit held entrypoint for an idempotent
observation; wrong hold and event references cannot finalize the reservation.
The source architecture test guards the shared boundary; combined real
PostgreSQL/NATS CI remains required. External serialization remains required;
no automatic resend, cancellation, hold release or dependency adoption.

## Explicit held confirmation receipt (#335)

The held checkpoint-lock operation atomically appends an immutable association
between the exact admission confirmation and named maintenance opening. The
ordinary operation does not create that association. Current-generation
observation validates exact tenant, consumer, generation, pin, sequence,
frame, opening and release evidence without contacting NATS. The planner can
therefore recognize a committed explicit held confirmation even without a
replay intent, while ordinary unattributed finalization remains distinct.
This does not introduce historical rotated-generation receipt observation,
resend, cancellation, release, or production enrollment. SQLx regression
and combined real fixture verification remain mandatory.

An additional independent process-separated NATS/PostgreSQL fixture covers
ordinary send, explicit hold, confirmation without replay intent, and
read-only recognition after source stream replacement. It checks exactly
one admission and held receipt, zero replay intents and no handler effect
or implicit hold release.

## Historical held confirmation observation (#336)

The shared single-snapshot projection distinguishes the exact current and
fully retired generations. A historical held confirmation remains visible
when its named hold survives rotation or is released in a later generation.
The opening, release, original admission floor, exact frame and pins must
match their durable boundaries; inconsistent evidence fails closed. No
broker request, historical mutation or current admission authorization is
introduced. Ordinary confirmations remain unattributed.

## Explicit held cancellation boundary (#337)

The new trusted-owner operation checks the active exact hold and generation
under the checkpoint lock before delegating to the existing fenced
cancellation. The scoped action requires the reviewed occupied envelope,
a distinct-occupant recommendation, and two matching retained subject/frame
observations. Missing evidence, same event ID, wrong hold or stale reference
cannot authorize cancellation. The ordinary cancellation path remains separate;
external producer/topology serialization is still required. No automatic
retry, hold release or production enrollment is introduced.

## Held cancellation attribution and reconciliation (#338)

The held cancellation operation now atomically records an immutable named
hold link to its existing cancellation receipt. The shared current/retired
projection validates the same boundary and original event plus the exact
reviewed occupant. A committed explicit cancellation can be observed again
without contacting NATS, including without replay intent. Ordinary
cancellation is not retroactively attributed; no missing-evidence cancellation
or implicit retry/release is authorized.

The independent four-process cancellation fixture exercises empty reservation
refusal, conflicting publisher, exact reviewed cancellation, and recovery
after replacement of the original stream. Wrong hold and same-ID altered
occupant are denied; exactly one cancellation and attribution, zero
confirmations/intents/effects, and the still-active hold are checked.

## Scoped retired held outcome (#339)

The scoped historical observation composes exact retired admission,
replay-intent and hold-attribution evidence, repeating the bounded read to
reject changes. Its distinct outcome type has no action variants and
separates unattributed confirmation/cancellation from exact held results.
NoReceipt is not evidence that a send did not happen. The old pin is used
only for database evidence; no NATS request or mutation is made. The pure
classification contract is included in the combined fixture runner.

The no-intent confirmation and cancellation fixtures now check zero handler
effects immediately before a separate explicit drain process. After a real
handler commit/ACK and drain, the supervisor seals the checkpoint, replaces
all three broker creation markers, and rotates the durable generation.
Separate current-finalized and retired observation processes verify that
historical evidence cannot authorize mutation of the successor, and that
the hold remains active. These are isolated fixture-owner operations, not
a production rotation or enrollment path.

## Exact missing-publication diagnostic (#340)

The scoped read-only diagnostic binds the held reservation and exact event,
sequence, generation, replay intent and pinned broker observation. It
distinguishes unallocated positions with or without a committed intent,
allocated holes with or without a terminal receipt, and conflicting terminal
evidence. Even an Applied or Quarantined receipt does not prove that the
reserved publication occurred. The diagnostic does not run replay capacity
policy or authorize a send, cancellation, hold release or synthetic event.
Repeated reads are bounded and reject observed changes; external fencing
remains necessary for any separately authorized action.

## Authoritative held attribution invariant (#341)

Current attributed confirmations and cancellations must match the durable
admission floor, exact generation pin, original replay intent when present,
and valid maintenance opening/release lifecycle. Contradictory finalization
or invalid attribution fails closed through the existing replay lifecycle
guard, including admission, release, seal and rotation. Ordinary receipts
without a hold attribution remain supported. The exact current/retired held
receipt projection also rejects a conflicting intent hold. No automatic
repair, production enrollment or privilege expansion is introduced.

## Immutable missing-publication review (#342)

A trusted operator may explicitly record the exact live missing-position
diagnostic against a named review ID. The checkpoint lock revalidates the
original frame, hold, pin, sequence and replay lifecycle; the terminal key
lock revalidates the receipt before the audit insert. Identical current
review evidence is idempotent and reuse with different evidence fails.
The append-only review records an observation, not proof of nonpublication,
permission to finalize or a durable claim that the broker remains absent.
No automatic send, cancellation or release follows from review. Historical
review inspection is intentionally separate.

## Current and retired missing-review receipts (#343)

Named immutable review evidence can be read from either the exact current
or a fully retired generation without a broker request. The snapshot
checks the original hold, pin, frame, sequence, recorded intent when
present, and a still-pending reservation or exact durable finalization.
A later terminal receipt does not rewrite the earlier observation. Missing
review IDs return absence only at a valid requested boundary. The separate
current and retired fixture phases check the receipt after actual broker
replacement and rotation. No read authorizes a send or release.

## Existing-only missing review revalidation (#344)

Revalidation compares an existing named current-generation receipt with
two bounded live held diagnostics and a final receipt reread. Missing or
stale evidence, a now-retained message, a retired generation or an invalid
reference cannot pass. It never writes a replacement audit or authorizes
an action; a matching observation is not an external broker fence.

## Explicit held finalization dispatcher (#345)

The closed step type supports only confirmation of an exact retained event
or cancellation against an independently reviewed exact occupant. The
current planner must match the selected step before delegating the strict
operation; the returned sequence and durable explicit attribution are
then verified. Already-finalized plans are not executable steps, although
separate exact read-only recovery remains available. No producer capability,
retry, implicit release or action chaining is introduced. External
producer/topology serialization remains required through the commit.

## Hold opening and cross-adapter attribution guard (#346)

Opening or observing an exact duplicate maintenance hold now checks the
shared replay and held-attribution invariant under the checkpoint lock,
like release and other authoritative operations. A valid-looking hold
pointer cannot conceal inconsistent current attribution. The disposable
SQLx fixtures exercise duplicate and new opening refusal; both independent
NATS/PG finalization fixtures check that the existing Python admission
blocker projection also rejects a corrupted floor and observes restored
fixture evidence. No repair or privilege expansion is provided.

## Missing-review SQL authority and contradictory finalization (#347)

The review append routine now explicitly rejects a pending position at or
below the durable floor or with an existing confirmation/cancellation,
even without a replay intent. The direct SQL fixture covers role denial,
rollback, identity collisions, invalid boundaries and injected contradictory
finalization. Direct SQLx review observations cover wrong reference/pin,
current versus retired boundaries, later hold release and retired floor
drift. This remains an isolated audit path, not admission authority.

## Exact outbox publication request correlation (#348)

The private publication receipt now retains the canonical request frame.
Domain and isolated SQLx completion require exact correlation, not only
scope and event ID; domain completion rejects sequences outside PostgreSQL's
positive bigint range. Receipt Debug output excludes frame and identity.
A duplicate ACK remains a correlated response, not independent evidence
that the retained broker message matches the request. Immutable event IDs,
authenticated clients and retained-frame checks in the recovery boundary
remain necessary. No dependency or production SQL migration is changed.

## Exact durable outbox publication observation (#349)

The isolated candidate relay may inspect a publication only with an exact
caller-supplied canonical event. A narrow read routine returns the durable
published lease generation and sequence without exposing the stored frame,
claiming work or changing state. A same-ID altered request fails closed;
missing, pending or leased rows return no published receipt, which does not
establish broker nonpublication. The routine uses the isolated no-login
executor and is not a production migration or privilege grant.

## Outbox completion from exact durable admission evidence (#350)

The isolated combined candidate bridges a confirmed current-generation
admission and an active outbox lease in the same organization database.
The owner-only SQL operation locks the checkpoint, checks exact generation,
pin, source sequence, canonical frame, durable floor and finalization
mutual exclusion, then updates only the exact live fenced lease. It does
not require a broker connection, create a new publish receipt, retry a send
or infer publication from a terminal handler receipt. Separate fixture
processes exercise a committed domain enqueue, admitted send, lease loss,
reclaim and completion without another publication. Retired-generation
authority and production enrollment are explicitly out of scope.

## Outbox completion from retired admission evidence (#351)

The shared checkpoint-locked completion routine now has separate current
and retired entry points. The historical branch requires an older,
fully retired generation with exact original topology pin and durable
admission floor; the original confirmation and cancellation exclusion
are verified before the fenced outbox transition. It does not interpret
the replacement broker as evidence and never changes the successor
checkpoint. The combined fixture adds a second committed event, actual
drain, broker replacement, rotation, lease reclaim and historical
completion with the new broker remaining empty. No production grant.

## Immutable outbox admission completion attribution (#352)

The combined candidate now atomically attaches the exact admission generation,
source sequence and topology pin to the successfully completed lease. The
append-only link references the original confirmation and outbox row; a
failed insert rolls back completion. A read-only owner projection validates
exact frame, stored publication state, confirmation exclusion and the current
or retired boundary. The combined fixture checks rollback, historical
observation, mutation denial, foreign scope and ordinary completion remaining
unattributed. No new runtime grant or registered migration is introduced.

## Event-keyed outbox admission evidence discovery (#354)

The owner-only combined candidate now discovers exact current or retired
confirmation references from the canonical event, without relying on process
memory. Indexed lookups examine at most two confirmations and two cancellations
for the same event; ambiguity, frame collision and invalid boundaries fail
closed. Pending, cancelled and unproven are non-actionable observations; none
permits automatic resend. The SQL wrapper delimiters are corrected and covered
by a static regression contract. No production migration or privilege change.

## Checkpoint-locked discovered admission completion (#355)

The shared SQL write boundary revalidates exact event-keyed evidence under
the checkpoint lock, before updating the fenced lease. Multiple confirmations,
conflicting cancellation history and stale current/retired references fail
closed. The explicit Rust dispatcher accepts only a previously observed
current or retired confirmation. Unproven, pending and cancelled results
return NotConfirmed without sending or releasing anything. The real combined
fixture exercises a distinct occupied sequence and cancellation without
outbox completion. No automatic replay, migration or privilege change.

## First outbox admission under an exact live lease (#356)

The combined owner-only reservation acquires the checkpoint lock before the
outbox row lock, verifies the canonical frame, exact live lease generation,
absence of previous admission evidence and the original pinned capacity
checks, then delegates to the existing admission routine in the same SQL
transaction. It cannot reserve a previously pending, confirmed or cancelled
event. The scoped recovery adapter obtains capacity from the pinned broker;
there is no send in this operation and a committed reservation is not a
reusable send authorization. Rollback and expired/wrong lease contracts are
included; no production migration or privilege change.

## Explicit one-shot outbox relay publication (#357)

The scoped combined candidate performs a single explicit first-publication
command for a live outbox claim: reserve under the checkpoint/lease fence,
verify incarnation, publish at the reserved sequence, reconcile exact retained
bytes, discover the durable confirmation and complete the attributed lease.
Failures distinguish reservation, uncertain publication and completion. A failed
transport or lost response after reservation leaves the admission intact;
a repeat cannot resend it. A failure after confirmation is recovered using
the separate non-sending completion path. This is not a running worker,
a production grant, a retry policy, or an exactly-once delivery guarantee.

## Database-only claimed outbox recovery (#358)

The explicit recovery operation can complete one exact claimed event from
current or retired durable admission evidence without constructing a broker
client. It returns a typed non-action for unproven, pending and cancelled
history. An already committed attribution can be observed idempotently only
for the same lease generation; a stale claim cannot adopt a successor's
receipt. The projection independently rechecks bounded event history and
the completion path validates its persisted postcondition. Ambiguous history
fails closed. No send, release, migration or production privilege change.

## Selective database-only outbox recovery tick (#359)

The combined candidate claims at most one due or expired row with an existing
confirmation. It acquires the checkpoint lock before selecting an outbox row
with SKIP LOCKED, validates exact current or retired evidence, then commits the
fenced claim only after canonical decoding. Unproven, cancelled and pending
rows are not selected, and active leases remain untouched. Two competing
claimers cannot acquire the same live lease. The database-only worker tick
completes one selected event or observes no eligible work; it neither sends
nor loops. No new production migration or privilege change.

## Distinct occupied outbox evidence (#360)

Event-keyed admission discovery now separately checks the actual occupied
frame recorded by a fenced cancellation, with a bounded indexed lookup.
The original generation, pin, sequence floor and mutually exclusive
finalization must agree. Occupied is a typed non-action, not confirmation
of that event's own admission and not authority to send it again. Altered
frames, duplicate or contradictory history and invalid boundaries fail
closed. Cancellation observations receive the same boundary validation.
No automatic send, cancellation, release or production privilege change.

## Selective first-publication outbox worker tick (#361)

The first-publication tick verifies the scoped broker incarnation and claims
at most one due or expired row without prior admission history. The owner-only
SQL selection checks the pinned checkpoint, maintenance, pending admission,
incident, activation and mixed-manifest blockers before selecting a row; it
skips confirmed, cancelled and distinct occupied event identities. The exact
history is revalidated under the checkpoint/row locks and the existing
one-shot reservation independently validates the claim before any send.
No automatic retry, implicit release or production privileges. This policy
requires exclusive admitted producers: absence of durable history alone is
not evidence of broker nonpublication outside that boundary.

## Terminal-only inbox history blocks first publication (#362)

The event-keyed discovery validates exact applied and quarantined frames
and rejects mutually contradictory terminal outcomes. When no admission
reference exists, terminal-only evidence is a distinct non-action, not
proof of broker admission or permission to complete or resend. The
first-publication selector excludes both terminal tables. Authoritative
reservation takes the existing terminal key lock after the checkpoint lock
and before rechecking evidence and acquiring the outbox row. The tests
include explicitly labelled owner fixture injection without a broker claim;
no production migration or privilege change is introduced.

## Recovery-first relay orchestration (#363)

An explicit relay tick validates all repository scopes, tries one durable
recovery before first publication, and returns Recovered, Published or Idle.
Recovery failure does not fall through to a send. A recovered event ends the
tick even if further work exists. Idle means no eligible action was selected,
not global queue emptiness. This prioritization is per call, not a global
ordering guarantee across workers. No loop, implicit release or production
runtime enrollment is introduced.

## Bounded backlog diagnostics (#364)

The owner-only diagnostic returns at most 32 unpublished event summaries
per call, with one bounded lookahead and an organization-bound UUID cursor.
Each summary separates due, deferred, active or expired lease state from
exact admission evidence. The SQL snapshot validates checkpoint consistency
and canonical evidence without returning payloads or changing rows. Pages
are independent snapshots, not a global count, and do not authorize any
publication or lease action. No production migration or privilege change.

## Bounded relay scheduling policy (#365)

The pure candidate scheduler returns a delay or sticky stop decision; it
owns no runtime timer, broker or database capability. Idle and pre-claim
broker unavailability use bounded exponential backoff; successful work
resets the delay. Claim/storage, reservation and evidence failures require
review, while uncertain send or completion has an explicit stop reason.
A stopped scheduler never resumes on later observations. Bounds are
validated (1–300000 ms); no automatic resend, lease release, loop or
production runtime enrollment is introduced.

## Explicit relay blocker observation (#366)

After attempting non-sending durable recovery, the orchestrator consults the
existing pinned database admission blocker projection before broker access.
Sealed, incident or mixed-manifest, activation, maintenance and pending
reservation states return Blocked rather than Idle. An idle first-send claim
is followed by a fresh blocker observation. Neither observation grants
admission; the claim and reservation still enforce their authoritative
checks. The scheduling policy stops stickily on Blocked and never releases
a hold or retries a send. No production enrollment or new permissions.

## Payload-free relay session metrics (#367)

The pure relay metrics value records completed tick observations with
saturating counters: recovered, published, idle, blocked and errors, with
separate subsets for pre-claim unavailability, uncertain publication and
uncertain completion. It retains no event identity, tenant, payload, pin or
error text. Counters are process-local observations, not durable delivery
or global backlog totals. The pure scheduling and metrics contracts are
explicitly selected by the combined candidate harness. No exporter, runtime
registration, migration or privilege change is introduced.

## Bounded relay session and cooperative shutdown (#368)

The caller-owned async session drives the existing scoped relay tick, records
payload-free metrics and follows the deterministic scheduling policy. Explicit
configuration validates lease duration (1–300 s), delay bounds and tick budget
(1–10000). A shutdown signal or closed watch channel stops before the next tick
and interrupts inter-tick delays; the in-flight tick is awaited to completion.
Policy stop reasons take precedence over a simultaneous shutdown. The report
contains an exit reason and process-local counters. Dropping the outer future
is not graceful shutdown; callers must retain and await it. No spawned task,
production service enrollment, lease release or automatic resend.

## Completion lease expiry after row lock (#369)

The shared current/retired admission completion explicitly locks the exact
outbox row after the checkpoint lock and rechecks the live generation and
lease against the database clock after acquisition. A lease that expires
while waiting on an unchanged row cannot complete or insert attribution.
The real combined regression observes a lock wait using PostgreSQL blocking
PIDs, holds the row past expiry, then verifies no completion before successor
reclaim. The ordinary standalone outbox routines are unchanged in this
increment. No production migration or privilege change.

## Standalone outbox post-lock fencing (#370)

The standalone candidate release and completion routines retain their
signatures and existing restricted relay ACL. Both acquire the outbox row
before sampling the database clock and validating the generation/lease;
expiry behind an unchanged row lock cannot mutate the row. New claims stamp
the lease after row selection. Restricted-role SQLx regressions hold an
unchanged tuple across expiry, observe the wait, reject release/completion
and verify successor reclaim. No registered production migration or privilege
change is introduced.

## Pinned read-only relay readiness (#371)

The scoped candidate exposes a readiness observation with a distinct durable
Blocked result, database error, broker/topology error or changed observation.
It checks scope and the pinned database admission blockers before accessing
broker topology. A clear database observation is compared again after the
broker read. ReadyToProbe describes the observed boundary only: it is not a
lease, capacity guarantee, publication receipt or permission to admit. The
method never claims, reserves, sends or mutates durable state. No production
health endpoint, privilege change or runtime enrollment is introduced.

## Single-use scoped relay supervision (#372)

A local supervisor binds an Identity scope and validated session configuration.
It transitions Ready to Started before awaiting the session and records the
Finished report only after the driver returns. An already started or finished
supervisor refuses another invocation. If the caller drops an in-flight future,
Started is retained rather than permitting an implicit restart. Foreign scope
is refused before starting. This is a local single-use lifecycle, not durable
leader election, process fencing or production service supervision; the existing
broker/database admission checks remain authoritative, and creating a new
supervisor is an explicit caller decision. No automatic task spawn or restart.

## Producer scope preflight (#373)

The configured producer scope is read from the immutable JetStream boundary.
Admitted publication, first outbox publication, held replay authorization,
relay tick and supervised session reject a foreign organization/application
before claiming, recovering, reserving or starting. A known local configuration
error must not create durable uncertainty. A matching configured scope is not
proof of broker credentials, connection health or authorization: a genuinely
unconfirmed send after reservation still leaves the pending reservation intact.
No automatic release, retry, production enrollment or privilege change.

## Pinned relay supervisor (#374)

The local single-use supervisor now owns the explicitly reviewed incarnation
of the source stream, advisory stream and consumer, in addition to the Identity
scope and run configuration. All three components must match the recovery
adapter before the supervisor enters Started or invokes any tick, including
when database-only recovery would otherwise be eligible. A mismatch returns
IncarnationMismatch without consuming the Ready state. Correcting a wiring
error before starting is not a restart. Finished and abandoned sessions remain
single-use. Matching configured pins is not a live topology observation,
credential proof or durable process fence. Authoritative database and broker
checks and standalone database-only recovery retain their existing semantics.
No runtime enrollment, automatic restart or privilege change.

## Irreversible cooperative relay shutdown (#375)

Create a fresh `relay_shutdown_channel()` for an explicit local session. The
cloneable `RelayShutdownHandle` exposes only `request_stop()`; the unique
`RelayStopSignal` is consumed by the session. Raw watch sender/receiver
access and reset are not exposed. A requested stop stays latched even when
multiple handles request it or are dropped before the session observes it.
Dropping all handles is also a stop request; dropping only one while another
remains does not request shutdown. Only inter-tick waits are interrupted;
an in-flight tick still finishes and a policy error retains precedence.
This is a cooperative in-process capability, not a hard deadline, distributed
fence, restart authority or production service integration.

## Retained local relay progress (#376)

The single-use supervisor exposes a read-only `progress()` snapshot of the
same payload-free counters used by the shared session driver. Each returned
tick is recorded before the next await. A rejected invocation leaves the
initial counters empty; a finished session exposes the exact report metrics.
If the caller drops the session future, already returned tick observations
remain inspectable while the supervisor remains Started. An interrupted tick
is not counted and its durable outcome is unknown, even when it may have
committed before returning. Progress is process-local, not an audit receipt,
publication proof or restart permission. Recovery still relies on authoritative
PostgreSQL and broker evidence; no new privilege or automatic restart.

## Local relay interruption classification (#377)

After an abandoned invocation, a Started supervisor now exposes a read-only
`interruption()` classification. TickOutcomeUnknown means a tick was entered
but did not return to the driver; its durable outcome must be reconciled.
BetweenTicks means the driver was between returned tick observations, not
that the database or broker is free of unresolved work. The phase changes
before awaiting a tick and after recording its result, with no intervening
await between the result and the counter/phase update. Ready (including an
unpolled or rejected invocation) and Finished have no interruption value.
Both abandoned cases remain single-use. The classification is process-local,
not proof of non-publication, a distributed fence or restart authority.
Independent fencing and authoritative reconciliation remain mandatory.
No runtime enrollment, automatic resend or new privilege is introduced.

## Scoped post-session relay review (#378)

`inspect_relay_post_session` combines the local Finished report or abandoned
interruption and progress with a pinned database blocker observation and the
first bounded outbox backlog page (1–32 entries). It rejects mismatched scope,
consumer, configured incarnation, unstarted supervisors and invalid limits
before storage access. It does not require broker topology credentials or a
producer, and never claims, completes, confirms or republishes work. Pinned
blockers are sampled before and after the page; a detected change fails the
review. This does not establish snapshot isolation, detect every concurrent
change, or inspect live broker topology. The page may be incomplete; use its
continuation with the existing scoped backlog reader for further diagnosis.
Backlog entries expose scoped event identifiers and lease/evidence categories,
not payloads. Treat the result as restricted diagnostic data, not a restart
capability, audit receipt or proof that pending sends cannot occur. Explicit
fencing and authoritative reconciliation are still required. No runtime
integration, grants or schema changes.

## Explicit post-session pending evidence (#379)

`inspect_relay_post_session_evidence` optionally enriches the existing
read-only database review. When the pinned blockers show no pending
reservation, it returns `pending: None` without inspecting the broker;
this is not evidence that a previous publication never occurred. When a
reservation exists, the method uses the pinned pending terminal inspection
to observe the reserved sequence, retained source position and durable
terminal outcome. It compares the reserved frame and sequence and the
bounded database review before and after the broker observation. A detected
change or inconsistent idle observation fails closed; broker/evidence
failure is reported explicitly as PendingEvidence. The original database-only
review remains available even when NATS cannot be queried. The result is
restricted diagnostic data, not an atomic snapshot, fencing proof, confirmation
receipt or permission to restart, resend, cancel or complete an event. No
schema, privilege, deployment or runtime integration changes.

## Conservative post-session recovery review policy (#380)

`RelayPostSessionEvidence::next_review()` is a pure, typed recommendation
for the next investigation. It validates the generation, cursor, pending
flag and reserved sequence/high-watermark relationship before classifying
observations. Sealed, incident, activation and maintenance boundaries take
precedence over ordinary pending recovery. Without a pending reservation,
the recommendation is to inspect backlog, never to restart. Exact retained
publication suggests reviewing confirmation; a distinct occupant without
terminal evidence suggests reviewing that occupant. Unallocated reservations
and allocated missing publications are separate, and missing publications
with terminal evidence require separate investigation. Terminal evidence
against an unallocated sequence or distinct occupant is conflicting and
requires review. No classification itself authorizes confirmation, release,
cancellation, replay or a new supervisor. Existing held recovery contracts,
independent fencing and fresh authoritative evidence remain required.
No database, broker, clock or worker capability is added to this policy.

## Explicit reviewed ordinary relay confirmation (#381)

`reconcile_reviewed_relay_publication` is a one-step operation requiring a
stopped or abandoned supervisor, the exact event and an explicit generation,
advisory cursor and source sequence. It refreshes the post-session evidence,
requires the retained-confirmation review classification, verifies the exact
pending frame and retained broker bytes, then checks the pinned topology.
The candidate repository locks the checkpoint before rechecking the reviewed
generation/cursor/pin and all non-pending blockers. Under that same transaction
it delegates to the existing atomic admission confirmation. It does not
publish, complete an outbox lease, release a hold or start another session.
A changed review fails; the caller must independently enforce the external
broker/producer fence throughout. The ordinary and held confirmation paths
are unchanged; held recovery still requires its named hold. The new route
is not an idempotent restart receipt: after confirmation, use the existing
exact finalization inspection to reconcile an uncertain commit result.
No schema, grants or production runtime changes.

## Relay finalization observation after process loss (#382)

`inspect_relay_confirmation_outcome` takes the exact event, source sequence,
explicit current or retired generation and the original configured pin.
It delegates to the existing scoped durable finalization inspections without
requiring a local supervisor or querying broker topology. Confirmed and
Cancelled refer to exact admission history, not attribution to the reviewed
route, a particular session, or its advisory cursor. NoReceipt does not
establish that a send never occurred. The caller must select the original
boundary explicitly; there is no fallback to another generation. No retry,
release, outbox completion or new privileges are introduced.

The combined candidate fixture now includes a final maintenance race phase:
a real hold opening retains the checkpoint lock while the reviewed ordinary
confirmation waits, with the wait observed through pg_blocking_pids. After
the hold commits, the existing reviewed repository guard must refuse the
confirmation, preserving the pending frame and hold without outbox completion.
The earlier successful ordinary confirmation remains separately covered.
The new phase sends one exact test event only after the previous stream and
backlog assertions. This is a regression contract, not executed evidence
until the explicit test checkpoint passes.
