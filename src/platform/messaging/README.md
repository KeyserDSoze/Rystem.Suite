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
