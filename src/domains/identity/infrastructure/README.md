# R-I infrastructure

PgOrganizationRepository implements the application insert and read ports over a verified CatalogPool. The shared catalog owns global ID and slug uniqueness; the database unique constraints are the arbitration point, including concurrent creates. Rehydration validates domain invariants and never emits a creation event. A missing row returns None; inconsistent persisted state is CorruptData; unavailable DB is distinct from typed duplicate ID/slug. The adapter does not expose a raw SQL pool or public HTTP endpoint.

Insert only accepts new pending/pending aggregates. Lifecycle mutation, optimistic concurrency, authorized endpoints and atomic event outbox are #13/#6, not part of this adapter. No direct SQL calls from the domain or application. Integration tests run through scripts/test_catalog.sh.

PgIdentityRepository stores global principals, memberships and atomic mutation audit in the existing shared identity schema. All membership mutations lock the principal first; enrollment additionally checks the organization lifecycle under lock. Duplicate active membership is idempotent and disabled membership is not resurrected. Selection uses one SQL join and fails closed; existing sessions need separate revocation. No new database.

PgInvitationService provides internal issue/accept/revoke with 256-bit random tokens, digest-only storage, verified email registry and atomic membership/audit. No plaintext token logging or durable outbox. Owner fixture seeds existing verified bindings; actual verification and delivery are #76. No public API or account creation by invite yet.

AuthService implements internal password enrollment/rotation, login, authenticate and logout. PasswordEngine bounds Argon2id work and rejects unexpected PHC parameters. Only credential hashes and opaque token digests are persisted. No HTTP, recovery or distributed rate limiting yet; trusted caller authorization and security review required. Use one shared PasswordEngine per host. Do not log request/SQL bind values or bearer tokens. #78/#79/#55 track outstanding controls.

RecoveryService implements internal initial email verification and reset challenge issuance/consumption. It shares PasswordEngine capacity with AuthService. Return delivery token once to trusted transport; no Debug/Display or durable plaintext outbox. No email replacement, public endpoints, mail delivery or rate limits until #82/#79. Owner-only direct verified-email writes remain denied to runtime. No production recovery claims.
