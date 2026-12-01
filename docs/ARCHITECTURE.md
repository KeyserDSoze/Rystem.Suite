# Architecture

## Bounded contexts and dependency rule
Each context has separate domain, application, infrastructure and API crates (or directories until implemented). Domain is pure Rust: aggregates, entities, value objects, invariants, domain events and repository ports; no SQL, HTTP, cache or framework types. Application orchestrates use cases and transaction boundaries. Infrastructure implements ports. API exposes versioned Axum endpoints; composition root in src/hosts. Dependencies point inward; cross-context integration uses versioned contracts/events, never another context's tables or entities. Shared kernel contains only stable primitives. Start with a modular monolith; extract separate stateless processes by measured need. SMTP ingress/egress and async workers can run independently.

## Organization-first data plane
Identity owns Organizations, global principals and credentials, memberships, verified domains, group/role/policy administration, application registrations and grants. An immutable OrganizationId, not a slug or client header, is the security boundary. A principal can be a member of multiple organizations. Selected organization is authorized server-side on every request.
Shared PostgreSQL: organization catalog, minimal identity credentials and memberships, verified domain routing, provisioning state, entitlements, platform audit and aggregated usage. Each organization has a separate logical PostgreSQL database with scoped credentials, containing its application data and organization-specific settings. Exactly one logical shared database and exactly one logical database per Organization, never one database per application. Each organization database has private schemas: r_suite (platform metadata and migration ledger), identity (R-I), mail (R-E), drive (R-D) and connect (R-C; both reserved for future applications). Additional applications add schemas through reviewed versioned migrations, not databases. Shared catalog uses identity and future control-plane schemas when required. Schema ownership, least-privilege grants and qualified SQL are required; schema separation alone does not enforce application authorization. No cross-database joins or distributed ACID. Use bounded connection pools, idempotent provisioning and migration jobs, routing from trusted catalog; support multiple clusters later. Transactional outbox per database, idempotent inbox/consumers, retry/DLQ. Super admins see operational metadata, not message content by default; audited break-glass separate from organization admin.
Objects use opaque IDs and organization-scoped buckets or authorized namespaces; no public buckets; short-lived signed URLs after permission checks. PostgreSQL owns metadata. Caches and queues are not sources of truth.

## Hosts and user experiences
- Platform admin: all organizations, provisioning, entitlements, health, aggregated usage, audit.
- Organization admin: own users, groups, roles, domains, apps, policies and usage.
- Mail operations admin: transport/queue health, abuse and routing, no unrestricted content access.
- Mail organization admin: accounts, aliases, quotas, DKIM lifecycle, DNS setup/verification/wizard (MX/SPF/DKIM/DMARC/PTR/MTA-STS/TLS-RPT), mailbox delegation.
- Webmail: read, compose, folders, attachments, search.
- Identity portal: SSO/login, organization selection, profile, MFA/passkeys and sessions.
All use React Native + Expo Router + Tamagui + TypeScript, shared UI tokens and i18n (en/it), light/dark/system themes, web first with Android/iOS builds. Typed API client generated from OpenAPI; platform-specific adapters only where necessary. No direct database access from clients.

## Security and protocol
OIDC/OAuth authorization code + PKCE, scoped audiences, JWKS and rotation, refresh rotation/revocation, Argon2id, MFA/passkeys; use reviewed libraries, independent security review and conformance before exposing an issuer. No custom cryptography. Separate platform/organization permissions; test cross-organization denial and confused deputy scenarios. HTTP errors use problem details, no sensitive payload logging. Mail: durable acknowledgement, SMTP relay restrictions, TLS, SPF/DKIM/DMARC/ARC, rate limits, reputation and abuse controls before Internet launch. IMAP/JMAP, calendar/contacts and Exchange interoperability are separate features.

## Performance
Tokio, Axum, SQLx, streaming bounded payloads, backpressure, connection limits and graceful shutdown. Measure p50/p95/p99, throughput, memory, queue lag and DB pool saturation; no unsupported performance claims. Dedicated repeatable load tests before setting production SLOs.
