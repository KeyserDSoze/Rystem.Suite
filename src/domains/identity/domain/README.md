# R-I domain

Pure Rust aggregate and value objects: OrganizationId (non-nil 128-bit identifier supplied by a trusted caller; generate UUIDs in the application boundary), OrganizationSlug (lowercase DNS-like ASCII label, 1–63 bytes), OrganizationName (trimmed, 1–200 Unicode scalar values, no controls). Lifecycle and provisioning are separate state machines; see ADR 0004. Domain events record successful transitions only. No persistence, network, authentication or time dependency.

PrincipalId, LoginHandle, Principal and Membership are pure R-I domain primitives. Canonical ASCII handles are not verified email addresses. Membership is explicit and non-privileged. Disable is terminal in this slice; recovery, invitations and credentials require separate reviewed use cases.
