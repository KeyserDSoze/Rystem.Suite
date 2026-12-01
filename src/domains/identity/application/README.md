# R-I application

Use case create_organization validates through the aggregate before the repository insert. Repository port exposes typed duplicate ID/slug and unavailable failures. The fake repository exercises validation and uniqueness in tests. Real SQLx adapter, atomic outbox, rehydration, provisioning and authorized API integration remain separate issues. No public endpoint is exposed.

IdentityRepository exposes internal principal/membership operations and organization selection. Caller authorization is mandatory; actor IDs are audit metadata, not proof of identity. No credentials or public endpoints are implemented by this port.
