# Docker
Scaffold only. Compose baseline will provide PostgreSQL, NATS JetStream, Valkey, S3-compatible storage, OpenTelemetry and optional observability. Named volumes, health checks, bounded limits, no public data-service ports by default, local-only credentials, pinned versions. A single Docker Desktop/Linux machine must support API + frontends later. Test data survives container recreation; document backup and explicit destructive reset. No compose runtime claimed until feature CI passes.

