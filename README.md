# R-Suite — Rystem Suite

Organization-first productivity and collaboration platform. Rust APIs, PostgreSQL, React Native/Expo and Tamagui. Identity and Organizations first, Mail next; Drive and Connect are future contexts.

**Status:** HTTP host foundation only. No operational identity provider, mail server or production deployment.

```sh
cargo run --locked -p r-suite-api
curl http://127.0.0.1:8080/healthz
```

- [Architecture](docs/ARCHITECTURE.md)
- [Development / TDD](docs/DEVELOPMENT.md)
- [Roadmap](docs/ROADMAP.md)
- [Infrastructure](infra/README.md)
- [Local infrastructure](docker/README.md)
- [ADRs](adr/0001-foundation.md)
- [GitHub feature backlog](https://github.com/KeyserDSoze/Rystem.Suite/issues)

Inspired by [RystemDatabase](https://github.com/KeyserDSoze/RystemDatabase).
