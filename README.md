<p align="center"><img src="src/clients/packages/ui/brand/r-suite.svg" width="100" alt="R-Suite R monogram"></p>

# R-Suite — Rystem Suite

Organization-first productivity and collaboration platform. Rust APIs, PostgreSQL, React Native/Expo and Tamagui. **R-I (Identity and Organizations)** first, **R-E (Email Server)** next; **R-D (Drive)** and **R-C (Connect)** are future contexts.

**Status:** HTTP host, local infrastructure and organization persistence/provisioning foundations. No operational identity provider, mail server or production deployment.

```sh
cargo run --locked -p r-suite-api
curl http://127.0.0.1:8080/healthz
```

- [Architecture](docs/ARCHITECTURE.md)
- [Brand](docs/BRAND.md)
- [Development / TDD and explicit CI test tags](docs/DEVELOPMENT.md)
- [Roadmap](docs/ROADMAP.md)
- [Infrastructure](infra/README.md)
- [Local infrastructure — Docker Compose](docker/README.md)
- [ADRs](adr/0001-foundation.md)
- [GitHub feature backlog](https://github.com/KeyserDSoze/Rystem.Suite/issues)

Inspired by [RystemDatabase](https://github.com/KeyserDSoze/RystemDatabase).
