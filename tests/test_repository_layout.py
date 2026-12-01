import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

class RepositoryLayout(unittest.TestCase):
    def test_foundation_paths(self):
        for path in ("src", "tests", "docs", "adr", "scripts", "docker", "infra", ".github", "Cargo.toml", "docs/ARCHITECTURE.md", "docs/DEVELOPMENT.md", ".github/ISSUE_TEMPLATE/feature.yml"):
            with self.subTest(path=path):
                self.assertTrue((ROOT / path).exists(), path)

    def test_context_boundaries(self):
        for context in ("identity", "mail"):
            for layer in ("domain", "application", "infrastructure", "api"):
                with self.subTest(context=context, layer=layer):
                    self.assertTrue((ROOT / "src/domains" / context / layer / "README.md").is_file())
        for client in ("platform-admin", "organization-admin", "mail-operations-admin", "mail-organization-admin", "webmail", "identity-portal"):
            with self.subTest(client=client):
                self.assertTrue((ROOT / "src/clients/apps" / client / "README.md").is_file())

