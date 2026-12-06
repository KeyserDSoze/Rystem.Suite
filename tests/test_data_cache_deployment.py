"""Local cache deployment contract; runtime checks live in test_docker.sh."""
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]


class DataCacheDeployment(unittest.TestCase):
    def test_dedicated_service_and_bootstrap(self):
        compose = (ROOT / "docker/compose.yml").read_text()
        self.assertIn("\n  valkey-data-cache:\n", compose)
        self.assertIn("\n  data-cache:\n", compose)
        self.assertIn("DATA_CACHE_PASSWORD", compose)
        self.assertTrue((ROOT / "docker/start-data-cache.sh").is_file())
        self.assertIn("DATA_CACHE_PASSWORD=", (ROOT / "docker/.env.example").read_text())


if __name__ == "__main__":
    unittest.main()
