"""Regression guard for the reviewed pin-project-lite security update (#153)."""
from pathlib import Path
import re
import tomllib
import unittest

ROOT = Path(__file__).resolve().parents[1]
REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"


class DependencySecurityContract(unittest.TestCase):
    def test_pin_project_lite_not_known_yanked(self):
        lock = tomllib.loads((ROOT / "Cargo.lock").read_text(encoding="utf-8"))
        entries = [p for p in lock["package"] if p["name"] == "pin-project-lite"]
        self.assertTrue(entries, "expected existing async stack dependency")
        for package in entries:
            with self.subTest(version=package["version"]):
                self.assertNotIn(package["version"], {"0.2.16", "0.2.17", "0.2.18"})
                self.assertEqual(package["source"], REGISTRY)
                self.assertIsNotNone(re.fullmatch(r"[0-9a-f]{64}", package["checksum"]))


if __name__ == "__main__":
    unittest.main()
