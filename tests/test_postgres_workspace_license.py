"""Exact PostgreSQL candidate metadata and license evidence (#186)."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from probe_webauthn import dependency_report, license_delta

REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"
LOCK = ('''version = 4
[[package]]
name = "sqlx-postgres"
version = "0.8.6"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "''' + "a" * 64 + '''"
[[package]]
name = "rsuite-sqlx-postgres"
version = "0.1.0"
''').encode()


def metadata():
    return {"workspace_members": ["local"], "packages": [
        {"name": "sqlx-postgres", "version": "0.8.6", "source": REGISTRY,
         "id": "registry", "license": "MIT OR Apache-2.0", "rust_version": "1.80"},
        {"name": "rsuite-sqlx-postgres", "version": "0.1.0", "source": None,
         "id": "local"},
    ]}


class PostgresLicenseContract(unittest.TestCase):
    def test_explicit_non_webauthn_inventory_preserves_strict_default(self):
        with self.assertRaises(ValueError):
            dependency_report(LOCK, metadata())
        rows = dependency_report(LOCK, metadata(), require_candidate=False)
        review = license_delta(LOCK, LOCK, rows, require_candidate=False)
        self.assertEqual(review["retained_license_counts"], {"MIT OR Apache-2.0": 1})
        self.assertEqual(review["added"], [])
        self.assertEqual(rows[1]["rust_version"], "1.80")
        with self.assertRaises(ValueError):
            license_delta(LOCK, LOCK, rows)

    def test_rejects_missing_or_unexpected_metadata_and_drift(self):
        rows = dependency_report(LOCK, metadata(), require_candidate=False)
        for bad in (rows[:1], rows + rows, [rows[0], {**rows[1], "license": None}],
                    [rows[0], {**rows[1], "checksum": "b" * 64}]):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                license_delta(LOCK, LOCK, bad, require_candidate=False)
        for change in ({"source": "git+https://example.invalid/repo"}, {"version": "0.9.0"}):
            m = metadata()
            m["packages"][0].update(change)
            with self.assertRaises(ValueError):
                dependency_report(LOCK, m, require_candidate=False)
        m = metadata()
        m["packages"] = m["packages"][1:]
        with self.assertRaises(ValueError):
            license_delta(LOCK, LOCK, dependency_report(LOCK, m, require_candidate=False),
                          require_candidate=False)


if __name__ == "__main__":
    unittest.main()
