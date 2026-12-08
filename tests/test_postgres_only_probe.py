"""Contract for the disposable direct PostgreSQL candidate inventory."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from probe_postgres_only import report

REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"


def lock(*packages):
    return ("version = 4\n" + "".join(
        f'[[package]]\nname = "{name}"\nversion = "{version}"\nsource = "{REGISTRY}"\nchecksum = "{checksum}"\n'
        for name, version, checksum in packages
    )).encode()


class DirectPostgresProof(unittest.TestCase):
    def test_requires_direct_drivers_and_no_forbidden_lock_entries(self):
        good = lock(("sqlx-core", "0.8.6", "a" * 64),
                    ("sqlx-postgres", "0.8.6", "b" * 64))
        baseline = good + lock(("rsa", "0.9.10", "c" * 64)).split(b"\n", 1)[1]
        evidence = report(baseline, good)
        self.assertEqual(evidence["forbidden"], [])
        self.assertEqual(evidence["removed"], ["rsa@0.9.10"])
        for name in ("rsa", "sqlx", "sqlx-macros", "sqlx-macros-core",
                     "sqlx-mysql", "sqlx-sqlite", "libsqlite3-sys"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                report(baseline, good + lock((name, "0.1.0", "d" * 64)).split(b"\n", 1)[1])
        with self.assertRaises(ValueError):
            report(baseline, good.replace(b"0.8.6", b"0.9.1"))
        with self.assertRaises(ValueError):
            report(baseline, good.replace(b"a" * 64, b"d" * 64))


if __name__ == "__main__":
    unittest.main()
