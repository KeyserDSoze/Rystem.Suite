"""Combined PostgreSQL/WebAuthn candidate inventory contract (#188)."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from probe_combined_webauthn import combined_report

REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"


def lock(packages):
    return ("version = 4\n" + "".join(
        f'[[package]]\nname = "{name}"\nversion = "{version}"\n'
        + (f'source = "{REGISTRY}"\nchecksum = "{checksum}"\n' if checksum else "")
        for name, version, checksum in packages
    )).encode()


class CombinedCandidateContract(unittest.TestCase):
    def test_exact_seed_retained_and_forbidden_backends_rejected(self):
        seed = [("sqlx-core", "0.8.6", "a" * 64),
                ("sqlx-postgres", "0.8.6", "b" * 64),
                ("rsuite-sqlx-postgres", "0.1.0", None)]
        auth = ("webauthn-rs", "0.6.2", "c" * 64)
        candidate = seed + [auth, ("chrono", "0.4.45", "d" * 64)]
        result = combined_report(lock(seed), lock(candidate))
        self.assertEqual(result["forbidden"], [])
        self.assertEqual(result["added"], ["chrono@0.4.45", "webauthn-rs@0.6.2"])
        # WebAuthn itself selects the patched RSA release; the PostgreSQL
        # seed must still have no RSA, and no other release is accepted.
        from probe_postgres_only import report
        patched = lock(candidate + [("rsa", "0.10.0", "e" * 64)])
        self.assertEqual(combined_report(lock(seed), patched)["rsa_candidate"], ["rsa@0.10.0"])
        with self.assertRaises(ValueError):
            report(lock(seed), patched)
        for bad in (
            seed,
            candidate + [("rsa", "0.9.10", "e" * 64)],
            candidate + [("rsa", "0.10.1", "e" * 64)],
            candidate + [("sqlx-sqlite", "0.8.6", "e" * 64)],
            candidate + [("local-unknown", "0.1.0", None)],
            candidate[1:],
            [("sqlx-core", "0.8.6", "f" * 64)] + candidate[1:],
            seed + [("webauthn-rs", "0.6.3", "c" * 64)],
        ):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                combined_report(lock(seed), lock(bad))


if __name__ == "__main__":
    unittest.main()
