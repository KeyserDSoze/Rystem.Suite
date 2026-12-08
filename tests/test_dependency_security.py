"""Regression guard for the reviewed pin-project-lite security update (#153)."""
from pathlib import Path
import re
import tomllib
import unittest

ROOT = Path(__file__).resolve().parents[1]
REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"


class DependencySecurityContract(unittest.TestCase):
    def test_serde_json_patched_for_december_2026_advisories(self):
        lock = tomllib.loads((ROOT / "Cargo.lock").read_text(encoding="utf-8"))
        entries = [p for p in lock["package"] if p["name"] == "serde_json"]
        self.assertTrue(entries)
        for package in entries:
            self.assertRegex(package["version"], r"^\d+\.\d+\.\d+$")
            self.assertGreaterEqual(tuple(map(int, package["version"].split("."))), (1, 0, 157))
            self.assertEqual(package["source"], REGISTRY)
            self.assertRegex(package["checksum"], r"^[0-9a-f]{64}$")

    def test_pin_project_lite_not_known_yanked(self):
        lock = tomllib.loads((ROOT / "Cargo.lock").read_text(encoding="utf-8"))
        entries = [p for p in lock["package"] if p["name"] == "pin-project-lite"]
        self.assertTrue(entries, "expected existing async stack dependency")
        for package in entries:
            with self.subTest(version=package["version"]):
                self.assertNotIn(package["version"], {"0.2.16", "0.2.17", "0.2.18"})
                self.assertEqual(package["source"], REGISTRY)
                self.assertIsNotNone(re.fullmatch(r"[0-9a-f]{64}", package["checksum"]))


class PostgresDependencyGraphContract(unittest.TestCase):
    def fixture(self):
        return (
            'version = 4\n'
            '[[package]]\nname = "r-suite-api"\nversion = "0.1.0"\n'
            '[[package]]\nname = "sqlx-postgres"\nversion = "0.8.6"\n'
            '[[package]]\nname = "sqlx-mysql"\nversion = "0.8.6"\n'
            '[[package]]\nname = "sqlx-sqlite"\nversion = "0.8.6"\n'
            '[[package]]\nname = "rsa"\nversion = "0.9.10"\n'
            '[[package]]\nname = "libsqlite3-sys"\nversion = "0.30.1"\n'
        ).encode()

    def test_graph_distinguishes_lock_only_and_selected_backends(self):
        import hashlib
        import sys
        sys.path.insert(0, str(ROOT / "scripts"))
        import check_postgres_graph as graph

        lock = self.fixture()
        tree = "r-suite-api v0.1.0 (/fixture)\nsqlx-postgres v0.8.6\n"
        report = graph.graph_report(lock, tree)
        self.assertEqual(report["lock_sha256"], hashlib.sha256(lock).hexdigest())
        self.assertEqual(report["selected_forbidden"], [])
        self.assertEqual(
            report["lock_only_forbidden"],
            ["libsqlite3-sys@0.30.1", "rsa@0.9.10",
             "sqlx-mysql@0.8.6", "sqlx-sqlite@0.8.6"],
        )
        for row in ("sqlx-mysql v0.8.6", "sqlx-sqlite v0.8.6",
                    "rsa v0.9.10 (*)", "libsqlite3-sys v0.30.1"):
            with self.subTest(row=row):
                selected = graph.graph_report(lock, tree + row + "\n")
                self.assertEqual(len(selected["selected_forbidden"]), 1)
                with self.assertRaises(ValueError):
                    graph.require_postgres_only(selected)

        graph.require_postgres_only(report)
        for invalid in ("", "r-suite-api v0.1.0\n",
                        tree + "not a package\n", tree + "rsa v9.9.9\n"):
            with self.subTest(invalid=invalid):
                with self.assertRaises(ValueError):
                    graph.graph_report(lock, invalid)


    def test_candidate_classifies_chrono_without_waiving_advisory(self):
        import sys
        sys.path.insert(0, str(ROOT / "scripts"))
        import check_postgres_graph as graph

        lock = self.fixture() + (
            '[[package]]\nname = "webauthn-rs"\nversion = "0.6.2"\n'
            '[[package]]\nname = "chrono"\nversion = "0.4.45"\n'
        ).encode()
        baseline = "r-suite-api v0.1.0 (/fixture)\nsqlx-postgres v0.8.6\n"
        tree = baseline + "webauthn-rs v0.6.2\n"
        report = graph.graph_report(lock, tree, candidate=True)
        self.assertEqual(report["selected_advisories"], [])
        self.assertEqual(report["lock_only_advisories"],
                         ["chrono@0.4.45", "libsqlite3-sys@0.30.1", "rsa@0.9.10"])
        selected = graph.graph_report(lock, tree + "chrono v0.4.45\n", candidate=True)
        self.assertEqual(selected["selected_advisories"], ["chrono@0.4.45"])
        self.assertEqual(selected["lock_only_advisories"],
                         ["libsqlite3-sys@0.30.1", "rsa@0.9.10"])
        with self.assertRaises(ValueError):
            graph.graph_report(lock, baseline, candidate=True)


if __name__ == "__main__":
    unittest.main()
