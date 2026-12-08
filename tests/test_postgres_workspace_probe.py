"""Fail-closed workspace transformation and lock inventory contract (#184)."""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from probe_postgres_workspace import transform, workspace_report

ROOT = Path(__file__).resolve().parents[1]


class PostgresWorkspaceContract(unittest.TestCase):
    def test_baseline_fingerprint_uses_committed_bytes_not_checkout_eol(self):
        import subprocess
        from probe_postgres_workspace import committed_lock
        with tempfile.TemporaryDirectory() as temp:
            checkout = Path(temp)
            def git(*args):
                subprocess.run(["git", *args], cwd=checkout, check=True, stdout=subprocess.DEVNULL)
            git("init")
            git("config", "core.autocrlf", "false")
            original = b"version = 4\n"
            lockfile = checkout / "Cargo.lock"
            lockfile.write_bytes(original)
            git("add", "Cargo.lock")
            git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "commit", "-m", "fixture")
            lockfile.write_bytes(original.replace(b"\n", b"\r\n"))
            self.assertEqual(committed_lock(checkout), original)
            self.assertNotEqual(lockfile.read_bytes(), original)

    def test_transform_preserves_unrelated_dependencies_and_migration_bytes(self):
        import shutil
        with tempfile.TemporaryDirectory() as temp:
            candidate = Path(temp)
            shutil.copyfile(ROOT / "Cargo.toml", candidate / "Cargo.toml")
            shutil.copytree(ROOT / "src/platform/postgres", candidate / "src/platform/postgres")
            before = {p.name: p.read_bytes() for p in (candidate / "src/platform/postgres/migrations").glob("*.sql")}
            transform(candidate)
            manifest = (candidate / "Cargo.toml").read_text()
            self.assertIn('package = "rsuite-sqlx-postgres"', manifest)
            self.assertIn('axum = "0.8.6"', manifest)
            self.assertNotIn('features = ["runtime-tokio"', manifest)
            self.assertTrue((candidate / "src/platform/sqlx-postgres-compat/src/lib.rs").is_file())
            self.assertTrue((candidate / "src/platform/postgres/build.rs").is_file())
            self.assertIn("cargo:rerun-if-changed=organization-migrations", (candidate / "src/platform/postgres/build.rs").read_text())
            self.assertNotIn("sqlx::migrate!", (candidate / "src/platform/postgres/src/lib.rs").read_text())
            self.assertEqual(before, {p.name: p.read_bytes() for p in (candidate / "src/platform/postgres/migrations").glob("*.sql")})
            with self.assertRaises(ValueError):
                transform(candidate)

    def test_full_inventory_requires_every_workspace_package(self):
        def lock(names):
            return ("version = 4\n" + "".join(f'[[package]]\nname = "{n}"\nversion = "{v}"\n' for n, v in names)).encode()
        names = [("r-suite-api", "0.1.0"), ("r-suite-cache", "0.1.0"),
                 ("r-suite-postgres", "0.1.0"), ("r-suite-messaging", "0.1.0"),
                 ("r-i-domain", "0.1.0"),
                 ("r-i-application", "0.1.0"), ("r-i-infrastructure", "0.1.0"),
                 ("sqlx-core", "0.8.6"), ("sqlx-postgres", "0.8.6")]
        baseline = lock(names + [("rsa", "0.9.10")])
        candidate = lock(names + [("rsuite-sqlx-postgres", "0.1.0")])
        self.assertEqual(workspace_report(baseline, candidate)["forbidden"], [])
        with self.assertRaises(ValueError):
            workspace_report(baseline, lock(names[1:] + [("rsuite-sqlx-postgres", "0.1.0")]))
        with self.assertRaises(ValueError):
            workspace_report(baseline, lock(names + [("rsuite-sqlx-postgres", "0.1.0"), ("rsa", "0.9.10")]))
        with self.assertRaises(ValueError):
            workspace_report(baseline, lock(names + [("rsuite-sqlx-postgres", "0.1.0"), ("unexpected", "0.1.0")]))


if __name__ == "__main__":
    unittest.main()
