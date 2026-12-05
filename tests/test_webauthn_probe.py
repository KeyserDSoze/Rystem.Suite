"""Contract for the isolated dependency resolution probe."""
import importlib.util
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "probe_webauthn.py"
SPEC = importlib.util.spec_from_file_location("probe_webauthn", SCRIPT)
probe = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(probe)

MANIFEST = """[package]
name = "r-i-infrastructure"

[dependencies]
ring = "=0.17.14"

[dev-dependencies]
redis = "0.32"
"""


class WebAuthnProbeContract(unittest.TestCase):
    def test_exact_pin_and_preserved_sections(self):
        result = probe.candidate_manifest(MANIFEST)
        self.assertEqual(
            result,
            MANIFEST.replace(
                "[dependencies]\n",
                '[dependencies]\nwebauthn-rs = { version = "=0.6.2", default-features = false }\n',
            ),
        )

    def test_fail_closed_on_unexpected_manifest(self):
        for manifest in (
            "[package]\nname = \"other\"\n",
            MANIFEST + "\n[dependencies]\n",
            MANIFEST.replace("ring =", "webauthn-rs ="),
            MANIFEST.replace("r-i-infrastructure", "other"),
        ):
            with self.subTest(manifest=manifest):
                with self.assertRaises(ValueError):
                    probe.candidate_manifest(manifest)

    def test_archive_uses_committed_files_not_dirty_checkout(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            root = base / "repo"
            root.mkdir()
            destination = base / "snapshot"
            destination.mkdir()

            def git(*args):
                subprocess.run(
                    ["git", *args], cwd=root, check=True, capture_output=True
                )

            git("init")
            manifest = root / probe.MANIFEST_PATH
            manifest.parent.mkdir(parents=True)
            manifest.write_text(MANIFEST, encoding="utf-8")
            (root / "Cargo.lock").write_text("committed\n", encoding="utf-8")
            git("add", ".")
            git(
                "-c", "user.name=Fixture",
                "-c", "user.email=fixture@example.invalid",
                "commit", "-m", "fixture",
            )
            manifest.write_text("dirty", encoding="utf-8")
            (root / "untracked-secret").write_text("fixture", encoding="utf-8")
            probe.archive_checkout(root, destination)
            self.assertEqual((destination / probe.MANIFEST_PATH).read_text(), MANIFEST)
            self.assertEqual((destination / "Cargo.lock").read_text(), "committed\n")
            self.assertFalse((destination / "untracked-secret").exists())
            self.assertFalse((destination / ".git").exists())
            self.assertEqual(manifest.read_text(), "dirty")

    def test_probe_only_mutates_archive_workspace(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            manifest = root / probe.MANIFEST_PATH
            manifest.parent.mkdir(parents=True)
            manifest.write_text(MANIFEST, encoding="utf-8")
            (root / "Cargo.lock").write_text("original\n", encoding="utf-8")
            calls = []

            def archive(source, destination):
                self.assertEqual(source, root)
                self.assertNotEqual(destination, root)
                target = destination / probe.MANIFEST_PATH
                target.parent.mkdir(parents=True)
                target.write_text(MANIFEST, encoding="utf-8")
                (destination / "Cargo.lock").write_text("original\n", encoding="utf-8")

            def cargo(args, cwd):
                self.assertNotEqual(cwd, root)
                self.assertIn('version = "=0.6.2"', (cwd / probe.MANIFEST_PATH).read_text())
                calls.append(args)
                if args == ["check", "-p", "r-i-infrastructure"]:
                    (cwd / "Cargo.lock").write_text("resolved\n", encoding="utf-8")

            with patch.object(probe, "archive_checkout", archive), patch.object(
                probe, "run_cargo", cargo
            ), patch("builtins.print"):
                probe.resolve_candidate(root)

            self.assertEqual(
                calls,
                [
                    ["check", "-p", "r-i-infrastructure"],
                    ["check", "--locked", "-p", "r-i-infrastructure"],
                    ["tree", "--locked", "-p", "webauthn-rs"],
                ],
            )
            self.assertEqual(manifest.read_text(), MANIFEST)
            self.assertEqual((root / "Cargo.lock").read_text(), "original\n")


if __name__ == "__main__":
    unittest.main()
