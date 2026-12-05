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
    def test_inventory_rejects_non_registry_sources_and_missing_checksums(self):
        lock = (
            'version = 4\n[[package]]\nname = "webauthn-rs"\nversion = "0.6.2"\n'
            'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
            'checksum = "' + "a" * 64 + '"\n'
        ).encode()
        inventory = probe.lock_inventory(lock)
        self.assertEqual(len(inventory), 1)
        self.assertEqual(inventory[0]["checksum"], "a" * 64)
        for invalid in (
            lock.replace(b"registry+https://github.com/rust-lang/crates.io-index", b"git+https://example.invalid/repo"),
            lock.replace(b"a" * 64, b"wrong"),
            lock.replace(b'checksum = "', b'other = "'),
            lock + b"[[package]]" + lock.split(b"[[package]]", 1)[1],
        ):
            with self.subTest(invalid=invalid):
                with self.assertRaises(ValueError):
                    probe.lock_inventory(invalid)

    def test_report_and_candidate_bundle_are_bound_to_exact_bytes(self):
        import hashlib
        import json

        registry = "registry+https://github.com/rust-lang/crates.io-index"
        lock = (
            'version = 4\n[[package]]\nname = "webauthn-rs"\nversion = "0.6.2"\n'
            f'source = "{registry}"\nchecksum = "' + "a" * 64 + '"\n'
        ).encode()
        metadata = {
            "packages": [{
                "id": "registry#webauthn-rs@0.6.2",
                "name": "webauthn-rs", "version": "0.6.2", "source": registry,
                "license": "MPL-2.0", "rust_version": "1.89",
                "license_file": None,
            }],
            "workspace_members": [],
        }
        original = b"original lock\n"
        with tempfile.TemporaryDirectory() as directory:
            bundle = Path(directory) / "bundle"
            manifest = probe.candidate_manifest(MANIFEST).encode()
            report = probe.write_candidate_bundle(
                bundle, "a" * 40, original, manifest, lock, metadata
            )
            self.assertEqual(report["lock_sha256"], hashlib.sha256(lock).hexdigest())
            self.assertEqual(report["packages"][0]["license"], "MPL-2.0")
            self.assertEqual(report["packages"][0]["rust_version"], "1.89")
            self.assertEqual(report["packages"][0]["source"], registry)
            self.assertEqual(json.loads((bundle / "report.json").read_text()), report)
            self.assertEqual(
                probe.read_candidate_bundle(
                    bundle, "a" * 40, original, manifest, report["lock_sha256"]
                ), lock
            )
            for commit, base, expected, fingerprint in (
                ("b" * 40, original, manifest, report["lock_sha256"]),
                ("a" * 40, b"other", manifest, report["lock_sha256"]),
                ("a" * 40, original, b"other", report["lock_sha256"]),
                ("a" * 40, original, manifest, "0" * 64),
            ):
                with self.assertRaises(ValueError):
                    probe.read_candidate_bundle(bundle, commit, base, expected, fingerprint)
            (bundle / "Cargo.lock").write_bytes(lock + b"\n")
            with self.assertRaises(ValueError):
                probe.read_candidate_bundle(
                    bundle, "a" * 40, original, manifest, report["lock_sha256"]
                )

    def test_metadata_rejects_unexpected_sources(self):
        lock = (
            'version = 4\n[[package]]\nname = "webauthn-rs"\nversion = "0.6.2"\n'
            'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
            'checksum = "' + "a" * 64 + '"\n'
        ).encode()
        metadata = {
            "packages": [{
                "id": "other", "name": "webauthn-rs", "version": "0.6.2",
                "source": "git+https://example.invalid/repo",
            }],
            "workspace_members": [],
        }
        with self.assertRaises(ValueError):
            probe.dependency_report(lock, metadata)

    def test_validation_uses_only_locked_candidate_in_disposable_workspace(self):
        registry = "registry+https://github.com/rust-lang/crates.io-index"
        lock = (
            'version = 4\n[[package]]\nname = "webauthn-rs"\nversion = "0.6.2"\n'
            f'source = "{registry}"\nchecksum = "' + "a" * 64 + '"\n'
        ).encode()
        metadata = {
            "packages": [{
                "id": "registry#webauthn-rs@0.6.2", "name": "webauthn-rs",
                "version": "0.6.2", "source": registry, "license": "MPL-2.0",
            }],
            "workspace_members": [],
        }
        original = b'version = 4\n[[package]]\nname = "fixture"\nversion = "1.0.0"\n'
        candidate = probe.candidate_manifest(MANIFEST).encode()
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            root = base / "checkout"
            manifest = root / probe.MANIFEST_PATH
            manifest.parent.mkdir(parents=True)
            manifest.write_bytes(MANIFEST.encode())
            (root / "Cargo.lock").write_bytes(original)
            bundle = base / "bundle"
            report = probe.write_candidate_bundle(
                bundle, "a" * 40, original, candidate, lock, metadata
            )
            import json
            review = probe.license_delta(original, lock, report["packages"])
            review_path = bundle / "license-review.json"
            review_path.write_text(json.dumps(review), encoding="utf-8")
            calls = []

            def archive(source, destination):
                self.assertEqual(source, root)
                target = destination / probe.MANIFEST_PATH
                target.parent.mkdir(parents=True)
                target.write_bytes(MANIFEST.encode())
                (destination / "Cargo.lock").write_bytes(original)

            def cargo(args, cwd):
                self.assertNotEqual(cwd, root)
                self.assertEqual((cwd / "Cargo.lock").read_bytes(), lock)
                self.assertEqual((cwd / probe.MANIFEST_PATH).read_bytes(), candidate)
                calls.append(args)

            with patch.object(probe, "archive_checkout", archive), patch.object(
                probe, "checkout_commit", return_value="a" * 40
            ), patch.object(probe, "run_cargo", cargo), patch.object(
                probe, "cargo_metadata", return_value=metadata
            ), patch.object(
                probe, "run_candidate_graph", create=True
            ) as graph, patch("builtins.print"):
                probe.validate_candidate(root, bundle, report["lock_sha256"])
                graph.assert_called_once()
                self.assertNotEqual(graph.call_args.args[0], root)

                # A matching lock digest is insufficient: the review report
                # must agree with fresh locked metadata on every runner.
                import json
                report_path = bundle / "report.json"
                for rows in (
                    [{**report["packages"][0], "license": "MIT"}],
                    [{**report["packages"][0], "rust_version": "1.99"}],
                    [],
                    report["packages"] + [{**report["packages"][0], "name": "unexpected"}],
                ):
                    with self.subTest(rows=rows):
                        report_path.write_text(
                            json.dumps({**report, "packages": rows}), encoding="utf-8"
                        )
                        with self.assertRaisesRegex(ValueError, "dependency report mismatch"):
                            probe.validate_candidate(root, bundle, report["lock_sha256"])
                report_path.write_text(json.dumps(report), encoding="utf-8")
                graph.assert_called_once()
                review_path.write_text(json.dumps({**review, "added": []}), encoding="utf-8")
                with self.assertRaisesRegex(ValueError, "license review mismatch"):
                    probe.validate_candidate(root, bundle, report["lock_sha256"])
                graph.assert_called_once()

            self.assertEqual(calls, [["check", "--workspace", "--locked", "--all-targets"]] * 6)
            self.assertEqual(manifest.read_bytes(), MANIFEST.encode())
            self.assertEqual((root / "Cargo.lock").read_bytes(), original)

    def test_advisory_scan_uses_exact_candidate_and_fails_closed(self):
        import json

        registry = probe.REGISTRY
        lock = (
            'version = 4\n[[package]]\nname = "webauthn-rs"\nversion = "0.6.2"\n'
            f'source = "{registry}"\nchecksum = "' + "a" * 64 + '"\n'
        ).encode()
        metadata = {
            "packages": [{
                "id": "registry#webauthn-rs@0.6.2",
                "name": "webauthn-rs", "version": "0.6.2", "source": registry,
            }],
            "workspace_members": [],
        }
        original = b"original lock\n"
        candidate = probe.candidate_manifest(MANIFEST).encode()
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            root = base / "checkout"
            root.mkdir()
            (root / "Cargo.lock").write_bytes(original)
            bundle = base / "bundle"
            report = probe.write_candidate_bundle(
                bundle, "a" * 40, original, candidate, lock, metadata
            )
            fingerprint = report["lock_sha256"]

            def archive(source, destination):
                self.assertEqual(source, root)
                target = destination / probe.MANIFEST_PATH
                target.parent.mkdir(parents=True)
                target.write_bytes(MANIFEST.encode())
                (destination / "Cargo.lock").write_bytes(original)

            def scan(args, *, cwd, stdout, check):
                self.assertNotEqual(cwd, root)
                self.assertEqual(
                    args, ["cargo", "audit", "--file", str(cwd / "Cargo.lock"),
                           "--json", "--deny", "warnings"]
                )
                self.assertEqual((cwd / "Cargo.lock").read_bytes(), lock)
                self.assertEqual(list(cwd.iterdir()), [cwd / "Cargo.lock"])
                self.assertEqual(stdout, subprocess.PIPE)
                self.assertFalse(check)
                return subprocess.CompletedProcess(args, status, output)

            with patch.object(probe, "archive_checkout", archive), patch.object(
                probe, "checkout_commit", return_value="a" * 40
            ), patch.object(probe.subprocess, "run", side_effect=scan) as scanner:
                evidence = base / "invalid.json"
                with self.assertRaises(ValueError):
                    probe.audit_candidate(root, bundle, "0" * 64, evidence)
                scanner.assert_not_called()
                self.assertFalse(evidence.exists())

                for status, output in (
                    (0, b'{"vulnerabilities":{"found":false,"count":0,"list":[]},"database":{}}'),
                    (1, b'{"vulnerabilities":{"found":true,"count":1,"list":[{}]},"database":{}}'),
                    (2, b""),
                ):
                    with self.subTest(status=status):
                        evidence = base / f"audit-{status}.json"
                        if status:
                            with self.assertRaises(subprocess.CalledProcessError):
                                probe.audit_candidate(root, bundle, fingerprint, evidence)
                        else:
                            probe.audit_candidate(root, bundle, fingerprint, evidence)
                        result = json.loads(evidence.read_text(encoding="utf-8"))
                        self.assertEqual(result["lock_sha256"], fingerprint)
                        self.assertEqual(result["base_commit"], "a" * 40)
                        self.assertEqual(result["exit_code"], status)
                        self.assertEqual(result["stdout"], output.decode())

                status, output = 0, b""
                with self.assertRaises(ValueError):
                    probe.audit_candidate(root, bundle, fingerprint, base / "empty.json")

            self.assertEqual((root / "Cargo.lock").read_bytes(), original)
            self.assertEqual((bundle / "Cargo.lock").read_bytes(), lock)

    def test_license_delta_is_bound_to_exact_registry_inventory(self):
        registry = probe.REGISTRY

        def entry(name, version, checksum):
            return (
                f'[[package]]\nname = "{name}"\nversion = "{version}"\n'
                f'source = "{registry}"\nchecksum = "{checksum}"\n'
            ).encode()

        base = b"version = 4\n" + entry("retained", "1.0.0", "a" * 64) + entry(
            "removed", "1.0.0", "b" * 64
        )
        lock = b"version = 4\n" + entry("retained", "1.0.0", "a" * 64) + entry(
            "webauthn-rs", "0.6.2", "c" * 64
        )
        metadata = {
            "workspace_members": [],
            "packages": [
                {"id": "retained", "name": "retained", "version": "1.0.0",
                 "source": registry, "license": "MIT/Apache-2.0"},
                {"id": "candidate", "name": "webauthn-rs", "version": "0.6.2",
                 "source": registry, "license": "MPL-2.0"},
            ],
        }
        rows = probe.dependency_report(lock, metadata)
        review = probe.license_delta(base, lock, rows)
        self.assertEqual(review["base_lock_sha256"], probe.sha256(base))
        self.assertEqual(review["lock_sha256"], probe.sha256(lock))
        self.assertEqual([p["name"] for p in review["added"]], ["webauthn-rs"])
        self.assertEqual([p["name"] for p in review["retained"]], ["retained"])
        self.assertEqual([p["name"] for p in review["removed"]], ["removed"])
        self.assertEqual(review["added_license_counts"], {"MPL-2.0": 1})
        self.assertEqual(review["retained"][0]["license"], "MIT/Apache-2.0")
        for invalid in (
            rows[:-1], rows + rows[:1],
            [{**rows[0], "checksum": "f" * 64}, rows[1]],
            [{**rows[0], "license": " "}, rows[1]],
            [{**rows[0], "metadata_resolved": False}, rows[1]],
            [{**rows[0], "name": "unexpected"}, rows[1]],
        ):
            with self.subTest(invalid=invalid):
                with self.assertRaises(ValueError):
                    probe.license_delta(base, lock, invalid)
        changed = base.replace(b"a" * 64, b"d" * 64)
        with self.assertRaises(ValueError):
            probe.license_delta(changed, lock, rows)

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
            # Git archive may apply working-tree line ending attributes on
            # Windows. The candidate input files must be raw committed blobs.
            (root / ".gitattributes").write_text(
                "Cargo.lock text eol=crlf\n"
                + probe.MANIFEST_PATH.as_posix() + " text eol=crlf\n",
                encoding="utf-8",
            )
            git("add", ".")
            git(
                "-c", "user.name=Fixture",
                "-c", "user.email=fixture@example.invalid",
                "commit", "-m", "fixture",
            )
            manifest.write_text("dirty", encoding="utf-8")
            (root / "untracked-secret").write_text("fixture", encoding="utf-8")
            probe.archive_checkout(root, destination)
            self.assertEqual((destination / probe.MANIFEST_PATH).read_bytes(), MANIFEST.encode())
            self.assertEqual((destination / "Cargo.lock").read_bytes(), b"committed\n")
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
