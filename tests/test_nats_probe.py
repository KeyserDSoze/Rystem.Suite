"""Pure contracts for the isolated JetStream client dependency proof."""
import copy
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from probe_nats import PIN, candidate_manifest, candidate_inventory, read_bundle, verify_inventory
from probe_webauthn import REGISTRY, sha256, license_delta


BASE = '[package]\nname = "r-suite-messaging"\nversion.workspace = true\n'
LOCAL = '[[package]]\nname = "r-suite-messaging"\nversion = "0.1.0"\n'


def external(name, version, checksum="a" * 64, source=REGISTRY):
    return (f'[[package]]\nname = "{name}"\nversion = "{version}"\n'
            f'source = "{source}"\nchecksum = "{checksum}"\n')


def lock(*packages):
    return ("version = 4\n" + "\n".join(packages)).encode()


class NatsProbeTests(unittest.TestCase):
    def test_exact_pin_without_defaults(self):
        self.assertEqual(candidate_manifest(BASE), BASE + "\n[dependencies]\n" + PIN + "\n")
        self.assertIn('version = "=0.53.0"', PIN)
        self.assertIn("default-features = false", PIN)

    def test_reject_existing_dependency_and_wrong_package(self):
        for manifest in (
            BASE.replace("r-suite-messaging", "other"),
            BASE + '\n[dependencies]\nasync-nats = "0.52"\n',
            BASE + '\n[dev-dependencies]\nclient = { package = "async-nats", version = "0.53" }\n',
            BASE + '\n[target.\'cfg(unix)\'.dependencies]\nasync-nats = "0.53"\n',
            BASE + '\n[dependencies]\nserde = "1"\n',
        ):
            with self.subTest(manifest=manifest), self.assertRaises(ValueError):
                candidate_manifest(manifest)

    def test_inventory_preserves_seed_identity(self):
        seed = lock(LOCAL, external("base", "1.0.0"))
        client = external("async-nats", "0.53.0")
        rows = candidate_inventory(seed, lock(LOCAL, external("base", "1.0.0"), client))
        self.assertEqual([row["name"] for row in rows], ["async-nats", "base", "r-suite-messaging"])
        for candidate in (
            lock(LOCAL, external("base", "1.0.0")),
            lock(LOCAL, external("base", "1.0.0"), external("async-nats", "0.52.0")),
            lock(LOCAL, external("base", "1.0.0"), external("async-nats", "0.53.0", source="git+https://example.invalid/client")),
            lock(LOCAL, external("base", "1.0.0", "b" * 64), client),
            lock(LOCAL, client),
            lock(LOCAL, external("base", "1.0.0"), client, '[[package]]\nname = "unexpected"\nversion = "1.0.0"\n'),
            lock(LOCAL, external("base", "1.0.0"), client, external("async-nats", "0.52.0")),
        ):
            with self.subTest(candidate=candidate), self.assertRaises(ValueError):
                candidate_inventory(seed, candidate)


    def test_exact_bundle_and_metadata_replay(self):
        seed = lock(LOCAL)
        candidate = lock(LOCAL, external("async-nats", "0.53.0"))
        manifest = candidate_manifest(BASE).encode()
        rows = [
            {**p, "license": "Apache-2.0" if p["source"] else None,
             "rust_version": "1.89", "has_license_file": False,
             "metadata_resolved": True}
            for p in candidate_inventory(seed, candidate)
        ]
        report = {
            "base_commit": "a" * 40,
            "base_lock_sha256": sha256(seed),
            "manifest_sha256": sha256(manifest),
            "lock_sha256": sha256(candidate),
            "package_count": len(rows),
            "packages": rows,
            "license_delta": license_delta(seed, candidate, rows, require_candidate=False),
        }
        with tempfile.TemporaryDirectory() as directory:
            bundle = Path(directory)
            (bundle / "Cargo.lock").write_bytes(candidate)
            (bundle / "manifest.toml").write_bytes(manifest)
            def write_report(value):
                (bundle / "report.json").write_text(json.dumps(value), encoding="utf-8")
            write_report(report)
            actual, recorded = read_bundle(bundle, "a" * 40, seed, manifest, sha256(candidate))
            self.assertEqual(actual, candidate)
            verify_inventory(seed, candidate, recorded, rows)
            for key, value in (
                ("base_commit", "b" * 40),
                ("base_lock_sha256", "0" * 64),
                ("manifest_sha256", "0" * 64),
                ("lock_sha256", "0" * 64),
                ("package_count", 99),
                ("packages", rows[:-1]),
                ("license_delta", {}),
            ):
                damaged = copy.deepcopy(report)
                damaged[key] = value
                write_report(damaged)
                with self.subTest(key=key), self.assertRaises(ValueError):
                    read_bundle(bundle, "a" * 40, seed, manifest, sha256(candidate))
            write_report(report)
            for file in ("Cargo.lock", "manifest.toml"):
                path = bundle / file
                original = path.read_bytes()
                path.write_bytes(original + b"\n")
                with self.subTest(file=file), self.assertRaises(ValueError):
                    read_bundle(bundle, "a" * 40, seed, manifest, sha256(candidate))
                path.write_bytes(original)
            with self.assertRaises(ValueError):
                read_bundle(bundle, "a" * 40, seed, manifest, "0" * 64)
            changed = copy.deepcopy(rows)
            changed[0]["rust_version"] = "1.99"
            with self.assertRaises(ValueError):
                verify_inventory(seed, candidate, report, changed)
