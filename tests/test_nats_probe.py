"""Pure contracts for the isolated JetStream client dependency proof."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from probe_nats import PIN, candidate_manifest, candidate_inventory
from probe_webauthn import REGISTRY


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
