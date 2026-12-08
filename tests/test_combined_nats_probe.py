"""Combined PostgreSQL-only/NATS candidate guard contracts."""
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from probe_combined_nats import combined_report, verify_seed
from probe_nats import candidate_manifest
from probe_webauthn import REGISTRY, sha256


def package(name, version="0.8.6", source=REGISTRY, checksum="a" * 64):
    value = f'[[package]]\nname = "{name}"\nversion = "{version}"\n'
    if source:
        value += f'source = "{source}"\nchecksum = "{checksum}"\n'
    return value


def lock(*packages):
    return ("version = 4\n" + "\n".join(packages)).encode()


class CombinedNatsTests(unittest.TestCase):
    def test_exact_seed_retained_without_forbidden_backends(self):
        seed = lock(package("sqlx-core"), package("sqlx-postgres"))
        client = package("async-nats", "0.53.0")
        candidate = lock(package("sqlx-core"), package("sqlx-postgres"), client)
        result = combined_report(seed, candidate)
        self.assertEqual(result["added"], ["async-nats@0.53.0"])
        self.assertEqual(result["candidate_sha256"], sha256(candidate))
        for bad in (
            lock(package("sqlx-core"), client),
            lock(package("sqlx-core", checksum="b" * 64), package("sqlx-postgres"), client),
            lock(package("sqlx-core"), package("sqlx-postgres"), package("async-nats", "0.52.0")),
            *(candidate + package(name).encode() for name in
              ("sqlx", "sqlx-mysql", "sqlx-sqlite", "libsqlite3-sys", "rsa")),
        ):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                combined_report(seed, bad)

    def test_seed_evidence_requires_same_commit_and_sources(self):
        seed = b"exact seed"
        sources = {"Cargo.toml": "a" * 64}
        recorded = {"base_commit": "a" * 40, "candidate_sources": sources}
        verify_seed(seed, seed, recorded, "a" * 40, sources)
        for actual, evidence, commit, observed in (
            (b"other seed", recorded, "a" * 40, sources),
            (seed, recorded, "b" * 40, sources),
            (seed, recorded, "a" * 40, {"Cargo.toml": "b" * 64}),
            (seed, {}, "a" * 40, sources),
        ):
            with self.assertRaises(ValueError):
                verify_seed(seed, actual, evidence, commit, observed)
