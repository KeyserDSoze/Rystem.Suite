"""Exact isolated serde rollback graph contract (#208)."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from probe_serde_yank import remediation_report

REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"
TARGET = {
    "serde": "9a8e94ea7f378bd32cbbd37198a4a91436180c5bb472411e48b5ec2e2124ae9e",
    "serde_core": "41d385c7d4ca58e59fc732af25c3983b67ac852c1a25000afe1175de458b67ad",
    "serde_derive": "d540f220d3187173da220f885ab66608367b6574e925011a9353e4badda91d79",
}


def lock(version, *, tamper=None, extra=False, edge="syn 2.0.119"):
    rows = []
    for name, checksum in TARGET.items():
        deps = {"serde": ["serde_core", "serde_derive"],
                "serde_core": ["serde_derive"],
                "serde_derive": ["proc-macro2", "quote", edge]}[name]
        rows.append((name, version, checksum if version == "1.0.228" else "0" * 64, deps))
    rows.extend([("sqlx-core", "0.8.6", "1" * 64, []),
                 ("sqlx-postgres", "0.8.6", "2" * 64, []),
                 ("serde_json", "1.0.157", "3" * 64, ["serde_core"]),
                 ("syn", "2.0.119", "4" * 64, []),
                 ("syn", "3.0.10", "5" * 64, [])])
    if extra:
        rows.append(("unexpected", "1.0.0", "6" * 64, []))
    text = "version = 4\n"
    for name, v, checksum, deps in rows:
        if tamper == name:
            checksum = "f" * 64
        text += (f'[[package]]\nname = "{name}"\nversion = "{v}"\n'
                 f'source = "{REGISTRY}"\nchecksum = "{checksum}"\n')
        text += "dependencies = [" + ",".join(f'"{dep}"' for dep in deps) + "]\n"
    return text.encode()


class SerdeYankContract(unittest.TestCase):
    def test_exact_triplet_only(self):
        baseline = lock("1.0.229", edge="syn 3.0.10")
        candidate = lock("1.0.228")
        report = remediation_report(baseline, candidate)
        self.assertEqual(report["removed"], sorted(f"{n}@1.0.229" for n in TARGET))
        self.assertEqual(report["added"], sorted(f"{n}@1.0.228" for n in TARGET))
        for bad in (baseline, lock("1.0.228", tamper="serde_core"),
                    lock("1.0.228", tamper="serde_json"), lock("1.0.228", extra=True),
                    lock("1.0.228", edge="syn 3.0.10")):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    remediation_report(baseline, bad)


    def test_replay_bundle_rejects_tampered_commit_fingerprint_and_reports(self):
        import json
        import tempfile
        from probe_serde_yank import read_bundle, bundle_record
        from probe_postgres_workspace import workspace_report

        members = ["r-suite-api", "r-suite-cache", "r-suite-postgres",
                   "r-suite-messaging", "r-i-domain", "r-i-application",
                   "r-i-infrastructure"]
        local = lambda name: f'[[package]]\nname = "{name}"\nversion = "0.1.0"\n'.encode()
        common = b"".join(local(name) for name in members)
        baseline = lock("1.0.229", edge="syn 3.0.10") + common
        facade = local("rsuite-sqlx-postgres")
        seed = baseline + facade
        candidate = lock("1.0.228") + common + facade
        with tempfile.TemporaryDirectory() as directory:
            bundle = Path(directory)
            (bundle / "seed.Cargo.lock").write_bytes(seed)
            (bundle / "Cargo.lock").write_bytes(candidate)
            (bundle / "seed-report.json").write_text(json.dumps(workspace_report(baseline, seed)))
            (bundle / "report.json").write_text(json.dumps(remediation_report(seed, candidate)))
            record = bundle_record("commit", baseline, seed, candidate)
            (bundle / "bundle.json").write_text(json.dumps(record))
            fingerprint = record["candidate_sha256"]
            self.assertEqual(read_bundle(bundle, "commit", baseline, fingerprint), (seed, candidate))
            for commit, digest in [("other", fingerprint), ("commit", "0" * 64)]:
                with self.assertRaises(ValueError):
                    read_bundle(bundle, commit, baseline, digest)
            for name in ("seed-report.json", "report.json", "bundle.json"):
                path = bundle / name
                original = path.read_bytes()
                path.write_text("{}")
                with self.assertRaises(ValueError):
                    read_bundle(bundle, "commit", baseline, fingerprint)
                path.write_bytes(original)
            (bundle / "Cargo.lock").write_bytes(candidate + b"\n")
            with self.assertRaises(ValueError):
                read_bundle(bundle, "commit", baseline, fingerprint)


    def test_only_exact_host_pin_is_changed(self):
        import tempfile
        from probe_serde_yank import replace_host_pin

        original = '[dependencies]\nserde = { version = "=1.0.229", features = ["derive"] }\nserde_json.workspace = true\n'
        with tempfile.TemporaryDirectory() as directory:
            workspace = Path(directory)
            path = workspace / "src/hosts/r-suite-api/Cargo.toml"
            path.parent.mkdir(parents=True)
            path.write_text(original)
            replace_host_pin(workspace)
            self.assertEqual(path.read_text(), original.replace("=1.0.229", "=1.0.228"))
            for invalid in (original + original, original.replace("=1.0.229", "=1.0.230")):
                path.write_text(invalid)
                with self.assertRaises(ValueError):
                    replace_host_pin(workspace)
                self.assertEqual(path.read_text(), invalid)
