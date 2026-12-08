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
