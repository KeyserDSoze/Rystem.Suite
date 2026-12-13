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

    def test_seed_chain_is_bound_to_mode_commit_and_review(self):
        import json
        import tempfile
        from probe_combined_webauthn import validate_seed_chain
        from probe_serde_yank import bundle_record, remediation_report, HOST_MANIFEST
        from probe_postgres_workspace import workspace_report, MEMBERS, FACADE
        from probe_webauthn import sha256
        from test_serde_yank_probe import lock as serde_lock

        local = lock([(name, "0.1.0", None) for name in sorted(MEMBERS)]).split(b"\n", 1)[1]
        facade = lock([(FACADE, "0.1.0", None)]).split(b"\n", 1)[1]
        baseline = serde_lock("1.0.229", edge="syn 3.0.10") + local
        pg = baseline + facade
        seed = serde_lock("1.0.228") + local + facade
        commit = "a" * 40
        review = {"base_commit": commit, "candidate_sources": {
            HOST_MANIFEST: "b" * 64,
        }, "license_delta": {"base_lock_sha256": sha256(pg), "lock_sha256": sha256(seed)}}
        with tempfile.TemporaryDirectory() as directory:
            bundle = Path(directory)
            nested = bundle / "serde-seed"
            nested.mkdir()
            (nested / "seed.Cargo.lock").write_bytes(pg)
            (nested / "Cargo.lock").write_bytes(seed)
            records = {
                "bundle.json": bundle_record(commit, baseline, pg, seed),
                "seed-report.json": workspace_report(baseline, pg),
                "report.json": remediation_report(pg, seed),
                "license-review.json": review,
            }
            for name, value in records.items():
                (nested / name).write_text(json.dumps(value))
            review_bytes = json.dumps(review).encode()
            (bundle / "seed-review.json").write_bytes(review_bytes)
            recorded = {"serde_seed": True, "seed_review_sha256": sha256(review_bytes)}
            validate_seed_chain(bundle, baseline, seed, recorded, commit, serde_seed=True)
            for bad_seed, bad_record, bad_commit, mode in (
                (pg, recorded, commit, True),
                (seed, {**recorded, "seed_review_sha256": "0" * 64}, commit, True),
                (seed, recorded, "other", True),
                (seed, recorded, commit, False),
                (seed, {**recorded, "serde_seed": False}, commit, True),
            ):
                with self.subTest(mode=mode, record=bad_record), self.assertRaises(ValueError):
                    validate_seed_chain(bundle, baseline, bad_seed, bad_record, bad_commit, serde_seed=mode)
            (nested / "license-review.json").write_text("{}")
            with self.assertRaises(ValueError):
                validate_seed_chain(bundle, baseline, seed, recorded, commit, serde_seed=True)

    def test_seed_review_must_match_observed_sources_and_manifest(self):
        from probe_combined_webauthn import require_seed_review
        review = {"base_commit": "commit", "candidate_sources": {"Cargo.toml": "a"}}
        require_seed_review(review, review, b"manifest", b"manifest")
        for observed, actual in (({}, b"manifest"), (review, b"changed")):
            with self.assertRaises(ValueError):
                require_seed_review(review, observed, b"manifest", actual)


if __name__ == "__main__":
    unittest.main()
