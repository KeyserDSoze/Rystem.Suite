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


    def test_remediated_seed_chain_rejects_tampering(self):
        from probe_combined_nats import read_serde_seed
        from probe_serde_yank import bundle_record, remediation_report, HOST_MANIFEST
        from probe_postgres_workspace import workspace_report
        from test_serde_yank_probe import lock as serde_lock

        members = ["r-suite-api", "r-suite-cache", "r-suite-postgres",
                   "r-suite-messaging", "r-i-domain", "r-i-application",
                   "r-i-infrastructure"]
        common = "".join(package(n, "0.1.0", None) for n in members).encode()
        facade = package("rsuite-sqlx-postgres", "0.1.0", None).encode()
        baseline = serde_lock("1.0.229", edge="syn 3.0.10") + common
        pg = baseline + facade
        seed = serde_lock("1.0.228") + common + facade
        commit = "a" * 40
        review = {"base_commit": commit, "candidate_sources": {
            HOST_MANIFEST: "b" * 64,
        }, "license_delta": {"base_lock_sha256": sha256(pg), "lock_sha256": sha256(seed)}}
        with tempfile.TemporaryDirectory() as directory:
            bundle = Path(directory)
            (bundle / "seed.Cargo.lock").write_bytes(pg)
            (bundle / "Cargo.lock").write_bytes(seed)
            records = {
                "bundle.json": bundle_record(commit, baseline, pg, seed),
                "seed-report.json": workspace_report(baseline, pg),
                "report.json": remediation_report(pg, seed),
                "license-review.json": review,
            }
            for name, value in records.items():
                (bundle / name).write_text(json.dumps(value))
            self.assertEqual(read_serde_seed(bundle, baseline, commit), (pg, seed, review))
            for name in records:
                path = bundle / name
                original = path.read_bytes()
                path.write_text("{}")
                with self.assertRaises(ValueError):
                    read_serde_seed(bundle, baseline, commit)
                path.write_bytes(original)
            with self.assertRaises(ValueError):
                read_serde_seed(bundle, baseline, "other")

    def test_candidate_compile_preserves_failure_and_bounded_diagnostics(self):
        import io
        import subprocess
        from contextlib import redirect_stderr
        from unittest.mock import patch
        from test_nats_producer_candidate import compile_candidate

        command = ["cargo", "test", "--locked", "--test", "inbox_ack_candidate"]
        workspace = Path("disposable")
        error_record = {"reason": "compiler-message", "message": {
            "level": "error", "message": "missing adapter\n::warning::injected",
            "rendered": "raw source must not be echoed"}}
        lines = ["not json", json.dumps([]), json.dumps({"reason": "compiler-artifact"}),
                 json.dumps({"reason": "compiler-message", "message": {"level": "warning", "message": "ignore warning"}}),
                 json.dumps(error_record),
                 json.dumps({"reason": "compiler-message", "message": {"level": "error", "message": "x" * 1000}})]
        lines += [json.dumps({"reason": "compiler-message", "message": {"level": "error", "message": "extra error"}})] * 20
        failed = subprocess.CalledProcessError(101, command, output="\n".join(lines))
        stream = io.StringIO()
        with patch("test_nats_producer_candidate.subprocess.check_output", side_effect=failed), redirect_stderr(stream):
            with self.assertRaises(subprocess.CalledProcessError) as caught:
                compile_candidate(command, workspace)
        self.assertIs(caught.exception, failed)
        output = stream.getvalue()
        self.assertIn("missing adapter", output)
        self.assertNotIn("\n::warning::", output)
        self.assertNotIn("raw source", output)
        self.assertNotIn("ignore warning", output)
        self.assertLessEqual(len(output.splitlines()), 9)
        self.assertLess(len(output), 4000)

    def test_candidate_compile_success_keeps_json_artifact_stream(self):
        from unittest.mock import patch
        from test_nats_producer_candidate import compile_candidate
        command = ["cargo", "test", "--locked"]
        workspace = Path("disposable")
        output = '{"reason":"compiler-artifact","executable":"test"}\n'
        with patch("test_nats_producer_candidate.subprocess.check_output", return_value=output) as call:
            self.assertEqual(compile_candidate(command, workspace), output)
        call.assert_called_once_with([*command, "--no-run", "--message-format=json"],
                                     cwd=workspace, text=True)


    def test_fixture_fence_transforms_only_reviewed_tenant_principals(self):
        from test_nats_producer_candidate import fixture_fence_config
        original = (Path(__file__).resolve().parents[1] / "tests/fixtures/nats-events.conf").read_text()
        fenced = fixture_fence_config(original, "fenced")
        reopened = fixture_fence_config(original, "fresh")
        suffix = original.split("  TENANT_B {", 1)[1]
        for transformed in (fenced, reopened):
            self.assertEqual(transformed.split("  TENANT_B {", 1)[1], suffix)
            self.assertIn("user: recovery-a,", transformed)
            self.assertIn("user: admin-a,", transformed)
            self.assertIn("user: maintenance-a,", transformed)
            self.assertNotIn("user: producer-a,", transformed)
            self.assertNotIn("user: consumer-a,", transformed)
            self.assertNotIn("password: fixture-producer-a,", transformed)
            self.assertNotIn("password: fixture-consumer-a,", transformed)
        self.assertNotIn("user: producer-a-v2,", fenced)
        self.assertNotIn("user: consumer-a-v2,", fenced)
        self.assertIn("user: producer-a-v2,", reopened)
        self.assertIn("user: consumer-a-v2,", reopened)
        self.assertIn("_INBOX.producer-a-v2.*", reopened)
        self.assertIn("_INBOX.consumer-a-v2.*", reopened)
        for malformed in (original.replace("user: producer-a,", "user: unknown-a,"),
                          original.replace("user: admin-a,", "user: producer-a,"),
                          original + original,
                          original.replace("# Isolated integration fixture ONLY.", "# production")):
            with self.assertRaises(ValueError):
                fixture_fence_config(malformed, "fenced")
        with self.assertRaises(ValueError):
            fixture_fence_config(original, "arbitrary")


    def test_fixture_fence_evidence_is_bounded_and_exact(self):
        from test_nats_producer_candidate import fixture_fence_config, fixture_fence_evidence
        original = (Path(__file__).resolve().parents[1] / "tests/fixtures/nats-events.conf").read_text()
        pins = (("2026-01-01T00:00:00Z", "2026-01-01T00:00:01.123456789Z"),
                ("2026-01-01T00:00:02Z", "2026-01-01T00:00:03Z"))
        report = fixture_fence_evidence(original, pins, pins, pins, "a"*64, "b"*64)
        self.assertEqual(report["format_version"], 1)
        self.assertTrue(report["fixture_only"])
        self.assertFalse(report["production_fence_attested"])
        self.assertEqual(report["candidate_lock_sha256"], "a"*64)
        self.assertEqual(report["fixture_lock_sha256"], "b"*64)
        self.assertEqual(report["config_sha256"], {
            "original": sha256(original.encode()),
            "fenced": sha256(fixture_fence_config(original, "fenced").encode()),
            "fresh": sha256(fixture_fence_config(original, "fresh").encode()),
        })
        self.assertEqual(report["pins"]["tenant_a"], {"events": pins[0][0], "consumer": pins[0][1]})
        self.assertEqual(report["pins"]["tenant_b"], {"events": pins[1][0], "consumer": pins[1][1]})
        serialized = json.dumps(report)
        self.assertLess(len(serialized), 4096)
        for secret in ("fixture-producer-a", "fixture-consumer-a", "password:", "permissions:"):
            self.assertNotIn(secret, serialized)
        for bad in ((), ((pins[0][0],), pins[1]), ((pins[0][0], "bad"), pins[1]),
                    (("2026-01-02T00:00:00Z", pins[0][1]), pins[1])):
            with self.assertRaises(ValueError):
                fixture_fence_evidence(original, pins, bad, pins, "a"*64, "b"*64)
        with self.assertRaises(ValueError):
            fixture_fence_evidence(original, pins, pins, pins, "not-a-digest", "b"*64)


    def test_mixed_cleanup_plan_prioritizes_unrecorded_absence_without_mutation(self):
        from nats_recovery_maintenance import classify_mixed_cleanup
        plan=classify_mixed_cleanup(4,(0,2,3,4),(False,False,False,True),(6,))
        self.assertEqual(plan.slots,((5,"originally_missing"),(6,"retained"),
                                    (7,"absence_unrecorded"),(8,"absence_recorded")))
        self.assertEqual((plan.next_action,plan.next_sequence),("observe_absence",7))
        plan=classify_mixed_cleanup(4,(0,2,3,4),(False,False,True,True),(6,))
        self.assertEqual((plan.next_action,plan.next_sequence),("cleanup",6))
        plan=classify_mixed_cleanup(4,(0,2,3,4),(False,True,True,True),())
        self.assertEqual((plan.next_action,plan.next_sequence),("ready_for_seal_check",None))
        for sources,flags,present in (
            ((0,2),(False,True),(6,)),  # recorded absence reappears
            ((0,2),(False,False),(5,)), # originally missing reappears
            ((0,2),(False,False),(7,)), # outside manifest
            ((0,2),(False,False),(6,6)), # duplicate broker position
            ((0,2),(True,False),()), # receipt for originally missing
            ((0,2),(False,),()), # truncated flags
            ((0,2,2),(False,False,False),()), # duplicate source
            ((0,0),(False,False),()), # not a mixed manifest
            ((0,2),(False,1),()), # non-boolean flag
            ((0,33),(False,False),()), # invalid source
            ((0,)+tuple(range(1,33)),(False,)*33,()), # over budget
        ):
            with self.subTest(sources=sources,flags=flags,present=present), self.assertRaises(ValueError):
                classify_mixed_cleanup(4,sources,flags,present)
        with self.assertRaises(ValueError):
            classify_mixed_cleanup(-1,(0,2),(False,False),())
