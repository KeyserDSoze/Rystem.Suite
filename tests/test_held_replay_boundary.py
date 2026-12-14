"""Architecture guard for the separate trusted held-confirmation boundary."""
import re
import unittest
from pathlib import Path

RECOVERY = Path(__file__).resolve().parents[1] / "probes/inbox-ack/recovery.rs"


def method(source, name):
    # ScopedRecovery methods are indented four spaces; nested blocks are not.
    match = re.search(r"^    (?:pub )?async fn " + re.escape(name)
                      + r"\(.*?^    }", source, re.MULTILINE | re.DOTALL)
    if match is None:
        raise AssertionError(f"missing recovery method: {name}")
    return match.group()


class HeldReplayBoundaryTests(unittest.TestCase):
    def test_explicit_held_paths_share_exact_hold_commit(self):
        source = RECOVERY.read_text(encoding="utf-8")
        for name in ("confirm_held_pending", "reconcile_interrupted_replay",
                     "replay_held_pending"):
            with self.subTest(method=name):
                body = method(source, name)
                self.assertIn("self.confirm_retained_held_publication(", body)
                self.assertNotIn("self.confirm_retained_publication(", body)

    def test_shared_held_commit_checks_exact_broker_evidence(self):
        body = method(RECOVERY.read_text(encoding="utf-8"),
                      "confirm_retained_held_publication")
        checks = ('self.retained("EVENTS"', "subject != envelope.subject()",
                  "frame != envelope.encode()", "self.verify_incarnation()",
                  "repo.confirm_held_admission(")
        positions = [body.index(check) for check in checks]
        self.assertEqual(positions, sorted(positions))
        self.assertNotIn("repo.confirm_admission(", body)

    def test_ordinary_reconciliation_remains_separate(self):
        source = RECOVERY.read_text(encoding="utf-8")
        for name in ("reconcile_publication", "reconcile_pending"):
            self.assertIn("self.confirm_retained_publication(", method(source, name))
        self.assertIn("repo.confirm_admission(",
                      method(source, "confirm_retained_publication"))
