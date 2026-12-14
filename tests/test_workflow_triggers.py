"""Keep all GitHub Actions opt-in, using explicit immutable test tags."""
from pathlib import Path
import fnmatch
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]
SUITES = {
    "ci.yml": "ci",
    "combined-nats-probe.yml": "combined-nats",
    "combined-webauthn-probe.yml": "combined-webauthn",
    "nats-probe.yml": "nats",
    "postgres-only-probe.yml": "postgres-only",
    "postgres-workspace-probe.yml": "postgres-workspace",
    "serde-yank-probe.yml": "serde",
    "webauthn-probe.yml": "webauthn",
}


class WorkflowTriggerContract(unittest.TestCase):
    def test_only_explicit_test_tag_pushes(self):
        directory = ROOT / ".github" / "workflows"
        files = {p.name for p in directory.iterdir()
                 if p.is_file() and p.suffix in {".yml", ".yaml"}}
        self.assertEqual(files, set(SUITES),
                         "Every new workflow needs an explicit suite tag")
        for filename, suite in SUITES.items():
            with self.subTest(workflow=filename):
                source = (directory / filename).read_text(encoding="utf-8")
                # Canonical, deliberately restricted YAML event declaration.
                # No YAML dependency, branch, path, schedule, PR, dispatch or
                # chained-workflow trigger can be silently added.
                blocks = re.findall(r"^on:\s*\n((?: +[^\n]*\n)+)", source, re.MULTILINE)
                self.assertEqual(blocks, [
                    "  push:\n    tags:\n"
                    "      - 'test-all-*'\n"
                    f"      - 'test-{suite}-*'\n"
                ])
                self.assertEqual(len(re.findall(r"^on\s*:", source, re.MULTILINE)), 1)

    def test_tag_selection_is_disjoint_except_full_suite(self):
        for suite in SUITES.values():
            selected = {
                name for name, target in SUITES.items()
                if any(fnmatch.fnmatchcase(f"test-{suite}-20261214-01", pattern)
                       for pattern in ("test-all-*", f"test-{target}-*"))
            }
            self.assertEqual(selected, {name for name, target in SUITES.items()
                                        if target == suite})
        for tag in ("v1.0.0", "main", "release-1", "test-other-01"):
            for suite in SUITES.values():
                self.assertFalse(any(fnmatch.fnmatchcase(tag, pattern)
                                     for pattern in ("test-all-*", f"test-{suite}-*")))


if __name__ == "__main__":
    unittest.main()
