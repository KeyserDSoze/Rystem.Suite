"""Contract for exact-lock strict RustSec evidence (#185)."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from audit_postgres_workspace import require_clean_report


class StrictAuditContract(unittest.TestCase):
    def test_requires_clean_structured_report_and_success_status(self):
        clean = {"database": {}, "vulnerabilities": {"found": False, "count": 0, "list": []}, "warnings": {}}
        require_clean_report(0, clean)
        for status, value in (
            (1, clean),
            (0, {}),
            (0, {**clean, "vulnerabilities": {"found": True, "count": 1, "list": [{}]}}),
            (0, {**clean, "warnings": {"unmaintained": [{}]}}),
            (0, {**clean, "warnings": None}),
            (0, {**clean, "vulnerabilities": {"found": False, "count": 0}}),
        ):
            with self.subTest(status=status, value=value), self.assertRaises(ValueError):
                require_clean_report(status, value)


if __name__ == "__main__":
    unittest.main()
