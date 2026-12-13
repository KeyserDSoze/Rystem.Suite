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


    def test_count_requires_an_actual_integer(self):
        for count in (False, 0.0, "0"):
            report = {"database": {}, "vulnerabilities": {
                "found": False, "count": count, "list": []}, "warnings": {}}
            with self.subTest(count=count), self.assertRaises(ValueError):
                require_clean_report(0, report)

    def test_failure_diagnostics_are_bounded_and_do_not_echo_report_text(self):
        report = {"database": {}, "vulnerabilities": {
            "found": True, "count": 2, "list": [{"title": "UNTRUSTED\n::error::text"}, {}]},
            "warnings": {"untrusted-key": [{}], "yanked": [{}, {}]}}
        for status in (0, 1):
            with self.subTest(status=status), self.assertRaises(ValueError) as error:
                require_clean_report(status, report)
            message = str(error.exception)
            self.assertIn("vulnerability_rows=2", message)
            self.assertIn("warning_rows=3", message)
            self.assertNotIn("UNTRUSTED", message)
            self.assertNotIn("untrusted-key", message)
            self.assertNotIn("\n", message)
        report["warnings"] = {"untrusted-key": [{}] * 1000}
        with self.assertRaisesRegex(ValueError, r"warning_rows=999\+"):
            require_clean_report(1, report)

    def test_malformed_report_diagnostics_do_not_mask_scanner_failure(self):
        for report in (None, [], {"vulnerabilities": {"list": "bad"},
                                    "warnings": {"unknown": "bad"}}):
            with self.subTest(report=report), self.assertRaises(ValueError) as error:
                require_clean_report(2, report)
            self.assertIn("scanner failed (2)", str(error.exception))
            self.assertIn("vulnerability_rows=unknown", str(error.exception))
            self.assertIn("warning_rows=unknown", str(error.exception))


if __name__ == "__main__":
    unittest.main()
