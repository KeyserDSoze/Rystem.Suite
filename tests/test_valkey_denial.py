"""Negative Valkey CLI tests must tolerate documented denial exit statuses."""
from pathlib import Path
import subprocess
import unittest

ROOT = Path(__file__).resolve().parents[1]
HELPER = ROOT / "scripts/assert_valkey_denial.sh"


class ValkeyDenialContract(unittest.TestCase):
    def invoke(self, expected, output, status):
        return subprocess.run(
            ["bash", "-ec", 'set -o pipefail; source "$1"; shift; '
             'expect_valkey_denial "$1" bash -c \'printf "%s\\n" "$1" >&2; exit "$2"\' '
             'fixture "$2" "$3"', "test", str(HELPER), expected, output, str(status)],
            capture_output=True, text=True,
        ).returncode

    def test_denial_is_not_a_transport_failure_or_success(self):
        for status in (0, 1, 255):
            with self.subTest(status=status):
                self.assertEqual(self.invoke("NOPERM", "NOPERM access denied", status), 0)
                self.assertEqual(self.invoke("WRONGPASS", "AUTH failed: WRONGPASS invalid password", status), 0)
        for output, status in (
            ("PONG", 0), ("OK", 0), ("Connection refused", 1),
            ("NOAUTH Authentication required.", 255), ("", 255),
            ("WRONGPASS invalid password\nPONG", 0),
        ):
            with self.subTest(output=output, status=status):
                self.assertNotEqual(self.invoke("WRONGPASS", output, status), 0)


if __name__ == "__main__":
    unittest.main()
