#!/usr/bin/env python3
"""Audit the exact resolved PostgreSQL-only workspace candidate, fail closed."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile

from probe_postgres_workspace import ROOT, committed_lock, workspace_report


def _bounded_count(count):
    return "999+" if count > 999 else str(count)


def _report_diagnostics(result):
    # Only summarize list lengths; never echo untrusted report strings/keys.
    vulnerabilities = result.get("vulnerabilities") if isinstance(result, dict) else None
    warnings = result.get("warnings") if isinstance(result, dict) else None
    rows = vulnerabilities.get("list") if isinstance(vulnerabilities, dict) else None
    vulnerability_count = _bounded_count(len(rows)) if isinstance(rows, list) else "unknown"
    warning_count = "unknown"
    if isinstance(warnings, dict) and all(isinstance(value, list) for value in warnings.values()):
        warning_count = _bounded_count(sum(len(value) for value in warnings.values()))
    return f"vulnerability_rows={vulnerability_count} warning_rows={warning_count}"


def require_clean_report(status, result):
    def reject(message):
        raise ValueError(f"{message}; {_report_diagnostics(result)}")

    if status != 0:
        reject(f"strict RustSec scanner failed ({status})")
    if not isinstance(result, dict) or not isinstance(result.get("database"), dict):
        reject("invalid scanner report")
    vulnerabilities = result.get("vulnerabilities")
    if (not isinstance(vulnerabilities, dict) or vulnerabilities.get("found") is not False
            or type(vulnerabilities.get("count")) is not int
            or vulnerabilities.get("count") != 0 or vulnerabilities.get("list") != []):
        reject("scanner did not establish zero vulnerabilities")
    warnings = result.get("warnings")
    if not isinstance(warnings, dict) or any(value != [] for value in warnings.values()):
        reject("scanner did not establish zero warnings")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bundle", type=Path, required=True)
    parser.add_argument("--fingerprint", required=True)
    parser.add_argument("--evidence", type=Path, required=True)
    args = parser.parse_args()
    checkout_lock = (ROOT / "Cargo.lock").read_bytes()
    baseline = committed_lock()
    lock = (args.bundle / "Cargo.lock").read_bytes()
    report = workspace_report(baseline, lock)
    if (report != json.loads((args.bundle / "report.json").read_text(encoding="utf-8"))
            or report["candidate_sha256"] != args.fingerprint):
        raise ValueError("candidate lock/baseline fingerprint mismatch")
    with tempfile.TemporaryDirectory(prefix="rsuite-pg-audit-") as directory:
        path = Path(directory) / "Cargo.lock"
        path.write_bytes(lock)
        result = subprocess.run(
            ["cargo", "audit", "--file", str(path), "--json", "--deny", "warnings"],
            cwd=directory, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False,
        )
        output = result.stdout.decode("utf-8", errors="replace")
        record = {
            "commit": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip(),
            "baseline_sha256": report["baseline_sha256"],
            "candidate_sha256": hashlib.sha256(lock).hexdigest(),
            "exit_code": result.returncode,
            "stdout": output,
            "stderr": result.stderr.decode("utf-8", errors="replace"),
        }
        with args.evidence.open("x", encoding="utf-8") as file:
            json.dump(record, file, indent=2)
            file.write("\n")
        if path.read_bytes() != lock or (ROOT / "Cargo.lock").read_bytes() != checkout_lock:
            raise ValueError("scanner changed lockfile")
        require_clean_report(result.returncode, json.loads(output))
        print(f"Strict RustSec candidate audit passed: {args.fingerprint}")


if __name__ == "__main__":
    main()
