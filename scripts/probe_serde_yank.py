#!/usr/bin/env python3
"""Resolve an isolated, exact serde triplet replacement from the PG candidate."""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile

from probe_postgres_only import ROOT, inventory, report
from probe_postgres_workspace import committed_lock, materialize, transform, workspace_report
from probe_webauthn import cargo_metadata, dependency_report, license_delta
from audit_postgres_workspace import require_clean_report

REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"
TARGET = {
    "serde": "9a8e94ea7f378bd32cbbd37198a4a91436180c5bb472411e48b5ec2e2124ae9e",
    "serde_core": "41d385c7d4ca58e59fc732af25c3983b67ac852c1a25000afe1175de458b67ad",
    "serde_derive": "d540f220d3187173da220f885ab66608367b6574e925011a9353e4badda91d79",
}


def remediation_report(seed, candidate):
    old, new = inventory(seed), inventory(candidate)
    before = {(name, "1.0.229", REGISTRY) for name in TARGET}
    after = {(name, "1.0.228", REGISTRY) for name in TARGET}
    if set(old) - set(new) != before or set(new) - set(old) != after:
        raise ValueError("unexpected serde replacement inventory")
    if any(old[key] != new[key] for key in old.keys() & new.keys()):
        raise ValueError("unrelated package record changed")
    for name, checksum in TARGET.items():
        entry = new[name, "1.0.228", REGISTRY]
        if entry.get("checksum") != checksum:
            raise ValueError("unexpected serde registry checksum")
    expected = {
        "serde": ["serde_core", "serde_derive"],
        "serde_core": ["serde_derive"],
        "serde_derive": ["proc-macro2", "quote", "syn 2.0.119"],
    }
    for name, dependencies in expected.items():
        if new[name, "1.0.228", REGISTRY].get("dependencies") != dependencies:
            raise ValueError("unexpected serde dependency edges")
    result = report(seed, candidate)
    result["scope"] = "isolated serde remediation, not live lock adoption or waiver"
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence", type=Path, required=True)
    args = parser.parse_args()
    evidence = args.evidence.resolve()
    if evidence.is_relative_to(ROOT) or evidence.exists():
        raise ValueError("evidence must be a new directory outside checkout")
    evidence.mkdir()
    baseline = committed_lock()
    original = (ROOT / "Cargo.lock").read_bytes()
    with tempfile.TemporaryDirectory(prefix="rsuite-serde-remediation-") as directory:
        workspace = Path(directory) / "workspace"
        workspace.mkdir()
        materialize(workspace)
        transform(workspace)
        lock = workspace / "Cargo.lock"
        subprocess.run(["cargo", "check", "--workspace", "--all-targets"], cwd=workspace, check=True)
        seed = lock.read_bytes()
        (evidence / "seed.Cargo.lock").write_bytes(seed)
        seed_report = workspace_report(baseline, seed)
        (evidence / "seed-report.json").write_text(json.dumps(seed_report, indent=2) + "\n")
        subprocess.run(["cargo", "update", "-p", "serde@1.0.229", "--precise", "1.0.228"],
                       cwd=workspace, check=True)
        candidate = lock.read_bytes()
        (evidence / "Cargo.lock").write_bytes(candidate)
        result = remediation_report(seed, candidate)
        (evidence / "report.json").write_text(json.dumps(result, indent=2) + "\n")
        print(json.dumps(result, indent=2), flush=True)
        subprocess.run(["cargo", "check", "--workspace", "--all-targets", "--all-features", "--locked"],
                       cwd=workspace, check=True)
        subprocess.run(["cargo", "test", "--workspace", "--all-targets", "--locked"],
                       cwd=workspace, check=True)
        rows = dependency_report(candidate, cargo_metadata(workspace), require_candidate=False)
        review = license_delta(seed, candidate, rows, require_candidate=False)
        (evidence / "license-review.json").write_text(json.dumps(review, indent=2) + "\n")
        audit = subprocess.run(["cargo", "audit", "--file", str(lock), "--json", "--deny", "warnings"],
                               cwd=workspace, capture_output=True, text=True, check=False)
        (evidence / "audit.json").write_text(json.dumps({
            "candidate_sha256": result["candidate_sha256"], "exit_code": audit.returncode,
            "stdout": audit.stdout, "stderr": audit.stderr,
        }, indent=2) + "\n")
        if lock.read_bytes() != candidate or (ROOT / "Cargo.lock").read_bytes() != original:
            raise ValueError("validation changed lock")
        require_clean_report(audit.returncode, json.loads(audit.stdout))
        print("Strict serde remediation audit passed.", flush=True)


if __name__ == "__main__":
    main()
