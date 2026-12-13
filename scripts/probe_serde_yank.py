#!/usr/bin/env python3
"""Resolve an isolated, exact serde triplet replacement from the PG candidate."""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile

from probe_postgres_only import ROOT, inventory, report
from probe_postgres_workspace import (committed_lock, materialize, transform,
                                      workspace_report, review_evidence, replace_once)
from probe_webauthn import checkout_commit, sha256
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


HOST_MANIFEST = "src/hosts/r-suite-api/Cargo.toml"


def replace_host_pin(workspace):
    path = workspace / HOST_MANIFEST
    original = path.read_text(encoding="utf-8")
    updated = replace_once(original,
                           'serde = { version = "=1.0.229", features = ["derive"] }',
                           'serde = { version = "=1.0.228", features = ["derive"] }')
    path.write_text(updated, encoding="utf-8")


def bundle_record(commit, baseline, seed, candidate):
    return {
        "base_commit": commit,
        "baseline_sha256": sha256(baseline),
        "seed_sha256": sha256(seed),
        "candidate_sha256": sha256(candidate),
    }


def read_bundle(bundle, commit, baseline, fingerprint):
    seed = (bundle / "seed.Cargo.lock").read_bytes()
    candidate = (bundle / "Cargo.lock").read_bytes()
    record = bundle_record(commit, baseline, seed, candidate)
    if (record["candidate_sha256"] != fingerprint
            or record != json.loads((bundle / "bundle.json").read_text(encoding="utf-8"))
            or workspace_report(baseline, seed) != json.loads(
                (bundle / "seed-report.json").read_text(encoding="utf-8"))
            or remediation_report(seed, candidate) != json.loads(
                (bundle / "report.json").read_text(encoding="utf-8"))):
        raise ValueError("serde remediation bundle mismatch")
    return seed, candidate


def read_serde_seed(bundle, baseline, commit):
    seed = (bundle / "Cargo.lock").read_bytes()
    pg, validated = read_bundle(bundle, commit, baseline, sha256(seed))
    review = json.loads((bundle / "license-review.json").read_text(encoding="utf-8"))
    sources = review.get("candidate_sources", {})
    delta = review.get("license_delta", {})
    if (review.get("base_commit") != commit
            or not isinstance(sources, dict) or not sources.get(HOST_MANIFEST)
            or delta.get("base_lock_sha256") != sha256(pg)
            or delta.get("lock_sha256") != sha256(validated)):
        raise ValueError("remediated seed review identity mismatch")
    return pg, validated, review


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")


def audit_candidate(candidate, fingerprint, output):
    # Scan only the validated artifact bytes, outside workspace configuration.
    with tempfile.TemporaryDirectory(prefix="rsuite-serde-audit-") as directory:
        lock = Path(directory) / "Cargo.lock"
        lock.write_bytes(candidate)
        audit = subprocess.run(["cargo", "audit", "--file", str(lock), "--json", "--deny", "warnings"],
                               cwd=directory, capture_output=True, text=True, check=False)
        write_json(output, {"candidate_sha256": fingerprint, "exit_code": audit.returncode,
                            "stdout": audit.stdout, "stderr": audit.stderr})
        if lock.read_bytes() != candidate:
            raise ValueError("scanner changed lock")
        require_clean_report(audit.returncode, json.loads(audit.stdout))
        print(f"Strict serde remediation audit passed: {fingerprint}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence", type=Path, required=True)
    parser.add_argument("--destination", type=Path)
    parser.add_argument("--fingerprint")
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--replay", action="store_true")
    modes.add_argument("--audit", type=Path)
    args = parser.parse_args()
    evidence = args.evidence.resolve()
    if evidence.is_relative_to(ROOT):
        raise ValueError("evidence must be outside checkout")
    baseline = committed_lock()
    original = (ROOT / "Cargo.lock").read_bytes()
    commit = checkout_commit(ROOT)
    if args.replay or args.audit:
        seed, candidate = read_bundle(evidence, commit, baseline, args.fingerprint)
    else:
        evidence.mkdir()
    if args.audit:
        output = args.audit.resolve()
        if output.is_relative_to(ROOT) or output.exists():
            raise ValueError("audit evidence must be new and outside checkout")
        audit_candidate(candidate, args.fingerprint, output)
        if (ROOT / "Cargo.lock").read_bytes() != original:
            raise ValueError("scanner changed live lock")
        return
    if not args.destination:
        parser.error("--destination required for resolve and replay")
    workspace = args.destination.resolve()
    if workspace.is_relative_to(ROOT) or workspace.exists():
        raise ValueError("candidate must be a new directory outside checkout")
    workspace.mkdir()
    materialize(workspace)
    transform(workspace)
    lock = workspace / "Cargo.lock"
    if args.replay:
        replace_host_pin(workspace)
        lock.write_bytes(candidate)
    else:
        subprocess.run(["cargo", "check", "--workspace", "--all-targets"], cwd=workspace, check=True)
        seed = lock.read_bytes()
        (evidence / "seed.Cargo.lock").write_bytes(seed)
        write_json(evidence / "seed-report.json", workspace_report(baseline, seed))
        replace_host_pin(workspace)
        subprocess.run(["cargo", "update", "-p", "serde@1.0.229", "--precise", "1.0.228"],
                       cwd=workspace, check=True)
        candidate = lock.read_bytes()
        (evidence / "Cargo.lock").write_bytes(candidate)
        result = remediation_report(seed, candidate)
        write_json(evidence / "report.json", result)
        write_json(evidence / "bundle.json", bundle_record(commit, baseline, seed, candidate))
        print(json.dumps(result, indent=2), flush=True)
    subprocess.run(["cargo", "check", "--workspace", "--all-targets", "--all-features", "--locked"],
                   cwd=workspace, check=True)
    review = review_evidence(workspace, seed, candidate)
    review["candidate_sources"][HOST_MANIFEST] = sha256(
        (workspace / HOST_MANIFEST).read_text(encoding="utf-8").encode("utf-8"))
    if args.replay:
        if review != json.loads((evidence / "license-review.json").read_text(encoding="utf-8")):
            raise ValueError("candidate metadata, license or source evidence mismatch")
        subprocess.run(["cargo", "test", "--workspace", "--all-targets", "--locked"],
                       cwd=workspace, check=True)
    else:
        write_json(evidence / "license-review.json", review)
    if lock.read_bytes() != candidate or (ROOT / "Cargo.lock").read_bytes() != original:
        raise ValueError("validation changed lock")
    print(f"Validated exact serde remediation lock: {sha256(candidate)}", flush=True)


if __name__ == "__main__":
    main()
