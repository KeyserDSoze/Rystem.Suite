#!/usr/bin/env python3
"""Prove the pinned NATS client against an isolated PostgreSQL-only seed."""
import argparse
import json
from pathlib import Path
import subprocess
import shutil
import tempfile

from audit_postgres_workspace import require_clean_report
from check_postgres_graph import TREE_ARGS, graph_report, require_postgres_only
from probe_nats import MANIFEST, blob, candidate_inventory, candidate_manifest
from probe_postgres_only import report
from probe_postgres_workspace import (
    ROOT, committed_lock, review_evidence, workspace_report,
)
from probe_webauthn import cargo_metadata, checkout_commit, dependency_report, license_delta, sha256
from probe_serde_yank import HOST_MANIFEST, read_bundle as read_remediation_bundle


def combined_report(seed, candidate):
    report(seed, seed)
    result = report(seed, candidate)
    candidate_inventory(seed, candidate)
    result["scope"] = "combined disposable candidate; not adoption or an advisory waiver"
    return result


def verify_seed(seed, actual, recorded, commit, observed_sources):
    if (seed != actual or recorded.get("base_commit") != commit
            or recorded.get("candidate_sources") != observed_sources
            or not observed_sources):
        raise ValueError("PostgreSQL seed identity or source mismatch")


def read_serde_seed(bundle, baseline, commit):
    seed = (bundle / "Cargo.lock").read_bytes()
    pg, validated = read_remediation_bundle(bundle, commit, baseline, sha256(seed))
    review = json.loads((bundle / "license-review.json").read_text(encoding="utf-8"))
    sources = review.get("candidate_sources", {})
    delta = review.get("license_delta", {})
    if (review.get("base_commit") != commit
            or not isinstance(sources, dict) or not sources.get(HOST_MANIFEST)
            or delta.get("base_lock_sha256") != sha256(pg)
            or delta.get("lock_sha256") != sha256(validated)):
        raise ValueError("remediated seed review identity mismatch")
    return pg, validated, review


def resolve(workspace, seed_bundle, bundle, *, serde_seed=False):
    baseline = committed_lock()
    original_lock = (ROOT / "Cargo.lock").read_bytes()
    if serde_seed:
        pg, seed, seed_evidence = read_serde_seed(seed_bundle, baseline, checkout_commit(ROOT))
        observed = review_evidence(workspace, pg, seed)
        observed["candidate_sources"][HOST_MANIFEST] = sha256(
            (workspace / HOST_MANIFEST).read_text(encoding="utf-8").encode("utf-8"))
    else:
        seed = (seed_bundle / "Cargo.lock").read_bytes()
        seed_report = json.loads((seed_bundle / "report.json").read_text(encoding="utf-8"))
        if workspace_report(baseline, seed) != seed_report:
            raise ValueError("invalid PostgreSQL seed report")
        seed_evidence = json.loads((seed_bundle / "license-review.json").read_text(encoding="utf-8"))
        observed = review_evidence(workspace, baseline, seed)
    verify_seed(seed, (workspace / "Cargo.lock").read_bytes(), seed_evidence,
                checkout_commit(ROOT), observed["candidate_sources"])
    if observed != seed_evidence:
        raise ValueError("PostgreSQL seed metadata mismatch")
    manifest = candidate_manifest(blob(MANIFEST).decode("utf-8")).encode("utf-8")
    if (workspace / MANIFEST).read_text(encoding="utf-8") != blob(MANIFEST).decode("utf-8"):
        raise ValueError("unexpected messaging seed manifest")
    bundle.mkdir(parents=True, exist_ok=False)
    if serde_seed:
        shutil.copytree(seed_bundle, bundle / "serde-seed")
    (bundle / "postgres-seed.lock").write_bytes(seed)
    (bundle / "seed-review.json").write_text(json.dumps(seed_evidence, indent=2) + "\n", encoding="utf-8")
    (bundle / "manifest.toml").write_bytes(manifest)
    (workspace / MANIFEST).write_bytes(manifest)
    lockfile = workspace / "Cargo.lock"
    try:
        subprocess.run(["cargo", "check", "--workspace", "--all-targets", "--all-features"],
                       cwd=workspace, check=True)
        lock = lockfile.read_bytes()
        (bundle / "Cargo.lock").write_bytes(lock)
        result = combined_report(seed, lock)
        subprocess.run(["cargo", "check", "--workspace", "--all-targets", "--all-features", "--locked"],
                       cwd=workspace, check=True)
        tree = subprocess.check_output(TREE_ARGS, cwd=workspace, text=True, encoding="utf-8")
        graph = graph_report(lock, tree)
        require_postgres_only(graph)
        if not any(line.split()[:2] == ["async-nats", "v0.53.0"] for line in tree.splitlines()):
            raise ValueError("exact NATS client not selected")
        rows = dependency_report(lock, cargo_metadata(workspace), require_candidate=False)
        review = license_delta(seed, lock, rows, require_candidate=False)
        if lockfile.read_bytes() != lock or (workspace / MANIFEST).read_bytes() != manifest:
            raise ValueError("locked inspection changed combined inputs")
        result.update({
            "base_commit": checkout_commit(ROOT),
            "serde_seed": serde_seed,
            "workspace_baseline_sha256": sha256(baseline),
            "manifest_sha256": sha256(manifest),
            "seed_review_sha256": sha256((bundle / "seed-review.json").read_bytes()),
            "graph": graph,
        })
        (bundle / "tree.txt").write_text(tree, encoding="utf-8")
        (bundle / "report.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
        (bundle / "license-review.json").write_text(json.dumps({
            "packages": rows, "license_delta": review,
        }, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(result, indent=2), flush=True)
    except (ValueError, subprocess.CalledProcessError) as error:
        lock = lockfile.read_bytes()
        (bundle / "Cargo.lock").write_bytes(lock)
        (bundle / "rejection.json").write_text(json.dumps({
            "base_commit": checkout_commit(ROOT), "seed_sha256": sha256(seed),
            "candidate_sha256": sha256(lock), "error": str(error),
        }, indent=2) + "\n", encoding="utf-8")
        raise
    finally:
        if (ROOT / "Cargo.lock").read_bytes() != original_lock:
            raise ValueError("combined proof changed checkout lock")


def audit(bundle, fingerprint, evidence, *, serde_seed=False):
    baseline = committed_lock()
    seed = (bundle / "postgres-seed.lock").read_bytes()
    lock = (bundle / "Cargo.lock").read_bytes()
    recorded = json.loads((bundle / "report.json").read_text(encoding="utf-8"))
    seed_bytes = (bundle / "seed-review.json").read_bytes()
    seed_review = json.loads(seed_bytes)
    if serde_seed:
        _, validated, review = read_serde_seed(
            bundle / "serde-seed", baseline, checkout_commit(ROOT))
        if validated != seed or review != seed_review:
            raise ValueError("combined remediated seed mismatch")
    else:
        workspace_report(baseline, seed)
    expected = combined_report(seed, lock)
    manifest = candidate_manifest(blob(MANIFEST).decode("utf-8")).encode("utf-8")
    if (any(recorded.get(k) != v for k, v in expected.items())
            or recorded.get("serde_seed", False) != serde_seed
            or recorded.get("base_commit") != checkout_commit(ROOT)
            or seed_review.get("base_commit") != checkout_commit(ROOT)
            or recorded.get("workspace_baseline_sha256") != sha256(baseline)
            or recorded.get("manifest_sha256") != sha256(manifest)
            or recorded.get("seed_review_sha256") != sha256(seed_bytes)
            or (bundle / "manifest.toml").read_bytes() != manifest
            or sha256(lock) != fingerprint):
        raise ValueError("combined audit evidence identity mismatch")
    with tempfile.TemporaryDirectory(prefix="rsuite-combined-nats-audit-") as directory:
        path = Path(directory) / "Cargo.lock"
        path.write_bytes(lock)
        result = subprocess.run(
            ["cargo", "audit", "--file", str(path), "--json", "--deny", "warnings"],
            cwd=directory, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False,
        )
        output = result.stdout.decode("utf-8", errors="replace")
        with evidence.open("x", encoding="utf-8") as file:
            json.dump({
                "base_commit": checkout_commit(ROOT), "seed_sha256": sha256(seed),
                "candidate_sha256": fingerprint, "exit_code": result.returncode,
                "stdout": output, "stderr": result.stderr.decode("utf-8", errors="replace"),
            }, file, indent=2)
            file.write("\n")
        if path.read_bytes() != lock:
            raise ValueError("scanner changed combined lock")
        require_clean_report(result.returncode, json.loads(output))
        print(f"Strict combined NATS audit passed: {fingerprint}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workspace", type=Path)
    parser.add_argument("--seed", type=Path)
    parser.add_argument("--bundle", type=Path, required=True)
    parser.add_argument("--audit", action="store_true")
    parser.add_argument("--serde-seed", action="store_true")
    parser.add_argument("--fingerprint")
    parser.add_argument("--evidence", type=Path)
    args = parser.parse_args()
    for path in (args.workspace, args.seed, args.bundle, args.evidence):
        if path is not None and path.resolve().is_relative_to(ROOT):
            parser.error("disposable inputs and outputs must be outside checkout")
    if args.audit:
        if not args.fingerprint or args.evidence is None:
            parser.error("audit requires exact fingerprint and evidence path")
        audit(args.bundle, args.fingerprint, args.evidence, serde_seed=args.serde_seed)
    else:
        if args.workspace is None or args.seed is None:
            parser.error("resolve requires prepared PostgreSQL seed")
        resolve(args.workspace, args.seed, args.bundle, serde_seed=args.serde_seed)


if __name__ == "__main__":
    main()
