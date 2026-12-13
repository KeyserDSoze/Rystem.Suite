#!/usr/bin/env python3
"""Combine a verified disposable PostgreSQL seed with the pinned WebAuthn candidate."""
import argparse
import json
from pathlib import Path
import subprocess
import shutil
import tempfile
import tomllib

from probe_postgres_only import report
from probe_postgres_workspace import ROOT, committed_lock, workspace_report, review_evidence
from probe_serde_yank import HOST_MANIFEST, read_serde_seed
from probe_webauthn import (
    MANIFEST_PATH, candidate_manifest, cargo_metadata, checkout_commit,
    dependency_report, license_delta, lock_inventory, sha256,
)
from check_postgres_graph import TREE_ARGS, graph_report, require_postgres_only
from audit_postgres_workspace import require_clean_report


def combined_report(seed, candidate):
    # The direct PostgreSQL seed must remain RSA-free. WebAuthn itself
    # requires the exact patched registry RSA version observed in the proof;
    # all other RSA versions and SQLx backends stay forbidden.
    report(seed, seed)
    result = report(seed, candidate, allowed_rsa_versions=("0.10.0",))
    before = {(p["name"], p["version"], p["source"]): p
              for p in lock_inventory(seed, require_candidate=False)}
    after = {(p["name"], p["version"], p["source"]): p
             for p in lock_inventory(candidate)}
    if not before.keys() <= after.keys():
        raise ValueError("combined resolution removed or replaced a seed package")
    if any(before[key] != after[key] for key in before):
        raise ValueError("combined resolution changed a seed package identity")
    if any(key[2] is None for key in after.keys() - before.keys()):
        raise ValueError("combined resolution added an unexpected local package")
    result["rsa_candidate"] = sorted(f"{name}@{version}" for name, version, _ in after if name == "rsa")
    result["scope"] = "combined disposable candidate; not adoption or an advisory waiver"
    return result


def chrono_lock_parents(lock):
    packages = tomllib.loads(lock.decode("utf-8"))["package"]
    return sorted(f'{p["name"]}@{p["version"]}' for p in packages
                  if any(d.split()[0] == "chrono" for d in p.get("dependencies", [])))


def require_seed_review(recorded, observed, expected_manifest, actual_manifest):
    if (not recorded.get("candidate_sources") or recorded != observed
            or expected_manifest != actual_manifest):
        raise ValueError("PostgreSQL seed metadata or WebAuthn manifest mismatch")


def validate_seed_chain(bundle, baseline, seed, recorded, commit, *, serde_seed=False):
    review_bytes = (bundle / "seed-review.json").read_bytes()
    review = json.loads(review_bytes)
    if (recorded.get("serde_seed") is not serde_seed
            or recorded.get("seed_review_sha256") != sha256(review_bytes)
            or review.get("base_commit") != commit
            or not review.get("candidate_sources")):
        raise ValueError("combined seed review identity mismatch")
    if serde_seed:
        _, validated, nested_review = read_serde_seed(bundle / "serde-seed", baseline, commit)
        if seed != validated or review != nested_review:
            raise ValueError("combined remediated seed mismatch")
    else:
        workspace_report(baseline, seed)
        delta = review.get("license_delta", {})
        if (delta.get("base_lock_sha256") != sha256(baseline)
                or delta.get("lock_sha256") != sha256(seed)):
            raise ValueError("combined PostgreSQL seed review mismatch")
    return review


def resolve(workspace, seed_bundle, bundle, *, serde_seed=False):
    baseline = committed_lock()
    original_checkout_lock = (ROOT / "Cargo.lock").read_bytes()
    commit = checkout_commit(ROOT)
    if serde_seed:
        pg, seed, seed_evidence = read_serde_seed(seed_bundle, baseline, commit)
        observed = review_evidence(workspace, pg, seed)
        observed["candidate_sources"][HOST_MANIFEST] = sha256(
            (workspace / HOST_MANIFEST).read_text(encoding="utf-8").encode("utf-8"))
    else:
        seed = (seed_bundle / "Cargo.lock").read_bytes()
        if workspace_report(baseline, seed) != json.loads((seed_bundle / "report.json").read_text()):
            raise ValueError("invalid PostgreSQL seed report")
        seed_evidence = json.loads((seed_bundle / "license-review.json").read_text())
        observed = review_evidence(workspace, baseline, seed)
    if (workspace / "Cargo.lock").read_bytes() != seed or seed_evidence.get("base_commit") != commit:
        raise ValueError("workspace is not the exact PostgreSQL seed")
    manifest = workspace / MANIFEST_PATH
    original = subprocess.check_output(
        ["git", "cat-file", "blob", f"HEAD:{MANIFEST_PATH.as_posix()}"], cwd=ROOT
    ).decode("utf-8")
    require_seed_review(seed_evidence, observed, original.encode("utf-8"),
                        manifest.read_text(encoding="utf-8").encode("utf-8"))
    source = candidate_manifest(original).encode("utf-8")
    manifest.write_bytes(source)
    subprocess.run(["cargo", "check", "--workspace", "--all-targets", "--all-features"],
                   cwd=workspace, check=True)
    lock = (workspace / "Cargo.lock").read_bytes()
    # Preserve exact rejected resolutions too; a failed guard is evidence,
    # never authorization to advance to the audit/adoption stage.
    bundle.mkdir()
    if serde_seed:
        shutil.copytree(seed_bundle, bundle / "serde-seed")
    (bundle / "seed-review.json").write_text(json.dumps(seed_evidence, indent=2) + "\n", encoding="utf-8")
    (bundle / "Cargo.lock").write_bytes(lock)
    (bundle / "postgres-seed.lock").write_bytes(seed)
    (bundle / "manifest.toml").write_bytes(source)
    try:
        result = combined_report(seed, lock)
    except ValueError as error:
        (bundle / "rejection.json").write_text(json.dumps({
            "base_commit": checkout_commit(ROOT),
            "seed_sha256": sha256(seed),
            "candidate_sha256": sha256(lock),
            "error": str(error),
        }, indent=2) + "\n", encoding="utf-8")
        raise
    subprocess.run(["cargo", "check", "--workspace", "--all-targets", "--all-features", "--locked"],
                   cwd=workspace, check=True)
    tree = subprocess.check_output(TREE_ARGS, cwd=workspace, text=True, encoding="utf-8")
    graph = graph_report(lock, tree, candidate=True)
    require_postgres_only(graph)
    rows = dependency_report(lock, cargo_metadata(workspace))
    review = license_delta(seed, lock, rows)
    if (workspace / "Cargo.lock").read_bytes() != lock or (ROOT / "Cargo.lock").read_bytes() != original_checkout_lock:
        raise ValueError("locked inspection changed candidate or checkout")
    result.update({
        "base_commit": checkout_commit(ROOT),
        "workspace_baseline_sha256": sha256(baseline),
        "serde_seed": serde_seed,
        "seed_review_sha256": sha256((bundle / "seed-review.json").read_bytes()),
        "manifest_sha256": sha256(source),
        "graph": graph,
        "chrono_lock_parents": chrono_lock_parents(lock),
    })
    (bundle / "tree.txt").write_text(tree, encoding="utf-8")
    (bundle / "report.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    (bundle / "license-review.json").write_text(
        json.dumps({"packages": rows, "license_delta": review}, indent=2) + "\n",
        encoding="utf-8",
    )
    print(json.dumps(result, indent=2), flush=True)


def audit(bundle, fingerprint, evidence, *, serde_seed=False):
    baseline = committed_lock()
    seed = (bundle / "postgres-seed.lock").read_bytes()
    lock = (bundle / "Cargo.lock").read_bytes()
    recorded = json.loads((bundle / "report.json").read_text(encoding="utf-8"))
    validate_seed_chain(bundle, baseline, seed, recorded, checkout_commit(ROOT), serde_seed=serde_seed)
    expected = combined_report(seed, lock)
    original = subprocess.check_output(
        ["git", "cat-file", "blob", f"HEAD:{MANIFEST_PATH.as_posix()}"], cwd=ROOT
    ).decode("utf-8")
    manifest = candidate_manifest(original).encode("utf-8")
    if (any(recorded.get(k) != v for k, v in expected.items())
            or recorded.get("base_commit") != checkout_commit(ROOT)
            or recorded.get("workspace_baseline_sha256") != sha256(baseline)
            or recorded.get("manifest_sha256") != sha256(manifest)
            or (bundle / "manifest.toml").read_bytes() != manifest
            or sha256(lock) != fingerprint):
        raise ValueError("combined audit evidence identity mismatch")
    with tempfile.TemporaryDirectory(prefix="rsuite-combined-audit-") as tmp:
        path = Path(tmp) / "Cargo.lock"
        path.write_bytes(lock)
        result = subprocess.run(
            ["cargo", "audit", "--file", str(path), "--json", "--deny", "warnings"],
            cwd=tmp, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False,
        )
        output = result.stdout.decode("utf-8", errors="replace")
        with evidence.open("x", encoding="utf-8") as file:
            json.dump({
                "base_commit": checkout_commit(ROOT),
                "seed_sha256": sha256(seed),
                "candidate_sha256": fingerprint,
                "exit_code": result.returncode,
                "stdout": output,
                "stderr": result.stderr.decode("utf-8", errors="replace"),
            }, file, indent=2)
            file.write("\n")
        if path.read_bytes() != lock:
            raise ValueError("scanner changed combined lock")
        require_clean_report(result.returncode, json.loads(output))
        print(f"Strict combined WebAuthn audit passed: {fingerprint}")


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
            parser.error("all disposable inputs and outputs must be outside checkout")
    if args.audit:
        if not args.fingerprint or args.evidence is None:
            parser.error("audit requires exact fingerprint and evidence path")
        audit(args.bundle, args.fingerprint, args.evidence, serde_seed=args.serde_seed)
    else:
        if args.workspace is None or args.seed is None:
            parser.error("resolve requires a prepared PostgreSQL workspace and seed bundle")
        resolve(args.workspace, args.seed, args.bundle, serde_seed=args.serde_seed)


if __name__ == "__main__":
    main()
