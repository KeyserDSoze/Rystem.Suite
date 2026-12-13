#!/usr/bin/env python3
"""Diagnostic only: remove two weak std feature edges in an exact serde_with crate.

This locally patched package is NOT equivalent to registry/RustSec evidence.
Never publish or adopt it from this fixture.
"""
import argparse
import difflib
import io
import json
from pathlib import Path
import re
import subprocess
import tarfile
import tomllib
import urllib.request

from probe_postgres_workspace import ROOT, materialize, transform, committed_lock
from probe_combined_webauthn import combined_report, validate_seed_chain
from probe_serde_yank import replace_host_pin
from probe_webauthn import MANIFEST_PATH, candidate_manifest, checkout_commit, lock_inventory, sha256
from check_postgres_graph import TREE_ARGS, graph_report, require_postgres_only

VERSION = "3.25.0"
CHECKSUM = "56cb1ca7c93ae63d6439b5250f6b6b040f7e121f32e5dd2f5d523dd4149b3204"
WEAK = ("chrono_0_4?/clock", "chrono_0_4?/std")


def remove_weak_edges(original):
    parsed = tomllib.loads(original)
    if (parsed["package"]["name"], parsed["package"]["version"]) != ("serde_with", VERSION):
        raise ValueError("unexpected upstream package identity")
    features = parsed["features"]
    if any(not isinstance(value, list) or not all(isinstance(item, str) for item in value)
           for value in features.values()):
        raise ValueError("unexpected upstream feature shape")
    dependency = parsed["dependencies"]["chrono_0_4"]
    if dependency.get("package") != "chrono" or dependency.get("optional") is not True:
        raise ValueError("unexpected upstream chrono dependency")
    std = features["std"]
    if any(std.count(edge) != 1 for edge in WEAK):
        raise ValueError("unexpected weak chrono edge inventory")
    changed = original
    for edge in WEAK:
        changed, count = re.subn(r'(?m)^\s*"' + re.escape(edge) + r'",[ \t]*\n', "\n", changed)
        if count != 1:
            raise ValueError("unexpected manifest layout")
    features["std"] = [edge for edge in std if edge not in WEAK]
    if tomllib.loads(changed) != parsed:
        raise ValueError("unrelated manifest semantics changed")
    return changed


def selected_identities(tree):
    return {tuple(re.match(r"^([A-Za-z0-9_-]+) v([^ ]+)", row.strip()).groups())
            for row in tree.splitlines() if row.strip()}


def package_map(lock):
    return {(p["name"], p["version"], p["source"]): p for p in lock_inventory(lock)}


def run(workspace, bundle, evidence, fingerprint, *, serde_seed=False):
    baseline = committed_lock()
    seed = (bundle / "postgres-seed.lock").read_bytes()
    lock = (bundle / "Cargo.lock").read_bytes()
    recorded = json.loads((bundle / "report.json").read_text(encoding="utf-8"))
    validate_seed_chain(bundle, baseline, seed, recorded, checkout_commit(ROOT), serde_seed=serde_seed)
    if (sha256(lock) != fingerprint or recorded["base_commit"] != checkout_commit(ROOT)
            or recorded["workspace_baseline_sha256"] != sha256(baseline)
            or any(recorded.get(k) != v for k, v in combined_report(seed, lock).items())):
        raise ValueError("combined proof identity mismatch")
    old = package_map(lock)
    upstream = [p for p in old.values() if p["name"] == "serde_with"]
    if len(upstream) != 1 or upstream[0]["version"] != VERSION or upstream[0]["checksum"] != CHECKSUM:
        raise ValueError("unexpected serde_with lock identity")
    evidence.mkdir()
    (evidence / "original.lock").write_bytes(lock)
    workspace.mkdir()
    materialize(workspace)
    transform(workspace)
    if serde_seed:
        replace_host_pin(workspace)
    manifest = workspace / MANIFEST_PATH
    source = candidate_manifest(manifest.read_text(encoding="utf-8")).encode("utf-8")
    if source != (bundle / "manifest.toml").read_bytes():
        raise ValueError("combined manifest mismatch")
    manifest.write_bytes(source)
    (workspace / "Cargo.lock").write_bytes(lock)
    original_tree = subprocess.check_output(TREE_ARGS, cwd=workspace, text=True, encoding="utf-8")
    require_postgres_only(graph_report(lock, original_tree, candidate=True))
    if (workspace / "Cargo.lock").read_bytes() != lock:
        raise ValueError("original tree modified lock")
    (evidence / "original-tree.txt").write_text(original_tree, encoding="utf-8")
    url = f"https://static.crates.io/crates/serde_with/serde_with-{VERSION}.crate"
    with urllib.request.urlopen(url, timeout=60) as response:
        archive = response.read(16 * 1024 * 1024 + 1)
    if len(archive) > 16 * 1024 * 1024 or sha256(archive) != CHECKSUM:
        raise ValueError("upstream crate archive checksum mismatch")
    unpacked = workspace.parent / "serde-with-fixture"
    unpacked.mkdir()
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as tar:
        tar.extractall(unpacked, filter="data")
    crate = unpacked / f"serde_with-{VERSION}"
    crate_manifest = crate / "Cargo.toml"
    original = crate_manifest.read_text(encoding="utf-8")
    modified = remove_weak_edges(original)
    crate_manifest.write_text(modified, encoding="utf-8")
    (evidence / "manifest.diff").write_text("".join(difflib.unified_diff(
        original.splitlines(keepends=True), modified.splitlines(keepends=True),
        fromfile="registry/Cargo.toml", tofile="fixture/Cargo.toml",
    )), encoding="utf-8")
    root_manifest = workspace / "Cargo.toml"
    current = root_manifest.read_text(encoding="utf-8")
    if "patch" in tomllib.loads(current):
        raise ValueError("unexpected existing Cargo patch")
    with root_manifest.open("a", encoding="utf-8") as file:
        file.write('\n[patch.crates-io]\nserde_with = { path = "../serde-with-fixture/serde_with-' + VERSION + '" }\n')
    subprocess.run(["cargo", "update", "-p", "serde_with", "--precise", VERSION],
                   cwd=workspace, check=True)
    modified_lock = (workspace / "Cargo.lock").read_bytes()
    (evidence / "modified.lock").write_bytes(modified_lock)
    after = package_map(modified_lock)
    if set(after) - set(old) != {("serde_with", VERSION, None)}:
        raise ValueError("unrelated new dependency identities")
    if any(old[key] != after[key] for key in old.keys() & after.keys()):
        raise ValueError("retained package identity changed")
    if any(p["source"] is None and p["name"] != "serde_with" for key, p in after.items() if key not in old):
        raise ValueError("unexpected local package")
    modified_tree = subprocess.check_output(TREE_ARGS, cwd=workspace, text=True, encoding="utf-8")
    (evidence / "modified-tree.txt").write_text(modified_tree, encoding="utf-8")
    require_postgres_only(graph_report(modified_lock, modified_tree, candidate=True))
    if selected_identities(original_tree) != selected_identities(modified_tree):
        raise ValueError("manifest experiment changed selected package identities")
    result = {
        "base_commit": checkout_commit(ROOT),
        "registry_archive_sha256": CHECKSUM,
        "original_manifest_sha256": sha256(original.encode("utf-8")),
        "modified_manifest_sha256": sha256(modified.encode("utf-8")),
        "original_lock_sha256": sha256(lock),
        "modified_lock_sha256": sha256(modified_lock),
        "removed": sorted("@".join(key[:2]) for key in old.keys() - after.keys()),
        "chrono_removed": not any(key[0] == "chrono" for key in after),
        "scope": "local manifest-only experiment; no registry equivalence, audit waiver or adoption",
    }
    (evidence / "report.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2), flush=True)
    subprocess.run(["cargo", "check", "--workspace", "--all-targets", "--all-features", "--locked"],
                   cwd=workspace, check=True)
    subprocess.run(["cargo", "test", "--workspace", "--all-targets", "--locked"],
                   cwd=workspace, check=True)
    if (workspace / "Cargo.lock").read_bytes() != modified_lock or committed_lock() != baseline:
        raise ValueError("locked experiment changed inputs")
    print("Manifest-only diagnostic completed; this is not a registry audit or adoption.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workspace", type=Path, required=True)
    parser.add_argument("--bundle", type=Path, required=True)
    parser.add_argument("--evidence", type=Path, required=True)
    parser.add_argument("--fingerprint", required=True)
    parser.add_argument("--serde-seed", action="store_true")
    args = parser.parse_args()
    for path in (args.workspace, args.bundle, args.evidence):
        if path.resolve().is_relative_to(ROOT):
            parser.error("all experiment paths must be outside checkout")
    run(args.workspace, args.bundle, args.evidence, args.fingerprint, serde_seed=args.serde_seed)
