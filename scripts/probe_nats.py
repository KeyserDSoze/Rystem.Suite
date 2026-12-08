#!/usr/bin/env python3
"""Resolve a pinned NATS client in a disposable tracked workspace; never adopt."""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile
import tomllib

from probe_webauthn import (
    REGISTRY, archive_checkout, cargo_metadata, checkout_commit,
    dependency_report, license_delta, lock_inventory, sha256,
)

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = Path("src/platform/messaging/Cargo.toml")
PIN = 'async-nats = { version = "=0.53.0", default-features = false, features = ["jetstream", "ring", "server_2_12"] }'


def candidate_manifest(original):
    parsed = tomllib.loads(original)
    if parsed.get("package", {}).get("name") != "r-suite-messaging":
        raise ValueError("unexpected messaging package")
    # The messaging crate is currently dependency-free. Any new dependency
    # or target-specific override requires explicit review of this probe.
    if set(parsed) != {"package"}:
        raise ValueError("unexpected messaging manifest sections")
    return original.rstrip("\n") + "\n\n[dependencies]\n" + PIN + "\n"


def candidate_inventory(seed, candidate):
    def keyed(data):
        return {(p["name"], p["version"], p["source"]): p
                for p in lock_inventory(data, require_candidate=False)}

    before, after = keyed(seed), keyed(candidate)
    exact = ("async-nats", "0.53.0", REGISTRY)
    if any(key[0] == "async-nats" for key in before):
        raise ValueError("seed already contains async-nats")
    if {key for key in after if key[0] == "async-nats"} != {exact}:
        raise ValueError("exact registry NATS candidate missing or ambiguous")
    if not before.keys() <= after.keys():
        raise ValueError("candidate removed or replaced a seed dependency")
    if any(before[key] != after[key] for key in before):
        raise ValueError("candidate changed a retained package checksum")
    if any(key[2] is None for key in after.keys() - before.keys()):
        raise ValueError("unexpected local package")
    return list(after.values())


def blob(path):
    return subprocess.check_output(
        ["git", "cat-file", "blob", f"HEAD:{path.as_posix()}"], cwd=ROOT
    )


def resolve(bundle):
    if bundle.resolve().is_relative_to(ROOT):
        raise ValueError("candidate bundle must be outside checkout")
    original_manifest = blob(MANIFEST)
    baseline = blob(Path("Cargo.lock"))
    original_checkout = {p: (ROOT / p).read_bytes() for p in (MANIFEST, Path("Cargo.lock"))}
    manifest = candidate_manifest(original_manifest.decode("utf-8")).encode("utf-8")
    bundle.mkdir(parents=True, exist_ok=False)
    (bundle / "manifest.toml").write_bytes(manifest)
    with tempfile.TemporaryDirectory(prefix="rsuite-nats-candidate-") as directory:
        workspace = Path(directory)
        archive_checkout(ROOT, workspace)
        (workspace / MANIFEST).write_bytes(manifest)
        lockfile = workspace / "Cargo.lock"
        try:
            subprocess.run(["cargo", "check", "-p", "r-suite-messaging", "--all-targets"],
                           cwd=workspace, check=True)
            candidate = lockfile.read_bytes()
            (bundle / "Cargo.lock").write_bytes(candidate)
            rows = candidate_inventory(baseline, candidate)
            metadata = cargo_metadata(workspace)
            inventory = dependency_report(candidate, metadata, require_candidate=False)
            review = license_delta(baseline, candidate, inventory, require_candidate=False)
            if not any(p["name"] == "async-nats" and p["metadata_resolved"]
                       for p in inventory):
                raise ValueError("candidate missing from resolved metadata")
            subprocess.run(["cargo", "check", "--locked", "-p", "r-suite-messaging", "--all-targets"],
                           cwd=workspace, check=True)
            if lockfile.read_bytes() != candidate or (workspace / MANIFEST).read_bytes() != manifest:
                raise ValueError("locked check changed candidate")
            report = {
                "base_commit": checkout_commit(ROOT),
                "base_lock_sha256": sha256(baseline),
                "lock_sha256": sha256(candidate),
                "manifest_sha256": sha256(manifest),
                "package_count": len(rows),
                "packages": inventory,
                "license_delta": review,
                "scope": "disposable candidate only; not security or license approval",
            }
            (bundle / "report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
            print(f"NATS candidate locked check passed: {report['lock_sha256']}; {len(rows)} packages")
        except (ValueError, subprocess.CalledProcessError) as error:
            # Even a rejected resolution is evidence, not an adoption waiver.
            candidate = lockfile.read_bytes()
            (bundle / "Cargo.lock").write_bytes(candidate)
            (bundle / "rejection.json").write_text(json.dumps({
                "base_commit": checkout_commit(ROOT),
                "base_lock_sha256": sha256(baseline),
                "lock_sha256": sha256(candidate),
                "manifest_sha256": sha256(manifest),
                "error": str(error),
            }, indent=2) + "\n", encoding="utf-8")
            raise
        finally:
            if any((ROOT / p).read_bytes() != data for p, data in original_checkout.items()):
                raise ValueError("probe changed checkout inputs")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bundle", type=Path, required=True)
    resolve(parser.parse_args().bundle)
