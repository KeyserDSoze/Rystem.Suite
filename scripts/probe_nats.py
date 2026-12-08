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


def read_bundle(bundle, commit, seed, manifest, fingerprint):
    lock = (bundle / "Cargo.lock").read_bytes()
    report = json.loads((bundle / "report.json").read_text(encoding="utf-8"))
    rows = candidate_inventory(seed, lock)
    expected = {
        "base_commit": commit,
        "base_lock_sha256": sha256(seed),
        "manifest_sha256": sha256(manifest),
        "lock_sha256": fingerprint,
        "package_count": len(rows),
    }
    if (any(report.get(key) != value for key, value in expected.items())
            or (bundle / "manifest.toml").read_bytes() != manifest
            or sha256(lock) != fingerprint):
        raise ValueError("candidate bundle identity mismatch")
    if report.get("license_delta") != license_delta(
        seed, lock, report.get("packages", []), require_candidate=False
    ):
        raise ValueError("candidate license inventory mismatch")
    return lock, report


def verify_inventory(seed, lock, report, observed):
    if (report.get("packages") != observed
            or report.get("license_delta") != license_delta(
                seed, lock, observed, require_candidate=False)):
        raise ValueError("replayed dependency metadata mismatch")


def bundle_inputs(bundle, fingerprint):
    seed = blob(Path("Cargo.lock"))
    manifest = candidate_manifest(blob(MANIFEST).decode("utf-8")).encode("utf-8")
    lock, report = read_bundle(bundle, checkout_commit(ROOT), seed, manifest, fingerprint)
    return seed, manifest, lock, report


def checkout_snapshot():
    return {p: (ROOT / p).read_bytes() for p in (MANIFEST, Path("Cargo.lock"), Path("Cargo.toml"))}


def verify_checkout(snapshot):
    if any((ROOT / path).read_bytes() != value for path, value in snapshot.items()):
        raise ValueError("candidate operation changed checkout inputs")


def validate(bundle, fingerprint):
    snapshot = checkout_snapshot()
    seed, manifest, lock, report = bundle_inputs(bundle, fingerprint)
    try:
        with tempfile.TemporaryDirectory(prefix="rsuite-nats-replay-") as directory:
            workspace = Path(directory)
            archive_checkout(ROOT, workspace)
            (workspace / MANIFEST).write_bytes(manifest)
            lockfile = workspace / "Cargo.lock"
            lockfile.write_bytes(lock)
            subprocess.run(["cargo", "check", "--locked", "-p", "r-suite-messaging", "--all-targets"],
                           cwd=workspace, check=True)
            subprocess.run(["cargo", "test", "--locked", "-p", "r-suite-messaging", "--all-targets"],
                           cwd=workspace, check=True)
            observed = dependency_report(lock, cargo_metadata(workspace), require_candidate=False)
            verify_inventory(seed, lock, report, observed)
            if lockfile.read_bytes() != lock or (workspace / MANIFEST).read_bytes() != manifest:
                raise ValueError("locked replay changed candidate")
            print(f"Validated exact NATS candidate lock SHA-256: {fingerprint}")
    finally:
        verify_checkout(snapshot)


def audit(bundle, fingerprint, evidence):
    from audit_postgres_workspace import require_clean_report

    snapshot = checkout_snapshot()
    seed, _, lock, _ = bundle_inputs(bundle, fingerprint)
    if evidence.resolve().is_relative_to(ROOT):
        raise ValueError("audit evidence must be outside checkout")
    try:
        with tempfile.TemporaryDirectory(prefix="rsuite-nats-audit-") as directory:
            path = Path(directory) / "Cargo.lock"
            path.write_bytes(lock)
            result = subprocess.run(
                ["cargo", "audit", "--file", str(path), "--json", "--deny", "warnings"],
                cwd=directory, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False,
            )
            output = result.stdout.decode("utf-8", errors="replace")
            with evidence.open("x", encoding="utf-8") as file:
                json.dump({
                    "base_commit": checkout_commit(ROOT),
                    "base_lock_sha256": sha256(seed),
                    "candidate_sha256": fingerprint,
                    "exit_code": result.returncode,
                    "stdout": output,
                    "stderr": result.stderr.decode("utf-8", errors="replace"),
                }, file, indent=2)
                file.write("\n")
            if path.read_bytes() != lock:
                raise ValueError("scanner changed candidate lock")
            require_clean_report(result.returncode, json.loads(output))
            print(f"Strict NATS candidate audit passed: {fingerprint}")
    finally:
        verify_checkout(snapshot)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument("--bundle", type=Path)
    modes.add_argument("--validate-bundle", type=Path)
    modes.add_argument("--audit-bundle", type=Path)
    parser.add_argument("--fingerprint")
    parser.add_argument("--evidence", type=Path)
    args = parser.parse_args()
    if args.bundle:
        resolve(args.bundle)
    elif not args.fingerprint:
        parser.error("replay and audit require the exact candidate fingerprint")
    elif args.validate_bundle:
        validate(args.validate_bundle, args.fingerprint)
    elif args.evidence is None:
        parser.error("audit requires an external evidence path")
    else:
        audit(args.audit_bundle, args.fingerprint, args.evidence)
