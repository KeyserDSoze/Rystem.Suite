#!/usr/bin/env python3
"""Resolve a pinned WebAuthn candidate in a disposable copy of tracked HEAD.

No repository writes, no automatic dependency adoption, no verifier integration.
Requires Python 3.12+ (safe tar extraction), Git and the pinned Rust toolchain.
"""
import argparse
from collections import Counter
import difflib
import hashlib
import json
import re
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import tomllib

MANIFEST_PATH = Path("src/domains/identity/infrastructure/Cargo.toml")
PIN = 'webauthn-rs = { version = "=0.6.2", default-features = false }'
HEADER = "[dependencies]\n"
REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"


def candidate_manifest(original: str) -> str:
    parsed = tomllib.loads(original)
    if parsed.get("package", {}).get("name") != "r-i-infrastructure":
        raise ValueError("unexpected infrastructure package")
    dependencies = parsed.get("dependencies")
    if not isinstance(dependencies, dict) or original.count(HEADER) != 1:
        raise ValueError("unexpected dependencies section")
    # Refuse to replace an already adopted direct or renamed dependency.
    for section in ("dependencies", "dev-dependencies", "build-dependencies"):
        for name, spec in parsed.get(section, {}).items():
            if name == "webauthn-rs" or (
                isinstance(spec, dict) and spec.get("package") == "webauthn-rs"
            ):
                raise ValueError("candidate dependency already exists")
    return original.replace(HEADER, HEADER + PIN + "\n", 1)


def archive_checkout(source: Path, destination: Path) -> None:
    with tempfile.TemporaryFile() as archive:
        subprocess.run(
            ["git", "archive", "--format=tar", "HEAD"],
            cwd=source,
            stdout=archive,
            check=True,
        )
        archive.seek(0)
        with tarfile.open(fileobj=archive, mode="r:") as entries:
            entries.extractall(destination, filter="data")
    # Git archive can apply platform-specific working-tree line endings.
    # Fingerprint the actual committed input blobs, not their checkout form.
    for path in (MANIFEST_PATH, Path("Cargo.lock")):
        data = subprocess.check_output(
            ["git", "cat-file", "blob", f"HEAD:{path.as_posix()}"], cwd=source
        )
        (destination / path).write_bytes(data)


def run_cargo(args: list[str], cwd: Path) -> None:
    subprocess.run(["cargo", *args], cwd=cwd, check=True)


def emit_diff(path: Path, original: str, candidate: str) -> None:
    for line in difflib.unified_diff(
        original.splitlines(keepends=True),
        candidate.splitlines(keepends=True),
        fromfile=f"a/{path.as_posix()}",
        tofile=f"b/{path.as_posix()}",
    ):
        print(line, end="")


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def lock_inventory(lock: bytes, *, require_candidate: bool = True) -> list[dict]:
    parsed = tomllib.loads(lock.decode("utf-8"))
    packages = parsed.get("package")
    if parsed.get("version") != 4 or not isinstance(packages, list) or not packages:
        raise ValueError("unexpected lockfile format")
    inventory = []
    seen = set()
    for package in packages:
        name, version = package["name"], package["version"]
        source, checksum = package.get("source"), package.get("checksum")
        key = (name, version, source)
        if key in seen:
            raise ValueError("duplicate locked package")
        seen.add(key)
        if source is not None:
            if source != REGISTRY or not isinstance(checksum, str) or not re.fullmatch(r"[0-9a-f]{64}", checksum):
                raise ValueError("unexpected external package source or checksum")
        elif checksum is not None:
            raise ValueError("unexpected checksum for local package")
        inventory.append({"name": name, "version": version, "source": source, "checksum": checksum})
    if require_candidate and not any(p["name"] == "webauthn-rs" and p["version"] == "0.6.2"
               and p["source"] == REGISTRY for p in inventory):
        raise ValueError("exact registry WebAuthn candidate missing")
    return sorted(inventory, key=lambda p: (p["name"], p["version"], p["source"] or ""))


def dependency_report(lock: bytes, metadata: dict, *, require_candidate: bool = True) -> list[dict]:
    inventory = lock_inventory(lock, require_candidate=require_candidate)
    locked = {(p["name"], p["version"], p["source"]): p for p in inventory}
    workspace = set(metadata["workspace_members"])
    observed = {}
    for package in metadata["packages"]:
        source = package["source"]
        key = (package["name"], package["version"], source)
        if (key not in locked or key in observed
                or (source is None and package["id"] not in workspace)
                or (source is not None and source != REGISTRY)):
            raise ValueError("metadata package does not match allowed lock inventory")
        observed[key] = {
            "license": package.get("license"),
            "rust_version": package.get("rust_version"),
            "has_license_file": bool(package.get("license_file")),
            "metadata_resolved": True,
        }
    if require_candidate and ("webauthn-rs", "0.6.2", REGISTRY) not in observed:
        raise ValueError("candidate missing from resolved metadata")
    # Keep even inactive/target-specific lock entries visible for review.
    return [
        {**p, **observed.get((p["name"], p["version"], p["source"]), {
            "license": None, "rust_version": None,
            "has_license_file": False, "metadata_resolved": False,
        })}
        for p in inventory
    ]


def license_delta(base: bytes, lock: bytes, rows: list[dict], *, require_candidate: bool = True) -> dict:
    """Inventory declared licenses, not a license-policy or legal decision."""
    def identity(package):
        return package["name"], package["version"], package["source"]

    before = {identity(p): p for p in lock_inventory(base, require_candidate=False)}
    after = {identity(p): p for p in lock_inventory(lock, require_candidate=require_candidate)}
    observed = {}
    for row in rows:
        key = identity(row)
        if key in observed or key not in after:
            raise ValueError("unexpected or duplicate license inventory identity")
        if any(row.get(field) != value for field, value in after[key].items()):
            raise ValueError("license inventory does not match exact lock")
        if row["source"] is not None and (
            row.get("metadata_resolved") is not True
            or not isinstance(row.get("license"), str)
            or not row["license"].strip()
        ):
            raise ValueError("external dependency license metadata missing")
        observed[key] = row
    if observed.keys() != after.keys():
        raise ValueError("incomplete license inventory")
    for key in before.keys() & after.keys():
        if before[key] != after[key]:
            raise ValueError("retained dependency identity changed checksum")
    added = [observed[key] for key in after if key not in before]
    retained = [observed[key] for key in after if key in before]
    removed = [before[key] for key in before if key not in after]

    def counts(packages):
        return dict(sorted(Counter(
            p["license"] for p in packages if p["source"] is not None
        ).items()))

    return {
        "base_lock_sha256": sha256(base),
        "lock_sha256": sha256(lock),
        "added": added,
        "retained": retained,
        "removed": removed,
        "added_license_counts": counts(added),
        "retained_license_counts": counts(retained),
    }


def write_candidate_bundle(bundle: Path, commit: str, original_lock: bytes,
                           manifest: bytes, lock: bytes, metadata: dict) -> dict:
    report = {
        "base_commit": commit,
        "base_lock_sha256": sha256(original_lock),
        "manifest_sha256": sha256(manifest),
        "lock_sha256": sha256(lock),
        "packages": dependency_report(lock, metadata),
    }
    bundle.mkdir(parents=True, exist_ok=False)
    (bundle / "Cargo.lock").write_bytes(lock)
    (bundle / "manifest.toml").write_bytes(manifest)
    (bundle / "report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return report


def read_candidate_bundle(bundle: Path, commit: str, original_lock: bytes,
                          manifest: bytes, fingerprint: str) -> bytes:
    lock = (bundle / "Cargo.lock").read_bytes()
    report = json.loads((bundle / "report.json").read_text(encoding="utf-8"))
    checks = {
        "base commit": report["base_commit"] == commit,
        "base lock": report["base_lock_sha256"] == sha256(original_lock),
        "candidate manifest fingerprint": report["manifest_sha256"] == sha256(manifest),
        "candidate manifest bytes": (bundle / "manifest.toml").read_bytes() == manifest,
        "reported lock fingerprint": report["lock_sha256"] == fingerprint,
        "candidate lock bytes": sha256(lock) == fingerprint,
    }
    for label, valid in checks.items():
        if not valid:
            raise ValueError(f"candidate bundle mismatch: {label}")
    lock_inventory(lock)
    return lock


def checkout_commit(root: Path) -> str:
    return subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True).strip()


def cargo_metadata(workspace: Path) -> dict:
    return json.loads(subprocess.check_output(
        ["cargo", "metadata", "--locked", "--format-version", "1"], cwd=workspace
    ))


def run_candidate_graph(workspace: Path) -> None:
    subprocess.run(
        [sys.executable, str(workspace / "scripts" / "check_postgres_graph.py"),
         "--webauthn-candidate"],
        cwd=workspace, check=True,
    )


def validate_candidate(root: Path, bundle: Path, fingerprint: str) -> None:
    with tempfile.TemporaryDirectory(prefix="rsuite-webauthn-validate-") as directory:
        workspace = Path(directory)
        archive_checkout(root, workspace)
        manifest = workspace / MANIFEST_PATH
        lockfile = workspace / "Cargo.lock"
        candidate = candidate_manifest(manifest.read_text(encoding="utf-8")).encode("utf-8")
        base_lock = lockfile.read_bytes()
        lock = read_candidate_bundle(bundle, checkout_commit(root), base_lock,
                                     candidate, fingerprint)
        manifest.write_bytes(candidate)
        lockfile.write_bytes(lock)
        run_cargo(["check", "--workspace", "--locked", "--all-targets"], workspace)
        observed = dependency_report(lock, cargo_metadata(workspace))
        report = json.loads((bundle / "report.json").read_text(encoding="utf-8"))
        if report.get("packages") != observed:
            raise ValueError("candidate dependency report mismatch")
        review = license_delta(base_lock, lock, observed)
        recorded_review = json.loads((bundle / "license-review.json").read_text(encoding="utf-8"))
        if recorded_review != review:
            raise ValueError("candidate license review mismatch")
        run_candidate_graph(workspace)
        if lockfile.read_bytes() != lock or manifest.read_bytes() != candidate:
            raise ValueError("locked validation changed candidate inputs")
        print(f"Validated exact candidate lock SHA-256: {fingerprint}")


def audit_candidate(root: Path, bundle: Path, fingerprint: str, evidence: Path) -> None:
    # Validate the exact candidate against the committed inputs before invoking
    # a scanner. Do not audit a newly resolved or ordinary workspace lockfile.
    with tempfile.TemporaryDirectory(prefix="rsuite-webauthn-audit-base-") as directory:
        workspace = Path(directory)
        archive_checkout(root, workspace)
        commit = checkout_commit(root)
        manifest = candidate_manifest(
            (workspace / MANIFEST_PATH).read_text(encoding="utf-8")
        ).encode("utf-8")
        lock = read_candidate_bundle(bundle, commit, (workspace / "Cargo.lock").read_bytes(),
                                     manifest, fingerprint)

    # Cargo reads configuration from its current directory; scan outside the
    # checkout and outside the candidate workspace, with only the exact lock.
    with tempfile.TemporaryDirectory(prefix="rsuite-webauthn-audit-") as directory:
        isolated = Path(directory)
        lockfile = isolated / "Cargo.lock"
        lockfile.write_bytes(lock)
        result = subprocess.run(
            ["cargo", "audit", "--file", str(lockfile), "--json", "--deny", "warnings"],
            cwd=isolated, stdout=subprocess.PIPE, check=False,
        )
        output = result.stdout.decode("utf-8", errors="replace")
        record = {
            "base_commit": commit,
            "lock_sha256": fingerprint,
            "exit_code": result.returncode,
            "stdout": output,
        }
        # Preserve evidence even when the scanner reports a vulnerability or
        # fails. Never turn scanner errors into a successful review.
        with evidence.open("x", encoding="utf-8") as file:
            json.dump(record, file, indent=2)
            file.write("\n")
        if lockfile.read_bytes() != lock:
            raise ValueError("advisory scan changed candidate lock")
        result.check_returncode()
        report = json.loads(output)
        if not isinstance(report, dict) or not isinstance(report.get("database"), dict):
            raise ValueError("invalid advisory scan report")
        vulnerabilities = report.get("vulnerabilities")
        if (not isinstance(vulnerabilities, dict) or vulnerabilities.get("found") is not False
                or vulnerabilities.get("count") != 0 or vulnerabilities.get("list") != []):
            raise ValueError("advisory scan did not report zero vulnerabilities")
        print(f"Advisory scan completed for candidate lock SHA-256: {fingerprint}")


def resolve_candidate(root: Path, bundle: Path | None = None) -> None:
    with tempfile.TemporaryDirectory(prefix="rsuite-webauthn-probe-") as directory:
        workspace = Path(directory)
        archive_checkout(root, workspace)
        manifest = workspace / MANIFEST_PATH
        lockfile = workspace / "Cargo.lock"
        original_manifest = manifest.read_text(encoding="utf-8")
        original_lock_bytes = lockfile.read_bytes()
        original_lock = original_lock_bytes.decode("utf-8")
        candidate = candidate_manifest(original_manifest).encode("utf-8")
        manifest.write_bytes(candidate)

        # Keep the existing lockfile as a resolution seed. Only this disposable
        # workspace permits unlocked resolution; normal CI stays --locked.
        run_cargo(["check", "-p", "r-i-infrastructure"], workspace)
        run_cargo(["check", "--locked", "-p", "r-i-infrastructure"], workspace)
        run_cargo(["tree", "--locked", "-p", "webauthn-rs"], workspace)
        print("BEGIN WEBAUTHN CANDIDATE DIFF")
        emit_diff(MANIFEST_PATH, original_manifest, manifest.read_text(encoding="utf-8"))
        emit_diff(Path("Cargo.lock"), original_lock, lockfile.read_text(encoding="utf-8"))
        print("END WEBAUTHN CANDIDATE DIFF")
        if bundle is not None:
            lock = lockfile.read_bytes()
            metadata = cargo_metadata(workspace)
            if lockfile.read_bytes() != lock or manifest.read_bytes() != candidate:
                raise ValueError("metadata changed candidate inputs")
            report = write_candidate_bundle(bundle, checkout_commit(root), original_lock_bytes,
                                            candidate, lock, metadata)
            review = license_delta(original_lock_bytes, lock, report["packages"])
            (bundle / "license-review.json").write_text(
                json.dumps(review, indent=2) + "\n", encoding="utf-8"
            )
            print(f"Candidate lock SHA-256: {report['lock_sha256']}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--bundle", type=Path)
    mode.add_argument("--validate-bundle", type=Path)
    mode.add_argument("--audit-bundle", type=Path)
    parser.add_argument("--fingerprint")
    parser.add_argument("--evidence", type=Path)
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    if args.validate_bundle or args.audit_bundle:
        if not args.fingerprint or not re.fullmatch(r"[0-9a-f]{64}", args.fingerprint):
            parser.error("bundle verification requires an exact SHA-256 fingerprint")
        if args.audit_bundle:
            if not args.evidence:
                parser.error("--audit-bundle requires --evidence")
            audit_candidate(root, args.audit_bundle, args.fingerprint, args.evidence)
        else:
            if args.evidence:
                parser.error("--evidence requires --audit-bundle")
            validate_candidate(root, args.validate_bundle, args.fingerprint)
    else:
        if args.fingerprint or args.evidence:
            parser.error("--fingerprint/--evidence require bundle verification")
        resolve_candidate(root, args.bundle)
