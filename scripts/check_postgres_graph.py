#!/usr/bin/env python3
"""Check Cargo's selected PostgreSQL graph without suppressing lockfile advisories."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tomllib

ROOT = Path(__file__).resolve().parents[1]
TREE_ARGS = (
    "cargo", "tree", "--locked", "--workspace", "--all-features",
    "--target", "all", "--edges", "normal,build,dev", "--prefix", "none",
    "--format", "{p}",
)


def forbidden(package: tuple[str, str]) -> bool:
    name, version = package
    return name in {"sqlx-mysql", "sqlx-sqlite", "libsqlite3-sys"} or (
        name == "rsa" and version == "0.9.10"
    )


def graph_report(lock: bytes, tree: str, *, candidate: bool = False) -> dict:
    parsed = tomllib.loads(lock.decode("utf-8"))
    locked = {(p["name"], p["version"]) for p in parsed["package"]}
    selected = set()
    for line in tree.splitlines():
        if not line.strip():
            continue
        match = re.fullmatch(r"([A-Za-z0-9_-]+) v([0-9][A-Za-z0-9.+-]*)(?: .*)?", line.strip())
        if not match:
            raise ValueError("unexpected Cargo tree row")
        package = match.groups()
        if package not in locked:
            raise ValueError("selected package missing from exact lock")
        selected.add(package)
    if not {"r-suite-api", "sqlx-postgres"} <= {name for name, _ in selected}:
        raise ValueError("expected workspace and PostgreSQL packages not selected")
    if candidate and ("webauthn-rs", "0.6.2") not in selected:
        raise ValueError("exact WebAuthn candidate not selected")
    blocked = {package for package in locked if forbidden(package)}
    # Known findings from the initial RustSec review; not an exhaustive audit.
    advisories = locked & {("chrono", "0.4.45"), ("rsa", "0.9.10"),
                           ("libsqlite3-sys", "0.30.1"), ("pin-project-lite", "0.2.18")}
    return {
        "lock_sha256": hashlib.sha256(lock).hexdigest(),
        "tree_sha256": hashlib.sha256(tree.encode("utf-8")).hexdigest(),
        "selected_count": len(selected),
        "locked_count": len(locked),
        "selected_advisories": sorted(f"{n}@{v}" for n, v in advisories & selected),
        "lock_only_advisories": sorted(f"{n}@{v}" for n, v in advisories - selected),
        "selected_forbidden": sorted(f"{n}@{v}" for n, v in blocked & selected),
        "lock_only_forbidden": sorted(f"{n}@{v}" for n, v in blocked - selected),
    }


def require_postgres_only(report: dict) -> None:
    if report["selected_forbidden"]:
        raise ValueError("unexpected selected SQLx backend or vulnerable baseline RSA")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--webauthn-candidate", action="store_true")
    args = parser.parse_args()
    lockfile = ROOT / "Cargo.lock"
    lock = lockfile.read_bytes()
    tree = subprocess.check_output(TREE_ARGS, cwd=ROOT, text=True, encoding="utf-8")
    if lockfile.read_bytes() != lock:
        raise ValueError("locked dependency inspection changed Cargo.lock")
    report = graph_report(lock, tree, candidate=args.webauthn_candidate)
    print(json.dumps(report, indent=2), flush=True)
    require_postgres_only(report)


if __name__ == "__main__":
    main()
