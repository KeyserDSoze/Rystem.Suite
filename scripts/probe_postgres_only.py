#!/usr/bin/env python3
"""Resolve a standalone PostgreSQL-only experiment without changing the workspace."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import tomllib

ROOT = Path(__file__).resolve().parents[1]
FORBIDDEN = {"sqlx", "sqlx-macros", "sqlx-macros-core", "sqlx-mysql", "sqlx-sqlite", "libsqlite3-sys", "rsa"}


def inventory(raw):
    return {(p["name"], p["version"], p.get("source", "")): p
            for p in tomllib.loads(raw.decode("utf-8"))["package"]}


def report(baseline, candidate, *, allowed_rsa_versions=()):
    old, new = inventory(baseline), inventory(candidate)
    bad = sorted(name for name, version, _ in new
                 if name in FORBIDDEN and not (name == "rsa" and version in allowed_rsa_versions))
    expected = {"sqlx-core", "sqlx-postgres"}
    direct = {name for name, version, _ in new if name in expected and version == "0.8.6"}
    if direct != expected or bad:
        raise ValueError(f"unexpected direct driver graph: {bad}")
    for key, entry in new.items():
        if key[2]:
            if key[2] != "registry+https://github.com/rust-lang/crates.io-index":
                raise ValueError("unexpected external source")
            if key in old and old[key].get("checksum") != entry.get("checksum"):
                raise ValueError("baseline package checksum changed")
    return {
        "baseline_sha256": hashlib.sha256(baseline).hexdigest(),
        "candidate_sha256": hashlib.sha256(candidate).hexdigest(),
        "baseline_packages": len(old),
        "candidate_packages": len(new),
        "added": sorted("@".join(key[:2]) for key in new.keys() - old.keys()),
        "removed": sorted("@".join(key[:2]) for key in old.keys() - new.keys()),
        "forbidden": bad,
        "scope": "standalone proof, not full workspace replacement or RustSec waiver",
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", type=Path)
    args = parser.parse_args()
    destination = args.destination.resolve()
    if destination.is_relative_to(ROOT) or destination.exists():
        raise ValueError("destination must be a new directory outside the checkout")
    baseline = (ROOT / "Cargo.lock").read_bytes()
    shutil.copytree(ROOT / "probes/postgres-only", destination)
    shutil.copytree(ROOT / "src/platform/postgres/migrations", destination / "migrations")
    shutil.copyfile(ROOT / "rust-toolchain.toml", destination / "rust-toolchain.toml")
    lock = destination / "Cargo.lock"
    lock.write_bytes(baseline)
    # Only this disposable candidate is allowed to resolve.
    subprocess.run(["cargo", "check", "--all-targets"], cwd=destination, check=True)
    candidate = lock.read_bytes()
    result = report(baseline, candidate)
    (destination / "report.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2), flush=True)
    subprocess.run(["cargo", "test", "--locked"], cwd=destination, check=True)
    tree = subprocess.check_output(
        ["cargo", "tree", "--locked", "--all-features", "--target", "all", "--edges", "normal,build,dev"],
        cwd=destination, text=True, encoding="utf-8",
    )
    (destination / "tree.txt").write_text(tree, encoding="utf-8")
    if lock.read_bytes() != candidate or (ROOT / "Cargo.lock").read_bytes() != baseline:
        raise ValueError("locked check modified candidate or baseline")


if __name__ == "__main__":
    main()
