#!/usr/bin/env python3
"""Resolve/replay a PostgreSQL-only copy of the complete R-Suite workspace."""
import argparse
import json
from pathlib import Path
import subprocess

from probe_postgres_only import ROOT, inventory, report
from probe_webauthn import (archive_checkout, cargo_metadata, checkout_commit,
                            dependency_report, license_delta, sha256)

MEMBERS = {"r-suite-api", "r-suite-cache", "r-suite-postgres", "r-suite-messaging", "r-i-domain",
           "r-i-application", "r-i-infrastructure"}
FACADE = "rsuite-sqlx-postgres"
OLD_SQLX = 'sqlx = { version = "=0.8.6", default-features = false, features = ["runtime-tokio", "tls-rustls-ring-webpki", "postgres", "migrate", "macros"] }'
OLD_MIGRATOR = 'static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("./migrations");'
NEW_MIGRATOR = """static MIGRATOR: std::sync::LazyLock<sqlx::migrate::Migrator> = std::sync::LazyLock::new(|| {
    use sqlx::migrate::{Migration, MigrationType, Migrator};
    use std::borrow::Cow;
    Migrator {
        migrations: Cow::Owned(include!(concat!(env!("OUT_DIR"), "/embedded.rs"))),
        ..Migrator::DEFAULT
    }
});"""
FACADE_MANIFEST = """[package]
name = "rsuite-sqlx-postgres"
version.workspace = true
edition.workspace = true
rust-version.workspace = true
publish = false

[dependencies]
sqlx-core = { version = "=0.8.6", default-features = false, features = ["_rt-tokio", "_tls-rustls-ring-webpki", "migrate"] }
sqlx-postgres = { version = "=0.8.6", default-features = false, features = ["migrate"] }
"""
FACADE_SOURCE = """//! Narrow internal compatibility surface for the pinned PostgreSQL-only experiment.
pub use sqlx_core::{
    acquire::Acquire,
    connection::{ConnectOptions, Connection},
    error::Error,
    migrate,
    query::query,
    query_as::query_as,
    query_scalar::query_scalar,
    raw_sql::raw_sql,
    transaction::Transaction,
};
pub use sqlx_postgres::{PgConnection, PgPool, Postgres};
pub mod postgres {
    pub use sqlx_postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
}
"""


def replace_once(text, old, new):
    if text.count(old) != 1:
        raise ValueError(f"expected exactly one transformation anchor: {old}")
    return text.replace(old, new, 1)


def transform(destination):
    root_manifest = destination / "Cargo.toml"
    postgres = destination / "src/platform/postgres"
    lib = postgres / "src/lib.rs"
    manifest = replace_once(root_manifest.read_text(), OLD_SQLX,
                            'sqlx = { package = "rsuite-sqlx-postgres", path = "src/platform/sqlx-postgres-compat" }')
    manifest = replace_once(manifest, '    "src/platform/postgres",',
                            '    "src/platform/postgres",\n    "src/platform/sqlx-postgres-compat",')
    source = replace_once(lib.read_text(), OLD_MIGRATOR, NEW_MIGRATOR)
    facade = destination / "src/platform/sqlx-postgres-compat"
    if facade.exists():
        raise ValueError("unexpected existing candidate facade")
    build = postgres / "build.rs"
    original_build = 'fn main() {\n    println!("cargo:rerun-if-changed=migrations");\n    println!("cargo:rerun-if-changed=organization-migrations");\n}'
    if build.read_text().strip() != original_build:
        raise ValueError("unexpected existing PostgreSQL build script")
    embedded_build = replace_once(
        (ROOT / "probes/postgres-only/build.rs").read_text(),
        '    println!("cargo:rerun-if-changed=migrations");',
        '    println!("cargo:rerun-if-changed=migrations");\n    println!("cargo:rerun-if-changed=organization-migrations");',
    )
    (facade / "src").mkdir(parents=True)
    (facade / "Cargo.toml").write_text(FACADE_MANIFEST, encoding="utf-8")
    (facade / "src/lib.rs").write_text(FACADE_SOURCE, encoding="utf-8")
    build.write_text(embedded_build, encoding="utf-8")
    root_manifest.write_text(manifest, encoding="utf-8")
    lib.write_text(source, encoding="utf-8")


def workspace_report(baseline, candidate):
    result = report(baseline, candidate)
    old, new = inventory(baseline), inventory(candidate)
    if not (MEMBERS | {FACADE}) <= {name for name, _, _ in new}:
        raise ValueError("full candidate is missing workspace members")
    if set(new) - set(old) != {(FACADE, "0.1.0", "")}:
        raise ValueError("unexpected package additions or version changes")
    result["scope"] = "full workspace candidate, not adoption or RustSec waiver"
    return result


def committed_lock(root=ROOT):
    return subprocess.check_output(["git", "cat-file", "blob", "HEAD:Cargo.lock"], cwd=root)


def materialize(destination):
    archive_checkout(ROOT, destination)
    # SQLx hashes the actual migration bytes, so use committed blobs rather
    # than platform-dependent working-tree EOL conversion for all SQL files.
    for path in (destination / "src/platform/postgres").rglob("*.sql"):
        relative = path.relative_to(destination).as_posix()
        path.write_bytes(subprocess.check_output(
            ["git", "cat-file", "blob", f"HEAD:{relative}"], cwd=ROOT
        ))


def review_evidence(destination, baseline, candidate):
    rows = dependency_report(candidate, cargo_metadata(destination), require_candidate=False)
    review = license_delta(baseline, candidate, rows, require_candidate=False)
    transformed = (
        "Cargo.toml",
        "src/platform/sqlx-postgres-compat/Cargo.toml",
        "src/platform/sqlx-postgres-compat/src/lib.rs",
        "src/platform/postgres/build.rs",
        "src/platform/postgres/src/lib.rs",
    )
    # Hash canonical LF source text, since generated text files use native EOL.
    return {
        "base_commit": checkout_commit(ROOT),
        "candidate_sources": {
            name: sha256((destination / name).read_text(encoding="utf-8").encode("utf-8"))
            for name in transformed
        },
        "packages": rows,
        "license_delta": review,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", type=Path)
    parser.add_argument("--bundle", type=Path, required=True)
    parser.add_argument("--replay", action="store_true")
    parser.add_argument("--fingerprint")
    args = parser.parse_args()
    destination = args.destination.resolve()
    bundle = args.bundle.resolve()
    if destination.is_relative_to(ROOT) or destination.exists() or bundle.is_relative_to(ROOT):
        raise ValueError("candidate and evidence must be outside checkout")
    checkout_lock = (ROOT / "Cargo.lock").read_bytes()
    baseline = committed_lock()
    destination.mkdir()
    materialize(destination)
    transform(destination)
    lock = destination / "Cargo.lock"
    if args.replay:
        candidate = (bundle / "Cargo.lock").read_bytes()
        expected = json.loads((bundle / "report.json").read_text(encoding="utf-8"))
        actual = workspace_report(baseline, candidate)
        if actual != expected or actual["candidate_sha256"] != args.fingerprint:
            raise ValueError("candidate fingerprint or baseline mismatch")
        lock.write_bytes(candidate)
    else:
        bundle.mkdir()
        subprocess.run(["cargo", "check", "--workspace", "--all-targets"], cwd=destination, check=True)
        candidate = lock.read_bytes()
        actual = workspace_report(baseline, candidate)
        (bundle / "Cargo.lock").write_bytes(candidate)
        (bundle / "report.json").write_text(json.dumps(actual, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(actual, indent=2), flush=True)
    subprocess.run(["cargo", "check", "--workspace", "--all-targets", "--all-features", "--locked"], cwd=destination, check=True)
    evidence = review_evidence(destination, baseline, candidate)
    review_path = bundle / "license-review.json"
    if args.replay:
        if evidence != json.loads(review_path.read_text(encoding="utf-8")):
            raise ValueError("candidate dependency metadata, license or source evidence mismatch")
        subprocess.run(["cargo", "test", "--workspace", "--all-targets", "--locked"], cwd=destination, check=True)
    else:
        review_path.write_text(json.dumps(evidence, indent=2) + "\n", encoding="utf-8")
        print("Exact PostgreSQL candidate dependency and license inventory recorded.", flush=True)
    if lock.read_bytes() != candidate or (ROOT / "Cargo.lock").read_bytes() != checkout_lock:
        raise ValueError("locked validation changed candidate or baseline")


if __name__ == "__main__":
    main()
