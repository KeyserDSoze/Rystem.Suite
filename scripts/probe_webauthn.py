#!/usr/bin/env python3
"""Resolve a pinned WebAuthn candidate in a disposable copy of tracked HEAD.

No repository writes, no automatic dependency adoption, no verifier integration.
Requires Python 3.12+ (safe tar extraction), Git and the pinned Rust toolchain.
"""
import difflib
from pathlib import Path
import subprocess
import tarfile
import tempfile
import tomllib

MANIFEST_PATH = Path("src/domains/identity/infrastructure/Cargo.toml")
PIN = 'webauthn-rs = { version = "=0.6.2", default-features = false }'
HEADER = "[dependencies]\n"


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


def resolve_candidate(root: Path) -> None:
    with tempfile.TemporaryDirectory(prefix="rsuite-webauthn-probe-") as directory:
        workspace = Path(directory)
        archive_checkout(root, workspace)
        manifest = workspace / MANIFEST_PATH
        lockfile = workspace / "Cargo.lock"
        original_manifest = manifest.read_text(encoding="utf-8")
        original_lock = lockfile.read_text(encoding="utf-8")
        manifest.write_text(candidate_manifest(original_manifest), encoding="utf-8")

        # Keep the existing lockfile as a resolution seed. Only this disposable
        # workspace permits unlocked resolution; normal CI stays --locked.
        run_cargo(["check", "-p", "r-i-infrastructure"], workspace)
        run_cargo(["check", "--locked", "-p", "r-i-infrastructure"], workspace)
        run_cargo(["tree", "--locked", "-p", "webauthn-rs"], workspace)
        print("BEGIN WEBAUTHN CANDIDATE DIFF")
        emit_diff(MANIFEST_PATH, original_manifest, manifest.read_text(encoding="utf-8"))
        emit_diff(Path("Cargo.lock"), original_lock, lockfile.read_text(encoding="utf-8"))
        print("END WEBAUTHN CANDIDATE DIFF")


if __name__ == "__main__":
    resolve_candidate(Path(__file__).resolve().parents[1])
