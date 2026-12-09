#!/usr/bin/env python3
"""Real isolated inbox transaction and duplicate-effect contract (#210)."""
from concurrent.futures import ThreadPoolExecutor
import select
import os
import shutil
from pathlib import Path
import tempfile
import tomllib
import subprocess
import time

from test_outbox_postgres_candidate import Fixture, ROOT, ORG_A, ORG_B, envelope, event_id
from probe_webauthn import archive_checkout, sha256


def register(org, number, consumer="settings-projection", payload=b"fixture"):
    return (f"identity.register_inbox('{org}','{consumer}','{event_id(number)}',"
            f"decode('{envelope(org, number, payload).hex()}','hex'))")


def delivery(org, number, consumer="settings-projection", payload=b"fixture", end="COMMIT"):
    # The effect executes only for a newly registered envelope, inside the
    # caller's transaction. No broker ACK is issued by this SQL fixture.
    return (f"BEGIN; SET LOCAL statement_timeout='10s';\n"
            f"SELECT ({register(org, number, consumer, payload)}='new') AS apply \\gset\n"
            "\\if :apply\n"
            "UPDATE identity.inbox_effects SET applied=applied+1;\n"
            "\\endif\n"
            f"SELECT :'apply';\n{end};\n")


def concurrent_delivery(f, number, end):
    db = "outbox_a"
    command = f.command(db)
    first = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE, text=True, bufsize=1)
    try:
        # Keep both the receipt and domain effect uncommitted in session A.
        first.stdin.write(delivery(ORG_A, number).removesuffix("COMMIT;\n"))
        first.stdin.flush()
        assert select.select([first.stdout], [], [], 10)[0], "first delivery did not respond"
        assert first.stdout.readline().strip() == "t"
        with ThreadPoolExecutor(max_workers=1) as pool:
            second = pool.submit(f.sql, db, "SET application_name='inbox-contender';\n"
                                 + delivery(ORG_A, number))
            try:
                for _ in range(50):
                    if f.sql(db, """SELECT EXISTS(SELECT 1 FROM pg_stat_activity
                        WHERE application_name='inbox-contender' AND wait_event_type='Lock');""") == "t":
                        break
                    assert not second.done(), "duplicate did not wait for transaction"
                    time.sleep(0.1)
                else:
                    raise AssertionError("contender did not reach unique-key lock")
            finally:
                first.stdin.write(end + ";\n\\q\n")
                first.stdin.flush()
            assert first.wait(timeout=10) == 0, first.stderr.read()
            assert second.result(timeout=15) == ("f" if end == "COMMIT" else "t")
    finally:
        if first.poll() is None:
            first.kill()
            first.wait(timeout=10)


def contract(f):
    a, b = "outbox_a", "outbox_b"
    for db in (a, b):
        f.sql(db, (ROOT / "probes/postgres-inbox/schema.sql").read_text())
        f.sql(db, "CREATE TABLE identity.inbox_effects(applied integer NOT NULL);"
                   "INSERT INTO identity.inbox_effects VALUES(0);")

    def count(db):
        return f.sql(db, "SELECT applied FROM identity.inbox_effects;")

    def receipts(db):
        return f.sql(db, "SELECT count(*) FROM identity.event_inbox;")

    assert f.sql(a, delivery(ORG_A, 20, end="ROLLBACK")) == "t"
    assert (count(a), receipts(a)) == ("0", "0")
    assert f.sql(a, delivery(ORG_A, 20)) == "t"
    assert f.sql(a, delivery(ORG_A, 20)) == "f"
    assert (count(a), receipts(a)) == ("1", "1")
    f.sql(a, delivery(ORG_A, 20, payload=b"changed"), fail="23505")
    assert (count(a), receipts(a)) == ("1", "1")
    assert f.sql(a, delivery(ORG_A, 20, consumer="audit-projection")) == "t"
    assert f.sql(b, delivery(ORG_B, 20)) == "t"
    assert (count(a), receipts(a), count(b), receipts(b)) == ("2", "2", "1", "1")
    f.sql(a, delivery(ORG_B, 21), fail="23503")
    f.sql(a, delivery(ORG_A, 21, consumer="Bad"), fail="23514")
    f.sql(a, "BEGIN ISOLATION LEVEL REPEATABLE READ; SELECT "
          + register(ORG_A, 21) + ";", fail="25000")
    for number, end in ((22, "COMMIT"), (23, "ROLLBACK")):
        concurrent_delivery(f, number, end)
    assert (count(a), receipts(a), count(b), receipts(b)) == ("4", "4", "1", "1")
    # Release 3 service roles have no inbox permissions; owner-only proof.
    for role in ("outbox_a_writer", "outbox_a_relay"):
        f.sql(a, "SELECT * FROM identity.event_inbox;", role=role, fail="42501")
        f.sql(a, "SELECT " + register(ORG_A, 24) + ";", role=role, fail="42501")
    print("Atomic inbox rollback, replay, collision, handler isolation and concurrent single effect verified.")


def rust_contract(f):
    with tempfile.TemporaryDirectory(prefix="rsuite-inbox-repository-") as directory:
        workspace = Path(directory)
        archive_checkout(ROOT, workspace)
        manifest = workspace / "src/platform/postgres/Cargo.toml"
        original = manifest.read_bytes()
        assert "dev-dependencies" not in tomllib.loads(original.decode())
        manifest.write_bytes(original + b'\n[dev-dependencies]\nr-suite-messaging = { path = "../messaging" }\n')
        lock = workspace / "Cargo.lock"
        baseline = lock.read_bytes()
        subprocess.run(["cargo", "metadata", "--format-version", "1"],
                       cwd=workspace, stdout=subprocess.DEVNULL, check=True, timeout=180)
        derived = lock.read_bytes()
        before, after = (tomllib.loads(data.decode()) for data in (baseline, derived))
        local = next(p for p in before["package"] if p["name"] == "r-suite-postgres")
        local["dependencies"] = sorted([*local["dependencies"], "r-suite-messaging"])
        assert before == after, "candidate lock changed beyond local test edge"
        tests = workspace / "src/platform/postgres/tests"
        shutil.copyfile(ROOT / "probes/postgres-inbox/contract.rs", tests / "inbox_repository_candidate.rs")
        target = tests / "inbox_repository_candidate"
        target.mkdir()
        implementation = ROOT / "probes/postgres-inbox/repository.rs"
        if implementation.exists():
            shutil.copyfile(implementation, target / "repository.rs")
        port = subprocess.check_output(["docker", "port", f.cid, "5432/tcp"], text=True).strip().rsplit(":", 1)[1]
        subprocess.run(["cargo", "test", "--locked", "-p", "r-suite-postgres", "--test",
                        "inbox_repository_candidate"], cwd=workspace, check=True, timeout=600,
                       env={**os.environ, "RSUITE_INBOX_FIXTURE_PORT": port})
        assert lock.read_bytes() == derived
        assert (ROOT / "Cargo.lock").read_bytes() == baseline
        assert (ROOT / "src/platform/postgres/Cargo.toml").read_bytes() == original
        print(f"Real Rust inbox commit receipt and unchanged external graph verified: {sha256(derived)}", flush=True)


def main():
    cid = subprocess.check_output(
        ["docker", "run", "--rm", "-d", "-e", "POSTGRES_PASSWORD=fixture-outbox-bootstrap",
         "-p", "127.0.0.1::5432", "postgres:17.12-alpine"], text=True).strip()
    try:
        for _ in range(30):
            if subprocess.run(["docker", "exec", cid, "pg_isready", "-h", "127.0.0.1"],
                              stdout=subprocess.DEVNULL).returncode == 0:
                break
            time.sleep(1)
        else:
            raise RuntimeError("fixture PostgreSQL not ready")
        f = Fixture(cid)
        f.bootstrap()
        contract(f)
        rust_contract(f)
    finally:
        subprocess.run(["docker", "rm", "-f", "-v", cid], check=False,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


if __name__ == "__main__":
    main()
