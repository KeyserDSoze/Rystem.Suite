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


def quarantine(org, number, consumer="settings-projection", payload=b"fixture",
               sequence=42, attempt=5, reason="exhausted"):
    return (f"identity.register_quarantine('{org}','{consumer}','{event_id(number)}',"
            f"decode('{envelope(org, number, payload).hex()}','hex'),"
            f"{sequence},{attempt},'{reason}')")


def terminal_race(f, number, first_quarantine, end):
    db = "outbox_a"
    receipt = register(ORG_A, number)
    rejected = quarantine(ORG_A, number)
    first_call, second_call = (rejected, receipt) if first_quarantine else (receipt, rejected)
    first = subprocess.Popen(f.command(db), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE, text=True, bufsize=1)
    try:
        first.stdin.write(f"BEGIN; SET LOCAL statement_timeout='10s'; SELECT {first_call};\n")
        first.stdin.flush()
        assert select.select([first.stdout], [], [], 10)[0], "first terminal decision did not respond"
        assert first.stdout.readline().strip() == "new"
        with ThreadPoolExecutor(max_workers=1) as pool:
            second = pool.submit(
                f.sql, db, "SET application_name='terminal-contender'; "
                f"SET statement_timeout='10s'; SELECT {second_call};",
                fail="55000" if end == "COMMIT" else None,
            )
            try:
                for _ in range(50):
                    if f.sql(db, """SELECT EXISTS(SELECT 1 FROM pg_stat_activity
                        WHERE application_name='terminal-contender' AND wait_event_type='Lock');""") == "t":
                        break
                    assert not second.done(), "opposing terminal decision did not wait"
                    time.sleep(0.1)
                else:
                    raise AssertionError("opposing terminal decision did not reach lock")
            finally:
                first.stdin.write(end + ";\n\\q\n")
                first.stdin.flush()
            assert first.wait(timeout=10) == 0, first.stderr.read()
            assert second.result(timeout=15) == (None if end == "COMMIT" else "new")
        quarantined = first_quarantine == (end == "COMMIT")
        assert f.sql(db, f"SELECT (SELECT count(*) FROM identity.event_inbox WHERE event_id='{event_id(number)}'),"
                         f"(SELECT count(*) FROM identity.event_quarantine WHERE event_id='{event_id(number)}');") == (
                             "0|1" if quarantined else "1|0")
    finally:
        if first.poll() is None:
            first.kill()
            first.wait(timeout=10)


def quarantine_contract(f):
    a, b = "outbox_a", "outbox_b"
    q = quarantine(ORG_A, 50)
    assert f.sql(a, "BEGIN; SELECT " + q + "; ROLLBACK;") == "new"
    assert f.sql(a, "SELECT count(*) FROM identity.event_quarantine;") == "0"
    assert f.sql(a, "SELECT " + q + ";") == "new"
    assert f.sql(a, "SELECT " + q + ";") == "duplicate"
    assert f.sql(a, "SELECT " + quarantine(ORG_A, 50, attempt=3, reason="permanent") + ";") == "duplicate"
    assert f.sql(a, "SELECT stream_sequence,delivery_attempt,reason,encode(frame,'hex') "
                    "FROM identity.event_quarantine;") == f"42|5|exhausted|{envelope(ORG_A, 50).hex()}"
    for altered in (quarantine(ORG_A, 50, payload=b"changed"), quarantine(ORG_A, 50, sequence=43)):
        f.sql(a, "SELECT " + altered + ";", fail="23505")
    f.sql(a, "SELECT " + register(ORG_A, 50) + ";", fail="55000")
    f.sql(a, "SELECT " + quarantine(ORG_A, 20) + ";", fail="55000")
    assert f.sql(a, "SELECT " + quarantine(ORG_A, 50, consumer="audit-projection") + ";") == "new"
    assert f.sql(b, "SELECT " + quarantine(ORG_B, 50) + ";") == "new"
    f.sql(a, "SELECT " + quarantine(ORG_B, 51) + ";", fail="23503")
    for invalid in (
        quarantine(ORG_A, 51, sequence=0),
        quarantine(ORG_A, 51, attempt=0),
        quarantine(ORG_A, 51, attempt=6, reason="permanent"),
        quarantine(ORG_A, 51, attempt=4),
        quarantine(ORG_A, 51, reason="uncertain"),
        quarantine(ORG_A, 51, consumer="Bad"),
    ):
        f.sql(a, "SELECT " + invalid + ";", fail="23514")
    f.sql(a, "BEGIN ISOLATION LEVEL REPEATABLE READ; SELECT " + q + ";", fail="25000")
    for number, first_quarantine, end in (
        (52, True, "COMMIT"), (53, False, "COMMIT"),
        (54, True, "ROLLBACK"), (55, False, "ROLLBACK"),
    ):
        terminal_race(f, number, first_quarantine, end)
    for role in ("outbox_a_writer", "outbox_a_relay"):
        for statement in (
            "SELECT * FROM identity.event_quarantine;",
            "DELETE FROM identity.event_quarantine;",
            "SELECT " + q + ";",
        ):
            f.sql(a, statement, role=role, fail="42501")
    print("Durable quarantine replay, collision, scope and mutually exclusive terminal decisions verified.")



def reconcile(org, number, consumer="settings-projection", payload=b"fixture", sequence=42):
    return (f"identity.reconcile_inbox('{org}','{consumer}','{event_id(number)}',"
            f"decode('{envelope(org, number, payload).hex()}','hex'),{sequence})")


def reconciliation_race(f, number, quarantined, end, resolve=False):
    db = "outbox_a"
    write = quarantine(ORG_A, number) if quarantined else register(ORG_A, number)
    first = subprocess.Popen(f.command(db), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE, text=True, bufsize=1)
    try:
        first.stdin.write(f"BEGIN; SET LOCAL statement_timeout='10s'; SELECT {write};\n")
        first.stdin.flush()
        assert select.select([first.stdout], [], [], 10)[0], "terminal writer did not respond"
        assert first.stdout.readline().strip() == "new"
        with ThreadPoolExecutor(max_workers=1) as pool:
            second = pool.submit(
                f.sql, db, "SET application_name='reconciliation-contender'; "
                f"SET statement_timeout='10s'; SELECT {resolve_exhausted(ORG_A, number) if resolve else reconcile(ORG_A, number)};",
            )
            try:
                for _ in range(50):
                    if f.sql(db, """SELECT EXISTS(SELECT 1 FROM pg_stat_activity
                        WHERE application_name='reconciliation-contender' AND wait_event_type='Lock');""") == "t":
                        break
                    assert not second.done(), "reconciliation did not wait for terminal writer"
                    time.sleep(0.1)
                else:
                    raise AssertionError("reconciliation did not reach transaction lock")
            finally:
                first.stdin.write(end + ";\n\\q\n")
                first.stdin.flush()
            assert first.wait(timeout=10) == 0, first.stderr.read()
            assert second.result(timeout=15) == (
                ("stored" if resolve else "missing") if end == "ROLLBACK" else
                "quarantined" if quarantined else "applied")
    finally:
        if first.poll() is None:
            first.kill()
            first.wait(timeout=10)


def reconciliation_contract(f):
    a = "outbox_a"
    for number, quarantined, end in (
        (84, True, "COMMIT"), (85, False, "COMMIT"),
        (86, True, "ROLLBACK"), (87, False, "ROLLBACK"),
    ):
        reconciliation_race(f, number, quarantined, end)
    f.sql(a, "SELECT " + reconcile(ORG_B, 88) + ";", fail="23503")
    f.sql(a, "SELECT " + reconcile(ORG_A, 88, sequence=0) + ";", fail="23514")
    f.sql(a, "SELECT " + reconcile(ORG_A, 88, consumer="Bad") + ";", fail="23514")
    f.sql(a, "BEGIN ISOLATION LEVEL REPEATABLE READ; SELECT " +
          reconcile(ORG_A, 88) + ";", fail="25000")
    for role in ("outbox_a_writer", "outbox_a_relay"):
        f.sql(a, "SELECT " + reconcile(ORG_A, 88) + ";", role=role, fail="42501")
    print("Reconciliation waits for real terminal writer commit/rollback without creating outcomes.")




def resolve_exhausted(org, number, consumer="settings-projection", payload=b"fixture", sequence=42):
    return reconcile(org, number, consumer, payload, sequence).replace(
        "identity.reconcile_inbox(", "identity.resolve_exhausted(", 1)


def exhaustion_resolution_contract(f):
    a, b = "outbox_a", "outbox_b"
    resolve = resolve_exhausted(ORG_A, 90)
    assert f.sql(a, "BEGIN; SELECT " + resolve + "; ROLLBACK;") == "stored"
    assert f.sql(a, "SELECT " + reconcile(ORG_A, 90) + ";") == "missing"
    assert f.sql(a, "SELECT " + resolve + ";") == "stored"
    assert f.sql(a, "SELECT " + resolve + ";") == "quarantined"
    assert f.sql(a, "SELECT " + resolve_exhausted(ORG_A, 84) + ";") == "quarantined"
    assert f.sql(a, "SELECT " + resolve_exhausted(ORG_A, 85) + ";") == "applied"
    assert f.sql(a, "SELECT " + resolve_exhausted(ORG_A, 90, consumer="other-projection") + ";") == "stored"
    assert f.sql(b, "SELECT " + resolve_exhausted(ORG_B, 90) + ";") == "stored"
    f.sql(a, "SELECT " + resolve_exhausted(ORG_A, 90, payload=b"changed") + ";", fail="23505")
    f.sql(a, "SELECT " + resolve_exhausted(ORG_A, 90, sequence=43) + ";", fail="23505")
    f.sql(a, "SELECT " + resolve_exhausted(ORG_B, 90) + ";", fail="23503")
    f.sql(a, "SELECT " + resolve_exhausted(ORG_A, 90, sequence=0) + ";", fail="23514")
    f.sql(a, "SELECT " + register(ORG_A, 90) + ";", fail="55000")
    for number, quarantined, end in (
        (91, True, "COMMIT"), (92, False, "COMMIT"),
        (93, True, "ROLLBACK"), (94, False, "ROLLBACK"),
    ):
        reconciliation_race(f, number, quarantined, end, resolve=True)
    for role in ("outbox_a_writer", "outbox_a_relay"):
        f.sql(a, "SELECT " + resolve + ";", role=role, fail="42501")
    print("Atomic exhaustion resolution preserves terminal evidence and quarantines missing events.")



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
        quarantine_contract(f)
        reconciliation_contract(f)
        exhaustion_resolution_contract(f)
        rust_contract(f)
    finally:
        subprocess.run(["docker", "rm", "-f", "-v", cid], check=False,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


if __name__ == "__main__":
    main()
