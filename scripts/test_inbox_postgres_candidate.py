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




PIN = ("2026-01-01T00:00:00Z", "2026-01-01T00:00:01Z", "2026-01-01T00:00:02Z")


def checkpoint(org, number, advisory, consumer="checkpoint-projection",
               payload=b"fixture", sequence=42, pin=PIN):
    return (f"identity.resolve_checkpointed('{org}','{consumer}','{event_id(number)}',"
            f"decode('{envelope(org, number, payload).hex()}','hex'),{sequence},{advisory},"
            + ",".join(f"'{value}'" for value in pin) + ")")


def checkpoint_contract(f):
    a, b = "outbox_a", "outbox_b"
    first = checkpoint(ORG_A, 101, 1)
    f.sql(a, "SELECT " + first + ";", fail="55000")
    for db, org in ((a, ORG_A), (b, ORG_B)):
        f.sql(db, f"INSERT INTO identity.recovery_checkpoint(organization_id,consumer,"
              f"events_created,exhaustion_created,consumer_created) VALUES "
              f"('{org}','checkpoint-projection','{PIN[0]}','{PIN[1]}','{PIN[2]}');")

    def progress(db):
        return f.sql(db, "SELECT last_advisory FROM identity.recovery_checkpoint;")

    def journal(db):
        return f.sql(db, "SELECT count(*) FROM identity.recovery_journal;")

    assert f.sql(a, "BEGIN; SELECT " + first + "; ROLLBACK;") == "stored"
    assert (progress(a), journal(a)) == ("0", "0")
    assert f.sql(a, "SELECT " + reconcile(ORG_A, 101, consumer="checkpoint-projection") + ";") == "missing"
    f.sql(a, "SELECT " + checkpoint(ORG_A, 102, 2) + ";", fail="55000")
    f.sql(a, "SELECT " + checkpoint(ORG_A, 101, 0) + ";", fail="23514")
    f.sql(a, "SELECT " + checkpoint(ORG_A, 101, 1, pin=(*PIN[:2], "2026-02-01T00:00:02Z")) + ";", fail="55000")
    f.sql(a, "SELECT " + checkpoint(ORG_B, 101, 1) + ";", fail="23503")
    assert (progress(a), journal(a)) == ("0", "0")
    assert f.sql(a, "SELECT " + first + ";") == "stored"
    assert f.sql(a, "SELECT " + first + ";") == "duplicate"
    f.sql(a, "SELECT " + checkpoint(ORG_A, 101, 1, payload=b"changed") + ";", fail="23505")
    f.sql(a, "SELECT " + checkpoint(ORG_A, 101, 1, sequence=43) + ";", fail="23505")
    f.sql(a, "SELECT " + checkpoint(ORG_A, 103, 1) + ";", fail="23505")

    assert f.sql(a, "SELECT " + register(ORG_A, 102, consumer="checkpoint-projection") + ";") == "new"
    assert f.sql(a, "SELECT " + checkpoint(ORG_A, 102, 2) + ";") == "applied"
    assert f.sql(a, "SELECT " + first + ";") == "duplicate"
    assert (progress(a), journal(a)) == ("2", "2")
    assert f.sql(b, "SELECT " + checkpoint(ORG_B, 101, 1) + ";") == "stored"
    assert (progress(b), journal(b)) == ("1", "1")
    assert f.sql(a, "SELECT outcome FROM identity.recovery_journal ORDER BY advisory_sequence;") == "stored\napplied"
    f.sql(a, "BEGIN ISOLATION LEVEL REPEATABLE READ; SELECT " + first + ";", fail="25000")
    for role in ("outbox_a_writer", "outbox_a_relay"):
        for statement in ("SELECT * FROM identity.recovery_checkpoint;",
                          "SELECT * FROM identity.recovery_journal;",
                          "SELECT " + first + ";"):
            f.sql(a, statement, role=role, fail="42501")

    # Same sequence contends on the actual checkpoint row; rollback allows
    # takeover, commit yields an exact duplicate without another journal row.
    for seq, number, end in ((3, 103, "COMMIT"), (4, 104, "ROLLBACK")):
        call = checkpoint(ORG_A, number, seq)
        proc = subprocess.Popen(f.command(a), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, text=True, bufsize=1)
        try:
            proc.stdin.write(f"BEGIN; SET LOCAL statement_timeout='10s'; SELECT {call};\n")
            proc.stdin.flush()
            assert select.select([proc.stdout], [], [], 10)[0]
            assert proc.stdout.readline().strip() == "stored"
            with ThreadPoolExecutor(max_workers=1) as pool:
                second = pool.submit(f.sql, a, "SET application_name='checkpoint-contender'; "
                                     f"SET statement_timeout='10s'; SELECT {call};")
                try:
                    for _ in range(50):
                        if f.sql(a, """SELECT EXISTS(SELECT 1 FROM pg_stat_activity
                            WHERE application_name='checkpoint-contender' AND wait_event_type='Lock');""") == "t":
                            break
                        assert not second.done()
                        time.sleep(0.1)
                    else:
                        raise AssertionError("checkpoint contender did not wait")
                finally:
                    proc.stdin.write(end + ";\n\\q\n")
                    proc.stdin.flush()
                assert proc.wait(timeout=10) == 0, proc.stderr.read()
                assert second.result(timeout=15) == ("duplicate" if end == "COMMIT" else "stored")
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=10)
        assert (progress(a), journal(a)) == (str(seq), str(seq))
    print("Atomic incarnation-bound checkpoint, exact replay and concurrent progress verified.")




NEW_PIN = ("2026-03-01T00:00:00Z", "2026-03-01T00:00:01Z", "2026-03-01T00:00:02Z")


def rotation_contract(f):
    a, b = "outbox_a", "outbox_b"
    key = f"'{ORG_A}','checkpoint-projection'"
    args = ",".join(f"'{v}'" for v in PIN)
    new = ",".join(f"'{v}'" for v in NEW_PIN)
    seal = f"identity.seal_recovery_checkpoint({key},4,{args})"
    rotate = f"identity.rotate_recovery_checkpoint({key},4,{args},{new})"

    def state(db):
        return f.sql(db, "SELECT generation,last_advisory,sealed FROM identity.recovery_checkpoint;")

    assert state(a) == "1|4|f"
    assert state(b) == "1|1|f"
    f.sql(a, "SELECT " + rotate + ";", fail="55000")
    f.sql(a, "SELECT " + seal.replace(",4,", ",3,") + ";", fail="55000")
    assert f.sql(a, "BEGIN; SELECT " + seal + "; ROLLBACK;") == "sealed"
    assert state(a) == "1|4|f"
    assert f.sql(a, "SELECT " + seal + ";") == "sealed"
    assert state(a) == "1|4|t"
    assert f.sql(a, "SELECT " + seal + ";") == "sealed"
    for seq, number in ((1, 101), (5, 105)):
        f.sql(a, "SELECT " + checkpoint(ORG_A, number, seq) + ";", fail="55000")
    f.sql(a, "SELECT " + rotate.replace(new, args) + ";", fail="55000")
    mixed = ",".join(f"'{v}'" for v in (NEW_PIN[0], PIN[1], NEW_PIN[2]))
    f.sql(a, "SELECT " + rotate.replace(new, mixed) + ";", fail="55000")
    assert f.sql(a, "BEGIN; SELECT " + rotate + "; ROLLBACK;") == "rotated"
    assert state(a) == "1|4|t"
    assert f.sql(a, "SELECT count(*) FROM identity.recovery_retired;") == "0"
    assert f.sql(a, "SELECT " + rotate + ";") == "rotated"
    assert state(a) == "2|0|f"
    assert f.sql(a, "SELECT generation,last_advisory,events_created,exhaustion_created,consumer_created "
                    "FROM identity.recovery_retired;") == "1|4|" + "|".join(PIN)
    f.sql(a, "SELECT " + checkpoint(ORG_A, 101, 1) + ";", fail="55000")
    f.sql(a, "SELECT " + checkpoint(ORG_A, 106, 2, pin=NEW_PIN) + ";", fail="55000")
    assert f.sql(a, "SELECT " + checkpoint(ORG_A, 106, 1, pin=NEW_PIN) + ";") == "stored"
    assert f.sql(a, "SELECT " + checkpoint(ORG_A, 106, 1, pin=NEW_PIN) + ";") == "duplicate"
    assert f.sql(a, "SELECT generation,count(*) FROM identity.recovery_journal GROUP BY generation ORDER BY generation;") == "2|1"
    assert state(b) == "1|1|f"
    assert f.sql(a, "SELECT " + f"identity.seal_recovery_checkpoint({key},1,{new});") == "sealed"
    f.sql(a, "SELECT " + f"identity.rotate_recovery_checkpoint({key},1,{new},{args});", fail="55000")
    assert state(a) == "2|1|t"
    for role in ("outbox_a_writer", "outbox_a_relay"):
        for statement in ("SELECT * FROM identity.recovery_retired;", "SELECT " + seal + ";", "SELECT " + rotate + ";"):
            f.sql(a, statement, role=role, fail="42501")
    print("Sealed recovery generation, atomic rotation and retained journal verified.")




def retention_contract(f):
    a = "outbox_a"
    key = f"'{ORG_A}','retention-projection'"
    args = ",".join(f"'{v}'" for v in PIN)
    new = ",".join(f"'{v}'" for v in NEW_PIN)
    f.sql(a, f"INSERT INTO identity.recovery_checkpoint(organization_id,consumer,events_created,exhaustion_created,consumer_created) VALUES ({key},{args});")

    def call(seq, pin=PIN, payload=b"fixture"):
        return "SELECT " + checkpoint(ORG_A, 120 + seq, seq, consumer="retention-projection", payload=payload, sequence=seq, pin=pin) + ";"

    def state():
        return f.sql(a, "SELECT generation,last_advisory,pruned_through,sealed FROM identity.recovery_checkpoint WHERE consumer='retention-projection';")

    def journal():
        return f.sql(a, "SELECT count(*),coalesce(min(advisory_sequence),0),coalesce(max(advisory_sequence),0) FROM identity.recovery_journal WHERE consumer='retention-projection';")

    assert state() == "1|0|0|f"
    for seq in range(1, 9):
        assert f.sql(a, call(seq)) == "stored"
    assert journal() == "8|1|8"
    assert f.sql(a, "BEGIN; " + call(9) + " ROLLBACK;") == "stored"
    assert state() == "1|8|0|f" and journal() == "8|1|8"
    assert f.sql(a, call(9)) == "stored"
    assert state() == "1|9|1|f" and journal() == "8|2|9"
    f.sql(a, call(1), fail="55000")
    assert f.sql(a, call(2)) == "duplicate"
    f.sql(a, call(2, payload=b"changed"), fail="23505")
    f.sql(a, call(11), fail="55000")
    assert f.sql(a, call(10)) == "stored"
    assert state() == "1|10|2|f" and journal() == "8|3|10"
    seal = f"SELECT identity.seal_recovery_checkpoint({key},10,{args});"
    rotate = f"SELECT identity.rotate_recovery_checkpoint({key},10,{args},{new});"
    assert f.sql(a, seal) == "sealed"
    assert f.sql(a, "BEGIN; " + rotate + " ROLLBACK;") == "rotated"
    assert state() == "1|10|2|t" and journal() == "8|3|10"
    assert f.sql(a, rotate) == "rotated"
    assert state() == "2|0|0|f" and journal() == "0|0|0"
    assert f.sql(a, "SELECT generation,last_advisory,pruned_through FROM identity.recovery_retired WHERE consumer='retention-projection';") == "1|10|10"
    assert f.sql(a, "SELECT count(*) FROM identity.event_quarantine WHERE consumer='retention-projection';") == "10"
    f.sql(a, call(1), fail="55000")
    # Same event identity and exact frame/sequence already quarantined.
    assert f.sql(a, call(1, pin=NEW_PIN)) == "quarantined"
    assert state() == "2|1|0|f" and journal() == "1|1|1"
    print("Bounded recovery suffix, explicit replay floor and atomic retired pruning verified.")




def incident_contract(f):
    a, b = "outbox_a", "outbox_b"
    consumer = "incident-projection"
    key = f"'{ORG_A}','{consumer}'"
    args = ",".join(f"'{v}'" for v in PIN)
    new = ",".join(f"'{v}'" for v in NEW_PIN)
    for db, org in ((a, ORG_A), (b, ORG_B)):
        f.sql(db, f"INSERT INTO identity.recovery_checkpoint(organization_id,consumer,events_created,exhaustion_created,consumer_created) VALUES ('{org}','{consumer}',{args});")

    def record(reason="saturated", cursor=0, high=1, org=ORG_A, pin=PIN):
        values = ",".join(f"'{v}'" for v in pin)
        return f"SELECT identity.record_recovery_incident('{org}','{consumer}',{cursor},{high},'{reason}',{values});"

    def count(db):
        return f.sql(db, "SELECT count(*) FROM identity.recovery_incident;")

    def seal(final):
        return f"SELECT identity.seal_recovery_checkpoint({key},{final},{args});"

    assert f.sql(a, "BEGIN; " + record() + " ROLLBACK;") == "recorded"
    assert count(a) == "0"
    f.sql(a, record(reason="unknown"), fail="23514")
    f.sql(a, record(high=-1), fail="23514")
    f.sql(a, record(reason="gap", high=0), fail="23514")
    f.sql(a, record(cursor=1), fail="55000")
    f.sql(a, record(org=ORG_B), fail="23503")
    f.sql(a, record(pin=NEW_PIN), fail="55000")
    assert f.sql(a, record()) == "recorded"
    assert f.sql(a, record(high=2)) == "existing"
    assert count(a) == "1" and count(b) == "0"
    assert f.sql(a, "SELECT " + checkpoint(ORG_A, 151, 1, consumer=consumer) + ";") == "stored"
    assert f.sql(a, record(cursor=1, high=2, reason="gap")) == "recorded"
    assert f.sql(a, record(cursor=1, high=3)) == "existing"
    assert f.sql(a, "SELECT reason,observed_cursor,observed_high FROM identity.recovery_incident ORDER BY reason;") == "gap|1|2\nsaturated|0|1"
    f.sql(a, seal(1), fail="55000")
    f.sql(a, f"SELECT identity.rotate_recovery_checkpoint({key},1,{args},{new});", fail="55000")
    assert f.sql(b, f"SELECT identity.seal_recovery_checkpoint('{ORG_B}','{consumer}',0,{args});") == "sealed"
    f.sql(b, record(org=ORG_B), fail="55000")
    for role in ("outbox_a_writer", "outbox_a_relay"):
        f.sql(a, record(cursor=1, high=2), role=role, fail="42501")
        f.sql(a, "SELECT * FROM identity.recovery_incident;", role=role, fail="42501")
    f.sql(a, "BEGIN ISOLATION LEVEL REPEATABLE READ; " + record(cursor=1, high=2), fail="25000")
    print("Durable incident first observation, rollback, continued recovery and rotation fence verified.")




def saturation_review_contract(f):
    """Independent SQL receipt contract, including rollback and privileges."""
    a, b = "outbox_a", "outbox_b"
    consumer = "review-projection"
    key = f"'{ORG_A}','{consumer}'"
    args = ",".join(f"'{v}'" for v in PIN)
    f.sql(a, f"INSERT INTO identity.recovery_checkpoint(organization_id,consumer,"
             f"events_created,exhaustion_created,consumer_created) VALUES ({key},{args});")
    assert f.sql(a, "SELECT " + checkpoint(ORG_A, 191, 1, consumer=consumer, sequence=1) + ";") == "stored"
    assert f.sql(a, "SELECT " + register(ORG_A, 192, consumer=consumer) + ";") == "new"
    assert f.sql(a, f"SELECT identity.record_recovery_incident({key},1,1,'saturated',{args});") == "recorded"

    def review(numbers=(191, 192), review_id=193, cursor=1, generation=1, observed=1,
               pin=PIN, org=ORG_A, frame_override=None):
        pins = ",".join(f"'{v}'" for v in pin)
        ids = "ARRAY[" + ",".join(f"'{event_id(n)}'" for n in numbers) + "]::text[]"
        values = [envelope(org, n).hex() for n in numbers]
        if frame_override is not None:
            values[-1] = frame_override
        frames = "ARRAY[" + ",".join(f"'{v}'" for v in values) + "]::text[]"
        return (f"SELECT identity.record_saturation_review('{org}','{consumer}',"
                f"'{event_id(review_id)}',{generation},{cursor},{observed},1,{pins},{ids},{frames});")

    def snapshot():
        return f.sql(a, f"SELECT generation,last_advisory,(SELECT count(*) FROM identity.recovery_incident "
                        f"WHERE consumer='{consumer}'),(SELECT count(*) FROM identity.recovery_journal "
                        f"WHERE consumer='{consumer}'),(SELECT count(*) FROM identity.recovery_review "
                        f"WHERE consumer='{consumer}') FROM identity.recovery_checkpoint WHERE consumer='{consumer}';")

    def revalidate(**kwargs):
        return review(**kwargs).removesuffix(");") + ",true);"

    assert snapshot() == "1|1|1|1|0"
    f.sql(a, revalidate(), fail="55000")
    assert snapshot() == "1|1|1|1|0"
    assert f.sql(a, "BEGIN; " + review() + " ROLLBACK;") == "recorded"
    assert snapshot() == "1|1|1|1|0"
    for invalid in (review(numbers=()), review(review_id=0), review(frame_override="zz")):
        f.sql(a, invalid, fail="23514")
    for invalid in (review(generation=2), review(cursor=2), review(observed=0),
                    review(pin=NEW_PIN), review(numbers=(191, 194))):
        f.sql(a, invalid, fail="55000")
    f.sql(a, review(org=ORG_B), fail="23503")
    f.sql(a, "BEGIN ISOLATION LEVEL REPEATABLE READ; " + review(), fail="25000")
    for role in ("outbox_a_writer", "outbox_a_relay"):
        f.sql(a, review(), role=role, fail="42501")
        f.sql(a, "SELECT * FROM identity.recovery_review;", role=role, fail="42501")
    assert f.sql(a, review()) == "recorded"
    assert f.sql(a, review()) == "duplicate"
    assert f.sql(a, revalidate()) == "duplicate"
    f.sql(a, revalidate(review_id=194), fail="55000")
    f.sql(a, revalidate(numbers=(191,)), fail="23505")
    f.sql(a, review(numbers=(191,)), fail="23505")
    assert snapshot() == "1|1|1|1|1"
    assert f.sql(a, f"SELECT source_high,array_to_string(outcomes,',') FROM identity.recovery_review "
                    f"WHERE consumer='{consumer}';") == "2|quarantined,applied"
    for operation in ("UPDATE identity.recovery_review SET review_cursor=review_cursor",
                      "DELETE FROM identity.recovery_review", "TRUNCATE identity.recovery_review CASCADE"):
        f.sql(a, operation + ";", fail="55000")
    # The resolution audit now references the review. PostgreSQL rejects
    # a plain TRUNCATE at the FK boundary, before the append-only trigger.
    f.sql(a, "TRUNCATE identity.recovery_review;", fail="0A000")
    assert f.sql(a, f"SELECT identity.record_recovery_incident({key},1,2,'gap',{args});") == "recorded"
    f.sql(a, review(review_id=194), fail="55000")
    assert snapshot() == "1|1|2|1|1"
    assert f.sql(b, "SELECT count(*) FROM identity.recovery_review;") == "0"
    print("Saturation review rollback, exact terminal evidence, collision, append-only and scope verified.")


def gap_review_contract(f):
    a, b = "outbox_a", "outbox_b"
    consumer = "gap-review-projection"
    key = f"'{ORG_A}','{consumer}'"
    args = ",".join(f"'{v}'" for v in PIN)
    f.sql(a, f"INSERT INTO identity.recovery_checkpoint(organization_id,consumer,"
             f"events_created,exhaustion_created,consumer_created) VALUES ({key},{args});")
    assert f.sql(a, "SELECT " + checkpoint(ORG_A, 201, 1, consumer=consumer, sequence=1) + ";") == "stored"

    def review(numbers=(201, 202), review_id=203, generation=1, cursor=1, observed_high=2,
               advisory_high=2, pin=PIN, org=ORG_A):
        pins = ",".join(f"'{v}'" for v in pin)
        ids = "ARRAY[" + ",".join(f"'{event_id(n)}'" for n in numbers) + "]::text[]"
        frames = "ARRAY[" + ",".join(f"'{envelope(org,n).hex()}'" for n in numbers) + "]::text[]"
        return (f"SELECT identity.record_gap_review('{org}','{consumer}',"
                f"'{event_id(review_id)}',{generation},{cursor},1,{observed_high},{advisory_high},"
                f"{pins},{ids},{frames});")

    def snapshot():
        return f.sql(a, f"SELECT generation,last_advisory,sealed,"
                        f"(SELECT count(*) FROM identity.recovery_incident WHERE consumer='{consumer}'),"
                        f"(SELECT count(*) FROM identity.recovery_journal WHERE consumer='{consumer}'),"
                        f"(SELECT count(*) FROM identity.recovery_gap_review WHERE consumer='{consumer}') "
                        f"FROM identity.recovery_checkpoint WHERE consumer='{consumer}';")

    f.sql(a, review(), fail="55000")
    assert f.sql(a, f"SELECT identity.record_recovery_incident({key},1,2,'gap',{args});") == "recorded"
    f.sql(a, review(), fail="55000")
    assert f.sql(a, "SELECT " + register(ORG_A, 202, consumer=consumer) + ";") == "new"
    assert snapshot() == "1|1|f|1|1|0"
    for invalid in (review(numbers=()), review(review_id=0), review(advisory_high=1)):
        f.sql(a, invalid, fail="23514")
    for invalid in (review(generation=2), review(cursor=0), review(observed_high=3), review(pin=NEW_PIN)):
        f.sql(a, invalid, fail="55000")
    f.sql(a, review(org=ORG_B), fail="23503")
    f.sql(a, "BEGIN ISOLATION LEVEL REPEATABLE READ; " + review(), fail="25000")
    for role in ("outbox_a_writer", "outbox_a_relay"):
        f.sql(a, review(), role=role, fail="42501")
        f.sql(a, "SELECT * FROM identity.recovery_gap_review;", role=role, fail="42501")
    def revalidate(**kwargs):
        return review(**kwargs).removesuffix(");") + ",true);"

    f.sql(a, revalidate(), fail="55000")
    assert snapshot() == "1|1|f|1|1|0"
    assert f.sql(a, "BEGIN; " + review() + " ROLLBACK;") == "recorded"
    assert snapshot() == "1|1|f|1|1|0"
    assert f.sql(a, review()) == "recorded"
    assert f.sql(a, review()) == "duplicate"
    assert f.sql(a, revalidate()) == "duplicate"
    f.sql(a, revalidate(review_id=204), fail="55000")
    f.sql(a, revalidate(numbers=(201,)), fail="23505")
    f.sql(a, review(numbers=(201,)), fail="23505")
    f.sql(a, review(advisory_high=3), fail="23505")
    assert f.sql(a, f"SELECT missing_advisory,advisory_high,source_high,array_to_string(outcomes,',') "
                    f"FROM identity.recovery_gap_review WHERE consumer='{consumer}';") == "2|2|2|quarantined,applied"
    for operation in ("UPDATE identity.recovery_gap_review SET advisory_high=advisory_high",
                      "DELETE FROM identity.recovery_gap_review", "TRUNCATE identity.recovery_gap_review CASCADE"):
        f.sql(a, operation + ";", fail="55000")
    f.sql(a, "TRUNCATE identity.recovery_gap_review;", fail="0A000")
    f.sql(a, f"SELECT identity.seal_recovery_checkpoint({key},1,{args});", fail="55000")
    assert snapshot() == "1|1|f|1|1|1"
    assert f.sql(b, "SELECT count(*) FROM identity.recovery_gap_review;") == "0"
    # Retire a single missing allocated advisory without inventing its identity.
    hold, fence = event_id(204), event_id(205)
    new = ",".join(f"'{v}'" for v in NEW_PIN)
    def seal(review_id=203, fence_id=fence, hold_id=hold, generation=1, cursor=1, pin=PIN, org=ORG_A):
        pins=",".join(f"'{v}'" for v in pin)
        return (f"SELECT identity.resolve_gap_and_seal('{org}','{consumer}','{event_id(review_id)}',"
                f"'{fence_id}','{hold_id}',{generation},{cursor},{pins});")
    def activate(review_id=203, fence_id=fence, hold_id=hold, pin=NEW_PIN):
        pins=",".join(f"'{v}'" for v in pin)
        return (f"SELECT identity.activate_gap_generation({key},'{event_id(review_id)}',"
                f"'{fence_id}','{hold_id}',1,1,{pins});")
    def reserve_new():
        return (f"SELECT identity.reserve_recovery_admission({key},0,0,0,2,8,'{event_id(206)}',"
                f"decode('{envelope(ORG_A,206).hex()}','hex'),{new});")
    def release_new():
        return f"SELECT identity.release_maintenance_hold({key},'{hold}',2,{new});"
    def audit_count():
        return f.sql(a,f"SELECT count(*) FROM identity.recovery_gap_resolution WHERE consumer='{consumer}';")

    f.sql(a,seal(),fail="55000")
    assert f.sql(a,f"SELECT identity.open_maintenance_hold({key},'{hold}',1,{args});")=="held"
    for invalid in (seal(review_id=207),seal(hold_id=event_id(207)),seal(generation=2),seal(cursor=0),seal(pin=NEW_PIN)):
        f.sql(a,invalid,fail="55000")
    f.sql(a,seal(fence_id=event_id(0)),fail="23514")
    f.sql(a,seal(org=ORG_B),fail="23503")
    f.sql(a,"BEGIN ISOLATION LEVEL REPEATABLE READ; "+seal(),fail="25000")
    for role in ("outbox_a_writer","outbox_a_relay"):
        f.sql(a,seal(),role=role,fail="42501")
        f.sql(a,"SELECT * FROM identity.recovery_gap_resolution;",role=role,fail="42501")
    f.sql(a,"BEGIN; "+f"SELECT identity.record_recovery_incident({key},1,1,'saturated',{args}); "+seal(),fail="55000")
    f.sql(a,"BEGIN; "+f"UPDATE identity.recovery_checkpoint SET admission_event='{event_id(206)}',"
          f"admission_frame=decode('{envelope(ORG_A,206).hex()}','hex'),admission_sequence=3 "
          f"WHERE consumer='{consumer}'; "+seal(),fail="55000")
    f.sql(a,"BEGIN; "+f"DELETE FROM identity.recovery_journal WHERE consumer='{consumer}'; "+seal(),fail="55000")
    assert f.sql(a,"BEGIN; "+seal()+" ROLLBACK;")=="sealed"
    assert snapshot()=="1|1|f|1|1|1" and audit_count()=="0"
    assert f.sql(a,seal())=="sealed"
    assert f.sql(a,seal())=="duplicate"
    f.sql(a,seal(fence_id=event_id(207)),fail="23505")
    assert snapshot()=="1|1|t|0|1|1" and audit_count()=="1"
    assert f.sql(a,f"SELECT final_cursor,missing_advisory,source_high FROM identity.recovery_gap_resolution "
                    f"WHERE consumer='{consumer}';")=="1|2|2"
    for operation in ("UPDATE identity.recovery_gap_resolution SET final_cursor=final_cursor",
                      "DELETE FROM identity.recovery_gap_resolution","TRUNCATE identity.recovery_gap_resolution CASCADE"):
        f.sql(a,operation+";",fail="55000")
    rotation=f"SELECT identity.rotate_recovery_checkpoint({key},1,{args},{new});"
    f.sql(a,"BEGIN; "+f"UPDATE identity.recovery_checkpoint SET maintenance_hold_id=NULL WHERE consumer='{consumer}'; "+rotation,fail="55000")
    assert f.sql(a,rotation)=="rotated"
    assert f.sql(a,f"SELECT generation,last_advisory,pruned_through FROM identity.recovery_retired WHERE consumer='{consumer}';")=="1|1|1"
    assert f.sql(a,f"SELECT generation,last_advisory,maintenance_hold_id FROM identity.recovery_checkpoint WHERE consumer='{consumer}';")=="2|0|"+hold
    assert f.sql(a,f"SELECT identity.recovery_activation_pending({key},2);")=="t"
    f.sql(a,reserve_new(),fail="55000")
    f.sql(a,release_new(),fail="55000")
    f.sql(a,f"SELECT identity.activate_rotated_generation({key},'{event_id(203)}','{fence}',1,1,{new});",fail="55000")
    f.sql(a,activate(fence_id=event_id(207)),fail="23505")
    f.sql(a,activate(hold_id=event_id(207)),fail="23505")
    f.sql(a,activate(pin=PIN),fail="55000")
    old_incident=(f"INSERT INTO identity.recovery_incident(organization_id,consumer,generation,reason,observed_cursor,observed_high) "
                  f"VALUES ({key},1,'gap',1,2); ")
    old_journal=(f"INSERT INTO identity.recovery_journal(organization_id,consumer,generation,advisory_sequence,event_id,stream_sequence,frame,outcome) "
                 f"SELECT organization_id,consumer,1,1,event_ids[1]::uuid,1,decode(frames_hex[1],'hex'),outcomes[1] "
                 f"FROM identity.recovery_gap_review WHERE consumer='{consumer}'; ")
    for drift in (old_incident,old_journal):
        f.sql(a,"BEGIN; "+drift+activate(),fail="55000")
    for role in ("outbox_a_writer","outbox_a_relay"):
        f.sql(a,activate(),role=role,fail="42501")
        f.sql(a,"SELECT * FROM identity.recovery_gap_activation;",role=role,fail="42501")
    assert f.sql(a,"BEGIN; "+activate()+" ROLLBACK;")=="activated"
    assert f.sql(a,f"SELECT identity.recovery_activation_pending({key},2);")=="t"
    assert f.sql(a,activate())=="activated"
    assert f.sql(a,activate())=="duplicate"
    assert f.sql(a,f"SELECT identity.recovery_activation_pending({key},2);")=="f"
    for drift in (old_incident,old_journal):
        assert f.sql(a,"BEGIN; "+drift+f"SELECT identity.recovery_activation_pending({key},2); ROLLBACK;")=="t"
        f.sql(a,"BEGIN; "+drift+release_new(),fail="55000")
        f.sql(a,"BEGIN; "+drift+activate(),fail="55000")
    f.sql(a,reserve_new(),fail="55000")
    assert f.sql(a,release_new())=="released"
    assert f.sql(a,activate())=="duplicate"
    for drift in (old_incident,old_journal):
        f.sql(a,"BEGIN; "+drift+reserve_new(),fail="55000")
    assert f.sql(a,"BEGIN; "+reserve_new()+" ROLLBACK;")=="1"
    assert audit_count()=="1"
    for operation in ("UPDATE identity.recovery_gap_activation SET generation=generation",
                      "DELETE FROM identity.recovery_gap_activation","TRUNCATE identity.recovery_gap_activation"):
        f.sql(a,operation+";",fail="55000")
    print("Gap seal, unchanged cursor, rotation and explicit activation barrier verified.")


def gap_range_contract(f):
    a,b="outbox_a","outbox_b"
    consumer="gap-range-projection"
    key=f"'{ORG_A}','{consumer}'"
    old=",".join(f"'{v}'" for v in PIN)
    new=",".join(f"'{v}'" for v in NEW_PIN)
    hold,review,fence=event_id(208),event_id(209),event_id(210)
    f.sql(a,f"INSERT INTO identity.recovery_checkpoint(organization_id,consumer,events_created,exhaustion_created,consumer_created) VALUES ({key},{old});")
    assert f.sql(a,"SELECT "+checkpoint(ORG_A,211,1,consumer=consumer,sequence=1)+";")=="stored"
    assert f.sql(a,"SELECT "+register(ORG_A,212,consumer=consumer)+";")=="new"
    assert f.sql(a,f"SELECT identity.record_recovery_incident({key},1,4,'gap',{old});")=="recorded"
    assert f.sql(a,f"SELECT identity.open_maintenance_hold({key},'{hold}',1,{old});")=="held"
    assert f.sql(a,f"SELECT identity.record_gap_review({key},'{review}',1,1,1,4,4,{old},"
                   f"ARRAY['{event_id(211)}','{event_id(212)}'],"
                   f"ARRAY['{envelope(ORG_A,211).hex()}','{envelope(ORG_A,212).hex()}']);")=="recorded"

    def resolve(high=4,ref=fence,hold_id=hold,pin=PIN,org=ORG_A):
        pins=",".join(f"'{v}'" for v in pin)
        return (f"SELECT identity.resolve_gap_range_and_seal('{org}','{consumer}','{review}',"
                f"'{ref}','{hold_id}',1,1,{high},{pins});")
    single=f"SELECT identity.resolve_gap_and_seal({key},'{review}','{fence}','{hold}',1,1,{old});"
    def snapshot():
        return f.sql(a,f"SELECT generation,last_advisory,sealed,(SELECT count(*) FROM identity.recovery_journal WHERE consumer='{consumer}'),"
                     f"(SELECT count(*) FROM identity.recovery_gap_resolution WHERE consumer='{consumer}'),"
                     f"(SELECT count(*) FROM identity.recovery_incident WHERE consumer='{consumer}') FROM identity.recovery_checkpoint WHERE consumer='{consumer}';")
    assert snapshot()=="1|1|f|1|0|1"
    f.sql(a,single,fail="55000")
    for high in (0,1,2,34):
        f.sql(a,resolve(high=high),fail="23514")
    for high in (3,5):
        f.sql(a,resolve(high=high),fail="55000")
    f.sql(a,resolve(hold_id=event_id(213)),fail="55000")
    f.sql(a,resolve(pin=NEW_PIN),fail="55000")
    f.sql(a,resolve(org=ORG_B),fail="23503")
    f.sql(a,"BEGIN ISOLATION LEVEL REPEATABLE READ; "+resolve(),fail="25000")
    for role in ("outbox_a_writer","outbox_a_relay"):
        f.sql(a,resolve(),role=role,fail="42501")
    f.sql(a,"BEGIN; "+f"SELECT identity.record_recovery_incident({key},1,1,'saturated',{old}); "+resolve(),fail="55000")
    f.sql(a,"BEGIN; "+f"DELETE FROM identity.recovery_journal WHERE consumer='{consumer}'; "+resolve(),fail="55000")
    assert f.sql(a,"BEGIN; "+resolve()+" ROLLBACK;")=="sealed"
    assert snapshot()=="1|1|f|1|0|1"
    assert f.sql(a,resolve())=="sealed"
    assert f.sql(a,resolve())=="duplicate"
    f.sql(a,resolve(high=3),fail="23505")
    f.sql(a,single,fail="23505")
    assert snapshot()=="1|1|t|1|1|0"
    assert f.sql(a,f"SELECT final_cursor,missing_advisory,missing_advisory_high,source_high FROM identity.recovery_gap_resolution WHERE consumer='{consumer}';")=="1|2|4|2"
    assert f.sql(a,f"SELECT identity.rotate_recovery_checkpoint({key},1,{old},{new});")=="rotated"
    assert f.sql(a,f"SELECT identity.recovery_activation_pending({key},2);")=="t"
    f.sql(a,f"SELECT identity.activate_gap_generation({key},'{review}','{fence}','{hold}',1,1,{new});",fail="23505")
    f.sql(a,f"SELECT identity.activate_gap_generation({key},'{review}','{fence}','{hold}',1,1,{new},3);",fail="23505")
    assert f.sql(a,f"SELECT identity.activate_gap_generation({key},'{review}','{fence}','{hold}',1,1,{new},4);")=="activated"
    assert f.sql(a,f"SELECT identity.release_maintenance_hold({key},'{hold}',2,{new});")=="released"
    assert f.sql(a,f"SELECT identity.recovery_activation_pending({key},2);")=="f"
    assert f.sql(a,f"SELECT missing_advisory,missing_advisory_high FROM identity.recovery_gap_resolution WHERE consumer='{consumer}';")=="2|4"
    assert f.sql(b,f"SELECT count(*) FROM identity.recovery_gap_resolution WHERE consumer='{consumer}';")=="0"
    print("Explicit bounded all-missing gap range seal, unchanged cursor, activation and historical interval verified.")


def mixed_gap_manifest_contract(f):
    a,b="outbox_a","outbox_b"
    consumer="mixed-gap-projection"
    key=f"'{ORG_A}','{consumer}'"
    old=",".join(f"'{v}'" for v in PIN)
    new=",".join(f"'{v}'" for v in NEW_PIN)
    hold,review,fence=event_id(214),event_id(215),event_id(216)
    f.sql(a,f"INSERT INTO identity.recovery_checkpoint(organization_id,consumer,events_created,exhaustion_created,consumer_created) VALUES ({key},{old});")
    assert f.sql(a,"SELECT "+checkpoint(ORG_A,217,1,consumer=consumer,sequence=1)+";")=="stored"
    assert f.sql(a,"SELECT "+register(ORG_A,218,consumer=consumer)+";")=="new"
    assert f.sql(a,f"SELECT identity.record_recovery_incident({key},1,4,'gap',{old});")=="recorded"
    def source_review(ref=review):
        return (f"SELECT identity.record_gap_review({key},'{ref}',1,1,1,4,4,{old},"
                f"ARRAY['{event_id(217)}','{event_id(218)}'],"
                f"ARRAY['{envelope(ORG_A,217).hex()}','{envelope(ORG_A,218).hex()}']);")
    assert f.sql(a,source_review())=="recorded"
    raw=b'{"type":"io.nats.jetstream.advisory.v1.max_deliver","stream":"EVENTS","consumer":"IDENTITY","deliveries":5,"stream_seq":2}'
    payload=raw.hex()
    def manifest(sources="0,2,0",bodies=None,ref=fence,review_id=review,hold_id=hold,pin=PIN,org=ORG_A):
        pins=",".join(f"'{v}'" for v in pin)
        if bodies is None: bodies=f"'','{payload}',''"
        return (f"SELECT identity.record_mixed_gap_manifest('{org}','{consumer}','{review_id}','{ref}','{hold_id}',1,1,4,"
                f"{pins},ARRAY[{sources}]::bigint[],ARRAY[{bodies}]::text[]);")
    def seal(ref=fence,review_id=review):
        return f"SELECT identity.resolve_gap_range_and_seal({key},'{review_id}','{ref}','{hold}',1,1,4,{old});"
    f.sql(a,manifest(),fail="55000")
    assert f.sql(a,f"SELECT identity.open_maintenance_hold({key},'{hold}',1,{old});")=="held"
    for sources,bodies in (("0,0,0","'','',''"),("2,0,0",f"'{payload}','',''"),("0,2,2",f"'','{payload}','{payload}'"),
                           ("0,3,0",f"'','{payload}',''"),("0,1,0",f"'','{payload}',''"),
                           ("0,2,0","'','ff',''"),("0,2,0",f"'{payload}','{payload}',''")):
        f.sql(a,manifest(sources=sources,bodies=bodies),fail="23514")
    f.sql(a,manifest(org=ORG_B),fail="23503")
    f.sql(a,manifest(pin=NEW_PIN),fail="55000")
    f.sql(a,"BEGIN ISOLATION LEVEL REPEATABLE READ; "+manifest(),fail="25000")
    for role in ("outbox_a_writer","outbox_a_relay"):
        f.sql(a,manifest(),role=role,fail="42501")
        f.sql(a,"SELECT * FROM identity.recovery_mixed_gap_manifest;",role=role,fail="42501")
    assert f.sql(a,"BEGIN; "+manifest()+" ROLLBACK;")=="recorded"
    assert f.sql(a,f"SELECT count(*) FROM identity.recovery_mixed_gap_manifest WHERE consumer='{consumer}';")=="0"
    assert f.sql(a,manifest())=="recorded"
    assert f.sql(a,manifest())=="duplicate"
    # Exact cleanup query revalidates terminal evidence and cannot return
    # a slot that was missing when the manifest was captured.
    def cleanup(sequence=3,ref=fence,pin=PIN):
        pins=",".join(f"'{v}'" for v in pin)
        return f"SELECT identity.inspect_mixed_gap_cleanup({key},'{review}','{ref}','{hold}',{sequence},{pins});"
    import json
    evidence=json.loads(f.sql(a,cleanup()))
    assert (evidence["cursor"],evidence["high"],evidence["source_sequence"])==(1,4,2)
    assert evidence["advisory_hex"]==payload and evidence["source_hex"]==envelope(ORG_A,218).hex()
    f.sql(a,cleanup(2),fail="55000")
    f.sql(a,cleanup(4),fail="55000")
    f.sql(a,cleanup(ref=event_id(219)),fail="55000")
    f.sql(a,cleanup(pin=NEW_PIN),fail="55000")
    for role in ("outbox_a_writer","outbox_a_relay"):
        f.sql(a,cleanup(),role=role,fail="42501")
    # Manifest freezes the original cursor even if a trusted caller
    # supplies a seemingly valid frame for the next missing advisory.
    advance="SELECT "+checkpoint(ORG_A,218,2,consumer=consumer,sequence=2)+";"
    assert f.sql(a,"SELECT "+checkpoint(ORG_A,217,1,consumer=consumer,sequence=1)+";")=="duplicate"
    f.sql(a,advance,fail="55000")
    lost=f"DELETE FROM identity.recovery_incident WHERE consumer='{consumer}'; "
    release=f"SELECT identity.release_maintenance_hold({key},'{hold}',1,{old});"
    generic_seal=f"SELECT identity.seal_recovery_checkpoint({key},1,{old});"
    rotation=f"SELECT identity.rotate_recovery_checkpoint({key},1,{old},{new});"
    f.sql(a,"BEGIN; "+lost+release,fail="55000")
    f.sql(a,"BEGIN; "+lost+generic_seal,fail="55000")
    f.sql(a,"BEGIN; "+lost+advance,fail="55000")
    f.sql(a,"BEGIN; "+lost+cleanup(),fail="55000")
    f.sql(a,"BEGIN; "+lost+f"UPDATE identity.recovery_checkpoint SET sealed=true WHERE consumer='{consumer}'; "+rotation,fail="55000")
    # A forged release plus lost incident must not authorize new admission.
    released=(f"INSERT INTO identity.maintenance_release(organization_id,consumer,hold_id,generation,"
              f"events_created,exhaustion_created,consumer_created) VALUES ({key},'{hold}',1,{old}); ")
    pointer=f"UPDATE identity.recovery_checkpoint SET maintenance_hold_id=NULL WHERE consumer='{consumer}'; "
    reserve=(f"SELECT identity.reserve_recovery_admission({key},1,2,2,3,8,'{event_id(221)}',"
             f"decode('{envelope(ORG_A,221).hex()}','hex'),{old});")
    f.sql(a,"BEGIN; "+lost+released+pointer+reserve,fail="55000")
    f.sql(a,manifest(ref=event_id(219)),fail="23505")
    f.sql(a,manifest(sources="0,0,2",bodies=f"'','','{payload}'"),fail="23505")
    assert f.sql(a,f"SELECT last_advisory,sealed FROM identity.recovery_checkpoint WHERE consumer='{consumer}';")=="1|f"
    assert f.sql(a,f"SELECT count(*) FROM identity.recovery_journal WHERE consumer='{consumer}';")=="1"
    for op in ("UPDATE identity.recovery_mixed_gap_manifest SET generation=generation",
               "DELETE FROM identity.recovery_mixed_gap_manifest","TRUNCATE identity.recovery_mixed_gap_manifest CASCADE"):
        f.sql(a,op+";",fail="55000")
    f.sql(a,"TRUNCATE identity.recovery_mixed_gap_manifest;",fail="0A000")
    assert f.sql(a,source_review(event_id(220)))=="recorded"
    f.sql(a,seal(review_id=event_id(220)),fail="23505")
    f.sql(a,seal(ref=event_id(219)),fail="23505")
    # Absence receipt is a separate explicit owner attestation, not a
    # claim that the owner performed a deletion. Seal requires every
    # originally retained slot to have its exact receipt.
    def observe(sequence=3,ref=fence,pin=PIN):
        pins=",".join(f"'{v}'" for v in pin)
        return f"SELECT identity.record_mixed_gap_absence({key},'{review}','{ref}','{hold}',{sequence},{pins});"
    def progress(retired=False,ref=fence,pin=PIN):
        pins=",".join(f"'{v}'" for v in pin)
        return f"SELECT identity.inspect_mixed_gap_progress({key},'{review}','{ref}','{hold}',1,1,4,{pins},{str(retired).lower()});"
    f.sql(a,seal(),fail="55000")
    initial=json.loads(f.sql(a,progress()))
    assert initial["state"]=="held" and initial["observed_absent"]==[False,False,False]
    assert initial["source_sequences"]==[0,2,0]
    f.sql(a,progress(retired=True),fail="55000")
    f.sql(a,progress(ref=event_id(219)),fail="23505")
    f.sql(a,progress(pin=NEW_PIN),fail="55000")
    for pos in (2,4,5):
        f.sql(a,observe(pos),fail="55000")
    f.sql(a,observe(ref=event_id(219)),fail="55000")
    for role in ("outbox_a_writer","outbox_a_relay"):
        f.sql(a,observe(),role=role,fail="42501")
        f.sql(a,progress(),role=role,fail="42501")
    assert f.sql(a,"BEGIN; "+observe()+" ROLLBACK;")=="recorded"
    assert json.loads(f.sql(a,progress()))==initial
    assert f.sql(a,observe())=="recorded"
    assert f.sql(a,observe())=="duplicate"
    ready=json.loads(f.sql(a,progress()))
    assert ready["state"]=="held" and ready["observed_absent"]==[False,True,False]
    for op in ("UPDATE identity.recovery_mixed_gap_absence SET source_sequence=source_sequence",
               "DELETE FROM identity.recovery_mixed_gap_absence","TRUNCATE identity.recovery_mixed_gap_absence"):
        f.sql(a,op+";",fail="55000")
    # Fault injection as schema owner only, with rollback.
    tamper="ALTER TABLE identity.recovery_mixed_gap_absence DISABLE TRIGGER recovery_mixed_gap_absence_append_only; "
    f.sql(a,"BEGIN; "+tamper+f"UPDATE identity.recovery_mixed_gap_absence SET source_sequence=1 WHERE consumer='{consumer}'; "+seal(),fail="55000")
    f.sql(a,"BEGIN; "+tamper+f"DELETE FROM identity.recovery_mixed_gap_absence WHERE consumer='{consumer}'; "+seal(),fail="55000")
    assert f.sql(a,seal())=="sealed"
    assert json.loads(f.sql(a,progress()))["state"]=="sealed"
    assert f.sql(a,seal())=="duplicate"
    assert f.sql(a,f"SELECT mixed_suffix,missing_advisory_high FROM identity.recovery_gap_resolution WHERE consumer='{consumer}';")=="t|4"
    assert f.sql(a,f"SELECT identity.rotate_recovery_checkpoint({key},1,{old},{new});")=="rotated"
    f.sql(a,progress(),fail="55000")
    historical=json.loads(f.sql(a,progress(retired=True)))
    assert historical["state"]=="retired" and historical["observed_absent"]==[False,True,False]
    f.sql(a,"BEGIN; "+tamper+f"DELETE FROM identity.recovery_mixed_gap_absence WHERE consumer='{consumer}'; "+progress(retired=True),fail="55000")
    assert f.sql(a,f"SELECT identity.activate_gap_generation({key},'{review}','{fence}','{hold}',1,1,{new},4);")=="activated"
    assert f.sql(a,f"SELECT identity.recovery_activation_pending({key},2);")=="f"
    assert f.sql(a,f"SELECT array_to_string(source_sequences,',') FROM identity.recovery_mixed_gap_manifest WHERE consumer='{consumer}';")=="0,2,0"
    assert f.sql(b,f"SELECT count(*) FROM identity.recovery_mixed_gap_manifest WHERE consumer='{consumer}';")=="0"
    print("Immutable mixed gap manifest, reference collision, unchanged journal and retirement provenance verified.")


def saturation_resolution_contract(f):
    a, b = "outbox_a", "outbox_b"
    consumer = "resolution-projection"
    key = f"'{ORG_A}','{consumer}'"
    args = ",".join(f"'{v}'" for v in PIN)
    new = ",".join(f"'{v}'" for v in NEW_PIN)
    f.sql(a, f"INSERT INTO identity.recovery_checkpoint(organization_id,consumer,"
             f"events_created,exhaustion_created,consumer_created) VALUES ({key},{args});")
    assert f.sql(a, "SELECT " + checkpoint(ORG_A, 195, 1, consumer=consumer, sequence=1) + ";") == "stored"
    assert f.sql(a, f"SELECT identity.record_recovery_incident({key},1,1,'saturated',{args});") == "recorded"
    review = (f"SELECT identity.record_saturation_review({key},'{event_id(196)}',1,1,1,1,{args},"
              f"ARRAY['{event_id(195)}'],ARRAY['{envelope(ORG_A,195).hex()}']);")
    assert f.sql(a, review) == "recorded"

    def resolve(review_id=196, fence=197, generation=1, cursor=1, pin=PIN, org=ORG_A):
        pins = ",".join(f"'{v}'" for v in pin)
        return (f"SELECT identity.resolve_saturation_and_seal('{org}','{consumer}',"
                f"'{event_id(review_id)}','{event_id(fence)}',{generation},{cursor},{pins});")

    def snapshot():
        return f.sql(a, f"SELECT generation,last_advisory,sealed,(SELECT count(*) FROM identity.recovery_incident "
                        f"WHERE consumer='{consumer}'),(SELECT count(*) FROM identity.recovery_resolution "
                        f"WHERE consumer='{consumer}') FROM identity.recovery_checkpoint WHERE consumer='{consumer}';")

    def reserve():
        return (f"SELECT identity.reserve_recovery_admission({key},1,1,1,2,8,'{event_id(198)}',"
                f"decode('{envelope(ORG_A,198).hex()}','hex'),{args});")

    assert snapshot() == "1|1|f|1|0"
    for invalid in (resolve(review_id=199), resolve(generation=2), resolve(cursor=0), resolve(pin=NEW_PIN)):
        f.sql(a, invalid, fail="55000")
    f.sql(a, resolve(fence=0), fail="23514")
    f.sql(a, resolve(org=ORG_B), fail="23503")
    f.sql(a, "BEGIN ISOLATION LEVEL REPEATABLE READ; " + resolve(), fail="25000")
    for role in ("outbox_a_writer", "outbox_a_relay"):
        f.sql(a, resolve(), role=role, fail="42501")
        f.sql(a, "SELECT * FROM identity.recovery_resolution;", role=role, fail="42501")
    f.sql(a, "BEGIN; " + f"SELECT identity.record_recovery_incident({key},1,2,'gap',{args}); " + resolve(), fail="55000")
    f.sql(a, "BEGIN; " + f"UPDATE identity.recovery_checkpoint SET admission_event='{event_id(198)}',"
          f"admission_frame=decode('{envelope(ORG_A,198).hex()}','hex'),admission_sequence=2 "
          f"WHERE consumer='{consumer}'; " + resolve(), fail="55000")
    f.sql(a, "BEGIN; " + f"UPDATE identity.event_quarantine SET frame=decode('{envelope(ORG_A,195,b'changed').hex()}','hex') "
          f"WHERE consumer='{consumer}'; " + resolve(), fail="23505")
    f.sql(a, "BEGIN; " + f"DELETE FROM identity.recovery_journal WHERE consumer='{consumer}'; " + resolve(), fail="55000")
    assert snapshot() == "1|1|f|1|0"
    assert f.sql(a, "BEGIN; " + resolve() + " ROLLBACK;") == "sealed"
    assert snapshot() == "1|1|f|1|0"
    f.sql(a, reserve(), fail="55000")
    # Hold the successful resolution uncommitted. A separate producer
    # session must wait on the checkpoint row and then see the seal,
    # never the intermediate latch removal.
    first = subprocess.Popen(f.command(a), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE, text=True, bufsize=1)
    try:
        first.stdin.write("BEGIN; SET LOCAL statement_timeout='10s'; " + resolve() + "\n")
        first.stdin.flush()
        assert select.select([first.stdout], [], [], 10)[0], "resolution did not respond"
        assert first.stdout.readline().strip() == "sealed"
        assert snapshot() == "1|1|f|1|0"
        with ThreadPoolExecutor(max_workers=1) as pool:
            contender = pool.submit(
                f.sql, a, "SET application_name='resolution-admission-contender'; "
                "SET statement_timeout='10s'; " + reserve(), fail="55000")
            try:
                for _ in range(50):
                    if f.sql(a, """SELECT EXISTS(SELECT 1 FROM pg_stat_activity
                        WHERE application_name='resolution-admission-contender'
                          AND wait_event_type='Lock');""") == "t":
                        break
                    assert not contender.done(), "admission escaped checkpoint lock"
                    time.sleep(0.1)
                else:
                    raise AssertionError("admission did not reach checkpoint lock")
            finally:
                first.stdin.write("COMMIT;\n\\q\n")
                first.stdin.flush()
            assert first.wait(timeout=10) == 0, first.stderr.read()
            contender.result(timeout=15)
    finally:
        if first.poll() is None:
            first.kill()
            first.wait(timeout=10)
    assert snapshot() == "1|1|t|0|1"
    assert f.sql(a, resolve()) == "duplicate"
    f.sql(a, resolve(fence=199), fail="23505")
    f.sql(a, reserve(), fail="55000")
    assert f.sql(a, f"SELECT review_id,fence_id,generation,final_cursor FROM identity.recovery_resolution "
                    f"WHERE consumer='{consumer}';") == f"{event_id(196)}|{event_id(197)}|1|1"
    for operation in ("UPDATE identity.recovery_resolution SET final_cursor=final_cursor",
                      "DELETE FROM identity.recovery_resolution", "TRUNCATE identity.recovery_resolution CASCADE"):
        f.sql(a, operation + ";", fail="55000")
    f.sql(a, "TRUNCATE identity.recovery_resolution;", fail="0A000")
    assert f.sql(a, f"SELECT identity.rotate_recovery_checkpoint({key},1,{args},{new});") == "rotated"
    assert snapshot() == "2|0|f|0|1"
    f.sql(a, resolve(), fail="55000")
    reserve_new = (f"SELECT identity.reserve_recovery_admission({key},0,0,0,2,8,'{event_id(198)}',"
                   f"decode('{envelope(ORG_A,198).hex()}','hex'),{new});")
    def activate(review_id=196, fence=197, previous=1, cursor=1, pin=NEW_PIN, org=ORG_A):
        pins = ",".join(f"'{v}'" for v in pin)
        return (f"SELECT identity.activate_rotated_generation('{org}','{consumer}',"
                f"'{event_id(review_id)}','{event_id(fence)}',{previous},{cursor},{pins});")
    hold = f"SELECT identity.recovery_activation_pending({key},2);"
    assert f.sql(a, hold) == "t"
    f.sql(a, reserve_new, fail="55000")
    f.sql(a, f"SELECT identity.seal_recovery_checkpoint({key},0,{new});", fail="55000")
    for invalid in (activate(previous=2), activate(cursor=0), activate(pin=PIN)):
        f.sql(a, invalid, fail="55000")
    f.sql(a, activate(fence=0), fail="23514")
    f.sql(a, activate(fence=199), fail="23505")
    f.sql(a, activate(org=ORG_B), fail="23503")
    f.sql(a, "BEGIN ISOLATION LEVEL REPEATABLE READ; " + activate(), fail="25000")
    for role in ("outbox_a_writer", "outbox_a_relay"):
        f.sql(a, activate(), role=role, fail="42501")
        f.sql(a, "SELECT * FROM identity.recovery_activation;", role=role, fail="42501")
    f.sql(a, "BEGIN; " + f"SELECT identity.record_recovery_incident({key},0,0,'saturated',{new}); "
          + activate(), fail="55000")
    f.sql(a, "BEGIN; " + f"UPDATE identity.recovery_checkpoint SET admission_event='{event_id(198)}',"
          f"admission_frame=decode('{envelope(ORG_A,198).hex()}','hex'),admission_sequence=1 "
          f"WHERE consumer='{consumer}'; " + activate(), fail="55000")
    assert f.sql(a, "BEGIN; " + activate() + " ROLLBACK;") == "activated"
    assert f.sql(a, hold) == "t"
    f.sql(a, reserve_new, fail="55000")
    assert f.sql(a, activate()) == "activated"
    assert f.sql(a, activate()) == "duplicate"
    f.sql(a, activate(review_id=199), fail="23505")
    assert f.sql(a, hold) == "f"
    old_incident=(f"INSERT INTO identity.recovery_incident(organization_id,consumer,generation,reason,observed_cursor,observed_high) "
                  f"VALUES ({key},1,'saturated',1,1); ")
    old_journal=(f"INSERT INTO identity.recovery_journal(organization_id,consumer,generation,advisory_sequence,event_id,stream_sequence,frame,outcome) "
                 f"SELECT organization_id,consumer,1,1,event_ids[1]::uuid,1,decode(frames_hex[1],'hex'),outcomes[1] "
                 f"FROM identity.recovery_review WHERE consumer='{consumer}'; ")
    old_floor=f"UPDATE identity.recovery_retired SET admission_floor=2 WHERE consumer='{consumer}'; "
    for drift in (old_incident,old_journal,old_floor):
        assert f.sql(a,"BEGIN; "+drift+hold+" ROLLBACK;")=="t"
        f.sql(a,"BEGIN; "+drift+activate(),fail="55000")
        f.sql(a,"BEGIN; "+drift+reserve_new,fail="55000")
    assert f.sql(a, "BEGIN; " + reserve_new + " ROLLBACK;") == "1"
    assert f.sql(a, f"SELECT generation,previous_generation,review_id,fence_id FROM identity.recovery_activation "
                    f"WHERE consumer='{consumer}';") == f"2|1|{event_id(196)}|{event_id(197)}"
    for operation in ("UPDATE identity.recovery_activation SET generation=generation",
                      "DELETE FROM identity.recovery_activation", "TRUNCATE identity.recovery_activation"):
        f.sql(a, operation + ";", fail="55000")
    assert f.sql(a, f"SELECT count(*) FROM identity.recovery_review WHERE consumer='{consumer}';") == "1"
    assert f.sql(a, f"SELECT count(*) FROM identity.event_quarantine WHERE consumer='{consumer}';") == "1"
    assert f.sql(b, "SELECT count(*) FROM identity.recovery_resolution;") == "0"
    print("Atomic saturation resolution, seal, rollback, replay, audit and explicit rotation verified.")


def admission_contract(f):
    a, b = "outbox_a", "outbox_b"
    consumer = "admission-projection"
    key = f"'{ORG_A}','{consumer}'"
    args = ",".join(f"'{v}'" for v in PIN)
    new = ",".join(f"'{v}'" for v in NEW_PIN)
    for db, org in ((a, ORG_A), (b, ORG_B)):
        f.sql(db, f"INSERT INTO identity.recovery_checkpoint(organization_id,consumer,events_created,exhaustion_created,consumer_created) VALUES ('{org}','{consumer}',{args});")

    def reserve(number=161, source_high=0, source_count=0, source_slots=2, budget=8, cursor=0, org=ORG_A, pin=PIN, payload=b"fixture"):
        values = ",".join(f"'{v}'" for v in pin)
        return (f"identity.reserve_recovery_admission('{org}','{consumer}',{cursor},{source_high},"
                f"{source_count},{source_slots},{budget},'{event_id(number)}',"
                f"decode('{envelope(org, number, payload).hex()}','hex'),{values})")

    def confirm(number=161, sequence=1, org=ORG_A, pin=PIN, payload=b"fixture"):
        values = ",".join(f"'{v}'" for v in pin)
        return (f"identity.confirm_recovery_admission('{org}','{consumer}',"
                f"'{event_id(number)}',decode('{envelope(org, number, payload).hex()}','hex'),"
                f"{sequence},{values})")

    def state(db):
        return f.sql(db, f"SELECT admission_floor,coalesce(admission_sequence,0),admission_event IS NOT NULL "
                         f"FROM identity.recovery_checkpoint WHERE consumer='{consumer}';")

    def seal(final=0):
        return f"SELECT identity.seal_recovery_checkpoint({key},{final},{args});"

    assert state(a) == "0|0|f"
    assert f.sql(a, "BEGIN; SELECT " + reserve() + "; ROLLBACK;") == "1"
    assert state(a) == "0|0|f"
    for call in (reserve(source_slots=0), reserve(source_count=1, budget=1),
                 reserve(source_high=-1), reserve(source_high=0, source_count=1),
                 reserve(source_high=9223372036854775807)):
        f.sql(a, "SELECT " + call + ";", fail="23514")
    f.sql(a, "SELECT " + reserve(cursor=1) + ";", fail="55000")
    f.sql(a, "SELECT " + reserve(org=ORG_B) + ";", fail="23503")
    f.sql(a, "SELECT " + reserve(pin=NEW_PIN) + ";", fail="55000")

    # Two independent SQL sessions contend on the checkpoint row. The winner
    # commits a reservation and disconnects without confirming any publish.
    first = subprocess.Popen(f.command(a), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE, text=True, bufsize=1)
    try:
        first.stdin.write("BEGIN; SELECT " + reserve() + ";\n")
        first.stdin.flush()
        assert select.select([first.stdout], [], [], 10)[0]
        assert first.stdout.readline().strip() == "1"
        with ThreadPoolExecutor(max_workers=1) as pool:
            second = pool.submit(f.sql, a, "SET application_name='admission-contender'; "
                                 "SET statement_timeout='10s'; SELECT " + reserve(162) + ";", fail="55000")
            try:
                for _ in range(50):
                    if f.sql(a, """SELECT EXISTS(SELECT 1 FROM pg_stat_activity
                        WHERE application_name='admission-contender' AND wait_event_type='Lock');""") == "t":
                        break
                    assert not second.done()
                    time.sleep(0.1)
                else:
                    raise AssertionError("admission contender did not wait")
            finally:
                first.stdin.write("COMMIT;\n\\q\n")
                first.stdin.flush()
                assert first.wait(timeout=10) == 0, first.stderr.read()
            second.result(timeout=15)
    finally:
        if first.poll() is None:
            first.kill()
            first.wait(timeout=10)
    assert state(a) == "0|1|t"
    assert state(b) == "0|0|f"
    f.sql(a, "SELECT " + reserve() + ";", fail="55000")
    f.sql(a, seal(), fail="55000")
    f.sql(a, "SELECT " + confirm(162) + ";", fail="23505")
    f.sql(a, "SELECT " + confirm(sequence=2) + ";", fail="23505")
    f.sql(a, "SELECT " + confirm(payload=b"changed") + ";", fail="23505")
    f.sql(a, "SELECT " + confirm(pin=NEW_PIN) + ";", fail="55000")
    # Trusted fixture fault injection only: a conflicting occupied-sequence
    # audit must prevent confirmation, even with an otherwise exact reservation.
    opposite = (f"INSERT INTO identity.admission_cancellation(organization_id,consumer,generation,source_sequence,"
                f"pending_event,pending_frame,occupied_event,occupied_frame,events_created,exhaustion_created,consumer_created) "
                f"VALUES({key},1,1,'{event_id(161)}',decode('{envelope(ORG_A,161).hex()}','hex'),"
                f"'{event_id(162)}',decode('{envelope(ORG_A,162).hex()}','hex'),{args});")
    f.sql(a, "BEGIN; " + opposite + " SELECT " + confirm() + ";", fail="55000")
    assert state(a) == "0|1|t"
    assert f.sql(a, "BEGIN; SELECT " + confirm() + "; ROLLBACK;") == "confirmed"
    assert state(a) == "0|1|t"
    assert f.sql(a, f"SELECT count(*) FROM identity.admission_confirmation WHERE consumer='{consumer}';") == "0"
    assert f.sql(a, "SELECT " + confirm() + ";") == "confirmed"
    assert state(a) == "1|0|f"
    assert f.sql(a, f"SELECT generation,source_sequence,event_id FROM identity.admission_confirmation WHERE consumer='{consumer}';") == "1|1|" + event_id(161)
    assert f.sql(a, f"SELECT count(*) FROM identity.held_admission_confirmation WHERE consumer='{consumer}';") == "0"
    for operation in ("UPDATE identity.admission_confirmation SET source_sequence=source_sequence",
                      "DELETE FROM identity.admission_confirmation","TRUNCATE identity.admission_confirmation CASCADE"):
        f.sql(a, operation + ";", fail="55000")
    # Bare TRUNCATE now also encounters the receipt foreign key.
    f.sql(a, "TRUNCATE identity.admission_confirmation;", fail="0A000")
    for role in ("outbox_a_writer", "outbox_a_relay"):
        f.sql(a,"SELECT * FROM identity.admission_confirmation;",role=role,fail="42501")
    f.sql(a, "SELECT " + confirm() + ";", fail="55000")
    f.sql(a, "SELECT " + reserve(162) + ";", fail="55000")
    assert f.sql(a, "SELECT " + reserve(162, source_high=1, source_count=1, source_slots=1) + ";") == "2"
    assert f.sql(a, f"SELECT identity.record_recovery_incident({key},0,1,'saturated',{args});") == "recorded"
    # Allow confirmation of the already admitted event while latched.
    assert f.sql(a, "SELECT " + confirm(162, sequence=2) + ";") == "confirmed"
    f.sql(a, "SELECT " + reserve(163, source_high=2, source_count=1, source_slots=1) + ";", fail="55000")
    assert state(a) == "2|0|f"
    assert f.sql(b, "SELECT " + reserve(org=ORG_B) + ";") == "1"
    assert f.sql(b, "SELECT " + confirm(org=ORG_B) + ";") == "confirmed"
    assert f.sql(b, f"SELECT identity.seal_recovery_checkpoint('{ORG_B}','{consumer}',0,{args});") == "sealed"
    f.sql(b, "SELECT " + reserve(org=ORG_B, source_high=1) + ";", fail="55000")
    assert f.sql(b, f"SELECT identity.rotate_recovery_checkpoint('{ORG_B}','{consumer}',0,{args},{new});") == "rotated"
    assert state(b) == "0|0|f"
    f.sql(b, "SELECT " + reserve(org=ORG_B) + ";", fail="55000")
    for role in ("outbox_a_writer", "outbox_a_relay"):
        for call in (reserve(), confirm()):
            f.sql(a, "SELECT " + call + ";", role=role, fail="42501")
    print("Durable exclusive admission, concurrent wait, uncertain hold and monotonic source fence verified.")




def cancellation_contract(f):
    a, b = "outbox_a", "outbox_b"
    consumer = "cancellation-projection"
    key = f"'{ORG_A}','{consumer}'"
    args = ",".join(f"'{v}'" for v in PIN)
    for db, org in ((a, ORG_A), (b, ORG_B)):
        f.sql(db, f"INSERT INTO identity.recovery_checkpoint(organization_id,consumer,events_created,exhaustion_created,consumer_created) VALUES ('{org}','{consumer}',{args});")

    def frame(org, number, payload=b"fixture"):
        return f"decode('{envelope(org, number, payload).hex()}','hex')"

    def reserve(number=181, high=0):
        return f"SELECT identity.reserve_recovery_admission({key},0,{high},{high},1,8,'{event_id(number)}',{frame(ORG_A, number)},{args});"

    def cancel(number=181, occupied=182, seq=1, org=ORG_A, pin=PIN, occupied_org=ORG_A, payload=b"fixture"):
        values = ",".join(f"'{v}'" for v in pin)
        return (f"SELECT identity.cancel_fenced_admission('{org}','{consumer}',"
                f"'{event_id(number)}',{frame(org, number)},{seq},"
                f"'{event_id(occupied)}',{frame(occupied_org, occupied, payload)},{values});")

    def state(db):
        return f.sql(db, f"SELECT admission_floor,coalesce(admission_sequence,0),admission_event IS NOT NULL FROM identity.recovery_checkpoint WHERE consumer='{consumer}';")

    f.sql(a, cancel(), fail="55000")
    assert f.sql(a, reserve()) == "1"
    f.sql(a, cancel(occupied=181), fail="23514")
    f.sql(a, cancel(occupied=181, payload=b"changed"), fail="23514")
    f.sql(a, cancel(occupied_org=ORG_B), fail="23514")
    f.sql(a, cancel(number=183), fail="23505")
    f.sql(a, cancel(seq=2), fail="23505")
    f.sql(a, cancel(pin=NEW_PIN), fail="55000")
    f.sql(b, cancel(), fail="23503")
    opposite = (f"INSERT INTO identity.admission_confirmation(organization_id,consumer,generation,source_sequence,"
                f"event_id,frame,events_created,exhaustion_created,consumer_created) "
                f"VALUES({key},1,1,'{event_id(181)}',{frame(ORG_A,181)},{args});")
    f.sql(a, "BEGIN; " + opposite + " " + cancel(), fail="55000")
    assert state(a) == "0|1|t"
    assert f.sql(a, "BEGIN; " + cancel() + " ROLLBACK;") == "cancelled"
    assert state(a) == "0|1|t"
    assert f.sql(a, "SELECT count(*) FROM identity.admission_cancellation;") == "0"
    assert f.sql(a, cancel()) == "cancelled"
    assert state(a) == "1|0|f" and state(b) == "0|0|f"
    assert f.sql(a, "SELECT generation,source_sequence,pending_event,occupied_event FROM identity.admission_cancellation;") == "1|1|" + event_id(181) + "|" + event_id(182)
    f.sql(a, cancel(), fail="55000")
    f.sql(a, reserve(183), fail="55000")
    assert f.sql(a, reserve(183, high=1)) == "2"
    f.sql(a, cancel(), fail="23505")
    assert state(a) == "1|2|t"
    assert f.sql(a, cancel(number=183, occupied=184, seq=2)) == "cancelled"
    assert state(a) == "2|0|f"
    assert f.sql(a, "SELECT count(*) FROM identity.admission_cancellation;") == "2"
    for operation in ("UPDATE identity.admission_cancellation SET source_sequence=source_sequence",
                      "DELETE FROM identity.admission_cancellation","TRUNCATE identity.admission_cancellation CASCADE"):
        f.sql(a, operation + ";", fail="55000")
    f.sql(a, "TRUNCATE identity.admission_cancellation;", fail="0A000")
    for role in ("outbox_a_writer", "outbox_a_relay"):
        f.sql(a, cancel(), role=role, fail="42501")
        f.sql(a, "SELECT * FROM identity.admission_cancellation;", role=role, fail="42501")
    print("Occupied-sequence cancellation, exact audit, rollback and stale reservation refusal verified.")



def maintenance_hold_contract(f):
    a = "outbox_a"
    consumer = "maintenance-hold-projection"
    key = f"'{ORG_A}','{consumer}'"
    old = ",".join(f"'{v}'" for v in PIN)
    new = ",".join(f"'{v}'" for v in NEW_PIN)
    hold_id = event_id(247)
    f.sql(a, f"INSERT INTO identity.recovery_checkpoint(organization_id,consumer,events_created,exhaustion_created,consumer_created) VALUES ({key},{old});")

    def opening(id=hold_id, generation=1, pin=PIN, org=ORG_A):
        pins = ",".join(f"'{v}'" for v in pin)
        return f"SELECT identity.open_maintenance_hold('{org}','{consumer}','{id}',{generation},{pins});"

    def held():
        return f.sql(a,f"SELECT coalesce(maintenance_hold_id::text,'none') FROM identity.recovery_checkpoint WHERE consumer='{consumer}';")

    def reserve(pin=PIN, high=0):
        pins = ",".join(f"'{v}'" for v in pin)
        return (f"SELECT identity.reserve_recovery_admission({key},0,{high},{high},2,8,'{event_id(248)}',"
                f"decode('{envelope(ORG_A,248).hex()}','hex'),{pins});")

    def confirm_held(id=hold_id,generation=1,pin=PIN,org=ORG_A,n=248,sequence=1):
        pins=",".join(f"'{v}'" for v in pin)
        return (f"SELECT identity.confirm_held_recovery_admission('{org}','{consumer}','{id}',{generation},"
                f"'{event_id(n)}',decode('{envelope(ORG_A,n).hex()}','hex'),{sequence},{pins});")
    assert held()=="none"
    f.sql(a,opening(id=event_id(0)),fail="23514")
    f.sql(a,opening(generation=2),fail="55000")
    f.sql(a,opening(pin=NEW_PIN),fail="55000")
    f.sql(a,opening(org=ORG_B),fail="23503")
    f.sql(a,"BEGIN ISOLATION LEVEL REPEATABLE READ; "+opening(),fail="25000")
    for role in ("outbox_a_writer","outbox_a_relay"):
        f.sql(a,opening(),role=role,fail="42501")
        f.sql(a,"SELECT * FROM identity.maintenance_hold;",role=role,fail="42501")
    assert f.sql(a,"BEGIN; "+opening()+" ROLLBACK;")=="held"
    assert held()=="none"
    assert f.sql(a,reserve())=="1"
    f.sql(a,confirm_held(),fail="55000")
    assert f.sql(a,opening())=="held"

    def missing_review(id=event_id(246),hold=hold_id,generation=1,sequence=1,high=0,
                       org=ORG_A,n=248,pin=PIN,intent=False,terminal="missing"):
        pins=",".join(f"'{v}'" for v in pin)
        return (f"SELECT identity.record_held_missing_publication_review('{org}','{consumer}','{id}',"
                f"'{hold}',{generation},{sequence},{high},'{event_id(n)}',"
                f"decode('{envelope(ORG_A,n).hex()}','hex'),{str(intent).lower()},'{terminal}',{pins});")

    for bad in (missing_review(hold=event_id(249)),missing_review(generation=2),
                missing_review(pin=NEW_PIN),missing_review(n=249),
                missing_review(intent=True),missing_review(terminal="applied")):
        f.sql(a,bad,fail="55000")
    f.sql(a,missing_review(org=ORG_B),fail="23503")
    f.sql(a,missing_review(high=-1),fail="23514")
    f.sql(a,missing_review(id=event_id(0)),fail="23514")
    f.sql(a,"BEGIN ISOLATION LEVEL REPEATABLE READ; "+missing_review(),fail="25000")
    for role in ("outbox_a_writer","outbox_a_relay"):
        f.sql(a,missing_review(),role=role,fail="42501")
        f.sql(a,"SELECT * FROM identity.held_missing_publication_review;",role=role,fail="42501")
    assert f.sql(a,"BEGIN; "+missing_review()+" ROLLBACK;")=="recorded"
    assert f.sql(a,f"SELECT count(*) FROM identity.held_missing_publication_review WHERE consumer='{consumer}';")=="0"
    contradictory=(f"INSERT INTO identity.admission_confirmation(organization_id,consumer,generation,source_sequence,"
        f"event_id,frame,events_created,exhaustion_created,consumer_created) VALUES ({key},1,1,"
        f"'{event_id(248)}',decode('{envelope(ORG_A,248).hex()}','hex'),{old}); ")
    f.sql(a,"BEGIN; "+contradictory+missing_review(),fail="55000")
    assert f.sql(a,missing_review())=="recorded"
    assert f.sql(a,missing_review())=="duplicate"
    f.sql(a,missing_review(high=1),fail="23505")
    for bad in (confirm_held(id=event_id(249)),confirm_held(generation=2),confirm_held(pin=NEW_PIN)):
        f.sql(a,bad,fail="55000")
    f.sql(a,confirm_held(n=249),fail="23505")
    f.sql(a,confirm_held(sequence=2),fail="23505")
    f.sql(a,confirm_held(org=ORG_B),fail="23503")
    f.sql(a,"BEGIN ISOLATION LEVEL REPEATABLE READ; "+confirm_held(),fail="25000")
    for role in ("outbox_a_writer","outbox_a_relay"):
        f.sql(a,confirm_held(),role=role,fail="42501")
    assert f.sql(a,"BEGIN; "+confirm_held()+" ROLLBACK;")=="confirmed"
    assert f.sql(a,f"SELECT count(*) FROM identity.admission_confirmation WHERE consumer='{consumer}';")=="0"
    assert f.sql(a,f"SELECT count(*) FROM identity.held_admission_confirmation WHERE consumer='{consumer}';")=="0"
    for role in ("outbox_a_writer","outbox_a_relay"):
        f.sql(a,"SELECT * FROM identity.held_admission_confirmation;",role=role,fail="42501")
    assert held()==hold_id
    assert held()==hold_id
    assert f.sql(a,opening())=="duplicate"
    f.sql(a,opening(id=event_id(249)),fail="23505")
    def intent(id=hold_id,generation=1,cursor=0,sequence=1,org=ORG_A,pin=PIN):
        pins=",".join(f"'{v}'" for v in pin)
        return (f"SELECT identity.authorize_pending_replay('{org}','{consumer}','{id}',{generation},{cursor},{sequence},"
                f"'{event_id(248)}',decode('{envelope(ORG_A,248).hex()}','hex'),{pins});")

    for invalid in (intent(id=event_id(249)),intent(generation=2),intent(cursor=1),intent(sequence=2),intent(pin=NEW_PIN)):
        f.sql(a,invalid,fail="55000")
    f.sql(a,intent(org=ORG_B),fail="23503")
    for role in ("outbox_a_writer","outbox_a_relay"):
        f.sql(a,intent(),role=role,fail="42501")
        f.sql(a,"SELECT * FROM identity.pending_replay_intent;",role=role,fail="42501")
    assert f.sql(a,"BEGIN; "+intent()+" ROLLBACK;")=="authorized"
    assert f.sql(a,f"SELECT count(*) FROM identity.pending_replay_intent WHERE consumer='{consumer}';")=="0"
    assert f.sql(a,intent())=="authorized"
    assert f.sql(a,"BEGIN; "+confirm_held()+" ROLLBACK;")=="confirmed"
    f.sql(a,intent(),fail="55000")
    assert f.sql(a,f"SELECT count(*) FROM identity.pending_replay_intent WHERE consumer='{consumer}';")=="1"
    for operation in ("UPDATE identity.pending_replay_intent SET generation=generation","DELETE FROM identity.pending_replay_intent","TRUNCATE identity.pending_replay_intent"):
        f.sql(a,operation+";",fail="55000")
    # Fault injection after durable intent: neither finalization path may
    # choose a different pending frame or ignore the original active hold.
    altered=f"UPDATE identity.recovery_checkpoint SET admission_event='{event_id(249)}',admission_frame=decode('{envelope(ORG_A,249).hex()}','hex') WHERE consumer='{consumer}'; "
    pointer=f"UPDATE identity.recovery_checkpoint SET maintenance_hold_id=NULL WHERE consumer='{consumer}'; "
    def confirmation(n):
        return f"SELECT identity.confirm_recovery_admission({key},'{event_id(n)}',decode('{envelope(ORG_A,n).hex()}','hex'),1,{old});"
    def cancellation(n):
        return (f"SELECT identity.cancel_fenced_admission({key},'{event_id(n)}',decode('{envelope(ORG_A,n).hex()}','hex'),1,"
                f"'{event_id(250)}',decode('{envelope(ORG_A,250).hex()}','hex'),{old});")
    for drift,n in ((altered,249),(pointer,248)):
        for operation in (confirmation(n),cancellation(n)):
            f.sql(a,"BEGIN; "+drift+operation,fail="55000")
    lost=f"UPDATE identity.recovery_checkpoint SET admission_event=NULL,admission_frame=NULL,admission_sequence=NULL WHERE consumer='{consumer}'; "
    shifted=f"UPDATE identity.recovery_checkpoint SET admission_sequence=2 WHERE consumer='{consumer}'; "
    for operation in (f"SELECT identity.seal_recovery_checkpoint({key},0,{old});",
                      f"SELECT identity.release_maintenance_hold({key},'{hold_id}',1,{old});"):
        f.sql(a,"BEGIN; "+lost+operation,fail="55000")
    f.sql(a,"BEGIN; "+shifted+confirmation(248).replace(f",1,{old});",f",2,{old});"),fail="55000")
    f.sql(a,"BEGIN; "+shifted+intent(sequence=2),fail="55000")
    f.sql(a,"BEGIN; "+lost+f"UPDATE identity.recovery_checkpoint SET sealed=true WHERE consumer='{consumer}'; "+
          f"SELECT identity.rotate_recovery_checkpoint({key},0,{old},{new});",fail="55000")
    # Simulate both a lost reservation and a forged release in rollback.
    released=(f"INSERT INTO identity.maintenance_release(organization_id,consumer,hold_id,generation,"
              f"events_created,exhaustion_created,consumer_created) VALUES ({key},'{hold_id}',1,{old}); ")
    f.sql(a,"BEGIN; "+lost+released+pointer+reserve(),fail="55000")
    # Previously reserved publication may still be reconciled, but no
    # new reservation can enter while the hold is active.
    assert f.sql(a,f"SELECT identity.confirm_recovery_admission({key},'{event_id(248)}',decode('{envelope(ORG_A,248).hex()}','hex'),1,{old});")=="confirmed"
    f.sql(a,reserve(high=1),fail="55000")
    assert f.sql(a,f"SELECT identity.seal_recovery_checkpoint({key},0,{old});")=="sealed"
    assert f.sql(a,f"SELECT identity.rotate_recovery_checkpoint({key},0,{old},{new});")=="rotated"
    assert held()==hold_id
    f.sql(a,reserve(pin=NEW_PIN),fail="55000")
    assert f.sql(a,f"SELECT generation,hold_id FROM identity.maintenance_hold WHERE consumer='{consumer}';")=="1|"+hold_id
    for operation in ("UPDATE identity.maintenance_hold SET generation=generation","DELETE FROM identity.maintenance_hold","TRUNCATE identity.maintenance_hold CASCADE"):
        f.sql(a,operation+";",fail="55000")
    def release(id=hold_id,generation=2,pin=NEW_PIN,org=ORG_A):
        pins=",".join(f"'{v}'" for v in pin)
        return f"SELECT identity.release_maintenance_hold('{org}','{consumer}','{id}',{generation},{pins});"

    # Owner fault injection is transactional: do not repair or persist drift.
    clear_pointer=f"UPDATE identity.recovery_checkpoint SET maintenance_hold_id=NULL WHERE consumer='{consumer}'; "
    for operation in (reserve(pin=NEW_PIN),opening(id=event_id(249),generation=2,pin=NEW_PIN),release()):
        f.sql(a,"BEGIN; "+clear_pointer+operation,fail="55000")
        assert held()==hold_id
    orphan=(f"INSERT INTO identity.maintenance_hold(organization_id,consumer,hold_id,generation,"
            f"events_created,exhaustion_created,consumer_created) VALUES ({key},'{event_id(249)}',2,{new}); ")
    f.sql(a,"BEGIN; "+orphan+release(),fail="55000")
    assert held()==hold_id
    assert f.sql(a,f"SELECT count(*) FROM identity.maintenance_hold WHERE consumer='{consumer}';")=="1"
    assert f.sql(a,f"SELECT count(*) FROM identity.maintenance_release WHERE consumer='{consumer}';")=="0"

    f.sql(a,release(id=event_id(0)),fail="23514")
    f.sql(a,release(generation=1,pin=PIN),fail="55000")
    f.sql(a,release(pin=PIN),fail="55000")
    f.sql(a,release(org=ORG_B),fail="23503")
    f.sql(a,release(id=event_id(249)),fail="23505")
    f.sql(a,"BEGIN ISOLATION LEVEL REPEATABLE READ; "+release(),fail="25000")
    f.sql(a,"BEGIN; "+f"SELECT identity.record_recovery_incident({key},0,0,'saturated',{new}); "+release(),fail="55000")
    f.sql(a,"BEGIN; "+f"UPDATE identity.recovery_checkpoint SET admission_event='{event_id(248)}',"
          f"admission_frame=decode('{envelope(ORG_A,248).hex()}','hex'),admission_sequence=1 WHERE consumer='{consumer}'; "+release(),fail="55000")
    assert f.sql(a,"BEGIN; "+release()+" ROLLBACK;")=="released"
    assert held()==hold_id
    f.sql(a,reserve(pin=NEW_PIN),fail="55000")
    assert f.sql(a,release())=="released"
    assert f.sql(a,release())=="duplicate"
    assert held()=="none"
    assert f.sql(a,"BEGIN; "+reserve(pin=NEW_PIN)+" ROLLBACK;")=="1"
    assert f.sql(a,f"SELECT generation,hold_id FROM identity.maintenance_release WHERE consumer='{consumer}';")=="2|"+hold_id
    for role in ("outbox_a_writer","outbox_a_relay"):
        f.sql(a,release(),role=role,fail="42501")
        f.sql(a,"SELECT * FROM identity.maintenance_release;",role=role,fail="42501")
    for operation in ("UPDATE identity.maintenance_release SET generation=generation","DELETE FROM identity.maintenance_release","TRUNCATE identity.maintenance_release"):
        f.sql(a,operation+";",fail="55000")
    f.sql(a,opening(generation=2,pin=NEW_PIN),fail="23505")
    assert f.sql(a,opening(id=event_id(249),generation=2,pin=NEW_PIN))=="held"
    f.sql(a,release(),fail="23505")
    assert held()==event_id(249)
    assert f.sql(a,release(id=event_id(249)))=="released"
    # An independent contender cannot observe an uncommitted hold transition.
    concurrent_id=event_id(252)

    def contend(transition, expected, before, commit, denied):
        first = subprocess.Popen(f.command(a), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                 stderr=subprocess.PIPE, text=True, bufsize=1)
        try:
            first.stdin.write("BEGIN; "+transition+"\n")
            first.stdin.flush()
            assert select.select([first.stdout], [], [], 10)[0]
            assert first.stdout.readline().strip()==expected
            assert held()==before
            with ThreadPoolExecutor(max_workers=1) as pool:
                second=pool.submit(f.sql,a,"SET application_name='maintenance-admission-contender'; "
                                   "SET statement_timeout='10s'; BEGIN; "+reserve(pin=NEW_PIN)+" ROLLBACK;",
                                   fail="55000" if denied else None)
                try:
                    for _ in range(50):
                        if f.sql(a,"""SELECT EXISTS(SELECT 1 FROM pg_stat_activity
                          WHERE application_name='maintenance-admission-contender' AND wait_event_type='Lock');""")=="t":
                            break
                        assert not second.done()
                        time.sleep(0.1)
                    else:
                        raise AssertionError("maintenance admission contender did not wait")
                finally:
                    first.stdin.write(("COMMIT;" if commit else "ROLLBACK;")+"\n\\q\n")
                    first.stdin.flush()
                    assert first.wait(timeout=10)==0,first.stderr.read()
                result=second.result(timeout=15)
                if not denied:
                    assert result=="1"
        finally:
            if first.poll() is None:
                first.kill()
                first.wait(timeout=10)

    contend(opening(id=concurrent_id,generation=2,pin=NEW_PIN),"held","none",True,True)
    assert held()==concurrent_id
    contend(release(id=concurrent_id),"released",concurrent_id,False,True)
    assert held()==concurrent_id
    assert f.sql(a,f"SELECT count(*) FROM identity.maintenance_release WHERE hold_id='{concurrent_id}';")=="0"
    contend(release(id=concurrent_id),"released",concurrent_id,True,False)
    assert held()=="none"
    assert f.sql(a,f"SELECT count(*) FROM identity.maintenance_release WHERE hold_id='{concurrent_id}';")=="1"
    print("Cross-generation maintenance hold, audited release and actual concurrent admission wait verified.")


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
        checkpoint_contract(f)
        rotation_contract(f)
        retention_contract(f)
        incident_contract(f)
        saturation_review_contract(f)
        gap_review_contract(f)
        gap_range_contract(f)
        mixed_gap_manifest_contract(f)
        saturation_resolution_contract(f)
        admission_contract(f)
        cancellation_contract(f)
        maintenance_hold_contract(f)
        rust_contract(f)
    finally:
        subprocess.run(["docker", "rm", "-f", "-v", cid], check=False,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


if __name__ == "__main__":
    main()
