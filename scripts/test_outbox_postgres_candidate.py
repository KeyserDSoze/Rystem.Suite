#!/usr/bin/env python3
"""Real disposable PostgreSQL outbox contract; no production DB access."""
from pathlib import Path
import subprocess
import time

ROOT = Path(__file__).resolve().parents[1]
ORG_A = "02020202-0202-0202-0202-020202020202"
ORG_B = "03030303-0303-0303-0303-030303030303"


def event_id(n):
    h = f"{n:02x}" * 16
    return f"{h[:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:]}"


def envelope(org, n, payload=b"fixture"):
    import struct
    kind = b"organization-updated"
    return (b"RSE\x01" + bytes([n]) * 16 + bytes.fromhex(org.replace("-", ""))
            + struct.pack(">BBHQI", 1, len(kind), 1, 100, len(payload)) + kind + payload)


def insert(org, n, payload=b"fixture"):
    frame = envelope(org, n, payload).hex()
    return (f"INSERT INTO identity.event_outbox(organization_id,event_id,frame) "
            f"VALUES ('{org}','{event_id(n)}',decode('{frame}','hex'));")

class Fixture:
    def __init__(self, cid):
        self.cid = cid

    def command(self, db, owner=True):
        return ["docker", "exec", "-i", "-e",
                "PGPASSWORD=fixture-outbox-owner" if owner else "PGPASSWORD=fixture-outbox-bootstrap",
                self.cid, "psql", "-X", "-h", "127.0.0.1",
                "-U", "outbox_fixture_owner" if owner else "postgres",
                "-d", db, "-Atq", "-v", "ON_ERROR_STOP=1"]

    def sql(self, db, statement, *, owner=True, fail=None):
        result = subprocess.run(self.command(db, owner), input=statement,
                                text=True, capture_output=True, timeout=15)
        if fail is not None:
            assert result.returncode != 0 and fail in result.stderr, result.stderr
            return
        assert result.returncode == 0, result.stderr
        return result.stdout.strip()

    def bootstrap(self):
        self.sql("postgres", """
            CREATE ROLE outbox_fixture_owner LOGIN PASSWORD 'fixture-outbox-owner'
                NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
            CREATE DATABASE outbox_a OWNER outbox_fixture_owner;
            CREATE DATABASE outbox_b OWNER outbox_fixture_owner;
            REVOKE ALL ON DATABASE outbox_a FROM PUBLIC;
            REVOKE ALL ON DATABASE outbox_b FROM PUBLIC;
        """, owner=False)
        for db, org in (("outbox_a", ORG_A), ("outbox_b", ORG_B)):
            self.sql(db, f"""
                CREATE SCHEMA r_suite;
                CREATE SCHEMA identity;
                CREATE TABLE r_suite.organization_identity(
                    singleton boolean PRIMARY KEY CHECK(singleton),
                    organization_id uuid NOT NULL UNIQUE);
                INSERT INTO r_suite.organization_identity VALUES(true,'{org}');
                CREATE TABLE identity.settings(key text PRIMARY KEY, value text NOT NULL);
            """)
            self.sql(db, (ROOT / "probes/postgres-outbox/schema.sql").read_text())

    def claim(self, db, org, seconds=30):
        return self.sql(db, f"SELECT event_id, generation, encode(frame,'hex') "
                            f"FROM identity.claim_outbox('{org}',{seconds});")

    def count(self, db, expression):
        return self.sql(db, f"SELECT {expression};")


def contract(f):
    a, b = "outbox_a", "outbox_b"
    # Domain effect and event both disappear on rollback, both survive commit.
    effect = "INSERT INTO identity.settings VALUES('setting','new');"
    f.sql(a, "BEGIN;" + effect + insert(ORG_A, 1) + "ROLLBACK;")
    assert f.count(a, "(SELECT count(*) FROM identity.settings)") == "0"
    assert f.count(a, "(SELECT count(*) FROM identity.event_outbox)") == "0"
    f.sql(a, "BEGIN;" + effect + insert(ORG_A, 1) + "COMMIT;")
    assert f.count(a, "(SELECT count(*) FROM identity.settings)") == "1"
    assert f.count(a, "(SELECT count(*) FROM identity.event_outbox)") == "1"
    f.sql(a, insert(ORG_A, 1, b"changed"), fail="duplicate key")
    f.sql(a, insert(ORG_B, 3), fail="foreign key")
    wrong_app = bytearray(envelope(ORG_A, 3))
    wrong_app[36] = 2
    f.sql(a, f"INSERT INTO identity.event_outbox(organization_id,event_id,frame) "
             f"VALUES('{ORG_A}','{event_id(3)}',decode('{wrong_app.hex()}','hex'));",
          fail="check constraint")
    assert f.claim(a, ORG_B) == ""
    f.sql(b, insert(ORG_B, 1))
    assert f.count(b, "(SELECT count(*) FROM identity.event_outbox)") == "1"
    f.sql(a, insert(ORG_A, 2))

    # Hold one real claim uncommitted. Another session must skip that row,
    # claim another event, and commit without waiting for the first.
    session = subprocess.Popen(f.command(a), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, text=True, bufsize=1)
    try:
        session.stdin.write("BEGIN; SET LOCAL statement_timeout='5s'; "
                            f"SELECT event_id,generation FROM identity.claim_outbox('{ORG_A}',30);\n")
        session.stdin.flush()
        first = session.stdout.readline().strip()
        assert first == f"{event_id(1)}|1", first
        second = f.claim(a, ORG_A)
        assert second == f"{event_id(2)}|1|{envelope(ORG_A, 2).hex()}", second
        session.stdin.write("ROLLBACK;\n\\q\n")
        session.stdin.flush()
        assert session.wait(timeout=10) == 0
    finally:
        if session.poll() is None:
            session.kill()
            session.wait(timeout=10)

    first = f.claim(a, ORG_A)
    assert first == f"{event_id(1)}|1|{envelope(ORG_A, 1).hex()}", first
    assert f.claim(a, ORG_A) == ""
    # Simulate lease expiry using the fixture owner, without sleeping or
    # exposing a caller-supplied clock to the candidate functions.
    f.sql(a, f"UPDATE identity.event_outbox SET lease_until=clock_timestamp()-interval '1 second' "
             f"WHERE event_id='{event_id(1)}';")
    assert f.sql(a, f"SELECT identity.complete_outbox('{ORG_A}','{event_id(1)}',1,42);") == "f"
    reclaimed = f.claim(a, ORG_A)
    assert reclaimed == f"{event_id(1)}|2|{envelope(ORG_A, 1).hex()}", reclaimed
    for org, generation in ((ORG_A, 1), (ORG_B, 2)):
        assert f.sql(a, f"SELECT identity.complete_outbox('{org}','{event_id(1)}',{generation},42);") == "f"
        assert f.sql(a, f"SELECT identity.release_outbox('{org}','{event_id(1)}',{generation},0);") == "f"
    assert f.sql(a, f"SELECT identity.complete_outbox('{ORG_A}','{event_id(1)}',2,0);") == "f"
    assert f.sql(a, f"SELECT identity.release_outbox('{ORG_A}','{event_id(1)}',2,0);") == "t"
    assert f.claim(a, ORG_A) == f"{event_id(1)}|3|{envelope(ORG_A, 1).hex()}"
    assert f.sql(a, f"SELECT identity.complete_outbox('{ORG_A}','{event_id(1)}',3,42);") == "t"
    assert f.sql(a, f"SELECT identity.complete_outbox('{ORG_A}','{event_id(1)}',3,42);") == "f"
    assert f.claim(a, ORG_A) == ""
    assert f.sql(a, f"SELECT state,broker_sequence,encode(frame,'hex') FROM identity.event_outbox "
                    f"WHERE event_id='{event_id(1)}';") == f"published|42|{envelope(ORG_A, 1).hex()}"
    assert f.claim(b, ORG_B) == f"{event_id(1)}|1|{envelope(ORG_B, 1).hex()}"
    assert f.sql(b, f"SELECT identity.complete_outbox('{ORG_A}','{event_id(1)}',1,42);") == "f"
    print("Atomic rollback/commit, isolated scopes, concurrent claims, expiry, fencing and completion verified.")


def main():
    cid = subprocess.check_output(["docker", "run", "--rm", "-d", "-e",
                                  "POSTGRES_PASSWORD=fixture-outbox-bootstrap",
                                  "postgres:17.12-alpine"], text=True).strip()
    f = Fixture(cid)
    try:
        for _ in range(60):
            try:
                if f.sql("postgres", "SELECT 1;", owner=False) == "1":
                    break
            except (AssertionError, subprocess.TimeoutExpired):
                time.sleep(1)
        else:
            raise RuntimeError("isolated PostgreSQL not ready")
        f.bootstrap()
        contract(f)
    finally:
        subprocess.run(["docker", "rm", "-f", "-v", cid], check=False,
                       stdout=subprocess.DEVNULL)


if __name__ == "__main__":
    main()
