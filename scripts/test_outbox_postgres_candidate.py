#!/usr/bin/env python3
"""Real disposable PostgreSQL outbox contract; no production DB access."""
from pathlib import Path
import os
import shutil
import tempfile
import tomllib
import subprocess
import time

from probe_webauthn import archive_checkout, sha256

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

    def command(self, db, owner=True, role=None):
        user = role or ("outbox_fixture_owner" if owner else "postgres")
        password = f"fixture-{role}" if role else (
            "fixture-outbox-owner" if owner else "fixture-outbox-bootstrap")
        return ["docker", "exec", "-i", "-e", f"PGPASSWORD={password}",
                self.cid, "psql", "-X", "-h", "127.0.0.1",
                "-U", user, "-d", db, "-Atq", "-v", "ON_ERROR_STOP=1",
                "-v", "VERBOSITY=verbose"]

    def sql(self, db, statement, *, owner=True, role=None, variables=None, fail=None):
        command = self.command(db, owner, role)
        for key, value in (variables or {}).items():
            command.extend(["-v", f"{key}={value}"])
        result = subprocess.run(command, input=statement,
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
            writer, relay, executor = (f"{db}_{suffix}" for suffix in ("writer", "relay", "executor"))
            for role in (writer, relay, executor):
                login = f"LOGIN PASSWORD 'fixture-{role}'" if role != executor else "NOLOGIN"
                self.sql("postgres", f"CREATE ROLE {role} {login} NOINHERIT NOSUPERUSER "
                         "NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;", owner=False)
            self.sql("postgres", f"GRANT CONNECT ON DATABASE {db} TO {writer},{relay};", owner=False)
            acl = ROOT / "probes/postgres-outbox/roles.sql"
            if acl.exists():
                self.sql(db, acl.read_text(), owner=False, variables={
                    "writer": writer, "relay": relay, "executor": executor,
                })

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
    assert f.sql(a, f"SELECT identity.complete_outbox('{ORG_A}','{event_id(2)}',1,43);") == "t"
    assert f.sql(b, f"SELECT identity.complete_outbox('{ORG_B}','{event_id(1)}',1,42);") == "t"
    print("Atomic rollback/commit, isolated scopes, concurrent claims, expiry, fencing and completion verified.")


def role_contract(f):
    for db, org, other in (("outbox_a", ORG_A, "outbox_b"), ("outbox_b", ORG_B, "outbox_a")):
        writer, relay, executor = (f"{db}_{suffix}" for suffix in ("writer", "relay", "executor"))
        event = event_id(5)
        effect = "INSERT INTO identity.settings VALUES('role-contract','new');"
        f.sql(db, "BEGIN;" + effect + insert(org, 5) + "ROLLBACK;", role=writer)
        assert f.count(db, "(SELECT count(*) FROM identity.settings WHERE key='role-contract')") == "0"
        assert f.count(db, f"(SELECT count(*) FROM identity.event_outbox WHERE event_id='{event}')") == "0"
        f.sql(db, "BEGIN;" + effect + insert(org, 5) + "COMMIT;", role=writer)
        assert f.count(db, "(SELECT count(*) FROM identity.settings WHERE key='role-contract')") == "1"
        assert f.count(db, f"(SELECT count(*) FROM identity.event_outbox WHERE event_id='{event}')") == "1"
        claim = f"SELECT event_id,generation,encode(frame,'hex') FROM identity.claim_outbox('{org}',30);"
        release = f"SELECT identity.release_outbox('{org}','{event}',1,0);"
        complete = f"SELECT identity.complete_outbox('{org}','{event}',1,42);"
        inspect = f"SELECT generation,broker_sequence FROM identity.inspect_outbox_publication('{org}','{event}',decode('{envelope(org,5).hex()}','hex'));"
        assert f.sql(db, inspect, role=relay) == ""
        direct = ("SELECT * FROM identity.event_outbox;",
                  "UPDATE identity.event_outbox SET frame=frame;",
                  "UPDATE identity.event_outbox SET state='published';",
                  "DELETE FROM identity.event_outbox;",
                  "TRUNCATE identity.event_outbox;",
                  f"SET ROLE {executor};")
        for role in (writer, relay):
            for statement in direct:
                f.sql(db, statement, role=role, fail="42501")
            f.sql(other, "SELECT 1;", role=role, fail="permission denied for database")
        for statement in (claim, release, complete, inspect,
                          f"INSERT INTO identity.event_outbox(organization_id,event_id,frame,generation) "
                          f"VALUES('{org}','{event_id(6)}',decode('{envelope(org, 6).hex()}','hex'),7);",
                          insert(org, 6).rstrip(";") + " RETURNING frame;"):
            f.sql(db, statement, role=writer, fail="42501")
        for statement in (insert(org, 6), "SELECT * FROM identity.settings;",
                          "INSERT INTO identity.settings VALUES('forged','x');"):
            f.sql(db, statement, role=relay, fail="42501")
        assert f.sql(db, claim, role=relay) == f"{event}|1|{envelope(org, 5).hex()}"
        assert f.sql(db, release, role=relay) == "t"
        assert f.sql(db, claim, role=relay) == f"{event}|2|{envelope(org, 5).hex()}"
        assert f.sql(db, complete, role=relay) == "f"
        assert f.sql(db, complete.replace(",1,42", ",2,42"), role=relay) == "t"
        assert f.sql(db, inspect, role=relay) == "2|42"
        changed = envelope(org,5)[:-1] + bytes([envelope(org,5)[-1] ^ 1])
        f.sql(db, inspect.replace(envelope(org,5).hex(),changed.hex()), role=relay, fail="23505")
        assert f.sql(db, claim, role=relay) == ""
        assert f.sql(db, f"SELECT state,generation,broker_sequence,encode(frame,'hex') "
                         f"FROM identity.event_outbox WHERE event_id='{event}';") == (
                             f"published|2|42|{envelope(org, 5).hex()}")
        # Catalog assertions: dedicated no-login owner, no PUBLIC execute or schema CREATE.
        assert f.sql(db, f"""
            SELECT count(*)=4 AND bool_and(p.prosecdef AND p.proconfig=ARRAY['search_path=pg_catalog']
                AND pg_get_userbyid(p.proowner)='{executor}'
                AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner)))
                               WHERE grantee=0 AND privilege_type='EXECUTE'))
            FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
            WHERE n.nspname='identity' AND p.proname IN ('claim_outbox','release_outbox','complete_outbox','inspect_outbox_publication');
        """) == "t"
        assert f.sql(db, f"""
            SELECT NOT (rolcanlogin OR rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls)
                AND NOT has_schema_privilege(rolname,'identity','CREATE')
                AND NOT has_table_privilege(rolname,'identity.event_outbox','INSERT,DELETE,TRUNCATE')
            FROM pg_roles WHERE rolname='{executor}';
        """) == "t"
    print("Per-database writer/relay ACL, no-login routine owner and immutable envelope boundary verified.")


def rust_contract(f):
    with tempfile.TemporaryDirectory(prefix="rsuite-outbox-repository-") as directory:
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
        print(f"Repository fixture lock {sha256(derived)}; base {sha256(baseline)}", flush=True)
        tests = workspace / "src/platform/postgres/tests"
        shutil.copyfile(ROOT / "probes/postgres-outbox/contract.rs", tests / "outbox_repository_candidate.rs")
        target = tests / "outbox_repository_candidate"
        target.mkdir()
        implementation = ROOT / "probes/postgres-outbox/repository.rs"
        if implementation.exists():
            shutil.copyfile(implementation, target / "repository.rs")
        port = subprocess.check_output(["docker", "port", f.cid, "5432/tcp"], text=True).strip().rsplit(":", 1)[1]
        subprocess.run(["cargo", "test", "--locked", "-p", "r-suite-postgres", "--test",
                        "outbox_repository_candidate"], cwd=workspace, check=True, timeout=600,
                       env={**os.environ, "RSUITE_OUTBOX_FIXTURE_PORT": port})
        assert lock.read_bytes() == derived
        assert (ROOT / "Cargo.lock").read_bytes() == baseline
        assert (ROOT / "src/platform/postgres/Cargo.toml").read_bytes() == original
        print("Real Rust outbox repository and unchanged external lock graph verified.")


def main():
    cid = subprocess.check_output(["docker", "run", "--rm", "-d", "-e",
                                  "POSTGRES_PASSWORD=fixture-outbox-bootstrap", "-p", "127.0.0.1::5432",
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
        role_contract(f)
        rust_contract(f)
    finally:
        subprocess.run(["docker", "rm", "-f", "-v", cid], check=False,
                       stdout=subprocess.DEVNULL)


if __name__ == "__main__":
    main()
