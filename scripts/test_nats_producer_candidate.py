#!/usr/bin/env python3
"""Run the real producer contract only in a disposable combined candidate."""
import argparse
import json
import os
import re
import socket
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import tomllib

from nats_events_contract import (ORG_A, ORG_B, Client, check_state, connection, create_stream,
                                  create_consumer, publish, pull, confirm_ack, raw_request, route, PULL)
from nats_exhaustion_contract import setup as setup_exhaustion, expect_invalid
from nats_recovery_maintenance import (inspect_mixed_cleanup_plan, observe_mixed_gap_absence,
    inspect_mixed_manifest_progress)
from nats_recovery_maintenance import cleanup_mixed_gap_advisory, cleanup_committed, inspect_next, capacity_snapshot, observe_incident, admission_status, admission_blockers
from nats_exhaustion import ADVISORY, validate_advisory
from probe_nats import MANIFEST
from probe_postgres_workspace import ROOT
from probe_webauthn import sha256
from test_outbox_postgres_candidate import Fixture


def start_broker(name, fence_directory=None):
    if fence_directory is None:
        mount = f"type=bind,source={ROOT / 'tests/fixtures/nats-events.conf'},target=/etc/nats/events.conf,readonly"
        config = "/etc/nats/events.conf"
    else:
        mount = f"type=bind,source={fence_directory},target=/etc/nats-fence,readonly"
        config = "/etc/nats-fence/events.conf"
    subprocess.run(["docker", "run", "-d", "--name", name,
                    "-p", "127.0.0.1::4222", "--mount", mount,
                    "nats:2.12.15-alpine", "-c", config], check=True)
    port = int(subprocess.check_output(["docker", "port", name, "4222/tcp"],
                                       text=True).strip().rsplit(":", 1)[1])
    for _ in range(30):
        try:
            with connection(port, "admin-a", "fixture-admin-a"):
                pass
            break
        except (OSError, RuntimeError, AssertionError):
            time.sleep(1)
    else:
        raise RuntimeError("fixture broker not ready")
    return port



def wait_until(predicate, child=None, timeout=15):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if child is not None and child.poll() is not None:
            raise AssertionError(f"crash worker exited early: {child.returncode}")
        if predicate():
            return
        time.sleep(0.1)
    raise AssertionError("crash fixture barrier timed out")


def fixture_fence_config(original, phase):
    """Transform only the reviewed disposable fixture, never a deployment."""
    if (phase not in ("fenced", "fresh")
            or not original.startswith("# Isolated integration fixture ONLY. Never deploy these credentials.")
            or original.count("  TENANT_A {") != 1
            or original.count("  TENANT_B {") != 1):
        raise ValueError("unexpected fence fixture")
    a, b = original.split("  TENANT_B {", 1)
    names = re.findall(r"\buser:\s*([a-z0-9-]+),", a)
    if sorted(names) != sorted(("admin-a", "producer-a", "consumer-a", "recovery-a", "maintenance-a")):
        raise ValueError("unexpected fixture principals")
    for role in ("producer", "consumer"):
        user = role + "-a"
        pattern = (r"^      \{user: " + user + r", password: fixture-" + user
                   + r", permissions: \{\n(?:        [^\n]*\n)+      \}\},\n")
        matches = list(re.finditer(pattern, a, flags=re.MULTILINE))
        if len(matches) != 1:
            raise ValueError("unexpected fixture worker permission block")
        block = matches[0].group()
        replacement = "" if phase == "fenced" else block.replace(user, user + "-v2")
        a = a[:matches[0].start()] + replacement + a[matches[0].end():]
    return a + "  TENANT_B {" + b


def fixture_fence_evidence(original, before, fenced, after, candidate_sha, fixture_sha):
    """Bound the artifact to the exact successful disposable proof and locks."""
    def pins(value):
        if not isinstance(value, (tuple, list)) or len(value) != 2:
            raise ValueError("invalid fixture pin shape")
        pairs = []
        for pair in value:
            if not isinstance(pair, (tuple, list)) or len(pair) != 2:
                raise ValueError("invalid fixture pin pair")
            if any(not isinstance(pin, str) or re.fullmatch(
                r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?Z", pin
            ) is None for pin in pair):
                raise ValueError("invalid fixture creation pin")
            pairs.append(tuple(pair))
        return tuple(pairs)

    expected = pins(before)
    if pins(fenced) != expected or pins(after) != expected:
        raise ValueError("fixture topology changed during credential reload")
    if any(not isinstance(value, str) or re.fullmatch(r"[a-f0-9]{64}", value) is None
           for value in (candidate_sha, fixture_sha)):
        raise ValueError("invalid candidate lock digest")
    return {
        "format_version": 1,
        "fixture_only": True,
        "production_fence_attested": False,
        "candidate_lock_sha256": candidate_sha,
        "fixture_lock_sha256": fixture_sha,
        "config_sha256": {
            "original": sha256(original.encode()),
            "fenced": sha256(fixture_fence_config(original, "fenced").encode()),
            "fresh": sha256(fixture_fence_config(original, "fresh").encode()),
        },
        "pins": {tenant: {"events": pair[0], "consumer": pair[1]}
                 for tenant, pair in zip(("tenant_a", "tenant_b"), expected)},
        "observations": {
            "old_credentials_rejected": True,
            "old_connections_revoked": True,
            "recovery_available": True,
            "unaffected_tenant_functional": True,
            "fresh_credentials_functional": True,
            "old_credentials_still_rejected": True,
        },
    }


def fixture_auth_denied(port, user, password):
    """Require an explicit authentication refusal, not an outage/timeout."""
    with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
        with sock.makefile("rb") as reader:
            c = Client(sock, reader, user)
            assert c.line().startswith(b"INFO ")
            options = {"verbose": False, "pedantic": True, "headers": True,
                       "user": user, "pass": password}
            c.send(b"CONNECT " + json.dumps(options).encode() + b"\r\nPING\r\n")
            response = c.line()
            if response == b"PONG\r\n":
                return False
            if response.startswith(b"-ERR") and (b"authorization" in response.lower()
                                                  or b"authentication" in response.lower()):
                return True
            raise AssertionError("unexpected authentication response")


def revoked_live_connection(client):
    """A timeout alone is not proof of revocation."""
    try:
        client.send(b"PING\r\n")
        response = client.line()
    except TimeoutError:
        raise
    except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
        return
    except RuntimeError as error:
        if str(error) == "invalid or closed fixture protocol":
            return
        raise
    assert response.startswith(b"-ERR") and (b"authorization" in response.lower()
                                             or b"authentication" in response.lower()), response


def credential_fence_contract(name, candidate_sha, fixture_sha):
    """Real disposable broker reload; does not establish a production fence."""
    original = (ROOT / "tests/fixtures/nats-events.conf").read_text()
    with tempfile.TemporaryDirectory(prefix="rsuite-fence-") as directory:
        folder = Path(directory)
        folder.chmod(0o755)
        config = folder / "events.conf"
        config.write_text(original)
        try:
            port = start_broker(name, folder)
            with connection(port, "admin-a", "fixture-admin-a") as a, connection(
                port, "admin-b", "fixture-admin-b"
            ) as b, connection(port, "producer-a", "fixture-producer-a") as old_p, connection(
                port, "consumer-a", "fixture-consumer-a"
            ) as old_c:
                for admin, org in ((a, ORG_A), (b, ORG_B)):
                    create_stream(admin, org)
                    create_consumer(admin, org)
                publish(old_p, ORG_A, 238, b"before-fence", 1)
                confirm_ack(old_c, pull(old_c, ORG_A, 238, b"before-fence", 1, 1))
                def pins(admin):
                    return (admin.api("STREAM.INFO")["created"],
                            admin.request("$JS.API.CONSUMER.INFO.EVENTS.IDENTITY", b"")["created"])
                original_pins = pins(a), pins(b)

                def reload(phase):
                    staged = folder / "events.next"
                    staged.write_text(fixture_fence_config(original, phase))
                    staged.replace(config)
                    subprocess.run(["docker", "kill", "--signal=HUP", name], check=True,
                                   stdout=subprocess.DEVNULL)

                def old_denied():
                    return all(fixture_auth_denied(port, user, "fixture-" + user)
                               for user in ("producer-a", "consumer-a"))

                reload("fenced")
                wait_until(old_denied, timeout=15)
                revoked_live_connection(old_p)
                revoked_live_connection(old_c)
                for user in ("producer-a-v2", "consumer-a-v2"):
                    assert fixture_auth_denied(port, user, "fixture-" + user)
                fenced_pins = pins(a), pins(b)
                assert fenced_pins == original_pins
                check_state(a, ORG_A, [(238, b"before-fence")])
                with connection(port, "recovery-a", "fixture-recovery-a") as recovery:
                    assert recovery.request("$JS.API.STREAM.INFO.EVENTS", b"")["created"] == original_pins[0][0]
                with connection(port, "producer-b", "fixture-producer-b") as producer, connection(
                    port, "consumer-b", "fixture-consumer-b"
                ) as consumer:
                    publish(producer, ORG_B, 239, b"unaffected-tenant", 1)
                    confirm_ack(consumer, pull(consumer, ORG_B, 239, b"unaffected-tenant", 1, 1))

                reload("fresh")
                wait_until(lambda: all(not fixture_auth_denied(port, user, "fixture-" + user)
                                      for user in ("producer-a-v2", "consumer-a-v2")), timeout=15)
                assert old_denied()
                with connection(port, "producer-a-v2", "fixture-producer-a-v2") as producer, connection(
                    port, "consumer-a-v2", "fixture-consumer-a-v2"
                ) as consumer:
                    publish(producer, ORG_A, 240, b"fresh-credentials", 2)
                    confirm_ack(consumer, pull(consumer, ORG_A, 240, b"fresh-credentials", 1, 2))
                final_pins = pins(a), pins(b)
                assert final_pins == original_pins
                check_state(a, ORG_A, [(238, b"before-fence"), (240, b"fresh-credentials")])
                check_state(b, ORG_B, [(239, b"unaffected-tenant")])
            print("Isolated tenant credential revocation, old connections, fresh credentials and unaffected tenant verified.")
            return fixture_fence_evidence(original, original_pins, fenced_pins, final_pins,
                                          candidate_sha, fixture_sha)
        except (OSError, RuntimeError, AssertionError, ValueError, subprocess.CalledProcessError):
            subprocess.run(["docker", "logs", name], check=False)
            raise
        finally:
            subprocess.run(["docker", "rm", "-f", "-v", name], check=False,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def crash_contract(fixture, executable, port, pg_port, pins):
    # The first advisory was committed by the normal recovery contract.
    # Fill the one remaining source slot with another genuinely exhausted event.
    with connection(port, "producer-a", "fixture-producer-a") as p:
        publish(p, ORG_A, 74, b"crash-window", 2)
    with connection(port, "consumer-a", "fixture-consumer-a") as c, connection(
        port, "admin-a", "fixture-admin-a"
    ) as admin:
        for attempt in range(1, 6):
            pull(c, ORG_A, 74, b"crash-window", attempt, 2)
        time.sleep(2.2)
        for _ in range(30):
            _, reply, headers, body = raw_request(c, PULL, b'{"batch":1,"no_wait":true}')
            assert reply is None and headers.startswith(b"NATS/1.0 404") and not body
            if admin.request("$JS.API.STREAM.INFO.EXHAUSTION", b"")["state"]["messages"] == 2:
                break
            time.sleep(0.1)
        else:
            raise AssertionError("second exhaustion advisory unavailable")

    # The second real advisory exists, but the committed cursor is still one.
    with connection(port, "maintenance-a", "fixture-maintenance-a") as maintenance:
        pin = json.loads(pins["RSUITE_RECOVERY_PIN_A"])
        assert inspect_next(maintenance, fixture, ORG_A, pin) == "ready"
        expect_invalid(cleanup_committed, maintenance, fixture, ORG_A, pin, 2)

    db = "outbox_a"
    event_id = "4a4a4a4a-4a4a-4a4a-4a4a-4a4a4a4a4a4a"

    def snapshot():
        return fixture.sql(db, f"""SELECT
            (SELECT last_advisory FROM identity.recovery_checkpoint),
            (SELECT count(*) FROM identity.recovery_journal),
            (SELECT count(*) FROM identity.event_quarantine WHERE event_id='{event_id}'),
            (SELECT applied FROM identity.inbox_effects);""")

    def workers_gone():
        return fixture.sql(db, """SELECT NOT EXISTS(SELECT 1 FROM pg_stat_activity
            WHERE application_name='rsuite-crash-worker');""") == "t"

    initial = snapshot()
    assert initial == "1|1|0|1", initial
    other_before = fixture.sql("outbox_b", "SELECT last_advisory FROM identity.recovery_checkpoint;")
    assert other_before == "1"
    fixture.sql(db, """
        CREATE FUNCTION identity.fixture_crash_barrier() RETURNS trigger
        LANGUAGE plpgsql SET search_path=pg_catalog AS $barrier$
        BEGIN
            IF NEW.last_advisory=2 THEN
                PERFORM pg_advisory_xact_lock(225,2);
            END IF;
            RETURN NEW;
        END;
        $barrier$;
        CREATE TRIGGER fixture_crash_barrier AFTER UPDATE ON identity.recovery_checkpoint
            FOR EACH ROW EXECUTE FUNCTION identity.fixture_crash_barrier();
    """)
    command = [str(executable), "--ignored", "--exact", "real_recovery_crash_worker", "--nocapture"]
    with tempfile.TemporaryDirectory(prefix="rsuite-recovery-crash-") as directory:
        marker = Path(directory) / "committed"
        env = {**os.environ, **pins, "RSUITE_NATS_FIXTURE_PORT": str(port),
               "RSUITE_INBOX_FIXTURE_PORT": pg_port, "RSUITE_CRASH_MARKER": str(marker)}

        def spawn(mode):
            return subprocess.Popen(command, env={**env, "RSUITE_CRASH_MODE": mode})

        holder = subprocess.Popen(fixture.command(db), stdin=subprocess.PIPE, text=True,
                                  stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        child = None
        try:
            holder.stdin.write("BEGIN; SELECT pg_advisory_xact_lock(225,2);\n")
            holder.stdin.flush()
            wait_until(lambda: fixture.sql(db, """SELECT EXISTS(SELECT 1 FROM pg_locks
                WHERE locktype='advisory' AND classid=225 AND objid=2
                    AND objsubid=2 AND granted);""") == "t", holder)
            child = spawn("before")
            wait_until(lambda: fixture.sql(db, """SELECT EXISTS(SELECT 1 FROM pg_stat_activity
                WHERE application_name='rsuite-crash-worker' AND wait_event_type='Lock'
                    AND wait_event='advisory');""") == "t", child)
            assert snapshot() == initial and not marker.exists()
            child.kill()
            assert child.wait(timeout=10) == -9
            # The backend may not notice socket loss until its statement
            # unblocks. Release only after the actual worker has been killed.
            holder.stdin.write("ROLLBACK;\n\\q\n")
            holder.stdin.flush()
            assert holder.wait(timeout=10) == 0, holder.stderr.read()
            wait_until(workers_gone)
            assert snapshot() == initial and not marker.exists()
            print("SIGKILL before checkpoint commit rolled back journal, cursor and quarantine.", flush=True)
        finally:
            if child is not None and child.poll() is None:
                child.kill()
                child.wait(timeout=10)
            if holder.poll() is None:
                holder.kill()
                holder.wait(timeout=10)

        fixture.sql(db, "DROP TRIGGER fixture_crash_barrier ON identity.recovery_checkpoint;"
                        "DROP FUNCTION identity.fixture_crash_barrier();")
        child = spawn("after")
        try:
            wait_until(marker.exists, child)
            assert marker.read_bytes() == b"committed"
            assert snapshot() == "2|2|1|1"
            child.kill()
            assert child.wait(timeout=10) == -9
            wait_until(workers_gone)
        finally:
            if child.poll() is None:
                child.kill()
                child.wait(timeout=10)
        subprocess.run(command, env={**env, "RSUITE_CRASH_MODE": "restart"},
                       check=True, timeout=30)
        assert snapshot() == "2|2|1|1"
        assert fixture.sql("outbox_b", "SELECT last_advisory FROM identity.recovery_checkpoint;") == other_before
        with connection(port, "admin-a", "fixture-admin-a") as admin:
            assert admin.api("STREAM.INFO")["state"]["messages"] == 2
            assert admin.request("$JS.API.STREAM.INFO.EXHAUSTION", b"")["state"]["messages"] == 2
        print("SIGKILL after checkpoint commit preserved exactly one outcome; fresh process resumed.", flush=True)




def cleanup_contract(fixture, port, pins, inspect_gap):
    pin_a = json.loads(pins["RSUITE_RECOVERY_PIN_A"])
    pin_b = json.loads(pins["RSUITE_RECOVERY_PIN_B"])
    with connection(port, "maintenance-a", "fixture-maintenance-a") as maintenance:
        assert inspect_next(maintenance, fixture, ORG_A, pin_a) == "idle"
        assert observe_incident(maintenance, fixture, ORG_A, pin_a) == ("saturated",)
        assert admission_status(maintenance, fixture, ORG_A, pin_a).incident_latched
        expect_invalid(cleanup_committed, maintenance, fixture, ORG_A, pin_a, 3)
        expect_invalid(cleanup_committed, maintenance, fixture, ORG_A, pin_a, 0)
        expect_invalid(cleanup_committed, maintenance, fixture, ORG_B, pin_b, 1)
        stale = [*pin_a[:2], "2026-01-01T00:00:00Z"]
        expect_invalid(cleanup_committed, maintenance, fixture, ORG_A, stale, 1)
        with connection(port, "admin-a", "fixture-admin-a") as admin:
            config = admin.request("$JS.API.STREAM.INFO.EXHAUSTION", b"")["config"]
            config["max_msgs"] = 2
            assert "error" not in admin.request("$JS.API.STREAM.UPDATE.EXHAUSTION", json.dumps(config).encode())
        assert observe_incident(maintenance, fixture, ORG_A, pin_a) == ("saturated",)
        assert observe_incident(maintenance, fixture, ORG_A, pin_a) == ("saturated",)
        assert cleanup_committed(maintenance, fixture, ORG_A, pin_a, 1) == "deleted"
        assert cleanup_committed(maintenance, fixture, ORG_A, pin_a, 1) == "already_absent"
        assert cleanup_committed(maintenance, fixture, ORG_A, pin_a, 2) == "deleted"
        assert cleanup_committed(maintenance, fixture, ORG_A, pin_a, 2) == "already_absent"
        assert inspect_next(maintenance, fixture, ORG_A, pin_a) == "idle"
        with connection(port, "admin-a", "fixture-admin-a") as admin:
            config = admin.request("$JS.API.STREAM.INFO.EXHAUSTION", b"")["config"]
            config["max_msgs"] = 8
            assert "error" not in admin.request("$JS.API.STREAM.UPDATE.EXHAUSTION", json.dumps(config).encode())
        assert observe_incident(maintenance, fixture, ORG_A, pin_a) == ("saturated",)
        status = admission_status(maintenance, fixture, ORG_A, pin_a)
        assert not status.capacity.saturated and status.incident_latched and not status.admission_allowed
        for subject in ("$JS.API.STREAM.MSG.DELETE.EVENTS",
                        "$JS.API.STREAM.DELETE.EXHAUSTION",
                        "$JS.API.STREAM.PURGE.EXHAUSTION",
                        "$JS.API.STREAM.INFO.OTHER", "$JS.API.CONSUMER.DELETE.EVENTS.IDENTITY",
                        PULL, "$JS.ACK.EVENTS.IDENTITY.1.1.1.1.0",
                        "rsuite.events.v1." + ORG_A + ".identity.organization-updated.v1"):
            maintenance.denied(f"PUB {subject} 0\r\n".encode(), b"permissions violation")
        maintenance.denied(b"SUB _INBOX.> 900", b"permissions violation")
    with connection(port, "recovery-a", "fixture-recovery-a") as recovery:
        recovery.denied(b"PUB $JS.API.STREAM.MSG.DELETE.EXHAUSTION 0\r\n", b"permissions violation")
    with connection(port, "admin-a", "fixture-admin-a") as admin:
        assert admin.request("$JS.API.STREAM.INFO.EXHAUSTION", b"")["state"]["messages"] == 0
        check_state(admin, ORG_A, [(71, b"exhausted"), (74, b"crash-window")])
    with connection(port, "admin-b", "fixture-admin-b") as admin:
        assert admin.request("$JS.API.STREAM.INFO.EXHAUSTION", b"")["state"]["messages"] == 1
        check_state(admin, ORG_B, [(72, b"exhausted")])
    assert fixture.sql("outbox_a", "SELECT last_advisory FROM identity.recovery_checkpoint;") == "2"
    assert fixture.sql("outbox_a", "SELECT count(*) FROM identity.recovery_journal;") == "2"

    # Demonstrate an actual missing unprocessed sequence within the observed
    # broker high watermark. Only the test administrator injects this fault.
    with connection(port, "producer-b", "fixture-producer-b") as producer:
        publish(producer, ORG_B, 75, b"gap", 2)
    with connection(port, "consumer-b", "fixture-consumer-b") as consumer, connection(
        port, "admin-b", "fixture-admin-b"
    ) as admin:
        for attempt in range(1, 6):
            pull(consumer, ORG_B, 75, b"gap", attempt, 2)
        time.sleep(2.2)
        for _ in range(30):
            _, reply, headers, body = raw_request(consumer, PULL, b'{"batch":1,"no_wait":true}')
            assert reply is None and headers.startswith(b"NATS/1.0 404") and not body
            if admin.request("$JS.API.STREAM.INFO.EXHAUSTION", b"")["state"]["messages"] == 2:
                break
            time.sleep(0.1)
        else:
            raise AssertionError("gap fixture advisory unavailable")
        with connection(port, "maintenance-b", "fixture-maintenance-b") as maintenance:
            assert inspect_next(maintenance, fixture, ORG_B, pin_b) == "ready"
            expect_invalid(cleanup_committed, maintenance, fixture, ORG_B, pin_b, 2)
        assert admin.request("$JS.API.STREAM.MSG.DELETE.EXHAUSTION", b'{"seq":2}')["success"]
        # Rust must record the first durable gap, before the Python observer.
        inspect_gap()
        with connection(port, "maintenance-b", "fixture-maintenance-b") as maintenance:
            assert inspect_next(maintenance, fixture, ORG_B, pin_b) == "gap"
            assert observe_incident(maintenance, fixture, ORG_B, pin_b) == ("gap",)
            assert admission_status(maintenance, fixture, ORG_B, pin_b).incident_latched
            expect_invalid(cleanup_committed, maintenance, fixture, ORG_B, pin_b, 2)
        check_state(admin, ORG_B, [(72, b"exhausted"), (75, b"gap")])
    assert fixture.sql("outbox_b", "SELECT last_advisory FROM identity.recovery_checkpoint;") == "1"
    print("Checkpoint-gated advisory cleanup, idempotent retry, scoped ACL and actual gap verified.")




def saturation_contract(port):
    """Prove that discard-new can lose an advisory without a sequence gap."""
    setup_exhaustion(port)
    with connection(port, "admin-a", "fixture-admin-a") as admin_a, connection(
        port, "admin-b", "fixture-admin-b"
    ) as admin_b:
        def pin(admin):
            return [
                admin.api("STREAM.INFO")["created"],
                admin.request("$JS.API.STREAM.INFO.EXHAUSTION", b"")["created"],
                admin.request("$JS.API.CONSUMER.INFO.EVENTS.IDENTITY", b"")["created"],
            ]

        pin_a, pin_b = pin(admin_a), pin(admin_b)
        with connection(port, "recovery-a", "fixture-recovery-a") as reader_a, connection(
            port, "recovery-b", "fixture-recovery-b"
        ) as reader_b:
            healthy = capacity_snapshot(reader_a, ORG_A, pin_a)
            assert healthy.advisory_messages == 1 and healthy.advisory_last == 1
            assert healthy.advisory_slots == 7 and healthy.source_messages == 1
            assert healthy.admission_allowed and not healthy.saturated
            assert healthy.advisory_bytes > 0
            assert healthy.advisory_byte_headroom == 65536 - healthy.advisory_bytes
            assert healthy.advisory_byte_slots_estimate == healthy.advisory_byte_headroom // (4096 + 512)
            expect_invalid(capacity_snapshot, reader_a, ORG_B, pin_b)
            # Only the trusted administrator deliberately reduces capacity.
            config = admin_a.request("$JS.API.STREAM.INFO.EXHAUSTION", b"")["config"]
            config["max_msgs"] = 1
            update = admin_a.request("$JS.API.STREAM.UPDATE.EXHAUSTION", json.dumps(config).encode())
            assert "error" not in update, update
            assert update["config"]["max_msgs"] == 1 and update["created"] == pin_a[1]
            full = capacity_snapshot(reader_a, ORG_A, pin_a)
            assert full.advisory_messages == 1 and full.advisory_slots == 0
            assert full.saturated and not full.admission_allowed
            assert capacity_snapshot(reader_b, ORG_B, pin_b).admission_allowed

            # Subscribe to the actual live max-deliver advisory before
            # triggering the fault. Bypass the admission signal ONLY here.
            with connection(port, "admin-a", "fixture-admin-a") as observer:
                observer.send(f"SUB {ADVISORY} 900\r\n".encode())
                observer.flush()
                with connection(port, "producer-a", "fixture-producer-a") as producer:
                    publish(producer, ORG_A, 76, b"saturation", 2)
                with connection(port, "consumer-a", "fixture-consumer-a") as consumer:
                    for attempt in range(1, 6):
                        pull(consumer, ORG_A, 76, b"saturation", attempt, 2)
                    time.sleep(2.2)
                    _, reply, headers, body = raw_request(consumer, PULL, b'{"batch":1,"no_wait":true}')
                    assert reply is None and headers.startswith(b"NATS/1.0 404") and not body
                fields = observer.line().split()
                assert fields[:3] == [b"MSG", ADVISORY.encode(), b"900"], fields
                assert len(fields) == 4
                size = int(fields[-1])
                assert 0 < size <= 4096
                body = observer.reader.read(size)
                assert len(body) == size and observer.reader.read(2) == b"\r\n"
                assert validate_advisory(ADVISORY, json.loads(body)) == 2

            # A live advisory was emitted, but the retained stream never
            # allocated sequence two. The source remains available.
            after = capacity_snapshot(reader_a, ORG_A, pin_a)
            assert after.saturated and not after.admission_allowed
            assert after.advisory_messages == 1 and after.advisory_last == 1
            assert after.source_messages == 2
            assert "error" in admin_a.request("$JS.API.STREAM.MSG.GET.EXHAUSTION", b'{"seq":2}')
            check_state(admin_a, ORG_A, [(71, b"exhausted"), (76, b"saturation")])
            check_state(admin_b, ORG_B, [(72, b"exhausted")])
            assert capacity_snapshot(reader_b, ORG_B, pin_b).advisory_last == 1
            assert capacity_snapshot(reader_b, ORG_B, pin_b).admission_allowed

            # Independent byte-pressure boundary: retain the existing message
            # but leave less than one estimated maximum-size advisory slot.
            config_b = admin_b.request("$JS.API.STREAM.INFO.EXHAUSTION", b"")["config"]
            used_b = capacity_snapshot(reader_b, ORG_B, pin_b).advisory_bytes
            config_b["max_bytes"] = used_b + 4096
            update_b = admin_b.request("$JS.API.STREAM.UPDATE.EXHAUSTION", json.dumps(config_b).encode())
            assert "error" not in update_b, update_b
            pressure = capacity_snapshot(reader_b, ORG_B, pin_b)
            assert pressure.advisory_slots == 7 and pressure.advisory_byte_headroom == 4096
            assert pressure.advisory_byte_slots_estimate == 0
            assert pressure.saturated and not pressure.admission_allowed
    print("Actual discard-new saturation: live advisory emitted without retained sequence; admission signal closed.", flush=True)




def setup_admission_fixture(port, fixture, suffix, database):
    org = ORG_A if suffix == "a" else ORG_B
    # Fresh broker and independent database: the normal recovery fixture
    # already owns its pinned checkpoint and must never be repinned.
    with connection(port, f"admin-{suffix}", f"fixture-admin-{suffix}") as admin:
        create_stream(admin, org)
        create_consumer(admin, org)
        config = {"name": "EXHAUSTION", "subjects": [ADVISORY],
                  "storage": "file", "retention": "limits", "discard": "new",
                  "max_msgs": 8, "max_bytes": 65536, "max_msg_size": 4096,
                  "max_age": 0, "num_replicas": 1}
        result = admin.request("$JS.API.STREAM.CREATE.EXHAUSTION", json.dumps(config).encode())
        assert "error" not in result, result
        pin = [admin.api("STREAM.INFO")["created"], result["created"],
               admin.request("$JS.API.CONSUMER.INFO.EVENTS.IDENTITY", b"")["created"]]
    fixture.sql("postgres", f"CREATE DATABASE {database} OWNER outbox_fixture_owner;", owner=False)
    fixture.sql(database, f"""
        CREATE SCHEMA r_suite;
        CREATE SCHEMA identity;
        CREATE TABLE r_suite.organization_identity(
            singleton boolean PRIMARY KEY CHECK(singleton),
            organization_id uuid NOT NULL UNIQUE);
        INSERT INTO r_suite.organization_identity VALUES(true,'{org}');
        CREATE TABLE identity.inbox_effects(applied integer NOT NULL);
        INSERT INTO identity.inbox_effects VALUES(0);
    """)
    fixture.sql(database, (ROOT / "probes/postgres-inbox/schema.sql").read_text())
    fixture.sql(database, """INSERT INTO identity.recovery_checkpoint(
        organization_id,consumer,events_created,exhaustion_created,consumer_created)
        SELECT organization_id,'identity',:'events',:'exhaustion',:'durable'
        FROM r_suite.organization_identity;""",
        variables=dict(zip(("events", "exhaustion", "durable"), pin)))
    return pin


def admitted_producer_contract(port, fixture, pg_port, workspace, command, suffix="a"):
    org = ORG_A if suffix == "a" else ORG_B
    database = "admission_" + suffix
    test = ("real_admitted_producer_and_uncertain_publication_reconciliation" if suffix == "a"
            else "real_admission_cancellation_fences_late_publish")
    pin = setup_admission_fixture(port, fixture, suffix, database)
    subprocess.run([*command, test],
                   cwd=workspace, check=True, timeout=120,
                   env={**os.environ, f"RSUITE_RECOVERY_PIN_{suffix.upper()}": json.dumps(pin),
                        "RSUITE_NATS_FIXTURE_PORT": str(port), "RSUITE_INBOX_FIXTURE_PORT": pg_port})
    with connection(port, f"admin-{suffix}", f"fixture-admin-{suffix}") as admin:
        info = admin.api("STREAM.INFO")
        assert info["state"]["messages"] == 2 and info["state"]["last_seq"] == 2
        assert admin.request("$JS.API.STREAM.INFO.EXHAUSTION", b"")["state"]["messages"] == 0
    print(f"Real admitted Rust publication contract {test} verified.")
    if suffix == "b":
        # Fault injection after the original fixture has completed. Preserve
        # one source slot, reserve sequence 3, then allocate and delete it.
        with connection(port, "admin-b", "fixture-admin-b") as admin:
            assert admin.request("$JS.API.STREAM.MSG.DELETE.EVENTS", b'{"seq":1}')["success"]
        def pending_hole(phase):
            subprocess.run([*command, "real_pending_allocated_hole"],
                           cwd=workspace, check=True, timeout=120,
                           env={**os.environ, "RSUITE_RECOVERY_PIN_B": json.dumps(pin),
                                "RSUITE_PENDING_HOLE_PHASE": phase,
                                "RSUITE_NATS_FIXTURE_PORT": str(port), "RSUITE_INBOX_FIXTURE_PORT": pg_port})
        pending_hole("reserve")
        # Map only the fixed tenant-B diagnostic to this isolated admission
        # fixture database, without repinning the original recovery fixture.
        class AdmissionFixture:
            def sql(self, db, *args, **kwargs):
                assert db == "outbox_b"
                return fixture.sql(database, *args, **kwargs)
        diagnostic = AdmissionFixture()
        assert admission_blockers(diagnostic, org, pin)["pending_reservation"]
        fixture.sql(database, "UPDATE identity.recovery_checkpoint SET admission_sequence=4;")
        try:
            expect_invalid(admission_blockers, diagnostic, org, pin)
        finally:
            fixture.sql(database, "UPDATE identity.recovery_checkpoint SET admission_sequence=3;")
        assert admission_blockers(diagnostic, org, pin)["pending_reservation"]
        with connection(port, "producer-b", "fixture-producer-b") as producer:
            publish(producer, org, 237, b"allocated-hole-fixture", 3)
        with connection(port, "admin-b", "fixture-admin-b") as admin:
            assert admin.request("$JS.API.STREAM.MSG.DELETE.EVENTS", b'{"seq":3}')["success"]
        pending_hole("hole")
    if suffix == "a":
        subprocess.run([*command, "real_maintenance_lifecycle"],
                       cwd=workspace, check=True, timeout=120,
                       env={**os.environ, "RSUITE_RECOVERY_PIN_A": json.dumps(pin),
                            "RSUITE_NATS_FIXTURE_PORT": str(port), "RSUITE_INBOX_FIXTURE_PORT": pg_port})
        # The isolated fixture administrator replaces all three resources
        # only after the committed seal, with no live producer or consumer.
        for phase in ("nonempty", "empty"):
            with connection(port, "admin-a", "fixture-admin-a") as admin:
                config = admin.request("$JS.API.STREAM.INFO.EXHAUSTION", b"")["config"]
                assert admin.api("STREAM.DELETE")["success"]
                assert admin.request("$JS.API.STREAM.DELETE.EXHAUSTION", b"")["success"]
                create_stream(admin, org)
                create_consumer(admin, org)
                result = admin.request("$JS.API.STREAM.CREATE.EXHAUSTION", json.dumps(config).encode())
                assert "error" not in result, result
                fresh = [admin.api("STREAM.INFO")["created"], result["created"],
                         admin.request("$JS.API.CONSUMER.INFO.EVENTS.IDENTITY", b"")["created"]]
                assert all(x != y for x, y in zip(pin, fresh))
            if phase == "nonempty":
                with connection(port, "producer-a", "fixture-producer-a") as producer:
                    publish(producer, org, 235, b"nonempty-fresh-fixture", 1)
            subprocess.run([*command, "real_maintenance_rotation"],
                           cwd=workspace, check=True, timeout=120,
                           env={**os.environ, "RSUITE_RECOVERY_PIN_A": json.dumps(pin),
                                "RSUITE_FRESH_PIN_A": json.dumps(fresh),
                                "RSUITE_ROTATION_PHASE": phase,
                                "RSUITE_NATS_FIXTURE_PORT": str(port), "RSUITE_INBOX_FIXTURE_PORT": pg_port})
        # Final isolated fault: replace the now-activated source without
        # altering its durable database pin or activation receipt.
        with connection(port, "admin-a", "fixture-admin-a") as admin:
            assert admin.api("STREAM.DELETE")["success"]
            create_stream(admin, org)
            create_consumer(admin, org)
            assert admin.api("STREAM.INFO")["created"] != fresh[0]
        subprocess.run([*command, "real_saturation_activation_after_broker_loss"],
                       cwd=workspace, check=True, timeout=120,
                       env={**os.environ, "RSUITE_RECOVERY_PIN_A": json.dumps(pin),
                            "RSUITE_FRESH_PIN_A": json.dumps(fresh),
                            "RSUITE_NATS_FIXTURE_PORT": str(port), "RSUITE_INBOX_FIXTURE_PORT": pg_port})


def interrupted_replay_contract(port, fixture, pg_port, workspace, command):
    # Independent broker and database, not the existing recovery checkpoint.
    pin = setup_admission_fixture(port, fixture, "a", "replay_recovery_a")
    def phase(name):
        subprocess.run([*command, "real_interrupted_replay_exact_confirmation"],
                       cwd=workspace, check=True, timeout=120,
                       env={**os.environ, "RSUITE_RECOVERY_PIN_A": json.dumps(pin),
                            "RSUITE_REPLAY_RECOVERY_PHASE": name,
                            "RSUITE_NATS_FIXTURE_PORT": str(port),
                            "RSUITE_INBOX_FIXTURE_PORT": pg_port})
    phase("intent")
    with connection(port, "admin-a", "fixture-admin-a") as admin:
        assert admin.api("STREAM.INFO")["state"]["last_seq"] == 0
    phase("sent")
    with connection(port, "admin-a", "fixture-admin-a") as admin:
        assert admin.api("STREAM.INFO")["state"]["last_seq"] == 1
    phase("reconcile")
    with connection(port, "admin-a", "fixture-admin-a") as admin:
        assert admin.api("STREAM.INFO")["state"]["last_seq"] == 1
        assert admin.request("$JS.API.CONSUMER.INFO.EVENTS.IDENTITY", b"")["ack_floor"]["stream_seq"] == 1
        # The old source incarnation is no longer available. A committed
        # replay confirmation must be observable without it.
        assert admin.api("STREAM.DELETE")["success"]
        create_stream(admin, ORG_A)
        create_consumer(admin, ORG_A)
        assert admin.api("STREAM.INFO")["created"] != pin[0]
    phase("finalized")
    print("Interrupted replay: intent, exact send, recovery-only confirmation, drain/release and broker-loss observation verified.", flush=True)


def outbox_admission_contract(port, fixture, pg_port, workspace, command):
    database = "outbox_admission_a"
    pin = setup_admission_fixture(port, fixture, "a", database)
    fixture.sql(database, (ROOT / "probes/postgres-outbox/schema.sql").read_text())
    fixture.sql(database, (ROOT / "probes/inbox-ack/outbox_completion.sql").read_text())
    fixture.sql(database, "CREATE TABLE identity.outbox_domain_effect(applied integer NOT NULL); INSERT INTO identity.outbox_domain_effect VALUES(0);")

    def phase(name, observed_pin=pin):
        subprocess.run([*command, "real_outbox_admission_completion_recovery"],
                       cwd=workspace, check=True, timeout=120,
                       env={**os.environ, "RSUITE_RECOVERY_PIN_A": json.dumps(observed_pin),
                            "RSUITE_OUTBOX_ADMISSION_PHASE": name,
                            "RSUITE_NATS_FIXTURE_PORT": str(port),
                            "RSUITE_INBOX_FIXTURE_PORT": pg_port})

    phase("send")
    # Fault injection is transaction-local. Two confirmations for one event
    # are not a choice between valid references, even if both frames match.
    inspect = ("SELECT e.status FROM identity.event_outbox o CROSS JOIN LATERAL "
               "identity.inspect_outbox_admission_evidence(o.organization_id,o.event_id,o.frame) e")
    assert fixture.sql(database, inspect + ";") == "current"
    fixture.sql(database, "BEGIN; INSERT INTO identity.admission_confirmation("
                "organization_id,consumer,generation,source_sequence,event_id,frame,events_created,exhaustion_created,consumer_created) "
                "SELECT organization_id,consumer,generation,source_sequence+1,event_id,frame,events_created,exhaustion_created,consumer_created "
                "FROM identity.admission_confirmation; " + inspect + "; ROLLBACK;", fail="55000")
    args = ",".join(f"'{value}'" for value in pin)
    rollback = ("BEGIN; SELECT identity.complete_outbox_from_confirmed_admission("
                "o.organization_id,o.event_id,o.frame,o.generation,1,1," + args +
                ") FROM identity.event_outbox o; ROLLBACK;")
    duplicate = ("INSERT INTO identity.admission_confirmation("
                 "organization_id,consumer,generation,source_sequence,event_id,frame,events_created,exhaustion_created,consumer_created) "
                 "SELECT organization_id,consumer,generation,source_sequence+1,event_id,frame,events_created,exhaustion_created,consumer_created "
                 "FROM identity.admission_confirmation; ")
    fixture.sql(database, "BEGIN; " + duplicate + rollback.removeprefix("BEGIN; "), fail="55000")
    assert fixture.sql(database, rollback) == "t"
    assert fixture.sql(database, "SELECT count(*) FROM identity.outbox_admission_completion;") == "0"
    assert fixture.sql(database, "SELECT state,generation FROM identity.event_outbox;") == "leased|1"
    phase("expiry-race")
    assert fixture.sql(database, "SELECT state,generation FROM identity.event_outbox;") == "leased|1"
    assert fixture.sql(database, "SELECT count(*) FROM identity.outbox_admission_completion;") == "0"
    fixture.sql(database, "UPDATE identity.event_outbox SET lease_until=clock_timestamp()-interval '1 second';")
    phase("complete")
    attribution = ("SELECT l.source_sequence FROM identity.event_outbox o CROSS JOIN LATERAL "
                   "identity.inspect_outbox_admission_completion(o.organization_id,o.event_id,o.frame) l")
    assert fixture.sql(database, attribution + ";") == "1"
    fixture.sql(database, "BEGIN; " + duplicate + attribution + "; ROLLBACK;", fail="55000")
    with connection(port, "admin-a", "fixture-admin-a") as admin:
        assert admin.api("STREAM.INFO")["state"]["last_seq"] == 1
        assert admin.api("STREAM.INFO")["state"]["messages"] == 1
    phase("observe")
    phase("second-send")
    phase("drain")
    fresh = seal_and_replace_drained_held_fixture(port, fixture, database, pin, expected=2)
    rotate_drained_held_fixture(fixture, database, pin, fresh)
    fixture.sql(database, "UPDATE identity.event_outbox SET lease_until=clock_timestamp()-interval '1 second' WHERE state='leased';")
    phase("retired-complete")
    assert fixture.sql(database, "SELECT count(*) FROM identity.outbox_admission_completion;") == "2"
    for operation in ("UPDATE identity.outbox_admission_completion SET lease_generation=lease_generation",
                      "DELETE FROM identity.outbox_admission_completion",
                      "TRUNCATE identity.outbox_admission_completion"):
        fixture.sql(database, operation + ";", fail="55000")
    with connection(port, "admin-a", "fixture-admin-a") as admin:
        assert admin.api("STREAM.INFO")["state"]["last_seq"] == 0
        assert admin.api("STREAM.INFO")["state"]["messages"] == 0
    phase("ordinary", fresh)
    phase("cancelled", fresh)
    occupied = ("SELECT e.status FROM identity.admission_cancellation k CROSS JOIN LATERAL "
                "identity.inspect_outbox_admission_evidence(k.organization_id,k.occupied_event,k.occupied_frame) e")
    assert fixture.sql(database, occupied + ";") == "occupied"
    fixture.sql(database, "BEGIN; UPDATE identity.recovery_checkpoint c SET admission_event=k.occupied_event,"
                "admission_frame=k.occupied_frame,admission_sequence=k.source_sequence+1 "
                "FROM identity.admission_cancellation k WHERE k.organization_id=c.organization_id; "
                + occupied + "; ROLLBACK;", fail="55000")
    fixture.sql(database, "BEGIN; UPDATE identity.recovery_checkpoint SET admission_floor=1; "
                + occupied + "; ROLLBACK;", fail="55000")
    phase("relay", fresh)
    assert fixture.sql(database, "SELECT count(*) FROM identity.outbox_admission_completion;") == "4"
    assert fixture.sql(database, "SELECT count(*) FROM identity.event_outbox WHERE state='leased' AND generation=1;") == "5"
    inspect_terminal = ("SELECT e.status FROM identity.event_quarantine q CROSS JOIN LATERAL "
                        "identity.inspect_outbox_admission_evidence(q.organization_id,q.event_id,q.frame) e")
    assert fixture.sql(database, inspect_terminal + ";") == "terminal-only"
    fixture.sql(database, "BEGIN; INSERT INTO identity.event_inbox(organization_id,consumer,event_id,frame) "
                "SELECT organization_id,consumer,event_id,frame FROM identity.event_quarantine; "
                + inspect_terminal + "; ROLLBACK;", fail="55000")
    assert fixture.sql(database, "SELECT count(*) FROM identity.event_outbox WHERE state='pending' AND generation=0;") == "1"
    with connection(port, "admin-a", "fixture-admin-a") as admin:
        assert admin.api("STREAM.INFO")["state"]["last_seq"] == 4
    phase("reviewed-hold-race", fresh)
    assert fixture.sql(database, "SELECT count(*) FROM identity.outbox_admission_completion;") == "4"
    assert fixture.sql(database, "SELECT count(*) FROM identity.recovery_checkpoint WHERE maintenance_hold_id IS NOT NULL AND admission_sequence=5;") == "1"
    with connection(port, "admin-a", "fixture-admin-a") as admin:
        assert admin.api("STREAM.INFO")["state"]["last_seq"] == 5


def check_held_attribution_diagnostic(fixture, database, pin):
    # The candidate Python diagnostic uses the same authoritative gate.
    class HeldFixture:
        def sql(self, db, *args, **kwargs):
            assert db == "outbox_a"
            return fixture.sql(database, *args, **kwargs)

    diagnostic = HeldFixture()
    before = admission_blockers(diagnostic, ORG_A, pin)
    assert before["maintenance_held"] and not before["pending_reservation"]
    fixture.sql(database, "UPDATE identity.recovery_checkpoint SET admission_floor=0;")
    try:
        expect_invalid(admission_blockers, diagnostic, ORG_A, pin)
    finally:
        fixture.sql(database, "UPDATE identity.recovery_checkpoint SET admission_floor=1;")
    assert admission_blockers(diagnostic, ORG_A, pin) == before


def seal_and_replace_drained_held_fixture(port, fixture, database, pin, expected=1):
    # The independent fixture consumer has already ACKed the exact event.
    # Only the supervisor can mutate topology; no runtime rotation authority.
    args = ",".join(f"'{value}'" for value in pin)
    assert fixture.sql(database, f"SELECT identity.seal_recovery_checkpoint('{ORG_A}','identity',0,{args});") == "sealed"
    with connection(port, "admin-a", "fixture-admin-a") as admin:
        assert admin.api("STREAM.INFO")["state"]["last_seq"] == expected
        assert admin.request("$JS.API.CONSUMER.INFO.EVENTS.IDENTITY", b"")["ack_floor"]["stream_seq"] == expected
        assert admin.api("STREAM.DELETE")["success"]
        create_stream(admin, ORG_A)
        create_consumer(admin, ORG_A)
        config = admin.request("$JS.API.STREAM.INFO.EXHAUSTION", b"")["config"]
        assert admin.request("$JS.API.STREAM.DELETE.EXHAUSTION", b"")["success"]
        created = admin.request("$JS.API.STREAM.CREATE.EXHAUSTION", json.dumps(config).encode())
        assert "error" not in created, created
        fresh = [admin.api("STREAM.INFO")["created"], created["created"],
                 admin.request("$JS.API.CONSUMER.INFO.EVENTS.IDENTITY", b"")["created"]]
        assert all(old != new for old, new in zip(pin, fresh))
    return fresh


def rotate_drained_held_fixture(fixture, database, pin, fresh):
    args = ",".join(f"'{value}'" for value in [*pin, *fresh])
    assert fixture.sql(database, f"SELECT identity.rotate_recovery_checkpoint('{ORG_A}','identity',0,{args});") == "rotated"


def held_confirmation_contract(port, fixture, pg_port, workspace, command):
    pin = setup_admission_fixture(port, fixture, "a", "held_confirmation_a")

    def phase(name):
        subprocess.run([*command, "real_held_confirmation_without_intent"],
                       cwd=workspace, check=True, timeout=120,
                       env={**os.environ, "RSUITE_RECOVERY_PIN_A": json.dumps(pin),
                            "RSUITE_HELD_CONFIRMATION_PHASE": name,
                            "RSUITE_NATS_FIXTURE_PORT": str(port),
                            "RSUITE_INBOX_FIXTURE_PORT": pg_port})

    phase("sent")
    phase("confirm")
    check_held_attribution_diagnostic(fixture, "held_confirmation_a", pin)
    phase("drain")
    fresh = seal_and_replace_drained_held_fixture(port, fixture, "held_confirmation_a", pin)
    phase("finalized")
    rotate_drained_held_fixture(fixture, "held_confirmation_a", pin, fresh)
    phase("retired")


def held_cancellation_contract(port, fixture, pg_port, workspace, command):
    pin = setup_admission_fixture(port, fixture, "a", "held_cancellation_a")

    def phase(name):
        subprocess.run([*command, "real_held_cancellation_without_intent"],
                       cwd=workspace, check=True, timeout=120,
                       env={**os.environ, "RSUITE_RECOVERY_PIN_A": json.dumps(pin),
                            "RSUITE_HELD_CANCELLATION_PHASE": name,
                            "RSUITE_NATS_FIXTURE_PORT": str(port),
                            "RSUITE_INBOX_FIXTURE_PORT": pg_port})

    phase("reserved")
    with connection(port, "admin-a", "fixture-admin-a") as admin:
        assert admin.api("STREAM.INFO")["state"]["last_seq"] == 0
    phase("occupied")
    phase("cancel")
    check_held_attribution_diagnostic(fixture, "held_cancellation_a", pin)
    phase("drain")
    fresh = seal_and_replace_drained_held_fixture(port, fixture, "held_cancellation_a", pin)
    phase("finalized")
    rotate_drained_held_fixture(fixture, "held_cancellation_a", pin, fresh)
    phase("retired")


def gap_lifecycle_contract(port, fixture, pg_port, workspace, command):
    # Independent tenant A: one actual exhausted advisory, then a later
    # ACK on the second source message. Never edit the consumer ack floor.
    pin = setup_admission_fixture(port, fixture, "a", "gap_lifecycle_a")
    def phase(name, fresh=None):
        subprocess.run([*command, "real_drained_gap_lifecycle"], cwd=workspace,
                       check=True, timeout=120,
                       env={**os.environ, "RSUITE_RECOVERY_PIN_A": json.dumps(pin),
                            "RSUITE_FRESH_PIN_A": json.dumps(fresh),
                            "RSUITE_GAP_LIFECYCLE_PHASE": name,
                            "RSUITE_NATS_FIXTURE_PORT": str(port),
                            "RSUITE_INBOX_FIXTURE_PORT": pg_port})
    with connection(port, "producer-a", "fixture-producer-a") as producer:
        publish(producer, ORG_A, 241, b"gap-original", 1)
        publish(producer, ORG_A, 242, b"gap-following", 2)
    phase("terminal")
    with connection(port, "consumer-a", "fixture-consumer-a") as consumer, connection(
        port, "admin-a", "fixture-admin-a"
    ) as admin:
        for attempt in range(1, 6):
            pull(consumer, ORG_A, 241, b"gap-original", attempt, 1)
        time.sleep(2.2)
        # A pull after exhaustion drives the actual max-delivery decision.
        # Commit-before-ACK for this second source is established by the
        # terminal phase. An ACK is not synthesized for the missing advisory.
        second = pull(consumer, ORG_A, 242, b"gap-following", 1, 2)
        confirm_ack(consumer, second)
        wait_until(lambda: admin.request("$JS.API.STREAM.INFO.EXHAUSTION", b"")["state"]["messages"] == 1)
        assert admin.request("$JS.API.STREAM.MSG.DELETE.EXHAUSTION", b'{"seq":1}')["success"]
        state = admin.request("$JS.API.STREAM.INFO.EXHAUSTION", b"")["state"]
        assert state["last_seq"] == 1 and state["messages"] == 0
        wait_until(lambda: admin.request("$JS.API.CONSUMER.INFO.EVENTS.IDENTITY", b"")["ack_floor"]["stream_seq"] == 2)
    phase("seal")
    with connection(port, "admin-a", "fixture-admin-a") as admin:
        config = admin.request("$JS.API.STREAM.INFO.EXHAUSTION", b"")["config"]
        assert admin.api("STREAM.DELETE")["success"]
        assert admin.request("$JS.API.STREAM.DELETE.EXHAUSTION", b"")["success"]
        create_stream(admin, ORG_A)
        create_consumer(admin, ORG_A)
        result = admin.request("$JS.API.STREAM.CREATE.EXHAUSTION", json.dumps(config).encode())
        assert "error" not in result, result
        fresh = [admin.api("STREAM.INFO")["created"], result["created"],
                 admin.request("$JS.API.CONSUMER.INFO.EVENTS.IDENTITY", b"")["created"]]
        assert all(a != b for a,b in zip(pin, fresh))
    phase("rotate", fresh)
    phase("activate", fresh)
    with connection(port, "admin-a", "fixture-admin-a") as admin:
        assert admin.api("STREAM.INFO")["state"]["last_seq"] == 1
    print("Real drained gap seal, restarted rotation, activation and resumed publication verified.", flush=True)


def gap_suffix_contract(port, fixture, pg_port, workspace, command):
    # Tenant B is independent of the positive drained lifecycle in A.
    pin = setup_admission_fixture(port, fixture, "b", "gap_suffix_b")
    # Three retained source messages allow two genuine exhaustions followed
    # by an actual consumer ACK, without editing the broker's ACK floor.
    with connection(port, "admin-b", "fixture-admin-b") as admin:
        config = admin.api("STREAM.INFO")["config"]
        config["max_msgs"] = 3
        result = admin.api("STREAM.UPDATE", config)
        assert "error" not in result, result
        assert result["created"] == pin[0]
    def phase(name, fresh=None):
        subprocess.run([*command, "real_gap_suffix_observation"], cwd=workspace,
                       check=True, timeout=120,
                       env={**os.environ, "RSUITE_RECOVERY_PIN_B": json.dumps(pin),
                            "RSUITE_FRESH_PIN_B": json.dumps(fresh),
                            "RSUITE_GAP_SUFFIX_PHASE": name,
                            "RSUITE_NATS_FIXTURE_PORT": str(port),
                            "RSUITE_INBOX_FIXTURE_PORT": pg_port})
    with connection(port, "producer-b", "fixture-producer-b") as producer:
        publish(producer, ORG_B, 247, b"suffix-first", 1)
        publish(producer, ORG_B, 248, b"suffix-second", 2)
        publish(producer, ORG_B, 252, b"suffix-drain", 3)
    phase("terminal")
    with connection(port, "consumer-b", "fixture-consumer-b") as consumer, connection(
        port, "admin-b", "fixture-admin-b"
    ) as admin:
        for attempt in range(1, 6):
            pull(consumer, ORG_B, 247, b"suffix-first", attempt, 1)
        for attempt in range(1, 6):
            pull(consumer, ORG_B, 248, b"suffix-second", attempt, 2)
        time.sleep(2.2)
        third = pull(consumer, ORG_B, 252, b"suffix-drain", 1, 3)
        confirm_ack(consumer, third)
        wait_until(lambda: admin.request("$JS.API.STREAM.INFO.EXHAUSTION", b"")["state"]["messages"] == 2)
        wait_until(lambda: admin.request("$JS.API.CONSUMER.INFO.EVENTS.IDENTITY", b"")["ack_floor"]["stream_seq"] == 3)
        assert admin.request("$JS.API.STREAM.MSG.DELETE.EXHAUSTION", b'{"seq":1}')["success"]
        # No privileged deletion of the reviewed retained position. The
        # maintenance role must use the exact committed mixed manifest.
        class MixedFixture:
            def sql(self, db, *args, **kwargs):
                assert db == "outbox_b"
                return fixture.sql("gap_suffix_b", *args, **kwargs)
        isolated=MixedFixture()
        with connection(port, "maintenance-b", "fixture-maintenance-b") as maintenance:
            refs={"review": "fa"*16, "fence": "fb"*16, "hold": "f9"*16}
            expect_invalid(cleanup_mixed_gap_advisory, maintenance, isolated, ORG_B, pin, 2, **refs)
            phase("retained")
            expect_invalid(cleanup_committed, maintenance, isolated, ORG_B, pin, 2)
            expect_invalid(cleanup_mixed_gap_advisory, maintenance, isolated, ORG_B, pin, 1, **refs)
            expect_invalid(cleanup_mixed_gap_advisory, maintenance, isolated, ORG_B, pin, 2,
                           **{**refs,"fence":"fe"*16})
            boundary={"generation":1,"cursor":0,"high":2,**refs}
            plan=inspect_mixed_cleanup_plan(maintenance,isolated,ORG_B,pin,**boundary)
            assert plan.slots==((1,"originally_missing"),(2,"retained"))
            assert plan.next_action=="cleanup" and plan.next_sequence==2
            # Test-only failure injection: broker deletion succeeds but
            # the process loses its response before persisting absence.
            # The normal maintenance helper must reconcile this on restart.
            class LostResponse:
                def request(self, subject, body):
                    result=maintenance.request(subject,body)
                    if subject=="$JS.API.STREAM.MSG.DELETE.EXHAUSTION":
                        assert result["success"] is True
                        raise ConnectionError("fixture lost deletion response")
                    return result
            try:
                cleanup_mixed_gap_advisory(LostResponse(),isolated,ORG_B,pin,2,**refs)
            except ConnectionError:
                pass
            else:
                raise AssertionError("expected lost deletion response")
            plan=inspect_mixed_cleanup_plan(maintenance,isolated,ORG_B,pin,**boundary)
            assert plan.slots==((1,"originally_missing"),(2,"absence_unrecorded"))
            assert plan.next_action=="observe_absence" and plan.next_sequence==2
            phase("unrecorded")
            # New connection and no local receipt carried across the restart.
        with connection(port, "maintenance-b", "fixture-maintenance-b") as restarted:
            assert observe_mixed_gap_absence(restarted,isolated,ORG_B,pin,2,**refs)=="recorded"
            assert observe_mixed_gap_absence(restarted,isolated,ORG_B,pin,2,**refs)=="duplicate"
            assert cleanup_mixed_gap_advisory(restarted,isolated,ORG_B,pin,2,**refs)=="already_absent"
            plan=inspect_mixed_cleanup_plan(restarted,isolated,ORG_B,pin,**boundary)
            assert plan.slots==((1,"originally_missing"),(2,"absence_recorded"))
            assert plan.next_action=="ready_for_seal_check" and plan.next_sequence is None
        phase("missing")
    with connection(port, "admin-b", "fixture-admin-b") as admin:
        config = admin.request("$JS.API.STREAM.INFO.EXHAUSTION", b"")["config"]
        assert admin.api("STREAM.DELETE")["success"]
        assert admin.request("$JS.API.STREAM.DELETE.EXHAUSTION", b"")["success"]
        create_stream(admin, ORG_B)
        create_consumer(admin, ORG_B)
        result = admin.request("$JS.API.STREAM.CREATE.EXHAUSTION", json.dumps(config).encode())
        assert "error" not in result, result
        fresh = [admin.api("STREAM.INFO")["created"], result["created"],
                 admin.request("$JS.API.CONSUMER.INFO.EVENTS.IDENTITY", b"")["created"]]
        assert all(a != b for a,b in zip(pin, fresh))
    phase("rotate", fresh)
    historical=inspect_mixed_manifest_progress(isolated,ORG_B,pin,retired=True,**boundary)
    assert historical["state"]=="retired" and historical["observed_absent"]==[False,True]
    phase("activate", fresh)
    with connection(port, "admin-b", "fixture-admin-b") as admin:
        assert admin.api("STREAM.INFO")["state"]["last_seq"] == 1
    assert inspect_mixed_manifest_progress(isolated,ORG_B,pin,retired=True,**boundary)==historical
    print("Bounded gap suffix distinguishes retained advisory identities and multiple missing positions.", flush=True)


def compile_candidate(command, workspace):
    """Keep Cargo artifact JSON on success and bounded error summaries on failure."""
    try:
        return subprocess.check_output([*command, "--no-run", "--message-format=json"],
                                       cwd=workspace, text=True)
    except subprocess.CalledProcessError as error:
        reported = 0
        for line in (error.output or "").splitlines():
            if reported == 8:
                break
            try:
                record = json.loads(line)
            except (ValueError, RecursionError):
                continue
            if not isinstance(record, dict) or record.get("reason") != "compiler-message":
                continue
            message = record.get("message")
            if not isinstance(message, dict) or message.get("level") != "error":
                continue
            summary = message.get("message")
            if not isinstance(summary, str):
                continue
            # Quote and escape controls; never replay rendered source or CI commands.
            safe = json.dumps(summary[:400], ensure_ascii=True)[:440]
            print("Cargo compiler error: " + safe, file=sys.stderr, flush=True)
            reported += 1
        raise


def run(workspace, bundle, evidence):
    for path in (workspace, bundle, evidence):
        if path.resolve().is_relative_to(ROOT):
            raise ValueError("fixture inputs and output must be outside checkout")
    lockfile = workspace / "Cargo.lock"
    original = (bundle / "Cargo.lock").read_bytes()
    if lockfile.read_bytes() != original:
        raise ValueError("fixture workspace does not match combined candidate")
    manifest = workspace / MANIFEST
    source = (bundle / "manifest.toml").read_bytes()
    if manifest.read_bytes() != source:
        raise ValueError("fixture manifest does not match combined candidate")
    # Tokio and the PostgreSQL facade are already locked; only local test edges.
    manifest.write_bytes(source + b'\n[dev-dependencies]\ntokio.workspace = true\nsqlx.workspace = true\nserde_json.workspace = true\nbase64 = "=0.22.1"\n')
    subprocess.run(["cargo", "metadata", "--offline", "--format-version", "1"],
                   cwd=workspace, stdout=subprocess.DEVNULL, check=True)
    derived = lockfile.read_bytes()
    before = tomllib.loads(original.decode())
    after = tomllib.loads(derived.decode())
    local = next(p for p in before["package"] if p["name"] == "r-suite-messaging")
    local["dependencies"] = sorted([*local.get("dependencies", []), "tokio", "rsuite-sqlx-postgres", "serde_json", "base64"])
    if before != after:
        raise ValueError("fixture changed more than reviewed local test dependency edges")
    evidence.mkdir()
    (evidence / "Cargo.lock").write_bytes(derived)
    (evidence / "manifest.toml").write_bytes(manifest.read_bytes())
    print(f"Combined lock {sha256(original)}; fixture lock {sha256(derived)}", flush=True)
    tests = workspace / "src/platform/messaging/tests"
    shutil.copyfile(ROOT / "probes/nats-producer/contract.rs", tests / "nats_producer_candidate.rs")
    target = tests / "nats_producer_candidate"
    target.mkdir()
    producer = ROOT / "probes/nats-producer/producer.rs"
    if producer.exists():
        shutil.copyfile(producer, target / "producer.rs")

    # Compile before starting the broker so RED fails at the missing adapter.
    command = ["cargo", "test", "--locked", "-p", "r-suite-messaging",
               "--test", "nats_producer_candidate"]
    subprocess.run([*command, "--no-run"], cwd=workspace, check=True)
    consumer_command = ["cargo", "test", "--locked", "-p", "r-suite-messaging",
                        "--test", "nats_consumer_candidate"]
    shutil.copyfile(ROOT / "probes/nats-consumer/contract.rs", tests / "nats_consumer_candidate.rs")
    consumer_target = tests / "nats_consumer_candidate"
    consumer_target.mkdir()
    consumer = ROOT / "probes/nats-consumer/consumer.rs"
    if consumer.exists():
        shutil.copyfile(consumer, consumer_target / "consumer.rs")
    subprocess.run([*consumer_command, "--no-run"], cwd=workspace, check=True)
    shutil.copyfile(ROOT / "probes/inbox-ack/contract.rs", tests / "inbox_ack_candidate.rs")
    inbox_target = tests / "inbox_ack_candidate"
    inbox_target.mkdir()
    for source_path in ("nats-consumer/consumer.rs", "nats-producer/producer.rs",
                        "postgres-inbox/repository.rs", "inbox-ack/coordinator.rs", "inbox-ack/recovery.rs"):
        candidate = ROOT / "probes" / source_path
        if candidate.exists():
            shutil.copyfile(candidate, inbox_target / candidate.name)
    for source, target in (("postgres-outbox/repository.rs", "outbox_repository.rs"),
                           ("inbox-ack/outbox_completion.rs", "outbox_completion.rs")):
        path = ROOT / "probes" / source
        if path.exists():
            shutil.copyfile(path, inbox_target / target)
    inbox_command = ["cargo", "test", "--locked", "-p", "r-suite-messaging",
                     "--test", "inbox_ack_candidate"]
    build = compile_candidate(inbox_command, workspace)
    for pure in ("held_pending_plan_policy_is_conservative","reviewed_maintenance_reference_validation",
                 "retired_held_finalization_policy_is_observation_only",
                 "held_missing_publication_diagnostic_is_conservative",
                 "relay_scheduler_backs_off_only_safe_observations_and_stops_stickily",
                 "relay_metrics_classify_ticks_without_payloads",
                 "relay_session_is_bounded_and_cooperatively_stopped",
                 "relay_supervisor_never_restarts_a_started_session",
                 "relay_post_session_review_policy_is_conservative"):
        subprocess.run([*inbox_command,pure,"--","--exact"],cwd=workspace,check=True,timeout=30)
    executables = [item["executable"] for item in map(json.loads, build.splitlines())
                   if item.get("reason") == "compiler-artifact"
                   and item.get("target", {}).get("name") == "inbox_ack_candidate"
                   and item.get("executable")]
    assert len(executables) == 1, executables
    crash_executable = Path(executables[0])
    name = f"rsuite-rust-producer-{os.getpid()}"
    pg = None
    inbox_broker = name + "-inbox"
    recovery_broker = name + "-recovery"
    saturation_broker = name + "-saturation"
    admission_broker = name + "-admission"
    replay_broker = name + "-replay"
    held_broker = name + "-held-confirmation"
    held_cancel_broker = name + "-held-cancellation"
    outbox_broker = name + "-outbox-admission"
    gap_broker = name + "-gap-lifecycle"
    try:
        port = start_broker(name)
        with connection(port, "admin-a", "fixture-admin-a") as a, connection(
            port, "admin-b", "fixture-admin-b"
        ) as b:
            create_stream(a, ORG_A)
            create_stream(b, ORG_B)
            subprocess.run(command, cwd=workspace, check=True,
                           env={**os.environ, "RSUITE_NATS_FIXTURE_PORT": str(port)})
            check_state(a, ORG_A, [(1, b"first"), (2, b"second")])
            check_state(b, ORG_B, [(4, b"other")])
            create_consumer(a, ORG_A)
            create_consumer(b, ORG_B)
            subprocess.run(consumer_command, cwd=workspace, check=True,
                           env={**os.environ, "RSUITE_NATS_FIXTURE_PORT": str(port)})
            for admin, expected in ((a, 2), (b, 1)):
                info = admin.request("$JS.API.CONSUMER.INFO.EVENTS.IDENTITY", b"")
                assert "error" not in info, info
                assert info["ack_floor"]["stream_seq"] == expected, info
                assert info["num_ack_pending"] == 0 and info["num_pending"] == 0, info
            print("Real Rust scoped consumer, redelivery and confirmed ACK verified.")
        # The producer fixture intentionally fills its bounded stream.
        # A separate broker preserves its discard-new and retention contract.
        inbox_port = start_broker(inbox_broker)
        with connection(inbox_port, "admin-a", "fixture-admin-a") as a, connection(
            inbox_port, "admin-b", "fixture-admin-b"
        ) as b:
            create_stream(a, ORG_A)
            create_stream(b, ORG_B)
            create_consumer(a, ORG_A)
            create_consumer(b, ORG_B)
            pg = subprocess.check_output(
                ["docker", "run", "--rm", "-d", "-e", "POSTGRES_PASSWORD=fixture-outbox-bootstrap",
                 "-p", "127.0.0.1::5432", "postgres:17.12-alpine"], text=True).strip()
            fixture = Fixture(pg)
            for _ in range(60):
                try:
                    if fixture.sql("postgres", "SELECT 1;", owner=False) == "1":
                        break
                except (AssertionError, subprocess.TimeoutExpired):
                    time.sleep(1)
            else:
                raise RuntimeError("inbox database not ready")
            fixture.bootstrap()
            for db in ("outbox_a", "outbox_b"):
                fixture.sql(db, (ROOT / "probes/postgres-inbox/schema.sql").read_text())
                fixture.sql(db, "CREATE TABLE identity.inbox_effects(applied integer NOT NULL);"
                                "INSERT INTO identity.inbox_effects VALUES(0);")
            pg_port = subprocess.check_output(["docker", "port", pg, "5432/tcp"],
                                              text=True).strip().rsplit(":", 1)[1]
            subprocess.run([*inbox_command, 'real_commit_before_ack_and_redelivery'], cwd=workspace, check=True, timeout=120,
                           env={**os.environ, "RSUITE_NATS_FIXTURE_PORT": str(inbox_port),
                                "RSUITE_INBOX_FIXTURE_PORT": pg_port})
            for admin, expected in ((a, 2), (b, 2)):
                info = admin.request("$JS.API.CONSUMER.INFO.EVENTS.IDENTITY", b"")
                assert "error" not in info, info
                assert info["ack_floor"]["stream_seq"] == expected, info
                assert info["num_ack_pending"] == 0 and info["num_pending"] == 0, info
            print("Real inbox and quarantine commit-before-ACK, redelivery and durable floors verified.")
        recovery_port = start_broker(recovery_broker)
        setup_exhaustion(recovery_port)
        pins = {}
        for suffix in ("a", "b"):
            with connection(recovery_port, f"admin-{suffix}", f"fixture-admin-{suffix}") as admin:
                pins[f"RSUITE_RECOVERY_PIN_{suffix.upper()}"] = json.dumps([
                    admin.api("STREAM.INFO")["created"],
                    admin.request("$JS.API.STREAM.INFO.EXHAUSTION", b"")["created"],
                    admin.request("$JS.API.CONSUMER.INFO.EVENTS.IDENTITY", b"")["created"],
                ])
        subprocess.run([*inbox_command, "real_exhaustion_discovery_to_resolution"],
                       cwd=workspace, check=True, timeout=120,
                       env={**os.environ, **pins, "RSUITE_NATS_FIXTURE_PORT": str(recovery_port),
                            "RSUITE_INBOX_FIXTURE_PORT": pg_port})
        for suffix in ("a", "b"):
            with connection(recovery_port, f"admin-{suffix}", f"fixture-admin-{suffix}") as admin:
                assert admin.api("STREAM.INFO")["state"]["messages"] == 1
                info = admin.request("$JS.API.STREAM.INFO.EXHAUSTION", b"")
                assert info["state"]["messages"] == 1
        print("Real Rust exhaustion discovery-to-resolution verified without deleting retained evidence.")
        # The source still has a free slot: demonstrate that the durable
        # incident alone denies admission after advisory capacity returns.
        pin_a = json.loads(pins["RSUITE_RECOVERY_PIN_A"])
        with connection(recovery_port, "maintenance-a", "fixture-maintenance-a") as maintenance, connection(
            recovery_port, "admin-a", "fixture-admin-a"
        ) as admin:
            def rust_saturation(phase):
                subprocess.run([*inbox_command, "real_advisory_saturation_latch"],
                               cwd=workspace, check=True, timeout=30,
                               env={**os.environ, **pins, "RSUITE_NATS_FIXTURE_PORT": str(recovery_port),
                                    "RSUITE_INBOX_FIXTURE_PORT": pg_port, "RSUITE_SATURATION_PHASE": phase})
            assert admission_status(maintenance, fixture, ORG_A, pin_a).admission_allowed
            hold_variables = {"org": ORG_A, "hold": "fcfcfcfc-fcfc-fcfc-fcfc-fcfcfcfcfcfc",
                              **dict(zip(("events", "exhaustion", "durable"), pin_a))}
            assert fixture.sql("outbox_a", """SELECT identity.open_maintenance_hold(
                :'org'::uuid,'identity',:'hold'::uuid,1,:'events',:'exhaustion',:'durable');""",
                variables=hold_variables) == "held"
            status = admission_status(maintenance, fixture, ORG_A, pin_a)
            assert status.capacity.admission_allowed and status.maintenance_held
            assert not status.admission_allowed and not status.pending_reservation
            # Owner-only disposable corruption: the durable opening still exists.
            fixture.sql("outbox_a", "UPDATE identity.recovery_checkpoint SET maintenance_hold_id=NULL;")
            try:
                expect_invalid(admission_status, maintenance, fixture, ORG_A, pin_a)
            finally:
                fixture.sql("outbox_a", "UPDATE identity.recovery_checkpoint SET maintenance_hold_id=:'hold'::uuid;",
                            variables=hold_variables)
            assert fixture.sql("outbox_a", """SELECT identity.release_maintenance_hold(
                :'org'::uuid,'identity',:'hold'::uuid,1,:'events',:'exhaustion',:'durable');""",
                variables=hold_variables) == "released"
            # Disposable fixture-only pending tuple; restore before the
            # actual saturation contract. No publication is performed.
            fixture.sql("outbox_a", """UPDATE identity.recovery_checkpoint c
                SET admission_event=j.event_id,admission_frame=j.frame,admission_sequence=2
                FROM identity.recovery_journal j
                WHERE c.consumer='identity' AND j.consumer=c.consumer AND j.generation=c.generation
                  AND j.organization_id=c.organization_id AND j.advisory_sequence=1;""")
            status = admission_status(maintenance, fixture, ORG_A, pin_a)
            assert status.pending_reservation and not status.maintenance_held and not status.admission_allowed
            fixture.sql("outbox_a", """UPDATE identity.recovery_checkpoint SET
                admission_event=NULL,admission_frame=NULL,admission_sequence=NULL WHERE consumer='identity';""")
            assert admission_status(maintenance, fixture, ORG_A, pin_a).admission_allowed
            rust_saturation("healthy")
            info = admin.request("$JS.API.STREAM.INFO.EXHAUSTION", b"")
            config = info["config"]
            original_bytes = config["max_bytes"]
            original_count = config["max_msgs"]
            config["max_bytes"] = info["state"]["bytes"] + config["max_msg_size"]
            assert "error" not in admin.request("$JS.API.STREAM.UPDATE.EXHAUSTION", json.dumps(config).encode())
            rust_saturation("bytes")
            assert observe_incident(maintenance, fixture, ORG_A, pin_a) == ("saturated",)
            config["max_bytes"] = original_bytes
            config["max_msgs"] = 1
            assert "error" not in admin.request("$JS.API.STREAM.UPDATE.EXHAUSTION", json.dumps(config).encode())
            rust_saturation("count")
            config["max_msgs"] = original_count
            assert "error" not in admin.request("$JS.API.STREAM.UPDATE.EXHAUSTION", json.dumps(config).encode())
            rust_saturation("restored")
            status = admission_status(maintenance, fixture, ORG_A, pin_a)
            assert status.capacity.admission_allowed and status.incident_latched and not status.admission_allowed
        # Fixture deliberately continues processing retained evidence;
        # the admission signal is not yet a production producer fence.
        crash_contract(fixture, crash_executable, recovery_port, pg_port, pins)
        def inspect_gap():
            subprocess.run([*inbox_command, "real_advisory_gap_observation"],
                           cwd=workspace, check=True, timeout=30,
                           env={**os.environ, **pins, "RSUITE_NATS_FIXTURE_PORT": str(recovery_port),
                                "RSUITE_INBOX_FIXTURE_PORT": pg_port})
        cleanup_contract(fixture, recovery_port, pins, inspect_gap)
        # Separate fault-injection phase after the original gap contract.
        for phase in ("complete", "missing"):
            if phase == "missing":
                with connection(recovery_port, "admin-b", "fixture-admin-b") as admin:
                    assert admin.request("$JS.API.STREAM.MSG.DELETE.EVENTS", b'{"seq":2}')["success"]
            subprocess.run([*inbox_command, "real_gap_review_complete_and_missing_source"],
                           cwd=workspace, check=True, timeout=60,
                           env={**os.environ, **pins, "RSUITE_GAP_REVIEW_PHASE": phase,
                                "RSUITE_NATS_FIXTURE_PORT": str(recovery_port),
                                "RSUITE_INBOX_FIXTURE_PORT": pg_port})
        def reject_stale_pin():
            subprocess.run([*inbox_command, "real_recovery_rejects_recreated_topology"],
                           cwd=workspace, check=True, timeout=30,
                           env={**os.environ, **pins, "RSUITE_NATS_FIXTURE_PORT": str(recovery_port)})
        # Only the trusted test administrator may replace topology. The
        # retained old advisory must not authorize recovery against it.
        with connection(recovery_port, "admin-a", "fixture-admin-a") as admin:
            assert admin.request("$JS.API.CONSUMER.DELETE.EVENTS.IDENTITY", b"")["success"]
            create_consumer(admin, ORG_A)
            assert admin.request("$JS.API.CONSUMER.INFO.EVENTS.IDENTITY", b"")["created"] != json.loads(pins["RSUITE_RECOVERY_PIN_A"])[2]
        reject_stale_pin()
        # Refresh only the consumer pin to isolate stream replacement.
        with connection(recovery_port, "admin-a", "fixture-admin-a") as admin:
            values = json.loads(pins["RSUITE_RECOVERY_PIN_A"])
            values[2] = admin.request("$JS.API.CONSUMER.INFO.EVENTS.IDENTITY", b"")["created"]
            pins["RSUITE_RECOVERY_PIN_A"] = json.dumps(values)
            assert admin.api("STREAM.DELETE")["success"]
            create_stream(admin, ORG_A)
            create_consumer(admin, ORG_A)
            assert admin.api("STREAM.INFO")["created"] != values[0]
            # Pin the new durable but deliberately retain old EVENTS pin.
            values[2] = admin.request("$JS.API.CONSUMER.INFO.EVENTS.IDENTITY", b"")["created"]
            pins["RSUITE_RECOVERY_PIN_A"] = json.dumps(values)
        with connection(recovery_port, "producer-a", "fixture-producer-a") as p:
            publish(p, ORG_A, 73, b"replacement", 1)
        reject_stale_pin()
        # Isolate EXHAUSTION replacement too; these refreshed pins are
        # test-only and never used to resolve old retained evidence.
        with connection(recovery_port, "admin-a", "fixture-admin-a") as admin:
            values = json.loads(pins["RSUITE_RECOVERY_PIN_A"])
            values[0] = admin.api("STREAM.INFO")["created"]
            pins["RSUITE_RECOVERY_PIN_A"] = json.dumps(values)
            config = admin.request("$JS.API.STREAM.INFO.EXHAUSTION", b"")["config"]
            assert admin.request("$JS.API.STREAM.DELETE.EXHAUSTION", b"")["success"]
            result = admin.request("$JS.API.STREAM.CREATE.EXHAUSTION", json.dumps(config).encode())
            assert "error" not in result, result
            assert result["created"] != values[1]
        reject_stale_pin()
        print("Real recovery rejected recreated durable, source and advisory streams.")

        saturation_contract(start_broker(saturation_broker))
        admission_port = start_broker(admission_broker)
        admitted_producer_contract(admission_port, fixture, pg_port, workspace, inbox_command)
        admitted_producer_contract(admission_port, fixture, pg_port, workspace, inbox_command, suffix="b")
        interrupted_replay_contract(start_broker(replay_broker), fixture, pg_port, workspace, inbox_command)
        held_confirmation_contract(start_broker(held_broker), fixture, pg_port, workspace, inbox_command)
        held_cancellation_contract(start_broker(held_cancel_broker), fixture, pg_port, workspace, inbox_command)
        outbox_admission_contract(start_broker(outbox_broker), fixture, pg_port, workspace, inbox_command)
        gap_port = start_broker(gap_broker)
        gap_lifecycle_contract(gap_port, fixture, pg_port, workspace, inbox_command)
        gap_suffix_contract(gap_port, fixture, pg_port, workspace, inbox_command)
        fence = credential_fence_contract(name + "-credential-fence", sha256(original), sha256(derived))
        if lockfile.read_bytes() != derived:
            raise ValueError("locked fixture modified test lock")
        temporary = evidence / "credential-fence.json.tmp"
        temporary.write_text(json.dumps(fence, sort_keys=True, indent=2) + "\n")
        temporary.replace(evidence / "credential-fence.json")
        print("Real Rust scoped producer, ACK, duplicate and exact retained bytes verified.")
    except (OSError, RuntimeError, AssertionError, ValueError, subprocess.CalledProcessError):
        # Fixture logs contain no production data and expose broker ACL failures.
        subprocess.run(["docker", "logs", name], check=False)
        subprocess.run(["docker", "logs", inbox_broker], check=False)
        subprocess.run(["docker", "logs", recovery_broker], check=False)
        subprocess.run(["docker", "logs", saturation_broker], check=False)
        subprocess.run(["docker", "logs", admission_broker], check=False)
        subprocess.run(["docker", "logs", replay_broker], check=False)
        subprocess.run(["docker", "logs", held_broker], check=False)
        subprocess.run(["docker", "logs", held_cancel_broker], check=False)
        subprocess.run(["docker", "logs", outbox_broker], check=False)
        subprocess.run(["docker", "logs", gap_broker], check=False)
        raise
    finally:
        subprocess.run(["docker", "rm", "-f", "-v", gap_broker], check=False,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        subprocess.run(["docker", "rm", "-f", "-v", replay_broker], check=False,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        subprocess.run(["docker", "rm", "-f", "-v", held_broker], check=False,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        subprocess.run(["docker", "rm", "-f", "-v", held_cancel_broker], check=False,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        subprocess.run(["docker", "rm", "-f", "-v", outbox_broker], check=False,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        subprocess.run(["docker", "rm", "-f", "-v", admission_broker], check=False,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        subprocess.run(["docker", "rm", "-f", "-v", saturation_broker], check=False,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        subprocess.run(["docker", "rm", "-f", "-v", recovery_broker], check=False,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        subprocess.run(["docker", "rm", "-f", "-v", inbox_broker], check=False,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if pg:
            subprocess.run(["docker", "rm", "-f", "-v", pg], check=False,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        subprocess.run(["docker", "rm", "-f", "-v", name], check=False,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workspace", type=Path, required=True)
    parser.add_argument("--bundle", type=Path, required=True)
    parser.add_argument("--evidence", type=Path, required=True)
    args = parser.parse_args()
    run(args.workspace, args.bundle, args.evidence)
