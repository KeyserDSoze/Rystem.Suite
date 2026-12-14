"""Real broker exhaustion discovery contract, isolated fixture only (#219)."""
import base64
import json
import sys
import time

from nats_events_contract import (
    ORG_A, ORG_B, PULL, ACK_PREFIX, connection, create_stream,
    create_consumer, event, publish, pull, raw_request, route,
)
from nats_exhaustion import discover, validate_advisory, validate_frame

ADVISORY = "$JS.EVENT.ADVISORY.CONSUMER.MAX_DELIVERIES.EVENTS.IDENTITY"


def setup(port):
    for suffix, org, number in (("a", ORG_A, 71), ("b", ORG_B, 72)):
        with connection(port, f"admin-{suffix}", f"fixture-admin-{suffix}") as admin:
            create_stream(admin, org)
            create_consumer(admin, org)
            config = {"name": "EXHAUSTION", "subjects": [ADVISORY],
                      "storage": "file", "retention": "limits", "discard": "new",
                      "max_msgs": 8, "max_bytes": 65536, "max_msg_size": 4096,
                      "max_age": 0, "num_replicas": 1}
            result = admin.request("$JS.API.STREAM.CREATE.EXHAUSTION", json.dumps(config).encode())
            assert "error" not in result, result
            for key, value in config.items():
                assert result["config"][key] == value, key
            with connection(port, f"producer-{suffix}", f"fixture-producer-{suffix}") as p:
                publish(p, org, number, b"exhausted", 1)
                p.denied(f"PUB {ADVISORY} 0\r\n".encode(), b"permissions violation")
            with connection(port, f"consumer-{suffix}", f"fixture-consumer-{suffix}") as c:
                c.denied(f"PUB {ADVISORY} 0\r\n".encode(), b"permissions violation")
                for attempt in range(1, 6):
                    pull(c, org, number, b"exhausted", attempt, 1)
                # Expire the last delivery and trigger broker's exhaustion check.
                time.sleep(2.2)
                for _ in range(30):
                    _, reply, headers, body = raw_request(c, PULL, b'{"batch":1,"no_wait":true}')
                    assert reply is None and headers.startswith(b"NATS/1.0 404") and not body
                    state = admin.request("$JS.API.STREAM.INFO.EXHAUSTION", b"")
                    if state["state"]["messages"] == 1:
                        break
                    time.sleep(0.1)
                else:
                    raise AssertionError("max-deliver advisory was not retained")
            # No application ACK, yet source event remains in limits retention.
            assert admin.api("STREAM.INFO")["state"]["messages"] == 1
            print(f"Tenant {suffix}: max-delivery advisory retained", flush=True)


def expect_invalid(fn, *args, **kwargs):
    try:
        fn(*args, **kwargs)
    except ValueError:
        return
    raise AssertionError("invalid recovery evidence accepted")


def replay(port):
    for suffix, org, other, number in (("a", ORG_A, ORG_B, 71), ("b", ORG_B, ORG_A, 72)):
        with connection(port, f"recovery-{suffix}", f"fixture-recovery-{suffix}") as recovery:
            observed = discover(recovery, org, 1)
            assert observed.sequence == 1
            assert observed.subject == route(org)
            assert observed.frame == event(org, number, b"exhausted")
            assert discover(recovery, org, 1) == observed
            expect_invalid(discover, recovery, other, 1)
            expect_invalid(discover, recovery, org, 2)
            result = recovery.request("$JS.API.STREAM.MSG.GET.EXHAUSTION", b'{"seq":1}')
            advisory = json.loads(base64.b64decode(result["message"]["data"], validate=True))
            assert validate_advisory(ADVISORY, advisory) == 1
            for field, value in (("stream", "OTHER"), ("consumer", "OTHER"),
                                 ("stream_seq", 0), ("deliveries", 4), ("deliveries", True),
                                 ("type", "other")):
                expect_invalid(validate_advisory, ADVISORY, {**advisory, field: value})
            expect_invalid(validate_advisory, ADVISORY + ".OTHER", advisory)
            expect_invalid(validate_frame, org, route(other), observed.frame)
            expect_invalid(validate_frame, org, route(org), observed.frame[:-1])
            expect_invalid(validate_frame, org, route(org), event(other, number, b"exhausted"))
            for subject in (route(org), route(other), ADVISORY, PULL,
                            ACK_PREFIX + "1.1.1.1.0", "$JS.API.STREAM.DELETE.EVENTS",
                            "$JS.API.STREAM.MSG.DELETE.EVENTS",
                            "$JS.API.STREAM.MSG.GET.OTHER",
                            "$JS.API.STREAM.INFO.OTHER",
                            "$JS.API.CONSUMER.INFO.EVENTS.OTHER",
                            "$JS.API.STREAM.PURGE.EXHAUSTION"):
                recovery.denied(f"PUB {subject} 0\r\n".encode(), b"permissions violation")
            recovery.denied(b"SUB rsuite.events.v1.> 900", b"permissions violation")
            recovery.denied(b"SUB _INBOX.> 901", b"permissions violation")
        # Consumers cannot read arbitrary retained messages or advisories.
        with connection(port, f"consumer-{suffix}", f"fixture-consumer-{suffix}") as c:
            for stream in ("EVENTS", "EXHAUSTION"):
                c.denied(f"PUB $JS.API.STREAM.MSG.GET.{stream} 0\r\n".encode(), b"permissions violation")
    print("Persisted exhaustion advisory, scoped retained frame discovery and read-only ACL verified.")


if __name__ == "__main__":
    port = int(sys.argv[1])
    {"write": setup, "replay": replay}[sys.argv[2]](port)
