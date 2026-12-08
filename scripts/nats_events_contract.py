"""Bounded NATS wire integration fixture only; not a production client."""
import base64
import json
import socket
import struct
import sys
from contextlib import contextmanager

ORG_A = "02" * 16
ORG_B = "03" * 16
STREAM = "EVENTS"
LIMIT = 66_660


def route(org, app="identity"):
    return f"rsuite.events.v1.{org}.{app}.organization-updated.v1"


def event(org, number, payload):
    kind = b"organization-updated"
    return (b"RSE\x01" + bytes([number]) * 16 + bytes.fromhex(org)
            + struct.pack(">BBHQI", 1, len(kind), 1, 1_700_000_000, len(payload))
            + kind + payload)


class Client:
    def __init__(self, sock, reader, user):
        self.sock, self.reader, self.user = sock, reader, user
        self.sid = 0

    def send(self, data):
        self.sock.sendall(data)

    def line(self):
        while True:
            line = self.reader.readline(8193)
            if not line or len(line) > 8192 or not line.endswith(b"\r\n"):
                raise RuntimeError("invalid or closed fixture protocol")
            if line == b"PING\r\n":
                self.send(b"PONG\r\n")
                continue
            if line == b"+OK\r\n":
                continue
            return line

    def flush(self):
        self.send(b"PING\r\n")
        assert self.line() == b"PONG\r\n"

    def request(self, subject, body, message_id=None):
        self.sid += 1
        sid = self.sid
        inbox = f"_INBOX.{self.user}.{sid}"
        self.send(f"SUB {inbox} {sid}\r\nUNSUB {sid} 1\r\n".encode())
        if message_id is None:
            prefix = f"PUB {subject} {inbox} {len(body)}\r\n".encode()
            self.send(prefix + body + b"\r\n")
        else:
            headers = f"NATS/1.0\r\nNats-Msg-Id: {message_id}\r\nNats-Expected-Stream: {STREAM}\r\n\r\n".encode()
            prefix = f"HPUB {subject} {inbox} {len(headers)} {len(headers) + len(body)}\r\n".encode()
            self.send(prefix + headers + body + b"\r\n")
        line = self.line()
        fields = line.split()
        assert fields[:3] == [b"MSG", inbox.encode(), str(sid).encode()], line
        size = int(fields[-1])
        assert 0 < size <= 256 * 1024
        data = self.reader.read(size)
        assert len(data) == size and self.reader.read(2) == b"\r\n"
        return json.loads(data)

    def api(self, verb, body=None):
        return self.request(f"$JS.API.{verb}.{STREAM}", json.dumps(body or {}).encode())

    def denied(self, command, expected):
        self.send(command + b"\r\nPING\r\n")
        line = self.line()
        assert line.startswith(b"-ERR") and expected in line.lower(), line
        assert self.line() == b"PONG\r\n"


@contextmanager
def connection(port, user, password):
    with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
        with sock.makefile("rb") as reader:
            c = Client(sock, reader, user)
            assert c.line().startswith(b"INFO ")
            options = {"verbose": False, "pedantic": True, "headers": True,
                       "user": user, "pass": password}
            c.send(b"CONNECT " + json.dumps(options).encode() + b"\r\n")
            c.flush()
            yield c


def anonymous_denied(port):
    with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
        with sock.makefile("rb") as reader:
            c = Client(sock, reader, "anonymous")
            assert c.line().startswith(b"INFO ")
            c.send(b'CONNECT {"verbose":false}\r\nPING\r\n')
            assert c.line().startswith(b"-ERR")


def create_stream(c, org):
    config = {
        "name": STREAM,
        "subjects": [f"rsuite.events.v1.{org}.identity.*.*"],
        "storage": "file",
        "retention": "limits",
        "discard": "new",
        "max_msgs": 2,
        "max_bytes": 262144,
        "max_msg_size": LIMIT,
        "max_consumers": 4,
        "max_age": 0,
        "duplicate_window": 120_000_000_000,
        "num_replicas": 1,
    }
    result = c.api("STREAM.CREATE", config)
    assert "error" not in result, result
    for key, value in config.items():
        assert result["config"][key] == value, key


def publish(c, org, number, payload, expected_seq, duplicate=False):
    result = c.request(route(org), event(org, number, payload), f"{number:02x}" * 16)
    assert "error" not in result, result
    assert result["stream"] == STREAM and result["seq"] == expected_seq
    assert result.get("duplicate", False) is duplicate


def check_state(c, org, expected):
    info = c.api("STREAM.INFO")
    assert "error" not in info, info
    assert info["state"]["messages"] == len(expected), info["state"]
    assert info["config"]["subjects"] == [f"rsuite.events.v1.{org}.identity.*.*"]
    for seq, (number, payload) in enumerate(expected, 1):
        result = c.api("STREAM.MSG.GET", {"seq": seq})
        assert "error" not in result, result
        message = result["message"]
        assert message["subject"] == route(org)
        assert base64.b64decode(message["data"], validate=True) == event(org, number, payload)
    assert "error" in c.api("STREAM.MSG.GET", {"seq": len(expected) + 1})



DURABLE = "IDENTITY"
PULL = f"$JS.API.CONSUMER.MSG.NEXT.{STREAM}.{DURABLE}"
ACK_PREFIX = f"$JS.ACK.{STREAM}.{DURABLE}."


def create_consumer(admin, org):
    config = {
        "durable_name": DURABLE,
        "ack_policy": "explicit",
        "deliver_policy": "all",
        "filter_subject": f"rsuite.events.v1.{org}.identity.*.*",
        "ack_wait": 2_000_000_000,
        "max_deliver": 5,
        "max_ack_pending": 1,
        "max_waiting": 1,
        "max_batch": 1,
        "max_expires": 4_000_000_000,
        "num_replicas": 1,
    }
    result = admin.request(
        f"$JS.API.CONSUMER.DURABLE.CREATE.{STREAM}.{DURABLE}",
        json.dumps({"stream_name": STREAM, "config": config}).encode(),
    )
    assert "error" not in result, result
    for key, value in config.items():
        assert result["config"][key] == value, key


def raw_request(c, subject, payload):
    """One bounded fixture response, including JetStream HMSG headers."""
    c.sid += 1
    sid = c.sid
    inbox = f"_INBOX.{c.user}.{sid}"
    c.send(f"SUB {inbox} {sid}\r\nUNSUB {sid} 1\r\n".encode())
    c.send(f"PUB {subject} {inbox} {len(payload)}\r\n".encode() + payload + b"\r\n")
    fields = c.line().split()
    assert fields[0] in (b"MSG", b"HMSG"), fields
    assert fields[2] == str(sid).encode(), fields
    header_frame = fields[0] == b"HMSG"
    assert len(fields) in ((5, 6) if header_frame else (4, 5)), fields
    has_reply = len(fields) == (6 if header_frame else 5)
    reply = fields[3].decode("ascii") if has_reply else None
    size = int(fields[-1])
    header_size = int(fields[-2]) if header_frame else 0
    assert 0 <= header_size <= size <= 128 * 1024
    data = c.reader.read(size)
    assert len(data) == size and c.reader.read(2) == b"\r\n"
    return fields[1].decode("ascii"), reply, data[:header_size], data[header_size:]


def pull(c, org, number, payload, delivery_count, stream_seq):
    subject, reply, headers, body = raw_request(
        c, PULL, b'{"batch":1,"expires":4000000000}'
    )
    assert subject == route(org), subject
    assert reply is not None and reply.startswith(ACK_PREFIX), reply
    assert not headers.startswith(b"NATS/1.0 "), headers
    assert body == event(org, number, payload)
    # No domain is configured; the final five tokens are delivery metadata.
    delivered, stream_sequence, _, _, _ = map(int, reply.split(".")[-5:])
    assert delivered == delivery_count and stream_sequence == stream_seq, reply
    return reply


def confirm_ack(c, reply):
    subject, next_reply, headers, body = raw_request(c, reply, b"+ACK")
    assert subject == f"_INBOX.{c.user}.{c.sid}"
    assert next_reply is None and not headers and not body


def consumer_denials(c, org, other):
    for subject in (route(org), route(other), "$JS.API.STREAM.DELETE.EVENTS",
                    "$JS.API.CONSUMER.DELETE.EVENTS.IDENTITY",
                    "$JS.API.CONSUMER.MSG.NEXT.EVENTS.OTHER",
                    "$JS.ACK.EVENTS.OTHER.1.1.1.1.0"):
        c.denied(f"PUB {subject} 0\r\n".encode(), b"permissions violation")
    c.denied(f"SUB {route(org)} 900".encode(), b"permissions violation")
    c.denied(b"SUB _INBOX.admin-a.* 901", b"permissions violation")
    c.denied(b"SUB _INBOX.> 902", b"permissions violation")


def consumer_write(port, a, b):
    create_consumer(a, ORG_A)
    create_consumer(b, ORG_B)
    with connection(port, "producer-a", "fixture-producer-a") as p:
        p.denied(f"PUB {PULL} 0\r\n".encode(), b"permissions violation")
        p.denied(f"PUB {ACK_PREFIX}1.1.1.1.0 0\r\n".encode(), b"permissions violation")
    with connection(port, "consumer-a", "fixture-consumer-a") as c:
        consumer_denials(c, ORG_A, ORG_B)
        confirm_ack(c, pull(c, ORG_A, 1, b"first", 1, 1))
        pull(c, ORG_A, 2, b"second", 1, 2)  # intentionally unacknowledged
    with connection(port, "consumer-b", "fixture-consumer-b") as c:
        consumer_denials(c, ORG_B, ORG_A)
        confirm_ack(c, pull(c, ORG_B, 4, b"other", 1, 1))


def consumer_replay(port, a, b):
    with connection(port, "consumer-a", "fixture-consumer-a") as c:
        confirm_ack(c, pull(c, ORG_A, 2, b"second", 2, 2))
        _, reply, headers, body = raw_request(c, PULL, b'{"batch":1,"no_wait":true}')
        assert reply is None and headers.startswith(b"NATS/1.0 404") and not body
    for admin, expected in ((a, 2), (b, 1)):
        info = admin.request(f"$JS.API.CONSUMER.INFO.{STREAM}.{DURABLE}", b"")
        assert "error" not in info, info
        assert info["ack_floor"]["stream_seq"] == expected, info
        assert info["num_ack_pending"] == 0 and info["num_pending"] == 0, info


def producer_inbox_contract(client, admin, user, other):
    # async-nats multiplexes requests under a per-connection random token.
    client.send(f"SUB _INBOX.{user}.connection.* 910\r\nUNSUB 910\r\n".encode())
    client.flush()
    client.send(f"SUB _INBOX.{user}.single 911\r\nUNSUB 911\r\n".encode())
    client.flush()
    for subject in (f"_INBOX.{other}.connection.*", "_INBOX.>",
                    f"_INBOX.{user}.a.b.c", f"_INBOX.{user}.a.b.*"):
        client.denied(f"SUB {subject} 912".encode(), b"permissions violation")

    # The server may accept a wildcard intersecting an allowed subject.
    # Prove delivery is filtered, not merely that the SUB command succeeds.
    client.send(f"SUB _INBOX.{user}.> 913\r\n".encode())
    client.flush()
    for suffix in ("one.two.three", "one.two"):
        admin.send(f"PUB _INBOX.{user}.{suffix} 1\r\nx\r\n".encode())
    admin.flush()
    client.send(b"PING\r\n")
    assert client.line().split() == [b"MSG", f"_INBOX.{user}.one.two".encode(), b"913", b"1"]
    assert client.reader.read(3) == b"x\r\n"
    assert client.line() == b"PONG\r\n"
    client.send(b"UNSUB 913\r\n")
    client.flush()


def write(port):
    anonymous_denied(port)
    with connection(port, "admin-a", "fixture-admin-a") as a, connection(port, "admin-b", "fixture-admin-b") as b:
        create_stream(a, ORG_A)
        create_stream(b, ORG_B)
        with connection(port, "producer-a", "fixture-producer-a") as p:
            for subject in (route(ORG_B), route(ORG_A, "mail"), "$JS.API.STREAM.DELETE.EVENTS"):
                p.denied(f"PUB {subject} 0\r\n".encode(), b"permissions violation")
            p.denied(b"SUB rsuite.events.v1.> 900", b"permissions violation")
            producer_inbox_contract(p, a, "producer-a", "producer-b")
            publish(p, ORG_A, 1, b"first", 1)
            publish(p, ORG_A, 1, b"first", 1, duplicate=True)
            # Oversize rejected by stream before capacity is reached.
            result = p.request(route(ORG_A), b"x" * (LIMIT + 1), "ff" * 16)
            assert "error" in result, result
            publish(p, ORG_A, 2, b"second", 2)
            result = p.request(route(ORG_A), event(ORG_A, 3, b"overflow"), "03" * 16)
            assert "error" in result, result
        with connection(port, "producer-b", "fixture-producer-b") as p:
            p.denied(f"PUB {route(ORG_A)} 0\r\n".encode(), b"permissions violation")
            producer_inbox_contract(p, b, "producer-b", "producer-a")
            publish(p, ORG_B, 4, b"other", 1)
        check_state(a, ORG_A, [(1, b"first"), (2, b"second")])
        check_state(b, ORG_B, [(4, b"other")])
        consumer_write(port, a, b)


def replay(port):
    with connection(port, "admin-a", "fixture-admin-a") as a, connection(port, "admin-b", "fixture-admin-b") as b:
        check_state(a, ORG_A, [(1, b"first"), (2, b"second")])
        check_state(b, ORG_B, [(4, b"other")])
        with connection(port, "producer-a", "fixture-producer-a") as p:
            result = p.request(route(ORG_A), event(ORG_A, 5, b"overflow-after-restart"), "05" * 16)
            assert "error" in result
        check_state(a, ORG_A, [(1, b"first"), (2, b"second")])
        consumer_replay(port, a, b)


if __name__ == "__main__":
    port = int(sys.argv[1])
    mode = sys.argv[2]
    if mode == "ready":
        with connection(port, "admin-a", "fixture-admin-a"):
            pass
    elif mode == "write":
        write(port)
    elif mode == "replay":
        replay(port)
    else:
        raise ValueError("unexpected fixture mode")
