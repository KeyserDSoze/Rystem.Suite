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


def write(port):
    anonymous_denied(port)
    with connection(port, "admin-a", "fixture-admin-a") as a, connection(port, "admin-b", "fixture-admin-b") as b:
        create_stream(a, ORG_A)
        create_stream(b, ORG_B)
        with connection(port, "producer-a", "fixture-producer-a") as p:
            for subject in (route(ORG_B), route(ORG_A, "mail"), "$JS.API.STREAM.DELETE.EVENTS"):
                p.denied(f"PUB {subject} 0\r\n".encode(), b"permissions violation")
            p.denied(b"SUB rsuite.events.v1.> 900", b"permissions violation")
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
            publish(p, ORG_B, 4, b"other", 1)
        check_state(a, ORG_A, [(1, b"first"), (2, b"second")])
        check_state(b, ORG_B, [(4, b"other")])


def replay(port):
    with connection(port, "admin-a", "fixture-admin-a") as a, connection(port, "admin-b", "fixture-admin-b") as b:
        check_state(a, ORG_A, [(1, b"first"), (2, b"second")])
        check_state(b, ORG_B, [(4, b"other")])
        with connection(port, "producer-a", "fixture-producer-a") as p:
            result = p.request(route(ORG_A), event(ORG_A, 5, b"overflow-after-restart"), "05" * 16)
            assert "error" in result
        check_state(a, ORG_A, [(1, b"first"), (2, b"second")])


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
