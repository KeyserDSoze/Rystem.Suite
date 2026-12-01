"""Minimal NATS wire test fixture, not a production client."""
import base64
import json
import socket
import sys

PORT = int(sys.argv[1])
MODE = sys.argv[2]
TOKEN = "rsuite-dev-nats-token"

def request(sock, reader, subject, body):
    payload = json.dumps(body).encode()
    sock.sendall(b"SUB _INBOX.smoke 1\r\nUNSUB 1 1\r\n" +
                 f"PUB {subject} _INBOX.smoke {len(payload)}\r\n".encode() +
                 payload + b"\r\n")
    while True:
        line = reader.readline()
        if not line:
            raise RuntimeError("NATS disconnected")
        if line.startswith(b"-ERR"):
            raise RuntimeError(line)
        if line.startswith(b"PING"):
            sock.sendall(b"PONG\r\n")
        if line.startswith(b"MSG "):
            size = int(line.split()[-1])
            data = reader.read(size)
            assert reader.read(2) == b"\r\n"
            result = json.loads(data)
            assert "error" not in result, result
            return result

with socket.create_connection(("127.0.0.1", PORT), timeout=10) as sock:
    with sock.makefile("rb") as reader:
        assert reader.readline().startswith(b"INFO ")
        sock.sendall(b'CONNECT {"verbose":false,"pedantic":true,"auth_token":"' +
                     TOKEN.encode() + b'"}\r\nPING\r\n')
        while True:
            line = reader.readline()
            if line == b"PONG\r\n":
                break
            if not line or line.startswith(b"-ERR"):
                raise RuntimeError(line)
        if MODE == "write":
            result = request(sock, reader, "$JS.API.STREAM.CREATE.SMOKE",
                             {"name":"SMOKE","subjects":["rsuite.smoke"],"storage":"file"})
            assert result["config"]["storage"] == "file"
            result = request(sock, reader, "rsuite.smoke", {"proof":"persisted"})
            assert result["stream"] == "SMOKE" and result["seq"] == 1
        elif MODE == "read":
            result = request(sock, reader, "$JS.API.STREAM.MSG.GET.SMOKE", {"seq":1})
            assert json.loads(base64.b64decode(result["message"]["data"])) == {"proof":"persisted"}
        else:
            raise ValueError(MODE)

# A credential-free connection must not be able to publish.
with socket.create_connection(("127.0.0.1", PORT), timeout=10) as sock:
    with sock.makefile("rb") as reader:
        assert reader.readline().startswith(b"INFO ")
        sock.sendall(b'CONNECT {"verbose":false}\r\nPING\r\n')
        line = reader.readline()
        assert line.startswith(b"-ERR"), line
