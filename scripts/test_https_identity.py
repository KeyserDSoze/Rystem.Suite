"""Verified HTTPS smoke against the isolated development executable."""
import http.client
import json
import socket
import ssl
import sys

PORT = 18443
ORIGIN = f"https://localhost:{PORT}"
LOGIN = "/api/v1/identity/web/sessions"
SESSION = "/api/v1/identity/web/session"
context = ssl.create_default_context(cafile=sys.argv[1])
context.set_alpn_protocols(["http/1.1"])


def call(method, path, body=None, cookie=None, extra=None):
    connection = http.client.HTTPSConnection("localhost", PORT, context=context, timeout=5)
    headers = {"Content-Type": "application/json", "X-RSuite-CSRF": "1"}
    if method != "GET":
        headers["Origin"] = ORIGIN
    if cookie:
        headers["Cookie"] = cookie
    headers.update(extra or {})
    try:
        connection.request(method, path, body=body, headers=headers)
        response = connection.getresponse()
        return response.status, dict(response.getheaders()), response.read()
    finally:
        connection.close()


def reject_tls(ctx, hostname):
    with socket.create_connection(("127.0.0.1", PORT), timeout=5) as raw:
        try:
            with ctx.wrap_socket(raw, server_hostname=hostname):
                raise AssertionError("unexpected certificate acceptance")
        except ssl.SSLCertVerificationError:
            pass


reject_tls(ssl.create_default_context(), "localhost")
reject_tls(context, "wrong.example")
with socket.create_connection(("127.0.0.1", PORT), timeout=7) as raw:
    raw.sendall(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n")
    try:
        assert not raw.recv(4096).startswith(b"HTTP/")
    except ConnectionResetError:
        pass

assert call("GET", "/readyz")[0] == 200
payload = json.dumps({"handle": "web-alice", "password": "fixture rotated web passphrase"})
assert call("POST", LOGIN, payload, extra={"Origin": "https://evil.example"})[0] == 403
assert call("POST", LOGIN, payload, extra={"X-Forwarded-For": "203.0.113.1"})[0] == 400
status, headers, body = call("POST", LOGIN, payload)
assert status == 201
assert json.loads(body) == {"expires_in": 3600}
assert headers["cache-control"] == "no-store"
cookie = headers["set-cookie"]
for attribute in ("Secure", "HttpOnly", "SameSite=Strict", "Path=/", "Max-Age=3600"):
    assert attribute in cookie
pair = cookie.split(";", 1)[0]
assert pair.startswith("__Host-rsuite_session=")
status, _, body = call("GET", SESSION, cookie=pair)
assert status == 200
assert json.loads(body)["principal_id"] == "b5b5b5b5-b5b5-b5b5-b5b5-b5b5b5b5b5b5"
assert call("GET", "/api/v1/identity/session")[0] == 404
status, headers, _ = call("DELETE", SESSION, cookie=pair)
assert status == 204 and "Max-Age=0" in headers["set-cookie"]
assert call("GET", SESSION, cookie=pair)[0] == 401
# An idle TCP handshake cannot hold a connection indefinitely.
with socket.create_connection(("127.0.0.1", PORT), timeout=7) as raw:
    assert raw.recv(1) == b""
assert call("GET", "/readyz")[0] == 200
