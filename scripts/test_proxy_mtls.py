"""Verified TLS clients against the isolated authenticated proxy listener."""
import http.client
import json
import pathlib
import ssl
import sys

directory = pathlib.Path(sys.argv[1])
origin = "https://identity.example.test"
login = "/api/v1/identity/web/sessions"
session = "/api/v1/identity/web/session"


def context(name=None):
    ctx = ssl.create_default_context(cafile=str(directory / "server.pem"))
    ctx.set_alpn_protocols(["http/1.1"])
    if name:
        ctx.load_cert_chain(directory / f"{name}.pem", directory / f"{name}.key")
    return ctx


def call(ctx, method, path, body=None, cookie=None, extra=None):
    conn = http.client.HTTPSConnection("localhost", 18444, context=ctx, timeout=5)
    headers = {
        "Host": "identity.example.test",
        "Content-Type": "application/json",
        "X-RSuite-CSRF": "1",
        "X-Forwarded-For": "192.0.2.96",
        "X-Forwarded-Proto": "https",
    }
    if method != "GET":
        headers["Origin"] = origin
    if cookie:
        headers["Cookie"] = cookie
    if extra:
        headers.update(extra)
    try:
        conn.request(method, path, body=body, headers=headers)
        response = conn.getresponse()
        return response.status, dict(response.getheaders()), response.read()
    finally:
        conn.close()


for name in (None, "other"):
    try:
        call(context(name), "GET", "/readyz")
    except (ssl.SSLError, http.client.RemoteDisconnected, ConnectionResetError, BrokenPipeError):
        pass
    else:
        raise AssertionError("unapproved proxy reached HTTP")

ctx = context("proxy")
assert call(ctx, "GET", "/readyz")[0] == 200
assert call(ctx, "GET", "/readyz", extra={"X-Forwarded-Proto": "http"})[0] == 400
assert call(ctx, "GET", "/readyz", extra={"X-Forwarded-For": "192.0.2.96, 192.0.2.97"})[0] == 400
payload = json.dumps({"handle": "web-alice", "password": "fixture rotated web passphrase"})
assert call(ctx, "POST", login, payload, extra={"Origin": "https://evil.example"})[0] == 403
assert call(ctx, "POST", login, payload, extra={"Host": "evil.example"})[0] == 403
status, headers, body = call(ctx, "POST", login, payload)
assert status == 201 and json.loads(body) == {"expires_in": 3600}
cookie = headers["set-cookie"].split(";", 1)[0]
assert call(ctx, "GET", session, cookie=cookie)[0] == 200
assert call(ctx, "DELETE", session, cookie=cookie)[0] == 204
assert call(ctx, "GET", session, cookie=cookie)[0] == 401
