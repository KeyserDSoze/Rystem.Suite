"""Exercise the actual local TLS edge without printing credentials."""
import http.client
import json
import ssl
import sys

ctx = ssl.create_default_context(cafile=sys.argv[1])
origin = "https://localhost:18445"
login = "/api/v1/identity/web/sessions"
session = "/api/v1/identity/web/session"


def call(method, path, body=None, cookie=None, extra=None):
    connection = http.client.HTTPSConnection("localhost", 18445, context=ctx, timeout=5)
    headers = {"Content-Type": "application/json", "X-RSuite-CSRF": "1"}
    if method != "GET":
        headers["Origin"] = origin
    if cookie:
        headers["Cookie"] = cookie
    headers.update(extra or {})
    try:
        connection.request(method, path, body=body, headers=headers)
        response = connection.getresponse()
        return response.status, dict(response.getheaders()), response.read()
    finally:
        connection.close()


assert call("GET", "/readyz")[0] == 200
payload = json.dumps({"handle": "web-alice", "password": "fixture rotated web passphrase"})
assert call("POST", login, payload, extra={"Host": "evil.example"})[0] == 403
assert call("POST", login, payload, extra={"Origin": "https://evil.example"})[0] == 403
assert call("POST", login, payload, extra={"X-RSuite-CSRF": "0"})[0] == 403
assert call("POST", login, payload, extra={"Authorization": "Bearer invalid"})[0] == 400
assert call("POST", login, "x" * 9000)[0] == 413
spoof = {"X-Forwarded-For": "203.0.113.1, 203.0.113.2", "X-Forwarded-Proto": "http",
         "Forwarded": "for=203.0.113.3", "X-Real-IP": "203.0.113.4", "X-Forwarded-Host": "evil.example"}
status, headers, body = call("POST", login, payload, extra=spoof)
assert status == 201 and json.loads(body) == {"expires_in": 3600}
assert headers["cache-control"] == "no-store"
cookie = headers["set-cookie"]
for attr in ("Secure", "HttpOnly", "SameSite=Strict", "Path=/"):
    assert attr in cookie
pair = cookie.split(";", 1)[0]
assert call("GET", session, cookie=pair)[0] == 200
assert call("DELETE", session, cookie=pair, extra={"Origin": "https://evil.example"})[0] == 403
assert call("DELETE", session, cookie=pair)[0] == 204
assert call("GET", session, cookie=pair)[0] == 401
assert call("GET", "/api/v1/identity/session")[0] == 404
