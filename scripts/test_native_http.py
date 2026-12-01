"""Exercise the isolated development API process without printing secrets."""
import http.client
import json


def call(method, path, body=None, token=None):
    connection = http.client.HTTPConnection("127.0.0.1", 18789, timeout=5)
    headers = {"Content-Type": "application/json"}
    if token is not None:
        headers["Authorization"] = "Bearer " + token
    try:
        connection.request(method, path, body=body, headers=headers)
        response = connection.getresponse()
        return response.status, dict(response.getheaders()), response.read()
    finally:
        connection.close()


assert call("GET", "/readyz")[0] == 200
login = "/api/v1/identity/sessions"
session = "/api/v1/identity/session"
status, headers, body = call(
    "POST", login,
    json.dumps({"handle": "http-alice", "password": "fixture native long passphrase"}),
)
assert status == 201
assert headers.get("cache-control") == "no-store"
issued = json.loads(body)
assert issued["token_type"] == "Bearer" and issued["expires_in"] == 3600
token = issued["access_token"]
assert len(token) == 43
status, headers, body = call("GET", session, token=token)
assert status == 200
assert json.loads(body)["principal_id"] == "abababab-abab-abab-abab-abababababab"
assert call("DELETE", session, token=token)[0] == 204
assert call("GET", session, token=token)[0] == 401
