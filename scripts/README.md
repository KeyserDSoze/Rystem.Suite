# Scripts
Deterministic setup, CI validation, smoke tests and operations scripts. No production secrets.

## Local identity proxy certificate rotation (#100)

`test_catalog.sh` runs `test_proxy_mtls.sh`, which sources `test_proxy_rotation.sh` and `rotate_proxy_leaf.sh` in the same disposable harness. The fixture keeps the same backend server identity, client CA, PostgreSQL, Valkey and HMAC policy; it validates a replacement client leaf, gracefully stops the backend, restarts with one new exact leaf pin, verifies that the retired leaf cannot reach HTTP and that the stale Nginx edge returns 502, then stops the edge and replaces its client certificate/key as a pair. It verifies an existing browser-transport session survives the restart and its subsequent logout revokes the original cookie. Never run this helper against a deployed host. This deliberately incurs a short outage; no overlapping trust, automatic rollback, CA rotation or zero-downtime production claim. No private keys or cookies are printed.
