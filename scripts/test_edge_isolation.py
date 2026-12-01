#!/usr/bin/env python3
"""Linux CI only: verify the actual disposable edge and an independent netns."""
import errno
import ipaddress
import json
import os
from pathlib import Path
import socket
import subprocess
import sys

PORTS = (18444, 18445)


def run(*args):
    return subprocess.check_output(args, text=True, timeout=30).strip()


def inspect(name):
    return json.loads(run("docker", "inspect", name))[0]


def check(condition, label):
    if not condition:
        raise AssertionError(label)
    print("Isolation contract passed: " + label, flush=True)


def peer_probe(gateway, control_port):
    # Positive controls before and after the negatives prevent false greens
    # caused by an unreachable gateway or a broken network namespace.
    for phase in ("before", "after"):
        with socket.create_connection((gateway, control_port), timeout=3):
            pass
        check(True, "bridge peer reaches positive control " + phase)
        if phase == "before":
            for host in (gateway, "127.0.0.1"):
                for port in PORTS:
                    try:
                        with socket.create_connection((host, port), timeout=2):
                            raise AssertionError("unexpected ingress TCP access")
                    except OSError as error:
                        if not isinstance(error, TimeoutError) and error.errno != errno.ECONNREFUSED:
                            raise
                    check(True, "bridge peer denied TCP port " + str(port)
                          + (" at gateway" if host == gateway else " at own loopback"))


def main(name, fixture):
    info = inspect(name)
    config, host = info["Config"], info["HostConfig"]
    uid = config.get("User", "").split(":")[0]
    check(uid.isdecimal() and int(uid) > 0, "edge runs as non-root")
    check(host["ReadonlyRootfs"] and not host["Privileged"], "read-only unprivileged edge")
    check("ALL" in (host["CapDrop"] or []) and not host["CapAdd"], "all capabilities dropped")
    check(any(x.startswith("no-new-privileges") for x in host["SecurityOpt"] or []),
          "no new privileges")
    check(not host["PortBindings"] and host["NetworkMode"] == "host", "no published ports")
    check(set(host["Tmpfs"] or {}) == {"/tmp"} and
          {"noexec", "nosuid", "nodev", "size=16m"}.issubset(set(host["Tmpfs"]["/tmp"].split(","))),
          "bounded non-executable temporary filesystem")
    binds = {m["Destination"]: m for m in info["Mounts"] if m["Type"] == "bind"}
    check(set(binds) == {"/etc/nginx/nginx.conf", "/run/rsuite-edge"} and
          all(not m["RW"] for m in binds.values()), "only expected read-only bind mounts")
    check(Path(binds["/run/rsuite-edge"]["Source"]).resolve() == Path(fixture).resolve()
          and set(os.listdir(fixture)) == {"edge.pem", "edge.key", "server.pem", "proxy.pem", "proxy.key"},
          "only five required TLS files mounted")
    listeners = {line.split()[3] for line in run("ss", "-H", "-ltn").splitlines()
                 if line.split()[3].rsplit(":", 1)[-1] in map(str, PORTS)}
    check(listeners == {"127.0.0.1:18444", "127.0.0.1:18445"}, "both listeners strictly loopback")
    # Host namespace positive controls verify both ports are actually live.
    for port in PORTS:
        with socket.create_connection(("127.0.0.1", port), timeout=3):
            pass
    check(True, "both ingress listeners reachable from host loopback")

    peer = name + "-isolation-peer"
    try:
        run("docker", "run", "-d", "--name", peer, "--network", "bridge",
            "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
            "--read-only", "--entrypoint", "/bin/sleep", "nginx:1.28.0-alpine", "60")
        peer_info = inspect(peer)
        pid = int(peer_info["State"]["Pid"])
        gateway = peer_info["NetworkSettings"]["Networks"]["bridge"]["Gateway"]
        check(pid > 0 and not ipaddress.ip_address(gateway).is_loopback and
              os.readlink("/proc/self/ns/net") != run("sudo", "-n", "readlink", f"/proc/{pid}/ns/net"),
              "peer has distinct bridge network namespace")
        # No credentials or application mounts are given to the peer. Join
        # only its network namespace with a host Python process and drop UID.
        with socket.socket() as control:
            control.bind((gateway, 0))
            control.listen(4)
            subprocess.run(
                ["sudo", "-n", "nsenter", "--target", str(pid), "--net",
                 "--setuid", str(os.getuid()), "--setgid", str(os.getgid()), "--",
                 sys.executable, str(Path(__file__).resolve()), "--probe", gateway,
                 str(control.getsockname()[1])], check=True, timeout=25)
            control.settimeout(2)
            for _ in range(2):
                connection, _ = control.accept()
                connection.close()
    finally:
        subprocess.run(["docker", "rm", "-f", peer], stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, timeout=15, check=False)
    print("Verified local edge least privilege and independent bridge TCP isolation.", flush=True)


if __name__ == "__main__":
    if sys.argv[1] == "--probe":
        peer_probe(sys.argv[2], int(sys.argv[3]))
    else:
        main(sys.argv[1], sys.argv[2])
