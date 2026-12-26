"""Exercise the console socket under an unprivileged account in the Nano guest."""

import json
import os
import socket
import struct
import sys


def request(password, args):
    body = json.dumps([1, password, args]).encode()
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(35)
        sock.connect("/var/run/gaosense-control/edit.sock")
        sock.sendall(struct.pack("!I", len(body)) + body)
        with sock.makefile("rb") as stream:
            size, = struct.unpack("!I", stream.read(4))
            if not 0 < size <= 16384:
                raise ValueError("unexpected response size")
            version, result, data = json.loads(stream.read(size))
            if version != 1:
                raise ValueError("unexpected response version")
            return result, data


def check(condition):
    if not condition:
        raise RuntimeError("operator check failed")


def run(uid, mode):
    check(os.getuid() == int(uid) != 0)
    check(not os.access("/usr/local/etc/gaosense.operator", os.R_OK))
    check(not os.access("/var/run/gaosense-gateway/guard.sock", os.W_OK))
    if mode in ("denied", "disabled"):
        errors = (PermissionError,) if mode == "denied" else (FileNotFoundError, ConnectionRefusedError)
        try:
            request("", ["status"])
        except errors:
            return
        raise RuntimeError("unexpected access to edit socket")

    # The private test input is piped from the guest root shell, never argv.
    check(mode == "trial")
    password = sys.stdin.readline().rstrip("\n")
    login = sys.stdin.readline().rstrip("\n")
    policy = sys.stdin.read()
    check(request(login, ["status"]) == ("error", "denied"))

    def ok(*args):
        result, data = request(password, args)
        check(result == "ok")
        return data

    status = ok("status")
    check(status["revision"] == 1 and status["policy_persistent"] and status["policy_ready"])
    digest = ok("plan", policy)["sha256"]
    check(digest == sys.argv[3])
    ticket = ok("firewall", "1", digest, policy)["id"]
    check(ok("status")["pending"]["sha256"] == digest)
    check(ok("cancel", ticket) == "cancelled")
    check(ok("status")["pending"] is None)


if __name__ == "__main__":
    run(sys.argv[1], sys.argv[2])
