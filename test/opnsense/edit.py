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


def profiles(ok, password):
    # The validators inspect private drafts. No stock DNS or DHCP files change.
    record = {"domain": "edge.example.test", "ttl": "300", "address": "192.168.1.10"}
    pool = {"interface": "lan", "start": "192.168.1.210", "end": "192.168.1.229",
            "lease": "3600", "dns": "192.168.1.9"}
    for name, fields in (("unbound", record), ("dnsmasq", pool), ("kea", pool)):
        print(f"\nGS-STEP Checking {name} native configuration parser", flush=True)
        params = json.dumps(fields)
        draft = ok("profile_plan", name, params)
        check(draft["service"] == name and draft["validated"] is True)
        digest = draft["sha256"]
        check(len(digest) == 64 and all(c in "0123456789abcdef" for c in digest))
        body = draft["content"]
        if name == "unbound":
            check('local-data: "edge.example.test. 300 IN A 192.168.1.10"' in body)
            publish = ["profile_publish", name, digest, params]
            check(ok(*publish) == {"service": name, "sha256": digest})
            check(request(password, publish) == ("error", "stale_preview"))
        elif name == "dnsmasq":
            check("192.168.1.210,192.168.1.229,255.255.255.0,3600" in body)
            check("option:router,192.168.1.9" in body)
        else:
            dhcp = json.loads(body)["Dhcp4"]
            check(dhcp["interfaces-config"]["interfaces"] in (["vtnet0"], ["vtnet1"]))
            check(dhcp["subnet4"][0]["subnet"] == "192.168.1.0/24")
            check(dhcp["subnet4"][0]["option-data"][0]["data"] == "192.168.1.9")

    print("\nGS-STEP Checking private profile publication and change history", flush=True)
    rows = ok("audit")
    check(all(a["seq"] > b["seq"] for a, b in zip(rows, rows[1:])))
    outcomes = [(r["origin"], r["action"], r["target"], r["outcome"]) for r in rows]
    check(outcomes.count(("web", "profile.publish", "unbound", "ok")) == 1)
    check(("local", "network.confirm", "address-set", "ok") in outcomes)
    check(not os.access("/usr/local/etc/gaosense-services/unbound/current.conf", os.R_OK))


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
        if result == "error" and data in ("validator_unavailable", "validation_failed",
                                          "invalid_parameters", "stale_preview", "storage"):
            print(f"\nGS-STEP Operator check returned {data}", flush=True)
        check(result == "ok")
        return data

    status = ok("status")
    check(status["revision"] == 1 and status["policy_persistent"] and status["policy_ready"])
    profiles(ok, password)
    digest = ok("plan", policy)["sha256"]
    check(digest == sys.argv[3])
    ticket = ok("firewall", "1", digest, policy)["id"]
    check(ok("status")["pending"]["sha256"] == digest)
    check(ok("cancel", ticket) == "cancelled")
    check(ok("status")["pending"] is None)


if __name__ == "__main__":
    run(sys.argv[1], sys.argv[2])
