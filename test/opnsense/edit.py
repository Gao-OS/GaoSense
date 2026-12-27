"""Exercise the console socket under an unprivileged account in the Nano guest."""

import json
import os
import socket
import struct
import sys


def request(password, args):
    body = json.dumps([1, password, args]).encode()
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(85)
        sock.connect("/var/run/gaosense-control/edit.sock")
        sock.sendall(struct.pack("!I", len(body)) + body)
        with sock.makefile("rb") as stream:
            size, = struct.unpack("!I", stream.read(4))
            if not 0 < size <= 150000:
                raise ValueError("unexpected response size")
            version, result, data = json.loads(stream.read(size))
            if version != 1:
                raise ValueError("unexpected response version")
            return result, data


def check(condition):
    if not condition:
        raise RuntimeError("operator check failed")


def profiles(ok, password):
    record = {"domain": "edge.example.test", "ttl": "300", "address": "192.168.1.10"}
    dns = {"hosts": [record, dict(record, domain="other.example.test", address="192.168.1.11")],
           "forwards": [{"domain": "corp.example.org", "address": "192.168.1.2"}]}
    pool = {"interface": "lan", "lease": "3600", "dns": "192.168.1.9",
            "pools": [{"start": "192.168.1.210", "end": "192.168.1.229"},
                      {"start": "192.168.1.235", "end": "192.168.1.239"}],
            "reservations": [{"mac": "02:00:00:00:00:42", "address": "192.168.1.42",
                              "hostname": "printer"}]}

    for name, fields in (("unbound", record), ("unbound", dns), ("dnsmasq", pool), ("kea", pool)):
        print(f"\nGS-STEP Checking {name} native configuration parser", flush=True)
        params = json.dumps(fields)
        draft = ok("profile_plan", name, params)
        check(draft["service"] == name and draft["validated"] is True)
        digest = draft["sha256"]
        check(len(digest) == 64 and all(c in "0123456789abcdef" for c in digest))
        body = draft["content"]
        if name == "unbound":
            check('local-data: "edge.example.test. 300 IN A 192.168.1.10"' in body)
            if "forwards" in fields:
                check('name: "corp.example.org."' in body and "forward-addr: 192.168.1.2" in body)
        elif name == "dnsmasq":
            check("192.168.1.210,192.168.1.229,255.255.255.0,3600" in body)
            check("option:router,192.168.1.9" in body)
            check("192.168.1.42,printer,3600" in body)
        else:
            dhcp = json.loads(body)["Dhcp4"]
            check(dhcp["interfaces-config"]["interfaces"] in (["vtnet0"], ["vtnet1"]))
            subnet = dhcp["subnet4"][0]
            check(subnet["subnet"] == "192.168.1.0/24" and len(subnet["pools"]) == 2)
            check(subnet["reservations"][0]["ip-address"] == "192.168.1.42")
            check(subnet["option-data"][0]["data"] == "192.168.1.9")
            continue
        publish = ["profile_publish", name, digest, params]
        check(ok(*publish) == {"service": name, "sha256": digest})
        check(request(password, publish) == ("error", "stale_preview"))

    print("\nGS-STEP Comparing and restoring validated private revisions", flush=True)
    previous = ok("profile_compare", "unbound", "1")
    check(previous["restorable"] and "forward-zone" not in previous["content"])
    check("forward-zone" in previous["current"])
    restore = ["profile_restore", "unbound", "1", previous["sha256"]]
    ok(*restore)
    check(request(password, restore) == ("error", "stale_preview"))
    check(ok("profile_history", "unbound")["params"] == record)
    check(not ok("profile_history", "dnsmasq")["deployable"])
    check(request(password, ["profile_preview", "dnsmasq"]) == ("error", "denied"))
    rows = ok("audit")
    check(all(a["seq"] > b["seq"] for a, b in zip(rows, rows[1:])))
    outcomes = [(r["origin"], r["action"], r["target"], r["outcome"]) for r in rows]
    check(outcomes.count(("web", "profile.publish", "unbound", "ok")) == 2)
    check(("web", "profile.restore", "unbound", "ok") in outcomes)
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
    check(mode in ("trial", "activate", "rollback"))
    password = sys.stdin.readline().rstrip("\n")
    login = sys.stdin.readline().rstrip("\n")
    policy = sys.stdin.read()
    check(request(login, ["status"]) == ("error", "denied"))

    def ok(*args):
        result, data = request(password, args)
        if result == "error" and data in ("validator_unavailable", "validation_failed",
                                          "invalid_parameters", "stale_preview", "storage",
                                          "unavailable", "denied", "rolled_back", "unconfirmed",
                                          "invalid_request", "recovery_required"):
            print(f"\nGS-STEP Operator check returned {data}", flush=True)
        check(result == "ok")
        return data

    if mode in ("activate", "rollback"):
        history = ok("profile_history", "dnsmasq")
        check(history["deployable"])
        if mode == "rollback":
            params = json.dumps(dict(history["params"], lease="7200"))
            digest = ok("profile_plan", "dnsmasq", params)["sha256"]
            ok("profile_publish", "dnsmasq", digest, params)
        print("\nGS-STEP Running combined parser and checking listener", flush=True)
        preview = ok("profile_preview", "dnsmasq")
        check(bool(preview["previous"]) == (mode == "rollback"))
        args = ["profile_deploy", "dnsmasq", preview["sha256"]]
        print("\nGS-STEP Applying reviewed DHCP fragment", flush=True)
        if mode == "activate":
            check(ok(*args)["status"] == "running")
        else:
            check(request(password, args) == ("error", "rolled_back"))
            check(any(row["action"] == "profile.rollback" and row["outcome"] == "ok"
                      for row in ok("audit")))
            rev = ok("profile_compare", "dnsmasq", "1")
            ok("profile_restore", "dnsmasq", "1", rev["sha256"])
        return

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
