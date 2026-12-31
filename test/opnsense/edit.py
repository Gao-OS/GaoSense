"""Exercise the console socket under an unprivileged account in the Nano guest."""

import json
import os
import socket
import struct
import subprocess
import sys


def request(password, args):
    body = json.dumps([1, "events"] if password is None else [1, password, args]).encode()
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(183)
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

    pool["domain"] = "lab.example.test"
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
            check("dhcp-option=tag:gaosense,option:domain-name,lab.example.test" in body)
            check("192.168.1.42,printer,3600" in body)
        else:
            dhcp = json.loads(body)["Dhcp4"]
            check(dhcp["interfaces-config"]["interfaces"] in (["vtnet0"], ["vtnet1"]))
            subnet = dhcp["subnet4"][0]
            check(subnet["subnet"] == "192.168.1.0/24" and len(subnet["pools"]) == 2)
            check(subnet["reservations"][0]["ip-address"] == "192.168.1.42")
            check(subnet["option-data"][0]["data"] == "192.168.1.9")
            check(any(opt["name"] == "domain-name" and opt["data"] == fields["domain"]
                      for opt in subnet["option-data"]))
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
    tag, changes = request(None, [])
    check(tag == "ok" and len(changes) >= 2)
    check(all(set(e) == {"seq", "time", "action", "target", "outcome"}
              and e["action"].startswith("profile.") for e in changes))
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
    check(mode in ("trial", "activate", "rollback", "live", "revoked", "wan", "wan-disabled",
                   "template-disabled", "template-cancel", "withdraw-disabled", "withdraw-cancel",
                   "reservations6-disabled", "reservations6-start", "reservations6-cancel",
                   "reservations-disabled", "reservations-start", "reservations-cancel",
                   "blocks-disabled", "blocks-cancel", "pd-refresh", "pd-drain", "pd-revoked"))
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

    if mode.startswith(("reservations-", "reservations6-")):
        ipv6 = mode.startswith("reservations6-")
        service = "kea6" if ipv6 else "kea"
        group = service + "-reservations"
        address = "2001:db8:6::42" if ipv6 else "192.168.1.43"
        if mode.endswith("-disabled"):
            check(request(password, ["template_review", group]) == ("error", "denied"))
            return
        if mode.endswith("-cancel"):
            check(ok("cancel", policy) == "cancelled")
            history = ok("profile_history", service)
            check(address in history["current"])
            revision = history["revisions"][0]["id"]
            previous = ok("profile_compare", service, revision)
            check(address not in previous["content"])
            ok("profile_restore", service, revision, previous["sha256"])
            return
        fields = ok("profile_history", service)["params"]
        client = ({"duid": "00:03:00:01:02:00:00:00:00:42"} if ipv6
                  else {"mac": "02:00:00:00:00:43"})
        fields.setdefault("reservations", []).append(dict(client, address=address, hostname="scanner"))
        payload = json.dumps(fields)
        sha = ok("profile_plan", service, payload)["sha256"]
        ok("profile_publish", service, sha, payload)
        check(request(password, ["profile_preview", service]) == ("error", "denied"))
        view = ok("template_review", group)
        row, = view["profiles"]
        check(row["service"] == service and address not in row["previous"])
        check(address in row["content"])
        trial = ok("template_apply", group, view["sha256"], view["review"])
        check(ok("status")["pending"]["target"] == service + ".reservations")
        print(trial["id"])
        return

    if mode.startswith("blocks-"):
        if mode == "blocks-disabled":
            check(request(password, ["template_review", "unbound-quick"]) == ("error", "denied"))
            return

        original = ok("profile_history", "unbound")["params"]

        def save(fields):
            payload = json.dumps(fields)
            sha = ok("profile_plan", "unbound", payload)["sha256"]
            ok("profile_publish", "unbound", sha, payload)

        for group, target, names in (
            ("unbound-quick", "unbound.dnsblquick", ["blocked.example.test"]),
            ("unbound-blocklist", "unbound.dnsbl", ["blocked.example.test", "ads.example.test"]),
        ):
            save(dict(original, blocked=[dict(domain=d) for d in names]))
            check(request(password, ["profile_preview", "unbound"]) == ("error", "denied"))
            view = ok("template_review", group)
            row, = view["profiles"]
            check(row["service"] == "unbound" and "local-zone:" not in row["previous"])
            check(row["content"].count("always_nxdomain") == len(names))
            args = ["template_apply", group, view["sha256"], view["review"]]
            trial = ok(*args)
            check(ok("status")["pending"]["target"] == target)
            for name in names:
                dns = subprocess.run(["/usr/bin/drill", "@127.0.0.1", "child." + name, "A"],
                                     stdout=subprocess.PIPE, timeout=5, check=False)
                check(b"rcode: NXDOMAIN" in dns.stdout)
            check(ok("cancel", trial["id"]) == "cancelled")
            check(request(password, args) == ("error", "stale_preview"))
            check("always_nxdomain" in ok("profile_history", "unbound")["current"])
        save(original)
        return

    if mode.startswith("withdraw-"):
        group = "unbound-withdraw"
        preview = ["template_review", group]
        if mode == "withdraw-disabled":
            check(request(password, preview) == ("error", "denied"))
            return
        view = ok(*preview)
        row, = view["profiles"]
        check(row["service"] == "unbound" and "192.168.1.10" in row["previous"])
        check(row["content"] == "" and view["review"] != view["sha256"])
        args = ["template_apply", group, view["sha256"], view["review"]]
        trial = ok(*args)
        check(ok("status")["pending"]["target"] == "unbound.withdraw")
        dns = subprocess.check_output(["/usr/bin/drill", "@127.0.0.1", "localhost.", "A"])
        check(any(line.split()[3:] == [b"A", b"127.0.0.1"] for line in dns.splitlines()))
        check(ok("cancel", trial["id"]) == "cancelled")
        check(request(password, args) == ("error", "stale_preview"))
        return

    if mode.startswith("template-"):
        preview = ["template_review", "unbound"]
        if mode == "template-disabled":
            check(request(password, preview) == ("error", "denied"))
            return
        check(request(login, preview) == ("error", "denied"))
        check(request(password, ["template_plan", "0", "unbound"]) == ("error", "invalid_request"))
        view = ok(*preview)
        row, = view["profiles"]
        check(row["service"] == "unbound" and "192.168.1.10" in row["previous"])
        check("192.168.1.11" in row["content"] and view["review"] != view["sha256"])
        args = ["template_apply", "unbound", view["sha256"], view["review"]]
        check(request(login, args) == ("error", "denied"))
        trial = ok(*args)
        check(trial["revision"] == view["revision"] and 0 < trial["remaining_ms"] <= 60000)
        check(ok("status")["pending"]["action"] == "template")
        dns = subprocess.check_output(["/usr/bin/drill", "@127.0.0.1", "edge.example.test", "A"])
        check(any(line.split()[3:] == [b"A", b"192.168.1.11"] for line in dns.splitlines()))
        check(ok("cancel", trial["id"]) == "cancelled")
        check(request(password, args) == ("error", "stale_preview"))
        return

    if mode.startswith("pd-"):
        view = ok("pd_overview")
        check("duid" not in json.dumps(view).lower() and "iaid" not in json.dumps(view).lower())
        if mode == "pd-revoked":
            check(not view["controls"] and not view["leases"])
            check(request(password, ["pd_apply", "drain", view["sha256"]]) ==
                  ("error", "stale_preview"))
            return
        check(view["controls"] and len(view["leases"]) == 1)
        check(view["leases"][0]["prefix"] == "2001:db8:7:2::/64")
        drain = mode == "pd-drain"
        check(len(view["routes"]) == int(drain))
        args = ["pd_apply", "drain" if drain else "refresh", view["sha256"]]
        result = ok(*args)
        check(result["status"] == ("paused" if drain else "enabled"))
        check(len(result["routes"]) == int(not drain))
        check(request(password, args) == ("error", "stale_preview"))
        return

    if mode in ("wan", "wan-disabled"):
        # The separate WAN grant never authorizes downstream Kea routes.
        check(request(login, ["pd_overview"]) == ("error", "denied"))
        for raw in ("pd_status", "pd_refresh", "pd_drain"):
            check(request(password, [raw]) == ("error", "invalid_request"))
        routes = ok("pd_overview")
        check(set(routes) == {"status", "checked_at", "changes", "routes",
                              "leases", "controls", "sha256"})
        check(routes["controls"] is False and routes["routes"] == routes["leases"] == [])
        check(request(password, ["pd_apply", "refresh", routes["sha256"]]) ==
              ("error", "stale_preview"))
        check(request(login, ["wan_overview"]) == ("error", "denied"))
        for raw in ("wan_status", "wan_refresh", "wan_drain"):
            check(request(password, [raw]) == ("error", "invalid_request"))
        view = ok("wan_overview")
        check(set(view) == {"status", "checked_at", "renew_at", "expires", "services",
                            "lans", "deprecated", "controls", "sha256"})
        check(view["status"] == "paused" and view["controls"] is (mode == "wan"))
        args = ["wan_apply", "drain", view["sha256"]]
        check(request(login, args) == ("error", "denied"))
        if mode == "wan":
            check(ok(*args)["status"] == "paused")
        check(request(password, args) == ("error", "stale_preview"))
        return

    if mode in ("live", "revoked"):
        for action in ("filter.diag.info", "interface.gateways.list", "unbound.stats"):
            args = ["report_live", action]
            check(request(login, args) == ("error", "denied"))
            if mode == "revoked":
                check(request(password, args) == ("error", "denied"))
                continue
            print(f"\nGS-STEP Checking live {action}", flush=True)
            report = ok(*args)
            check(report["origin"] == "live" and report["name"] == action)
            check(isinstance(report["sampled_at"], int) and report["sampled_at"] > 0)
            value = report["value"]
            if action == "filter.diag.info":
                check(value["enabled"] is True and value["states"] >= 0)
            elif action == "interface.gateways.list":
                check(isinstance(value, list))
            else:
                check(int(value["total.num.queries"]) >= 0)
        return

    if mode in ("activate", "rollback"):
        dhcp = ok("profile_history", "dnsmasq")
        dns = ok("profile_history", "unbound")
        check(dhcp["deployable"] and dns["deployable"])
        if mode == "rollback":
            for service, fields in (
                ("unbound", dict(dns["params"], address="192.168.1.11")),
                ("dnsmasq", dict(dhcp["params"], lease="7200")),
            ):
                params = json.dumps(fields)
                digest = ok("profile_plan", service, params)["sha256"]
                ok("profile_publish", service, digest, params)
        else:
            print("\nGS-STEP Checking individual DNS and DHCP preflights", flush=True)
            for name in ("unbound", "dnsmasq"):
                print(f"\nGS-STEP Preflight {name}", flush=True)
                check(ok("profile_preview", name)["previous"] == "")

        if mode == "activate":
            print("\nGS-STEP Reviewing VLAN PF and DNS from the unprivileged console", flush=True)
            state = ok("status")
            rev = str(state["revision"])
            check(ok("policy_current")["policy"] == json.loads(policy))
            rules = json.loads(policy)
            rules["rules"][0]["port"] = "12346"
            rows = [{"action": "vlan-add", "target": sys.argv[3], "address": "43"}]
            bundle = json.dumps({"network": rows, "policy": rules, "services": ["unbound"]})
            review = ok("bundle_plan", rev, bundle)
            check(review["network"] == rows and len(review["policy"]) == 64)
            check(review["profiles"][0]["service"] == "unbound")
            print("\nGS-STEP Staging and cancelling VLAN PF and DNS", flush=True)
            ticket = ok("bundle_trial", rev, review["sha256"], bundle)["id"]
            check(ok("status")["pending"]["sha256"] == review["sha256"])
            check(ok("drift")["status"] == "pending")
            check(ok("cancel", ticket) == "cancelled")
            check(ok("status")["revision"] == state["revision"])

        print("\nGS-STEP Reviewing both profiles under one digest", flush=True)
        preview = ok("batch_preview", "unbound", "dnsmasq")
        check([p["service"] for p in preview["profiles"]] == ["unbound", "dnsmasq"])
        check(all(bool(p["previous"]) == (mode == "rollback") for p in preview["profiles"]))
        args = ["batch_deploy", "unbound", "dnsmasq", preview["sha256"]]
        print("\nGS-STEP Applying DNS then DHCP", flush=True)
        if mode == "activate":
            check(ok(*args)["status"] == "running")
        else:
            check(request(password, args) == ("error", "rolled_back"))
            tag, rows = request(None, [])
            check(tag == "ok" and rows[0]["target"] == "unbound.dnsmasq"
                  and rows[0]["outcome"] == "failed")
            undo = [r["target"] for r in rows if r["action"] == "profile.rollback"
                    and r["outcome"] == "ok"]
            check(undo[:2] == ["unbound", "dnsmasq"])
            for service, number in (("dnsmasq", "1"), ("unbound", "3")):
                rev = ok("profile_compare", service, number)
                ok("profile_restore", service, number, rev["sha256"])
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
