# FreeBSD gateway lab

GaoSense currently previews PF rules and simulates rollback. This procedure checks
the preview with the target FreeBSD parser. It leaves the live rules, routes,
interfaces and services untouched. No VM results have been recorded.

## Isolated topology

Use a disposable FreeBSD VM with a snapshot and console access independent of
both NICs. Connect each NIC to a separate private virtual switch. Keep both
switches disconnected from production, the host network and the Internet.

| Gateway NIC | Network | Test peers |
| --- | --- | --- |
| `em0` | Static WAN on a distinct lab subnet | Simulated upstream router and test service |
| `em1` | LAN `192.168.50.1/24` | Management client `192.168.50.2` and ordinary client `192.168.50.3` |

The management target is `192.168.50.1` on TCP port 443. Only the LAN client
configured as `management_ip` (`192.168.50.2`) should reach it. Confirm the NIC
names and addresses on the VM console before proceeding.

## Current check — syntax only

Run in `/bin/sh` from the project root inside the VM with dependencies already available.
Compile first to keep compiler output out of the rules file. Use a fresh
temporary file for each run.

```sh
freebsd-version -ku
ifconfig em0
ifconfig em1
netstat -rn -f inet
sysctl net.inet.ip.forwarding

mix compile &&
  rules=$(mktemp /tmp/gaosense.pf.XXXXXX) &&
  mix gaosense.preview > "$rules" &&
  test -s "$rules" &&
  cat "$rules" &&
  sha256 "$rules" &&
  pfctl -nf "$rules"
```

Record the exit status immediately. Stop on any error. Inspect the output for
the expected LAN subnet, WAN interface and management restriction. Keep
`-n` in every parser invocation. A zero exit status only establishes that PF
accepted the syntax. It gives no evidence of reachability, NAT or recovery.

## Future acceptance with a live apply implementation

Defer these cases until the isolated VM has a real apply path, a known-good
revision and console recovery. Use fresh TCP connections for each probe so
established PF states cannot hide a rule change. Observe traffic on both peers.

| Case | Procedure and pass condition |
| --- | --- |
| Cold boot | Probe continuously from WAN and LAN during boot. No unsolicited WAN connection succeeds, even briefly. The last confirmed policy restores management from `.2` and denies it from `.3`. |
| Routing and NAT | Reach the upstream test service from `.3` through the gateway. Verify the WAN source address and return traffic. Drop and restore the upstream link. Forwarding recovers without duplicate routes or a policy change. |
| Invalid candidate | Submit a malformed policy. Validation rejects it before activation. The previous revision and working management path remain intact. |
| Lost management | In the isolated lab, interrupt the management path during a pending change. Withhold confirmation. At the deadline, the gateway restores the previous revision and a fresh connection from `.2` succeeds. |
| Restart and crash | Exercise a clean restart and an abrupt process loss, both while pending and after confirmation. Recovery preserves the original deadline or rolls back immediately. Confirmed changes survive, and no unconfirmed revision becomes permanent. Repeat with a VM reboot while pending. |

## Manual evidence

Record one entry per case. Mark deferred cases as untested.

| Field | Value |
| --- | --- |
| UTC date, operator, case and result | Pending |
| FreeBSD kernel and userland, GaoSense revision, VM snapshot | Pending |
| NIC addresses, routes and forwarding state | Pending |
| Preview SHA-256, parser exit status and diagnostics | Pending |
| Revision before, candidate, revision after and rollback deadline | Pending |
| Timestamped peer observations, console log and recovery duration | Pending |

See the FreeBSD [pfctl(8) manual](https://man.freebsd.org/cgi/man.cgi?query=pfctl&sektion=8)
and the Handbook chapters on [firewalls](https://docs.freebsd.org/en/books/handbook/firewalls/)
and [routing](https://docs.freebsd.org/en/books/handbook/advanced-networking/).
