# FreeBSD gateway lab

GaoSense has two separate checks. The manual procedure below only parses a
candidate. The [CI lab](../test/freebsd/vnet.sh) loads generated rules inside an
isolated gateway VNET in a disposable FreeBSD guest. It never attaches the
guest management interface to the lab. Do not run the CI harness on a host
that serves real traffic.

## Automated packet checks

The [workflow](../.github/workflows/ci.yml) builds two candidates on Linux
and passes them to FreeBSD 15.1. Each VM creates three jails with separate
network stacks. Two epair links join a LAN peer to the gateway and the gateway
to an upstream peer. Only the gateway jail enables forwarding and PF.

- The LAN peer owns two addresses, `.2` and `.3`. Both must initially reach
  the management test listener, as must the upstream peer.
- Under the first policy, `.2` must connect to TCP 443. Connections from
  `.3` and WAN must fail.
- The upstream peer has no route back to the LAN. A TCP handshake from `.3`
  to the upstream listener therefore exercises IPv4 forwarding and NAT.
- Switching to the second policy must move management access to `.3`.
  Explicitly restoring the first must give access back to `.2`.

These are fresh connection checks. They do not establish connection revocation,
automatic rollback of a live ruleset or protection during boot. The listeners
exercise TCP only. No Phoenix service or TLS negotiation is involved.

The [native plugin check](../test/freebsd/gateway_checks.sh) runs a
[DHCPv6 responder](../test/freebsd/wan_peer.exs) on the opposite end of an
isolated epair. It checks the multicast Solicit and Request, two Renew
exchanges, installation and replacement of two finite /64s, deprecation
and withdrawal on both ports and an unchanged XML digest. The separate
[packet lab](../test/profiles) exercises dynamic DNS and DHCPv6 replies
and observes router advertisements on a guest link. The [managed PF test](../test/freebsd/pf_preview.sh)
saves a separate alias library and checks that a linked port changes
only during its approved trial and returns to the original on cancellation.

### First verified run

[Run 51798461583](https://github.com/Gao-OS/GaoSense/actions/runs/51798461583/job/160135850156)
passed on FreeBSD 15.1-RELEASE-p8 at revision
[`4e0d4a9`](https://github.com/Gao-OS/GaoSense/commit/4e0d4a961a31ab0ee970918930eebf31d9d39f35).
The LAN and WAN controls, restricted management, outbound TCP handshake and
explicit switch and restore all passed. The gateway used `gsl0` and `gsw0`.
The baseline PF candidate had SHA-256
`d055621bd6a230d4baba13df16ac9b8e66f4ce5f106ebd8c0c0226e01c97f1b1`.

## Manual lab topology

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

## Manual syntax check

Run in `/bin/sh` from the project root inside a VM with Elixir, OTP and the PF
kernel module already available. PF can stay disabled for parsing. On FreeBSD
15 a missing PF module may prevent the parser from opening netlink.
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

## Manual evidence for the separate two-NIC lab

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
