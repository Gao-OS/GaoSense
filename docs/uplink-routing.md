# Monitored IPv4 policy routing

Use a disposable gateway with independent console access. The Elixir gateway
writer samples two local dpinger sockets and maintains one rule in a dedicated
PF filter anchor. This feature is disabled by default. Enabling it **authorizes
a quick pass** for one source host, one destination host and a TCP or UDP
destination port on one ingress interface. Review rule order carefully.
An earlier quick match takes precedence. A successful match can bypass later
blocks. Keep the parent policy restrictive during startup and reload.

## Prerequisites

- Follow [persistent managed policy](../opnsense/sysutils/gaosense#persistent-managed-policy).
  Check that `pfctl -P -sr` contains exactly one unconditional
  `anchor "gaosense_uplink"` after the normal `gaosense` hook. Reserve this
  anchor for the watchdog. It must initially be empty.
- Configure and verify two independent OPNsense IPv4 gateway monitors.
  Pin their dpinger identifiers to the correct egress devices and next hops.
  The mapping is an operator assertion. The controller reads only local
  root-owned sockets and never initiates a probe.
- Use three dedicated, enabled Ethernet ports with distinct MACs. Each
  must carry one IPv4 address. Use disjoint connected subnets with conventional
  network and broadcast addresses. The source and the two gateways must
  be ordinary hosts on their respective links. Keep the destination off-link.
  Dynamic interfaces, bridge members, tagged interfaces, VIPs and gateway
  groups are outside this first implementation. Configure any required NAT
  and return routes separately.

## Authorize a single flow class

Place the reviewed JSON below in a new root-owned, mode 0600 file and
rename it atomically to `/var/run/gaosense-gateway/enable-uplink.json`.
The 0700 directory belongs to the running gateway. The file is the grant.
It takes effect on the next eligible check, without a trial window.
Replace the example addresses, devices and monitor names for your lab.

~~~json
{
  "version": 1,
  "lan": "igb0",
  "source": "192.168.1.2",
  "destination": "203.0.113.8",
  "protocol": "tcp",
  "port": 9288,
  "primary": {"device":"igb1","gateway":"192.0.2.9","monitor":"WAN_A"},
  "backup": {"device":"igb2","gateway":"198.51.100.9","monitor":"WAN_B"}
}
~~~

Each writer cycle starts five seconds after completion of the previous one.
Trials and pending recovery suspend changes. Check `gaosense-gateway uplink_status`,
`pfctl -P -a gaosense_uplink -sr` and the private audit log. The password-gated
WAN view in **Manage → Dynamic IPv6** shows a separate IPv4 selection, health
categories and sample time. It exposes neither monitor names nor endpoints.
Read again after a lengthy trial. The status reflects the last check.

| Observation | Result |
| --- | --- |
| Up | Loss at most 10%, positive average delay at most one second |
| Degraded | Loss above 10% but below 50%, or excessive delay. Retain the current path, inhibit promotion. |
| Down | Loss at least 50%, inactive carrier or no carrier |
| Unknown | Missing, malformed, mismatched or incomplete measurements |

A new selection needs two consecutive up samples. Until then the controller
installs a block for the exact flow class. Three consecutive down or unknown
samples disqualify the selected path. The controller switches to a qualified
alternate, or blocks new matching connections if neither qualifies. Six
consecutive up samples restore preference to a recovered primary. Changing
the grant or interface identity, restarting the writer or waiting over 20
seconds between samples resets the counters. There is no promise of
uninterrupted sessions. The watchdog leaves existing PF states, the system
routing table, DHCPv6 delegation and the ordinary policy anchor unchanged.

## Withdrawal and recovery

Remove the grant. Wait for `disabled` and verify the anchor is empty before
changing the parent, port assignments or monitor configuration. A normal
gateway stop also clears the owned rule. Remove the grant before restarting
if it should stay off. It does not survive a full reboot.

The writer dry-runs its generated rule, records the old and expected kernel
digests before loading, and verifies the result independently. A crash can
leave an owned rule until recovery. A failed check or external modification
may leave the last observed rule active. Inspect both the parent and child
rules if status is `error`. Preserve `uplink-owned.json` for recovery.
The writer refuses an unrecognized nonempty anchor, even during cleanup.

## Verification

The [isolated FreeBSD exercise](../test/freebsd/uplink.sh) uses four VNETs
and two local test sockets speaking the dpinger status protocol. Each
upstream presents the same destination, with only the selected receiver
listening. It verifies live TCP traffic after seven failover and failback
cycles, then loses both monitors and removes the grant. The exercise checks
the parent and routing table, writer PID, resident memory and descriptor
counts for at least five minutes. Monitor replies are simulated. Physical
link loss, real ISP quality and long-term stability require a separate lab.
