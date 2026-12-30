# IPv6 service profiles

GaoSense can deploy Kea DHCPv6 and router advertisements individually
or [together with DNS and IPv6 routes](#joint-deployment). **Saving or
restoring a private profile leaves the running service unchanged.** Each
service needs its own root opt-in. An operator can then review all changes
and approve the ordered group once. The [packet trial](../test/profiles)
tests address and prefix leases and router advertisements in an isolated
guest. The [Nano lab](opnsense-lab.md) exercises the FreeBSD deployment path.

These profiles require static assignments. For changing upstream
delegations, see [WAN services](wan-services.md). Drain that group before
deploying a static service on the same gateway.

## Kea DHCPv6 and downstream prefix delegation

In **Manage → DNS & DHCP → Kea DHCPv6**, select an enabled LAN or OPT
with a static global or ULA IPv6 address on a /64. The interface can be
IPv6-only. XML supplies the physical device and network. Choose one
stateful address pool of at most 65,536 addresses and an IPv6 DNS server.
Exclude interface addresses, virtual IPs, static reservations, gateway
next hops, the subnet address and the DNS server. The valid lifetime is
600–604,800 seconds. The preferred lifetime is half that value, rounded down.

**Add routed pool** enables downstream prefix delegation (IA_PD) alongside
address leases (IA_NA). Keep `delegation` empty for address leases alone.
Provide a network address with all host bits zero, a pool length of 48–63
and a longer delegated length up to 64. The following `kea6` example gives
each downstream router a /64 from a separate routed /56. Replace all
documentation addresses before use.

```json
{
  "interface": "lan",
  "lease": "3600",
  "dhcp6": [{
    "start": "2001:db8:1::100",
    "end": "2001:db8:1::1ff",
    "dns": "2001:db8:1::53"
  }],
  "delegation": [{"prefix": "2001:db8:2::", "length": "56", "size": "64"}]
}
```

The compiler checks for overlaps with configured interface and virtual
address networks, static IPv6 routes, known Kea subnets, reservations and PD
pools, gateway addresses, static hosts and the supplied DNS address. A
disabled stock Dnsmasq can retain its default RA and LAN constructor.
An enabled DHCPv6 server or conflicting Dnsmasq ranges prevent validation.
Check the rest of the segment for other servers independently.

The [WAN prefix client](wan-prefix.md) and the private Kea6 service use
separate links. A committed PD pool reserves its entire aggregate, even
with no active leases. The WAN client checks the actual LAN /64 against
that pool before installation or renewal. In the other direction, Kea6
deployment and boot check the private WAN address journal for overlaps,
including both sides of an interrupted renumbering. An ambiguous journal
blocks pool activation. Drain the WAN client before reassigning a prefix.

Arrange upstream routing of the aggregate to this gateway first. Downstream
routes need a separate [gateway configuration](../opnsense/sysutils/gaosense).
Enabling a pool alone leaves the route table unchanged. The profile does
not request a prefix on WAN, follow a changing upstream delegation, edit
PF rules or import existing leases. Check return routing and reachability
independently before enabling the pool.

## Router advertisements

Open **Manage → DNS & DHCP → Router advertisements**. The profile
advertises the assigned /64 on-link, an IPv6 DNS server via RDNSS and
a default router. Advertisements are sent every 10–30 seconds, with
90-second default router and RDNSS lifetimes. Avoid an existing OPNsense
Radvd entry for that interface or Dnsmasq RA. Ensure forwarding and
firewall policy are already appropriate for the segment.

| `mode` | Managed and other flags | Autonomous flag | Address assignment |
| --- | --- | --- | --- |
| `managed` | On | Off | Stateful DHCPv6 |
| `assisted` | On | On | Stateful DHCPv6 and SLAAC |
| `slaac` | Off | On | SLAAC |

The first two modes require a DHCPv6 server. The independent `radvd`
profile accepts the following fields.

```json
{"interface":"lan","mode":"managed","dns6":"2001:db8:1::53"}
```

For either profile, use the [local approval flow](../opnsense/sysutils/gaosense#service-profiles)
or the editor. `profile_plan` checks the generated file with
`kea-dhcp6 -t` or `radvd -c -C`. `profile_publish` rechecks the XML,
review digest and parser before updating the private file. **Versions**
exposes the previous 16 revisions. A revision whose saved fields no
longer reproduce its exact configuration remains viewable but cannot
be restored. Private drafts do not lock interface edits. A committed
deployment blocks incompatible changes to its assigned network. The
existing **Kea** profile handles DHCPv4.

## Deploying independent IPv6 services

Use a console with a recovery path and verify the segment is free of
competing servers. Keep Dnsmasq disabled. Stop the stock provider of the
protocol being deployed and disable automatic configuration of that
provider before proceeding. For DHCPv6, free UDP/547 and the stock Kea6
control socket. For RA, disable existing Radvd entries and automatic
tracked-interface advertisements. Enable IPv6 forwarding separately.
Use a physical Ethernet interface with the configured /64 and a working
link-local address. An interface accepting advertisements is ineligible.

After saving the chosen profiles, enable only the desired deployments as
root. The watchdog reads a regular, root-owned 0600 file in each private
0700 service directory. Both markers are absent by default.

```sh
umask 077
root=/usr/local/etc/gaosense-services
printf '%s\n' kea6-v1 > "$root/kea6/enable-live"
printf '%s\n' radvd-v1 > "$root/radvd/enable-live"
```

In **Versions**, review the live change and approve the selected service.
For managed or assisted mode, verify DHCPv6 before enabling advertisements.
At the root CLI, inspect each preview and use the digest returned by that
preview for its own deployment. A publication digest is insufficient.

```sh
gaosense-gateway profile_preview kea6
gaosense-gateway profile_deploy kea6 "$reviewed_kea6_sha256"
gaosense-gateway profile_preview radvd
gaosense-gateway profile_deploy radvd "$reviewed_radvd_sha256"
```

The watchdog checks the installed action definitions, live interface,
daemon ownership, private predecessor and rendered runtime file. It saves
the undo record before changing `active.conf`. Kea6 uses
`/var/db/kea/gaosense-leases6.csv` and the exclusive Unix socket
`/var/run/kea/kea6-ctrl-socket`. The verified Kea lease commands hook is
loaded when installed. It is required for automated downstream routes.
Startup checks UDP/547 and the process ID returned by `status-get`.
Radvd runs in the foreground under its own supervisor. Its service PID must
match the supervisor's child PID. Verify actual advertisements, DNS and
lease acquisition on a client. Process checks cannot verify packet delivery.

A failed activation attempts to restart the previous committed configuration
or remove a failed first install. If ownership or the installed bytes are
ambiguous, recovery retains `transaction.json`. Resolve the conflict
locally and let the watchdog retry recovery. Never delete a pending undo
record. A rollback cannot revoke leases or advertisements already
received by a client. The watchdog checks the installed `radvd.configure`
definition as well as the selected start or restart action before loading
a private RA configuration. Verify these definitions before upgrading a
gateway with boot activation enabled.

Remove each `enable-live` file to close the deployment window. To start
a committed service at boot, set `gaosense_kea6_enable="YES"` in
`/etc/rc.conf.d/gaosense_kea6` or `gaosense_radvd_enable="YES"` in
`/etc/rc.conf.d/gaosense_radvd`. Each defaults to off. Boot verifies the
committed typed source against the installed XML and refuses pending
transactions, runtime drift and conflicting owners. A newer saved draft
remains inactive until separately approved.

### Joint deployment

Prepare the private Kea6 and radvd profiles on the same assigned static
/64. Choose **managed** or **assisted** and supply the same IPv6 resolver
for DHCP option 23 and RDNSS. When including Unbound, verify that clients
can reach that address on port 53. The resolver health check runs locally.
Every selected profile must differ from its active version. Enable its
live marker as described above, including [Unbound's marker](../opnsense/sysutils/gaosense#coordinated-deployment)
if needed. Keep an independent recovery console available.

Choose **one** deployment method.

- **Services only.** Use **Manage → Versions → Joint deployment** to compare
  the saved profiles with the running versions. Approval activates them
  immediately. The root CLI accepts the same names in the same order.
  Omit `unbound` from both commands to deploy DHCPv6 and RA alone.

  ```sh
  gaosense-gateway batch_preview unbound kea6 radvd
  gaosense-gateway batch_deploy unbound kea6 radvd "$reviewed_sha256"
  ```

- **Timed network trial.** In **Changes → Network**, queue one to eight
  changes, such as an IPv6 gateway followed by a route. In **Deployment**
  select **Unbound + Kea DHCPv6 + RA** or **Kea DHCPv6 + RA**. Optionally
  include the managed firewall draft. The [local bundle](../opnsense/sysutils/gaosense#gateway-bundles)
  uses `"services": ["unbound","kea6","radvd"]` or
  `"services": ["kea6","radvd"]`. The bundle also accepts `["kea6"]`
  or `["radvd"]` alone, with SLAAC required for RA alone. Keep the
  next hop outside address pools and route destinations outside the
  delegated aggregate. Each saved file must still compile identically
  against the projected XML. Address assignment itself requires a
  separate trial.

The watchdog stages the network and firewall first when present. It
activates Unbound, Kea6 and radvd in that order, skipping unselected
services. It rechecks earlier providers before and after enabling RA.
The service journal records each attempted activation before it starts.
An activation failure triggers recovery in reverse order. Check the
actual client lease, route, DNS and advertisements. The network trial
requires confirmation within 60 seconds, including activation time.
Cancellation or expiry restores the previous state. After the XML rename,
recovery finishes committing the group. If a cold boot finds the XML
unpublished, the watchdog records the abort before undoing any service.
Further restarts resume that rollback even if another writer later installs
matching XML. A service journal whose order or digests disagree with the
bundle blocks recovery. Preserve both `bundle.json` and `transaction.json`
for inspection in that case.

A service-only batch commits when
the watchdog removes the undo journal after all checks pass. Close the
deployment window by removing the live markers after either operation.

### One-shot recovery after process exit

The drift report checks the live process and the deployed bytes for both
IPv6 services. A missing process reports drift. Ambiguous ownership or
unavailable health data produces an unknown status. A committed file
alone gives no permission to start a service during normal operation.

To allow one automatic restart during this boot, review `active.conf` and
its digest after a successful deployment. With the gateway running, use
a root console to authorize that digest in the private runtime directory.
Choose `kea6` or `radvd` independently.

```sh
umask 077
name=kea6
run=/var/run/gaosense-gateway
sha256 -q "/usr/local/etc/gaosense-services/$name/active.conf" > "$run/recover-$name"
```

The watchdog checks for a grant on its normal policy reconciliation cycle
(usually 15 seconds). Pending changes, an unready policy, other owners,
stale sockets, mismatched profiles or invalid permissions prevent startup.
The writer records the attempt and consumes the grant before launching
the service. A lost acknowledgement or failed start requires inspection
and a new grant. Review `gaosense-gateway audit` for `profile.recover`.
Recovery never stops a process, installs a draft or changes the boot flag.
An intentional stop looks like an unexpected exit. Remove any unused
grant before maintenance, changing profiles or stopping a service.

### Returning ownership

To return ownership, drain any managed downstream routes, close the
deployment window and disable boot for the affected services. With no
pending trials or transactions, stop the watchdog, then use
`service gaosense_radvd onestop` before `service gaosense_kea6 onestop`.
Check that the private processes and socket have exited. Archive the
affected service directories outside the profile root with their private
permissions intact. Retain the lease database and account for outstanding
leases before restarting the stock provider or reusing the address pool.
Restart the watchdog after verifying the new service ownership.

## Dnsmasq dual-stack deployment

### Before enabling DHCPv6

1. Use a dedicated LAN or OPT with a static IPv4 subnet and a static IPv6
   /64 in the installed XML and kernel. Dynamic WAN addresses, tracked
   prefixes, prefix delegation and link-local resolvers are unsupported.
2. Keep Dnsmasq as the only DHCP provider. Start with working DHCPv4 and
   the stock include directory. Remove competing DHCPv6 ranges, constructors,
   scoped DNS overrides and Dnsmasq’s global RA setting. Stop other DHCPv6
   servers and relays on the appliance. Verify the segment separately for
   other servers.
3. Configure router advertisements and packet filtering separately. Clients
   that rely on RA for address configuration need the managed flag. DHCPv6
   does not supply a default route. This profile does not change firewall
   rules, Radvd, router lifetimes or advertising behavior.
4. Choose a free interval of at most 65,536 addresses in the interface’s
   /64. Exclude static hosts, the subnet address, interface addresses,
   virtual addresses, gateway next hops, reservations and the advertised
   resolver. The DNS server may be the gateway or another reachable
   unicast address. Verify its reachability before deployment.

### Review and publish

Open **Manage → DNS & DHCP → Dnsmasq**. Choose the assigned interface,
enter the IPv4 settings and use **Add IPv6 pool** for the optional range.
Both families share the lease lifetime. The domain name remains a DHCPv4
option. The IPv6 DNS server is scoped to the new pool using option 23.

For the [local approval flow](../opnsense/sysutils/gaosense#service-profiles),
this example assumes LAN addresses `192.0.2.1/24` and `2001:db8:1::1/64`.
Replace the documentation addresses before use.

```json
{
  "interface": "lan",
  "lease": "3600",
  "dns": "192.0.2.1",
  "pools": [{"start": "192.0.2.100", "end": "192.0.2.199"}],
  "reservations": [],
  "dhcp6": [{
    "start": "2001:db8:1::100",
    "end": "2001:db8:1::1ff",
    "dns": "2001:db8:1::1"
  }]
}
```

Saving updates only the private profile. Review the **Versions** deployment
separately and follow the [per-service opt-in](../opnsense/sysutils/gaosense#coordinated-deployment).
The watchdog checks the live address, combined parent file, competing
Kea process and UDP port 547. After restart the new Dnsmasq PID must own
both UDP/67 and UDP/547. A failed activation restores the previous include
and restarts Dnsmasq. Check **Manage → Leases** for active clients.
The lease table omits IPv6 IAIDs and DUIDs.

To withdraw the IPv6 pool, remove its row, save and deploy the resulting
IPv4-only profile. Confirm that port 547 is idle. Clients may retain leases
until expiry. To move to a different prefix, withdraw the pool before
changing the interface address.

## Unbound forwarding

In **Manage → DNS & DHCP → Unbound**, an override can use a global or
ULA IPv6 resolver. The host and forwarding fields accept IPv6 text without
brackets, a scope ID or an explicit port. The compiler rejects forwarding
to static appliance addresses. Live validation checks the loaded forwarding
table. Test a query through each upstream after deployment because a loaded
forwarding rule cannot prove upstream reachability.
