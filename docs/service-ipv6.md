# IPv6 service profiles

GaoSense 0.16 adds standalone Kea DHCPv6 and router advertisement profiles.
The [packet trial](../test/profiles) runs both daemons in an isolated guest.
On an appliance, these two profiles support review, native parser checks,
private publication and version restore. **Saving either profile does not
activate it on FreeBSD.** The existing dual-stack Dnsmasq deployment path
and Unbound IPv6 forwarding remain available.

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

The aggregate must already be routed to this gateway. GaoSense does
not request a prefix on WAN, follow a changing upstream delegation,
install routes to downstream clients, modify PF or manage the lease
database of an existing Kea instance. Test return routing and reachability
independently before using this design on a real segment.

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
be restored. Private drafts do not lock interface edits. The two new
profiles have no live deployment, joint deployment or lease controls.
The existing **Kea** profile handles DHCPv4.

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
