# IPv6 service profiles

GaoSense 0.15 supports IPv6 upstream addresses for Unbound domain overrides,
stateful DHCPv6 on a dual-stack Dnsmasq interface, and an operator-only
lease table. The [packet trial](../test/profiles) exercises both address
families in an isolated guest. Use a lab network and a separate recovery
console.

## Before enabling DHCPv6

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

## Review and publish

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
changing the interface address. Kea profiles continue to use DHCPv4 only.

## Unbound forwarding

In **Manage → DNS & DHCP → Unbound**, an override can use a global or
ULA IPv6 resolver. The host and forwarding fields accept IPv6 text without
brackets, a scope ID or an explicit port. The compiler rejects forwarding
to static appliance addresses. Live validation checks the loaded forwarding
table. Test a query through each upstream after deployment because a loaded
forwarding rule cannot prove upstream reachability.
