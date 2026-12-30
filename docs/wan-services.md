# Services for dynamic WAN prefixes

The [WAN client](wan-prefix.md) in versions 2 and 3 can manage one service group
for one to four LANs. Each port receives a /64 and the gateway uses its
first host address. This feature is off by default. Test it on an isolated
gateway with independent management access.

| Component | Effect on each LAN |
| --- | --- |
| Unbound | Publish one runtime AAAA record named `gw-<device>.pd.home.arpa.` pointing to the current gateway, with a 20 second cache TTL. Verify its answer through that LAN address. |
| Kea DHCPv6 | Answer stateless Information-request messages with the current resolver address. No address pools, downstream prefix pools or persistent lease store. |
| radvd | Advertise SLAAC and the other-configuration flag, the current /64, an optional retiring /64 and the current resolver. Clients choose their own addresses. |

For stateful DHCPv6, use a separate [static profile](service-ipv6.md).
Client DNS caches and address selection can keep using an earlier answer
or address during a transition. The gateway cannot guarantee uninterrupted
flows if the upstream router withdraws a route.

## Before enabling

1. Follow the [WAN prerequisites](wan-prefix.md#prepare-an-isolated-link).
   Enable IPv6 forwarding. Each LAN needs a usable link-local address.
   Use an upstream preferred lifetime comfortably above 40 seconds. Prefer
   300 seconds or more. Choose a grace period longer than 40 seconds if
   clients need an overlap window.
2. Use the stock Unbound instance with control enabled on loopback port
   953. It must accept queries on the delegated LAN addresses, including
   new ones after renumbering. Reserve the names under `pd.home.arpa.`
   and allow the LAN clients through the resolver ACL and firewall.
   Avoid other writers for these names. The watchdog uses the unprivileged
   Unbound helper. It leaves persistent DNS includes untouched.
3. Use dedicated Kea6 and radvd processes. Disable competing DHCPv6, RA
   and Dnsmasq services. Leave stock IPv6 tracking off. The deployment
   requires an idle UDP/547 listener set on first activation, no static
   Kea6, radvd or Dnsmasq deployment and no pending profile transaction.
   Leave automatic startup of the two private rc services disabled.
4. Grant each service independently. Under `/usr/local/etc/gaosense-services`,
   the root and service directories must belong to root with mode 0700.
   Store these single-line grants in regular root-owned files with mode
   0600, one hard link and a final LF. Keep them in place for renewals.

| Relative path | Exact line |
| --- | --- |
| `unbound/enable-live` | `unbound-v1` |
| `kea6/enable-live` | `kea6-v1` |
| `radvd/enable-live` | `radvd-v1` |

Set `services` to `true` in the private version 2 configuration only
after these checks. Use `gaosense-gateway wan_refresh` locally and inspect
`wan_status`, `audit` and the actual LAN addresses. A bound report includes
`services`, `lans` and `deprecated`. The root writer checks installed
`interface.newipv6`, `plugins.configure.dns` and `plugins.configure.dhcp`
contracts and the corresponding service actions. Stock 26.7 omits both
plugin hooks. In that case the four core files for interfaces, Unbound,
Kea and radvd must each match the pinned 26.7 digest. A partial or
modified plugin pair blocks activation. The ordinary action
previews remain read-only. No plugin hook or command from the catalog is
executed.

## Deployment and recovery

After duplicate-address detection on every port, the watchdog validates
both generated files, the existing processes, ownership and resolver
records. Its [dependency graph](network-order.md) orders DNS before
DHCPv6, then RA. It verifies readiness and checks the local authority
again before committing. The 20 second activation budget is subtracted
from the current prefix lifetimes. A retiring prefix has zero preferred
lifetime. While more than 40 seconds of grace remain, radvd sends a
20 second valid lifetime. The watchdog then switches to zero validity.
A separate process deadline bounds the last positive advertisement.
The gateway keeps its own old alias for the configured grace period.

A failed change unwinds in reverse order.
Where possible, a still-authorized previous generation is rebuilt from
remaining lifetimes. A shortened lease cannot be extended by rollback.

Runtime files live under `/var/run/gaosense-gateway/wan-services/`.
The adjacent `wan-services.json` records the address rows and generation
time before the first write. Recovery regenerates the expected bytes. A
changed file, conflicting DNS record or unverified process preserves the
journal for investigation. Check the private files, DNS owner names and
service PIDs before retrying. Do not delete an unresolved journal.

Regular checks repair missing runtime DNS records. Unchanged leases do
not reset RA countdowns. Renewed generations restart both private
services, even if the relative lifetimes render to the same bytes.
Each has an independent timeout before the preferred or valid deadline.
Kernel aliases have finite lifetimes. Following a full watchdog failure,
the Unbound runtime record can remain until recovery or a resolver
reload. Its cache TTL only limits caching by clients. A watchdog restart
withdraws the previous service group, checks the journal against the kernel
and removes owned aliases before requesting fresh authority. Cleanup retries
independently of the upstream. A conflicting record or runtime file keeps
the journal and blocks automatic reactivation. A full power cycle loses
boot-local state. Persistent client settings still require a fresh exchange.

The [Dynamic IPv6 page](wan-prefix.md#web-approval) uses a separate
authorization for refresh and withdrawal. It never edits the DHCP identity,
the eligible aggregate, the LAN mapping or service grants.

Use `gaosense-gateway wan_drain` before changing port assignments,
removing grants, updating the plugin or switching to a static deployment.
Check that the records, listeners and aliases have gone. Follow the
[WAN shutdown procedure](wan-prefix.md#lease-and-address-lifecycle).

## Repeating the recovery test

From `configd`, run
`GAOSENSE_WAN_CYCLES=960 mix test test/wan_gateway_test.exs --max-cases 1`.
The normal suite runs three cycles. Each cycle advances the simulated lease
clock by 90 seconds. The extended run models 24 hours of lease time.
Each cycle acquires a primary prefix, renumbers two LANs at renewal,
withholds the next renewal and checks a fresh acquisition on the backup.
It checks both LAN records, the one retiring generation and cleanup. Every tenth cycle and the last cycle kill the gateway writer and
leave the upstream offline through restart. The test checks the unchanged
XML, cleared address and service journals, bounded audit retention and the
absence of live service state after cleanup.

The gateway, template rendering and journal I/O run in the test VM. DHCP
traffic, daemon processes and kernel operations use test adapters. Extended
runs log elapsed time, gateway memory and mailbox samples, and the number
of BEAM ports. For real DNS and LAN packets, operating system RSS and file
descriptors, use the [Nano lab](opnsense-lab.md#dynamic-ipv6-and-restart-checks).
