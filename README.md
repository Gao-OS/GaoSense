# GaoSense

[![Gateway checks](https://github.com/Gao-OS/GaoSense/actions/workflows/ci.yml/badge.svg)](https://github.com/Gao-OS/GaoSense/actions/workflows/ci.yml)

**A Phoenix LiveView and Duskmoon console for OPNsense.** GaoSense uses
Elixir/OTP to monitor a gateway. The native plugin can run its sampler and
settings service in a separate BEAM process, [GaoSense.Configd](configd).
OPNsense manages boot, full network configuration, PF, NAT, updates
and recovery. A separate local watchdog supports timed network changes.

| Mode | Where it runs | What it does |
| --- | --- | --- |
| [Native plugin](opnsense/sysutils/gaosense) | On the gateway, as a dedicated user | Reads firmware version, interfaces, addresses and observable daemon processes without PHP, stock configd or API keys |
| [Native plugin with Configd](opnsense/sysutils/gaosense#separate-daemon) | Two separate service accounts on the gateway | Adds system and network diagnostics, service discovery, action execution and reversible monitor settings |
| [Gateway watchdog](opnsense/sysutils/gaosense#gateway-trials) | Separate optional root process on the lab gateway | Trials and confirms network changes, managed PF policy and service profiles together |
| [Remote console](docs/console.md) | On a management host | Uses the HTTPS API for firmware and service status, with optional NTP restart |
| Demo | On a development machine | Exercises the UI using sample data only |

The target is OPNsense 26.7. **Experimental, for an isolated lab.** All native services start disabled. Live web consoles
require authentication and listen on loopback. Keep the stock GUI and
recovery console available.

## Run a demo

With Erlang/OTP 27 and Elixir 1.18.4, run these commands from the repository root.

```sh
cd console
mix deps.get
GAOSENSE_DEMO=1 mix phx.server
```

Open [127.0.0.1:4080](http://127.0.0.1:4080/). The demo uses sample data and
never contacts a gateway. No database, CDN or JavaScript build step is needed.

![Interface rates and service health with sample data](docs/images/telemetry.png)

[Interface inventory](docs/images/interfaces.png) · [Mobile view](docs/images/interfaces-mobile.png) · [Services](docs/images/console.png) · [Architecture](docs/architecture.md)

## What works

- One supervised poller shares snapshots across all viewers. Refreshes coalesce.
- Search by interface name or IP address, filter by state and inspect the last 12 polls.
- Failed checks preserve the last complete snapshot with a stale warning.
- The native view distinguishes administrative state from physical link health.
  Hidden processes show as unknown when the OS restricts visibility.
- Remote NTP control requires explicit setup, separate credentials, confirmation
  and a fresh service check. The [ACL plugin](opnsense/sysutils/gaosense-acl)
  defines three separately assignable API privileges for remote use.

With the separate daemon enabled, the **Monitor** tab shows the
[system overview](docs/images/overview.png) and network counters. Try a
change for 60 seconds or [restore a saved revision](docs/images/history.png).
All screenshots use sample data.

## OPNsense compatibility

Version 0.26.0 extends [Kea reservation trials](docs/templates.md#editing-kea-ipv6-reservations)
to DHCPv6 addresses. The gateway can persist up to 16 [packet tests](docs/firewall-analysis.md)
and check them again before applying and confirming a firewall change.
A local administrator can grant seven extra [service actions](opnsense/sysutils/gaosense#service-approvals-and-audit)
individually. OpenSSH controls require a local grant for one verb and the
reviewed configuration digest. Four [offline reports](docs/native-reads.md#offline-action-reports)
now have a separate publication path.
The extended [routing tests](docs/uplink-routing.md) exercise four links and eight groups.

Kea reservation trials require a separate grant and check for lease conflicts.
Unconfirmed changes roll back after 60 seconds.
After initial deployment, review binding changes separately from pool and
other DHCP settings. The [firewall editor](docs/firewall-analysis.md#replaying-packet-tests)
can replay up to 16 packet tests against a draft. The WAN panel now explains
each group's current selection and shows the path for every rule.

Use Configd to review the last completed firmware audit count and opt in to [operator reports](docs/native-reads.md#operator-selected-reports)
for group membership counts, capture statistics, DNS and blocklist results.
Private EEx generations now include Kea and Flowd configuration files.
Rerun `gaosense-import` after upgrading and republish reports in use.

[Weighted IPv4 gateway groups](docs/uplink-routing.md) use local monitor data.
A root grant can bind up to 16 exact policies to eight groups across two to
four monitored links. Each group selects its own priority tier. PF balances
new connections across eligible members by weight. The Duskmoon console
shows group membership and health independently of
[DHCPv6-PD failover](docs/wan-prefix.md#primary-and-backup). OPNsense
retains the default route and surrounding policy.

Review a [draft port forward](docs/firewall-analysis.md) against earlier
translations and the inbound rules for its translated ports. Review DNS
and DHCP changes in the service panel. Separate approval paths support
local Unbound blocklist replacement and single-domain updates.
The [Elixir template engine](docs/templates.md) now covers all twelve
stock rc.conf.d targets in both pinned trees, including Hostdiscovery and IDS.
The [FreeBSD lab](docs/uplink-routing.md#verification) also exercises
weighted TCP delivery and recovery after abrupt writer loss.

Use [Test a packet](docs/console.md#testing-a-packet-against-a-draft) to
follow a draft through port forwarding, inbound filtering and outbound NAT
without sending traffic. [Manage → Service trials](docs/console.md#service-trials)
supports separately authorized withdrawal of GaoSense Unbound overrides.
The gateway automatically rolls back an unconfirmed trial after 60 seconds.
After upgrading, rerun `gaosense-import` and republish the report groups in use.

The gateway can assign a distinct /64 to each of up to four LANs
from one [WAN delegation](docs/wan-prefix.md). On renumbering it can
deprecate old prefixes and coordinate [Unbound, stateless DHCPv6 and
router advertisements](docs/wan-services.md). The console and gateway
derive a shared [execution order](docs/network-order.md) for bundled changes.
Separately, a static IPv6 segment can use a single trial for an
[IPv6 route, Unbound, Kea6 and radvd](docs/service-ipv6.md). A deployed
Kea6 service can also install [downstream routes](docs/delegated-prefixes.md).
The [packet lab](test/profiles) exercises both IPv6 daemons on an isolated link.

The [Changes panel](opnsense/sysutils/gaosense#review-and-repair-a-missing-resource)
can trial the restoration of a missing unassigned loopback. Confirmation
keeps the device without rewriting the declaration in `config.xml`.

The watchdog retains [up to eight managed firewall versions](docs/policy-history.md).
Save aliases separately, inspect their filter and NAT dependencies and
trial a refresh using the current policy. Keep a backup before migrating
a 0.16 checkpoint. The [Live button](configd#live-report-reads) lets an
authorized operator query 21 PF, policy and Unbound actions on demand.
The ordinary listener reads short-lived reports for these actions.

The [firewall editor](docs/images/policy-translations.png) tracks alias
references through SNAT, redirects and filter rules. Review a single
IPv4 host or port alias change across all its uses before loading the
managed anchor. The editor also checks ICMP families and rule order.
Monitor interface rates and recent
service health in LiveView. The [OPNsense boot lab](docs/opnsense-lab.md)
exercises two-port bridges, failover LAGGs and IPv4 host aliases across reboots.
Queue up to eight
changes including VLANs, gateways and static routes in **Changes → Network**.
The [drift report](opnsense/sysutils/gaosense#configuration-drift)
compares declared network settings, managed PF and deployed service files
with the gateway every 30 seconds. An operator can review and trial repairs
for missing owned VLANs, bridges, failover LAGGs, IPv4 aliases, IPv4 or IPv6 routes and eligible static IPv6 addresses. Repairs leave the XML
unchanged and roll back unless confirmed within 60 seconds.
The firewall view groups draft rules
and translations by interface.
Review the topology, an optional managed PF policy and saved DNS or DHCP
profiles in **Deployment**. One ticket controls the entire trial. Confirmation
publishes one XML revision and retains a single preimage. The watchdog
reverses unconfirmed changes after 60 seconds.

![Gateway dependencies and network change order with demo data](docs/images/topology.png)

[Mobile topology](docs/images/topology-mobile.png) · [Mobile deployment](docs/images/deployment-mobile.png) · [Configuration drift](docs/images/drift.png) · [Mobile drift report](docs/images/drift-mobile.png) · [Rollback and recovery](docs/architecture.md#coordinated-gateway-trials)

The firewall editor can reopen a confirmed portable policy, import a draft
and update references when renaming aliases. **Manage → Versions** compares
and restores up to 16 previous
[private profiles](opnsense/sysutils/gaosense#service-profiles).
Saving a profile leaves the running service untouched.

With [root opt-in for each service](opnsense/sysutils/gaosense#coordinated-deployment),
the watchdog can deploy Unbound with a DHCPv4 provider or with Kea6 and radvd under one
approval. It checks DNS answers and DHCP service health, and restores the
previous versions in reverse order on failure. Standalone Kea requires
exclusive DHCPv4 ownership. Dnsmasq uses a managed include.
The LiveView shows recent deployment and recovery events.

![Simulated service activity in the Phoenix console](docs/images/service-activity.png)

[Mobile review with simulated data](docs/images/service-joint-mobile.png) · [Dnsmasq review](docs/images/service-deploy.png)

[Isolated DNS and DHCP packet trial](test/profiles) · [OPNsense reboot and recovery lab](docs/opnsense-lab.md)

[Profile review](docs/images/service-profile.png) · [Mobile audit log](docs/images/service-audit.png)

Enable optional [Web approvals](opnsense/sysutils/gaosense#web-approvals)
to **Changes**. Review a static IPv4 or IPv6 address, VLAN, route, or managed firewall
policy. Submit a trial and confirm or cancel from the same LiveView.
The [persistent policy mode](opnsense/sysutils/gaosense#persistent-managed-policy)
registers the four PF hooks with OPNsense and restores the last confirmed
anchor across reboot. These features are disabled by default. The
[local operator](opnsense/sysutils/gaosense#pf-preview) remains available.

![Reviewing policy order in the Duskmoon firewall editor](docs/images/policy-order.png)

[Mobile approval](docs/images/approval.png) · [Mobile network planner](docs/images/network-mobile.png) · [Managed policy fixture](test/freebsd/policy.json) and the
[OPNsense 26.7 boot lab](docs/opnsense-lab.md).
Search and filter the imported actions, then read supported results in the console.
Rerun `gaosense-import` after upgrading to refresh the classification of existing definitions.
See the [native read contracts](docs/native-reads.md) for the data sources and limits.

| [Pinned baseline](docs/action-migration.md) | Count | Scope |
| --- | ---: | --- |
| Native | 175 | Includes system alerts, safe action environment values, bounded CPU and traffic streams, installed template inventory, 59 report-backed reads and one optional [operator-published traffic report](opnsense/sysutils/gaosense#operator-published-reports) and three firmware cache reads. Also covers lease, IDS, NetFlow and PF data, firmware metadata, NTP and RRD reads, IDS rulesets, SSH algorithm inventory, diagnostics, service status, DHCP option catalogs, MAC and divert lookup |
| Partial | 3 | Trust sources, template reload and cleanup |
| Local CLI | 188 | 46 service operations, 131 previews, 7 gateway operations, 3 private key staging actions and 1 portal template conversion |
| Catalog only | 0 | Unrecognized or modified definitions still default to catalog only |

All 366 baseline names now have a handler. This includes five
[offline reports](docs/native-reads.md#offline-action-reports) that consume
existing results. The 131 local previews show impact without applying
changes. Twelve also gate selected live operations
through the watchdog. Coverage includes partial implementations and previews. Local CLI counts privileged
operations, including the subset also available through Web approvals.
CI checks all 366 definitions and the [migration report](docs/action-migration.md).
A [separate check](test/release_actions.exs) compares the [26.7 core tag](https://github.com/opnsense/core/tree/821598263289e177b40971600f06f5a91d9faef3/src/opnsense/service/conf/actions.d).
Its inventory includes 352 entries in `actions.d` and seven in the parent
`actions_service.conf`. Of those 359 definitions, 352 match handlers
(168 native, 3 partial, 181 local). Fourteen registered names are absent from that release.
Installed plugins and updates can change the on-device totals. The boot lab
prints aggregate counts from the installed files.
The [local operator tools](opnsense/sysutils/gaosense#local-operator-commands)
can manage selected services or prepare offline hostname and domain changes.
The gateway watchdog rolls unconfirmed changes back after 60 seconds,
independently of the console. Secondary address and PF table trials affect
only the running kernel. A `persist` trial writes `config.xml` only on
confirmation. A firewall trial changes only the reserved anchor in running
PF. The parent policy and state table stay under OPNsense control. See [execution limits](configd#migration-boundary).

![Imported OPNsense sample and native actions](docs/images/native.png)

[Mobile preview](docs/images/native-mobile.png) · [Filter actions](docs/images/filter.png) · [Mobile filter](docs/images/filter-mobile.png)

## Development

From the repository root, test the core, standalone daemon and console.

```sh
mix test --warnings-as-errors
(cd configd && mix test --warnings-as-errors && MIX_ENV=prod mix release)
cd console
mix deps.get --check-locked
mix test --warnings-as-errors
MIX_ENV=prod mix release
```

The [PF and checkpoint exercises](docs/policy-lab.md) and [FreeBSD VNET tests](docs/freebsd-lab.md)
are isolated experiments. The console never sends their PF rules or checkpoint
data to OPNsense. Do not load the lab rules on a gateway.
