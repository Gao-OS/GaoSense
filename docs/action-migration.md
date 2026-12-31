# OPNsense action migration

[Core baseline](https://github.com/opnsense/core/tree/48ca8f6ecebc48f008502ae357315ab1094d610a/src/opnsense/service/conf/actions.d) · 366 distinct actions · 31 definition files

| Topic | Native | Partial | Local CLI | Catalog only | Total |
| --- | ---: | ---: | ---: | ---: | ---: |
| **Total** | 175 | 3 | 188 | 0 | 366 |
| auth | 1 | 0 | 5 | 0 | 6 |
| captiveportal | 3 | 0 | 7 | 0 | 10 |
| configd | 3 | 0 | 0 | 0 | 3 |
| cron | 0 | 0 | 1 | 0 | 1 |
| dhcrelay | 0 | 0 | 1 | 0 | 1 |
| dns | 1 | 0 | 1 | 0 | 2 |
| dnsmasq | 4 | 0 | 3 | 0 | 7 |
| filter | 21 | 0 | 14 | 0 | 35 |
| firmware | 22 | 0 | 21 | 0 | 43 |
| health | 2 | 0 | 1 | 0 | 3 |
| hostwatch | 3 | 0 | 3 | 0 | 6 |
| ids | 7 | 0 | 7 | 0 | 14 |
| interface | 32 | 0 | 38 | 0 | 70 |
| ipfw | 0 | 0 | 2 | 0 | 2 |
| ipsec | 8 | 0 | 8 | 0 | 16 |
| kea | 5 | 0 | 4 | 0 | 9 |
| monit | 3 | 0 | 4 | 0 | 7 |
| netflow | 8 | 0 | 11 | 0 | 19 |
| ntpd | 1 | 0 | 0 | 0 | 1 |
| openssh | 1 | 0 | 3 | 0 | 4 |
| openvpn | 1 | 0 | 6 | 0 | 7 |
| plugins | 0 | 0 | 2 | 0 | 2 |
| radvd | 1 | 0 | 4 | 0 | 5 |
| shaper | 1 | 0 | 1 | 0 | 2 |
| syslog | 3 | 0 | 6 | 0 | 9 |
| system | 24 | 1 | 13 | 0 | 38 |
| template | 1 | 2 | 0 | 0 | 3 |
| unbound | 14 | 0 | 7 | 0 | 21 |
| webgui | 0 | 0 | 1 | 0 | 1 |
| wireguard | 3 | 0 | 7 | 0 | 10 |
| zfs | 2 | 0 | 7 | 0 | 9 |

- **Native** returns a normalized GaoSense result. Legacy wire and output formats may differ.
  PID checks use process names. Firmware logs return event types only. IDS alert files expose metadata only.
  RRD averages cover one hour. Passive reports use only files readable by the Configd account.
  They use Kea memfile data, read-only SQLite queries, selected NAT fields, job metadata and PF event headers.
  Missing or private data is unavailable. The ordinary listener never opens Kea control sockets.
  A private Kea data directory, an ongoing lease file cleanup or multiple providers can prevent the
  offline read. Leave its permissions unchanged. Use the operator command for a live query.
  Of the 175 native handlers, 116 use ordinary local sources, including three offline firmware
  checks against the last package plan, the completed audit count and a local license lookup. The other 59 require a recent report.
  The optional `interface.show.top --recent` mode also reads an operator report.
  The default and `--hosts` rankings use interface counters and a closed NetFlow bucket respectively.
  The original CLI reads still work independently. The complete MAC vendor index uses
  deterministic pages with a file digest. TLS catalogs include cipher properties, installed
  RFC labels and the stock group list. GeoIP reports include source filenames and a timestamp when present.
  [Native read contracts](native-reads.md) cover the pinned HA and Syslog catalogs, configuration-derived
  defaults, typed sysctl metadata, passive discovery, interface state and redacted sockets.
  System status covers 18 stock detectors including URI-scoped checks, with explicit unknowns.
  Configd environment reads include the fixed base file and overrides with secrets redacted.
  CPU and traffic [streams](native-reads.md#bounded-streams) use a sequence of independent reads.
  [Template inventory](templates.md) counts the installed targets.
- **Partial** supports a subset of the arguments, output or effects. Template reload and cleanup affect private previews.
  Comma-separated namespace groups use the same preflight checks.
  Trust discovery maps certificate fingerprints to their sources and covers managed domains and two approved local
  certificate patterns. Other configured paths and arbitrary regular expressions stay restricted.
- **Local CLI** requires matching definitions and privileged execution. Includes gateway trials and service operations. The dedicated edit socket can also request selected service operations.
  Kea lease reads return address metadata only. DNS queries use the system resolver for A and AAAA records.
  The gateway checks the network definitions used by [coordinated trials](../opnsense/sysutils/gaosense#gateway-bundles).
  `filter.reload` updates the reserved GaoSense anchor only.
  The local CLI supports 15 [network previews](../configd#network-configuration-previews).
  Bridge, LAGG, VIP and RA also gate selected live operations through the watchdog.
  Loopback supports [runtime repair](../opnsense/sysutils/gaosense#review-and-repair-a-missing-resource)
  of one missing unassigned device. Alias refresh and new IPv6 events also gate
  managed PF and WAN changes. DNS and DHCP configuration definitions gate the WAN service transaction.
  `dns.reload` gates withdrawal of GaoSense-managed Unbound overrides. It does not regenerate host files.
  `unbound.dnsbl` and `unbound.dnsblquick` gate reviewed local domain blocklist changes.
  Each of these 12 definitions counts once.
  The [maintenance tools](../configd#maintenance-previews) add 116 previews covering packages, storage, PF, ARP, VPN, accounts, data retention and DHCP.
  Local change previews also cover DNS, link events, pending assignments, diagnostic jobs, NetFlow,
  alias refreshes, shaping, CARP, HA synchronization, Unbound, Web GUI restart and trust stores.
  The 15 additional change reviews cover legacy interface changes, DNS and DHCP plugin impact,
  LDAP cleanup, config hooks, backup, HA, alerts and VPN or captive portal session impact.
  Power and reset previews count enabled interfaces, live devices and selected records at risk.
  Bulk PF previews count states for an exact rule label or numeric gateway.
  These previews do not run hooks, fetch updates or modify the host.
  [Root-only utilities](native-reads.md#private-operator-utilities) stage new VPN keys and strip default assets from a portal ZIP.
  They never install keys or a template. No secret enters an action response.
  Reconciliation reports cover installed and configured plugins, repository cache alignment,
  update blockers, changelog files, effective Suricata rule counts, IPFW counters and CRL references.
  Core log retention covers system, filter, dhcpd, resolver, routing and vpn. NetFlow removal
  estimates use regular file metadata only.
  A separate root grant can enable seven more Web operations for Cron, NetFlow aggregate and Syslog.
  OpenSSH remains console-only. Its three lifecycle actions reuse a reviewed generated file and
  still offer local impact previews. They count only as service operations.
  IPsec, Captive Portal, Radvd, Unbound and Syslog stop remain local.
  The Unbound blocklist test evaluates one domain for a loopback client.
  Firmware metadata queries use local caches. Log streams return bounded samples and omit messages.
  Network and VPN reads project measurements and selected configuration fields without keys.
  DNS history uses a bounded offline export. NetFlow reports cover one hour of interface totals.
  IDS, portal and NetFlow database reports require SQLite. Capture reports count lengths only.
- **Catalog only** can be inspected. GaoSense will refuse execution.

## Optional report snapshots

After importing, a local root operator may publish each group independently. Each command
requires all of that group's exact action definitions. The ordinary listener can only read
the resulting root-owned report, never trigger collection or contact the control endpoints.

| Operator command | Maximum age | Included actions |
| --- | ---: | --- |
| `gaosense-filter publish activity` | 30 s | `system.diag.activity` |
| `gaosense-filter publish bpf` | 30 s | `interface.show.bpf` |
| `gaosense-filter publish-capture UUID` | 30 s | `interface.capture.view` |
| `gaosense-filter publish-dns DOMAIN` | 30 s | `dns.query` |
| `gaosense-filter publish-dnsbl DOMAIN` | 30 s | `unbound.domain.test` |
| `gaosense-filter publish events` | 30 s | `system.diag.log`, `system.diag.log_stream`, `system.diag.log_live` |
| `gaosense-filter publish-report firmware.feed` | 1800 s | `firmware.feed` |
| `gaosense-filter publish fingerprints` | 30 s | `filter.list.osfp` |
| `gaosense-filter publish gateways` | 30 s | `interface.gateways.status` |
| `gaosense-filter publish-report system.ha.services_cached` | 5 s | `system.ha.services_cached` |
| `gaosense-filter publish internal` | 30 s | `filter.list.non_mvc_rules` |
| `gaosense-filter publish ipsec` | 30 s | `ipsec.list.status`, `ipsec.list.sad` |
| `gaosense-filter publish membership` | 30 s | `auth.list.groups` |
| `gaosense-filter publish monit` | 30 s | `monit.check` |
| `gaosense-filter publish monitor` | 30 s | `monit.fetch` |
| `gaosense-filter publish netflow` | 30 s | `netflow.cache.stats` |
| `gaosense-filter publish openvpn` | 30 s | `openvpn.connections` |
| `gaosense-filter publish pf` | 30 s | `filter.diag.info`, `filter.diag.state_size`, `filter.diag.table_size`, `filter.list.tables`, `filter.list.pfsync`, `filter.list.rule_ids`, `filter.rule.stats` |
| `gaosense-filter publish policy` | 300 s | `filter.list.legacy_rules`, `filter.list.legacy_outbound_nat`, `interface.gateways.list` |
| `gaosense-filter publish pools` | 30 s | `ipsec.list.pools`, `ipsec.list.leases` |
| `gaosense-filter publish-report interface.portprobe` | 300 s | `interface.portprobe` |
| `gaosense-filter publish queries` | 30 s | `unbound.qstats.clients`, `unbound.qstats.details`, `unbound.qstats.query`, `unbound.qstats.rolling`, `unbound.qstats.totals` |
| `gaosense-filter publish shaper` | 30 s | `shaper.stats` |
| `gaosense-filter publish spd` | 30 s | `ipsec.list.spd` |
| `gaosense-filter publish states` | 30 s | `filter.list.states`, `filter.diag.top` |
| `gaosense-filter publish syslog` | 30 s | `syslog.stats` |
| `gaosense-filter publish tables` | 30 s | `filter.list.table`, `filter.find_table_references` |
| `gaosense-filter publish-report interface.traceroute` | 300 s | `interface.traceroute` |
| `gaosense-filter publish-traffic LIST` | 30 s | `interface.show.top` |
| `gaosense-filter publish tunnels` | 30 s | `ipsec.list.legacy_vti`, `ipsec.get.swanctl` |
| `gaosense-filter publish unbound` | 30 s | `unbound.stats`, `unbound.check`, `unbound.dumpinfra`, `unbound.dumpcache`, `unbound.listinsecure`, `unbound.listlocaldata`, `unbound.listlocalzones` |
| `gaosense-filter publish wireguard` | 30 s | `wireguard.show`, `wireguard.showconf`, `wireguard.showhandshake` |
| `gaosense-filter publish zfs` | 30 s | `zfs.snapshot.list` |

Four archive groups require fresh standard input with `publish-report`. The `ha` group shares
only running and total counts. The other three share projected results without endpoint,
banner or hop data. No archive group takes part in the sampler.
The `traffic`, `capture`, `dns` and `dnsbl` groups require manual input from root.
For `traffic` the operator selects one to four enabled assignments
and explicitly shares numeric host addresses and rates for 30 seconds. Peer pairs stay private.
For `capture` the operator shares the job ID and per-device packet and byte counts.
For `dns` or `dnsbl` the operator shares the selected domain and its A and AAAA answers
or its local blocklist verdict. No socket request can choose a name or job.
The optional `membership` report shows numeric group IDs and resolved member counts.
For automatic collection of groups without manual inputs, configure the [gateway sampler](../configd#report-sampler)
before starting the gateway. Both paths use the same validation and expiry limits.
The separate, authenticated [Live button](../configd#live-report-reads) can query
21 of these actions on demand. Enable the corresponding group first.
Each approval returns a single current projection without updating the report file.
WireGuard counters and handshake summaries are grouped by device. IPsec leases are
counts per pool. IPsec VTI and SPD rows omit tunnel and selector addresses.
The resolver cache and upstream reports omit individual records and
server addresses. For full local output, run the individual CLI action as root.

The `queries`, `events` and `activity` groups are nine restricted upstream reads.
Only root collects them. Their socket projections omit process names, PIDs, log text,
DNS names, client addresses and stable client identifiers. They have no Live button.
The `tables` group publishes complete PF table names and entries, including negated networks,
for at most 16 tables and 4,096 total entries. Validate this disclosure before enabling.
The `states` group omits endpoints. The `internal` group shows filter fields from
generated rules or legacy XML on 26.7. No runtime plugin code runs during a read.

Only opt in if the console account may see those fields, including configured names and addresses.
Files under `/var/run/gaosense-reports-*.json` are root-owned, mode 0640, group `_gaosense`.
A complete group replaces the previous file atomically. A failed refresh leaves the preceding
generation in place. The socket returns the original sample time and origin and rejects
future data, expired data, a different imported XML digest or changed import or `/conf`
directory metadata. With private `/conf`, an in-place edit or same-second replacement can
be invisible until reimport. Reimport after changes, then republish. The time limit controls
socket reads. It does not erase the files.

## Coverage

The [26.7 compatibility test](../test/release_actions.exs) checks the release inventory independently.
Stock 26.7 includes 352 of these handlers across 359 definitions. Fourteen registered names are absent.
For 59 older signatures that omit access groups, matching requires a byte-identical upstream file.
WireGuard restart, IDS update, IDS reload and portal session restriction changes also require the stock file for their older signatures.
The two-argument route deletion definition has its own strict match and the same watchdog constraints.

Of 366 baseline definitions, 366 have a handler. The 188 local entries include 46 service operations,
131 CLI previews, 7 gateway operations, 3 private key generators and 1 portal conversion. 12 preview definitions also check live operations.
These cover managed Unbound override removal and local blocklist trials, bridge, LAGG, VIP, router advertisements, loopback repair, WAN prefix changes, managed alias updates and WAN DNS and DHCP service changes.
The [offline reports](native-reads.md#offline-action-reports) include one native read of
a completed `firmware.audit` and four native summaries of explicitly published operator imports for `firmware.feed`, `system.ha.services_cached`,
`interface.portprobe` and `interface.traceroute`. They do not initiate an audit, fetch a feed,
contact an HA peer or send diagnostic packets. Handler counts include these and previews.
Each name appears once. Separate GaoSense operations such as system overview, service discovery,
configuration trials and offline XML edits contribute zero to these totals.

See the [execution contract](../configd#migration-boundary) and [operator guide](../opnsense/sysutils/gaosense#local-operator-commands).
Regenerate from `configd/` with `mix run --no-start ../test/action_report.exs --write /path/to/core/src/opnsense/service/conf/actions.d`.
CI verifies this report against the pinned checkout.

## Native (175)

- **auth** `auth.list.groups`
- **captiveportal** `captiveportal.fetch_template`, `captiveportal.list_clients`, `captiveportal.status`
- **configd** `configd.actions`, `configd.environment`, `configd.lookup`
- **dns** `dns.query`
- **dnsmasq** `dnsmasq.list.dhcp_options`, `dnsmasq.list.dhcp_options6`, `dnsmasq.list.leases`, `dnsmasq.status`
- **filter** `filter.diag.info`, `filter.diag.state_size`, `filter.diag.table_size`, `filter.diag.top`, `filter.find_table_references`, `filter.geoip.stats`, `filter.list.automatic_destination_nat`, `filter.list.automatic_source_nat`, `filter.list.diverts`, `filter.list.legacy_outbound_nat`, `filter.list.legacy_rules`, `filter.list.non_mvc_rules`, `filter.list.osfp`, `filter.list.pfsync`, `filter.list.rule_ids`, `filter.list.states`, `filter.list.table`, `filter.list.tables`, `filter.read.log`, `filter.rule.stats`, `filter.stream.log`
- **firmware** `firmware.audit`, `firmware.changelog.current`, `firmware.changelog.date`, `firmware.changelog.html`, `firmware.changelog.latest`, `firmware.changelog.list`, `firmware.changelog.text`, `firmware.check`, `firmware.connection`, `firmware.details`, `firmware.feed`, `firmware.health`, `firmware.license`, `firmware.local`, `firmware.log.show`, `firmware.plugin`, `firmware.probe`, `firmware.product`, `firmware.remote`, `firmware.running`, `firmware.status`, `firmware.tiers`
- **health** `health.fetch`, `health.list`
- **hostwatch** `hostwatch.dump`, `hostwatch.dump_full`, `hostwatch.status`
- **ids** `ids.list.alertlogs`, `ids.list.installablerulesets`, `ids.list.rulemetadata`, `ids.list.rules`, `ids.query.alerts`, `ids.query.rules`, `ids.status`
- **interface** `interface.address`, `interface.capture.list`, `interface.capture.macinfo`, `interface.capture.view`, `interface.dump.sockstat`, `interface.gateways.list`, `interface.gateways.status`, `interface.list.arp`, `interface.list.assign-opts`, `interface.list.ifconfig`, `interface.list.macdb`, `interface.list.media-opts`, `interface.list.ndp`, `interface.list.stats`, `interface.list.wlan-adapters`, `interface.ping.list`, `interface.ping.view`, `interface.portprobe`, `interface.routes.list`, `interface.settings.gen_duid`, `interface.show.bpf`, `interface.show.carp`, `interface.show.interfaces`, `interface.show.memory`, `interface.show.netisr`, `interface.show.protocol`, `interface.show.sockets`, `interface.show.top`, `interface.show.traffic`, `interface.stream.traffic`, `interface.traceroute`, `interface.wlan.regdomain`
- **ipsec** `ipsec.get.swanctl`, `ipsec.list.leases`, `ipsec.list.legacy_vti`, `ipsec.list.pools`, `ipsec.list.sad`, `ipsec.list.spd`, `ipsec.list.status`, `ipsec.status`
- **kea** `kea.list.dhcp_options`, `kea.list.dhcp_options6`, `kea.list.leases4`, `kea.list.leases6`, `kea.status`
- **monit** `monit.check`, `monit.fetch`, `monit.status`
- **netflow** `netflow.aggregate.export`, `netflow.aggregate.fetch`, `netflow.aggregate.metadata`, `netflow.aggregate.status`, `netflow.aggregate.top`, `netflow.cache.stats`, `netflow.collect.status`, `netflow.status`
- **ntpd** `ntpd.status`
- **openssh** `openssh.query`
- **openvpn** `openvpn.connections`
- **radvd** `radvd.status`
- **shaper** `shaper.stats`
- **syslog** `syslog.list.applications`, `syslog.stats`, `syslog.status`
- **system** `system.cpu.stream`, `system.diag.activity`, `system.diag.disk`, `system.diag.log`, `system.diag.log_live`, `system.diag.log_stream`, `system.ha.options`, `system.ha.services_cached`, `system.list.locales`, `system.list.nameservers`, `system.list.shells`, `system.list.timezones`, `system.openssl.version`, `system.sensors`, `system.show.mbuf`, `system.show.swapinfo`, `system.show.vmstat_mem`, `system.ssl.ciphers`, `system.ssl.ciphers-keyval`, `system.status`, `system.sysctl.defaults`, `system.sysctl.gather`, `system.sysctl.values`, `system.tls.groups`
- **template** `template.list`
- **unbound** `unbound.check`, `unbound.domain.test`, `unbound.dumpcache`, `unbound.dumpinfra`, `unbound.listinsecure`, `unbound.listlocaldata`, `unbound.listlocalzones`, `unbound.qstats.clients`, `unbound.qstats.details`, `unbound.qstats.query`, `unbound.qstats.rolling`, `unbound.qstats.totals`, `unbound.stats`, `unbound.status`
- **wireguard** `wireguard.show`, `wireguard.showconf`, `wireguard.showhandshake`
- **zfs** `zfs.snapshot.list`, `zfs.snapshot.supported`

## Partial (3)

- **system** `system.trust.ext_sources`
- **template** `template.cleanup`, `template.reload`

## Local CLI (188)

- **auth** `auth.add.user`, `auth.ldap.cleanup`, `auth.sync.group`, `auth.sync.user`, `auth.user.changed`
- **captiveportal** `captiveportal.allow`, `captiveportal.disconnect`, `captiveportal.restart`, `captiveportal.set.session_restrictions`, `captiveportal.start`, `captiveportal.stop`, `captiveportal.strip_template`
- **cron** `cron.restart`
- **dhcrelay** `dhcrelay.configure`
- **dns** `dns.reload`
- **dnsmasq** `dnsmasq.restart`, `dnsmasq.start`, `dnsmasq.stop`
- **filter** `filter.add.table`, `filter.delete.table`, `filter.flush.sources`, `filter.flush.states`, `filter.kill.gateway_states`, `filter.kill.state`, `filter.kill.states`, `filter.kill.table`, `filter.refresh_aliases`, `filter.reload`, `filter.schedule.bogons`, `filter.sync`, `filter.update.bogons`, `filter.update.geoip`
- **firmware** `firmware.auto-update`, `firmware.changelog.cron`, `firmware.changelog.fetch`, `firmware.changelog.remove`, `firmware.cleanup`, `firmware.configure`, `firmware.flush`, `firmware.install`, `firmware.lock`, `firmware.log.clear`, `firmware.poll`, `firmware.poweroff`, `firmware.reboot`, `firmware.reinstall`, `firmware.reload`, `firmware.remove`, `firmware.resync`, `firmware.sync`, `firmware.unlock`, `firmware.update`, `firmware.upgrade`
- **health** `health.flush`
- **hostwatch** `hostwatch.restart`, `hostwatch.start`, `hostwatch.stop`
- **ids** `ids.drop.alertlog`, `ids.install.rules`, `ids.reload`, `ids.restart`, `ids.start`, `ids.stop`, `ids.update`
- **interface** `interface.apply`, `interface.bridge.configure`, `interface.capture.archive`, `interface.capture.remove`, `interface.capture.start`, `interface.capture.stop`, `interface.carp`, `interface.carp_set_status`, `interface.flush.arp`, `interface.gif.configure`, `interface.gre.configure`, `interface.invoke.registration`, `interface.lagg.configure`, `interface.legacy.apply`, `interface.linkup.start`, `interface.linkup.stop`, `interface.loopback.configure`, `interface.monitor.configure`, `interface.neighbor.configure`, `interface.newip`, `interface.newipv6`, `interface.pfsync.configure`, `interface.ping.remove`, `interface.ping.start`, `interface.ping.stop`, `interface.ppp.configure`, `interface.reconfigure`, `interface.remove.arp`, `interface.route.del`, `interface.routes.alarm`, `interface.routes.configure`, `interface.settings.configure`, `interface.tap.configure`, `interface.update.carp.service_status`, `interface.vip.configure`, `interface.vlan.configure`, `interface.vxlan.configure`, `interface.wlan.configure`
- **ipfw** `ipfw.flush`, `ipfw.reload`
- **ipsec** `ipsec.connect`, `ipsec.disconnect`, `ipsec.reload`, `ipsec.restart`, `ipsec.saddelete`, `ipsec.spddelete`, `ipsec.start`, `ipsec.stop`
- **kea** `kea.delete.lease`, `kea.restart`, `kea.start`, `kea.stop`
- **monit** `monit.reload`, `monit.restart`, `monit.start`, `monit.stop`
- **netflow** `netflow.aggregate.repair`, `netflow.aggregate.restart`, `netflow.aggregate.start`, `netflow.aggregate.stop`, `netflow.collect.restart`, `netflow.collect.start`, `netflow.collect.stop`, `netflow.flush`, `netflow.restart`, `netflow.start`, `netflow.stop`
- **openssh** `openssh.restart`, `openssh.start`, `openssh.stop`
- **openvpn** `openvpn.configure`, `openvpn.genkey`, `openvpn.kill`, `openvpn.restart`, `openvpn.start`, `openvpn.stop`
- **plugins** `plugins.configure.dhcp`, `plugins.configure.dns`
- **radvd** `radvd.configure`, `radvd.restart`, `radvd.start`, `radvd.stop`
- **shaper** `shaper.reload`
- **syslog** `syslog.archive`, `syslog.reload`, `syslog.reset`, `syslog.restart`, `syslog.start`, `syslog.stop`
- **system** `system.clear.log`, `system.dismiss.status`, `system.event.config_changed`, `system.flush.config_history`, `system.ha.exec`, `system.ha_reconfigure_backup`, `system.halt`, `system.reboot`, `system.remote.backup`, `system.reset_factory_defaults`, `system.trust.configure`, `system.trust.crl`, `system.trust.download_crls`
- **unbound** `unbound.cache`, `unbound.dnsbl`, `unbound.dnsblquick`, `unbound.qstats.reset`, `unbound.restart`, `unbound.start`, `unbound.stop`
- **webgui** `webgui.restart`
- **wireguard** `wireguard.configure`, `wireguard.gen_keypair`, `wireguard.gen_psk`, `wireguard.renew`, `wireguard.restart`, `wireguard.start`, `wireguard.stop`
- **zfs** `zfs.scrub`, `zfs.snapshot.activate`, `zfs.snapshot.clone`, `zfs.snapshot.create`, `zfs.snapshot.destroy`, `zfs.snapshot.rename`, `zfs.trim`

## Catalog only (0)

None in the pinned baseline.
