# OPNsense action migration

[Core baseline](https://github.com/opnsense/core/tree/48ca8f6ecebc48f008502ae357315ab1094d610a/src/opnsense/service/conf/actions.d) · 366 distinct actions · 31 definition files

| Topic | Native | Partial | Local CLI | Catalog only | Total |
| --- | ---: | ---: | ---: | ---: | ---: |
| **Total** | 100 | 34 | 186 | 46 | 366 |
| auth | 0 | 0 | 5 | 1 | 6 |
| captiveportal | 3 | 0 | 3 | 4 | 10 |
| configd | 1 | 2 | 0 | 0 | 3 |
| cron | 0 | 0 | 1 | 0 | 1 |
| dhcrelay | 0 | 0 | 1 | 0 | 1 |
| dns | 0 | 0 | 2 | 0 | 2 |
| dnsmasq | 4 | 0 | 3 | 0 | 7 |
| filter | 14 | 1 | 17 | 3 | 35 |
| firmware | 19 | 0 | 18 | 6 | 43 |
| health | 2 | 0 | 1 | 0 | 3 |
| hostwatch | 1 | 2 | 3 | 0 | 6 |
| ids | 7 | 0 | 7 | 0 | 14 |
| interface | 13 | 14 | 34 | 9 | 70 |
| ipfw | 0 | 0 | 2 | 0 | 2 |
| ipsec | 1 | 0 | 11 | 4 | 16 |
| kea | 5 | 0 | 4 | 0 | 9 |
| monit | 1 | 0 | 6 | 0 | 7 |
| netflow | 7 | 0 | 12 | 0 | 19 |
| ntpd | 1 | 0 | 0 | 0 | 1 |
| openssh | 1 | 0 | 3 | 0 | 4 |
| openvpn | 0 | 0 | 5 | 2 | 7 |
| plugins | 0 | 0 | 0 | 2 | 2 |
| radvd | 1 | 0 | 4 | 0 | 5 |
| shaper | 0 | 0 | 2 | 0 | 2 |
| syslog | 1 | 1 | 7 | 0 | 9 |
| system | 9 | 11 | 9 | 9 | 38 |
| template | 0 | 3 | 0 | 0 | 3 |
| unbound | 8 | 0 | 11 | 2 | 21 |
| webgui | 0 | 0 | 0 | 1 | 1 |
| wireguard | 0 | 0 | 7 | 3 | 10 |
| zfs | 1 | 0 | 8 | 0 | 9 |

- **Native** returns a normalized GaoSense result. Legacy wire and output formats may differ.
  PID checks use process names. Firmware logs return event types only. IDS alert files expose metadata only.
  RRD averages cover one hour. Passive reports use only files readable by the Configd account.
  They use Kea memfile data, read-only SQLite queries, selected NAT fields, job metadata and PF event headers.
  Missing or private data is unavailable. The ordinary listener never opens Kea control sockets.
  A private Kea data directory, an ongoing lease file cleanup or multiple providers can prevent the
  offline read. Leave its permissions unchanged. Use the operator command for a live query.
  Of the 100 native handlers, 83 use ordinary local sources, including three offline firmware
  checks against the last package plan. The other 17 require a recent operator publication.
  Their original CLI reads still work independently.
- **Partial** supports a subset of the arguments, output or effects. Template reload and cleanup affect private previews.
  Hostwatch uses current ARP and NDP entries. TLS inventory lists the local library's reported choices.
  System alerts cover root disk space. Sysctl defaults exclude values derived from configuration.
  Traffic ranks interfaces over one interval. Environment reads expose locale settings only.
  HA, trust and Syslog catalogs use core options, source IDs and literal program names.
- **Local CLI** requires matching definitions and privileged execution. Includes firewall, interface and DNS reads,
  gateway trials and service operations. The dedicated edit socket can also request selected service operations.
  Kea lease reads return address metadata only. DNS queries use the system resolver for A and AAAA records.
  The gateway checks the network definitions used by [coordinated trials](../opnsense/sysutils/gaosense#gateway-bundles).
  `filter.reload` updates the reserved GaoSense anchor only.
  The local CLI supports 15 [network previews](../configd#network-configuration-previews).
  Bridge, LAGG and VIP also gate selected live operations through the watchdog.
  The [maintenance tools](../configd#maintenance-previews) add 82 previews covering packages, storage, PF, ARP, VPN, SSH, accounts, data retention and DHCP.
  Local change previews also cover DNS, link events, pending assignments, diagnostic jobs, NetFlow,
  alias refreshes, shaping and trust stores. They do not run hooks, fetch updates or modify the host.
  Reconciliation reports cover installed and configured plugins, repository cache alignment,
  update blockers, changelog files, effective Suricata rule counts, IPFW counters and CRL references.
  Core log retention covers system, filter, dhcpd, resolver, routing and vpn. NetFlow removal
  estimates use regular file metadata only.
  Cron, IPsec, Captive Portal, NetFlow aggregate, Radvd and Syslog controls require a local operator.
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

| Operator command | Actions | Published data |
| --- | ---: | --- |
| `gaosense-filter publish pf` | 7 | PF status, state and table use, table names, creator IDs, rule IDs and counters |
| `gaosense-filter publish policy` | 3 | Legacy filter and outbound NAT rules and gateway fields from XML |
| `gaosense-filter publish unbound` | 7 | Resolver counters, config validation, local zone and record headers, insecure zones and aggregate cache and infrastructure metrics |

Only opt in if the console account may see those fields, including configured names and addresses.
Files under `/var/run/gaosense-reports-*.json` are root-owned, mode 0640, group `_gaosense`.
A complete group replaces the previous file atomically. A failed refresh leaves the preceding
generation in place. The socket returns the original sample time and rejects future data,
data older than five minutes, a different imported XML digest or changed import or `/conf`
directory metadata. With private `/conf`, an in-place edit or same-second replacement can
be invisible until reimport. Reimport after changes, then republish. The time limit controls
socket reads. It does not erase the files.

## Coverage

The [26.7 compatibility test](../test/release_actions.exs) checks the release inventory independently.
Stock 26.7 includes 312 of these handlers across 359 definitions. Eight registered names are absent.
For 47 older signatures that omit access groups, matching requires a byte-identical upstream file.
WireGuard restart, IDS update and IDS reload also require the stock file for their older signatures.
The two-argument route deletion definition has its own strict match and the same watchdog constraints.

Of 366 baseline definitions, 320 have a handler. The 186 local entries include 43 service operations,
39 reads, 97 CLI previews and 7 gateway operations. Three previews also gate live bundle changes.
Each name appears once. Separate GaoSense operations such as system overview, service discovery,
configuration trials and offline XML edits contribute zero to these totals.

See the [execution contract](../configd#migration-boundary) and [operator guide](../opnsense/sysutils/gaosense#local-operator-commands).
Regenerate from `configd/` with `mix run --no-start ../test/action_report.exs --write /path/to/core/src/opnsense/service/conf/actions.d`.
CI verifies this report against the pinned checkout.

## Native (100)

- **captiveportal** `captiveportal.fetch_template`, `captiveportal.list_clients`, `captiveportal.status`
- **configd** `configd.lookup`
- **dnsmasq** `dnsmasq.list.dhcp_options`, `dnsmasq.list.dhcp_options6`, `dnsmasq.list.leases`, `dnsmasq.status`
- **filter** `filter.diag.info`, `filter.diag.state_size`, `filter.diag.table_size`, `filter.list.automatic_destination_nat`, `filter.list.automatic_source_nat`, `filter.list.diverts`, `filter.list.legacy_outbound_nat`, `filter.list.legacy_rules`, `filter.list.pfsync`, `filter.list.rule_ids`, `filter.list.tables`, `filter.read.log`, `filter.rule.stats`, `filter.stream.log`
- **firmware** `firmware.changelog.current`, `firmware.changelog.date`, `firmware.changelog.html`, `firmware.changelog.latest`, `firmware.changelog.list`, `firmware.changelog.text`, `firmware.check`, `firmware.connection`, `firmware.details`, `firmware.health`, `firmware.local`, `firmware.log.show`, `firmware.plugin`, `firmware.probe`, `firmware.product`, `firmware.remote`, `firmware.running`, `firmware.status`, `firmware.tiers`
- **health** `health.fetch`, `health.list`
- **hostwatch** `hostwatch.status`
- **ids** `ids.list.alertlogs`, `ids.list.installablerulesets`, `ids.list.rulemetadata`, `ids.list.rules`, `ids.query.alerts`, `ids.query.rules`, `ids.status`
- **interface** `interface.capture.list`, `interface.capture.macinfo`, `interface.gateways.list`, `interface.list.media-opts`, `interface.list.wlan-adapters`, `interface.ping.list`, `interface.ping.view`, `interface.show.interfaces`, `interface.show.memory`, `interface.show.netisr`, `interface.show.protocol`, `interface.show.traffic`, `interface.wlan.regdomain`
- **ipsec** `ipsec.status`
- **kea** `kea.list.dhcp_options`, `kea.list.dhcp_options6`, `kea.list.leases4`, `kea.list.leases6`, `kea.status`
- **monit** `monit.status`
- **netflow** `netflow.aggregate.export`, `netflow.aggregate.fetch`, `netflow.aggregate.metadata`, `netflow.aggregate.status`, `netflow.aggregate.top`, `netflow.collect.status`, `netflow.status`
- **ntpd** `ntpd.status`
- **openssh** `openssh.query`
- **radvd** `radvd.status`
- **syslog** `syslog.status`
- **system** `system.diag.disk`, `system.list.locales`, `system.list.nameservers`, `system.list.shells`, `system.openssl.version`, `system.sensors`, `system.show.mbuf`, `system.show.swapinfo`, `system.show.vmstat_mem`
- **unbound** `unbound.check`, `unbound.dumpcache`, `unbound.dumpinfra`, `unbound.listinsecure`, `unbound.listlocaldata`, `unbound.listlocalzones`, `unbound.stats`, `unbound.status`
- **zfs** `zfs.snapshot.supported`

## Partial (34)

- **configd** `configd.actions`, `configd.environment`
- **filter** `filter.geoip.stats`
- **hostwatch** `hostwatch.dump`, `hostwatch.dump_full`
- **interface** `interface.address`, `interface.dump.sockstat`, `interface.list.arp`, `interface.list.assign-opts`, `interface.list.ifconfig`, `interface.list.macdb`, `interface.list.ndp`, `interface.list.stats`, `interface.routes.list`, `interface.settings.gen_duid`, `interface.show.carp`, `interface.show.sockets`, `interface.show.top`, `interface.stream.traffic`
- **syslog** `syslog.list.applications`
- **system** `system.cpu.stream`, `system.ha.options`, `system.list.timezones`, `system.ssl.ciphers`, `system.ssl.ciphers-keyval`, `system.status`, `system.sysctl.defaults`, `system.sysctl.gather`, `system.sysctl.values`, `system.tls.groups`, `system.trust.ext_sources`
- **template** `template.cleanup`, `template.list`, `template.reload`

## Local CLI (186)

- **auth** `auth.add.user`, `auth.list.groups`, `auth.sync.group`, `auth.sync.user`, `auth.user.changed`
- **captiveportal** `captiveportal.restart`, `captiveportal.start`, `captiveportal.stop`
- **cron** `cron.restart`
- **dhcrelay** `dhcrelay.configure`
- **dns** `dns.query`, `dns.reload`
- **dnsmasq** `dnsmasq.restart`, `dnsmasq.start`, `dnsmasq.stop`
- **filter** `filter.add.table`, `filter.delete.table`, `filter.diag.top`, `filter.find_table_references`, `filter.flush.sources`, `filter.flush.states`, `filter.kill.state`, `filter.kill.table`, `filter.list.non_mvc_rules`, `filter.list.osfp`, `filter.list.states`, `filter.list.table`, `filter.refresh_aliases`, `filter.reload`, `filter.schedule.bogons`, `filter.update.bogons`, `filter.update.geoip`
- **firmware** `firmware.auto-update`, `firmware.changelog.cron`, `firmware.changelog.fetch`, `firmware.changelog.remove`, `firmware.cleanup`, `firmware.flush`, `firmware.install`, `firmware.license`, `firmware.lock`, `firmware.log.clear`, `firmware.poll`, `firmware.reinstall`, `firmware.remove`, `firmware.resync`, `firmware.sync`, `firmware.unlock`, `firmware.update`, `firmware.upgrade`
- **health** `health.flush`
- **hostwatch** `hostwatch.restart`, `hostwatch.start`, `hostwatch.stop`
- **ids** `ids.drop.alertlog`, `ids.install.rules`, `ids.reload`, `ids.restart`, `ids.start`, `ids.stop`, `ids.update`
- **interface** `interface.apply`, `interface.bridge.configure`, `interface.capture.archive`, `interface.capture.remove`, `interface.capture.start`, `interface.capture.stop`, `interface.capture.view`, `interface.flush.arp`, `interface.gateways.status`, `interface.gif.configure`, `interface.gre.configure`, `interface.lagg.configure`, `interface.linkup.start`, `interface.linkup.stop`, `interface.loopback.configure`, `interface.monitor.configure`, `interface.neighbor.configure`, `interface.newip`, `interface.newipv6`, `interface.pfsync.configure`, `interface.ping.remove`, `interface.ping.start`, `interface.ping.stop`, `interface.reconfigure`, `interface.remove.arp`, `interface.route.del`, `interface.routes.configure`, `interface.settings.configure`, `interface.show.bpf`, `interface.tap.configure`, `interface.vip.configure`, `interface.vlan.configure`, `interface.vxlan.configure`, `interface.wlan.configure`
- **ipfw** `ipfw.flush`, `ipfw.reload`
- **ipsec** `ipsec.get.swanctl`, `ipsec.list.leases`, `ipsec.list.legacy_vti`, `ipsec.list.pools`, `ipsec.list.sad`, `ipsec.list.spd`, `ipsec.list.status`, `ipsec.reload`, `ipsec.restart`, `ipsec.start`, `ipsec.stop`
- **kea** `kea.delete.lease`, `kea.restart`, `kea.start`, `kea.stop`
- **monit** `monit.check`, `monit.fetch`, `monit.reload`, `monit.restart`, `monit.start`, `monit.stop`
- **netflow** `netflow.aggregate.repair`, `netflow.aggregate.restart`, `netflow.aggregate.start`, `netflow.aggregate.stop`, `netflow.cache.stats`, `netflow.collect.restart`, `netflow.collect.start`, `netflow.collect.stop`, `netflow.flush`, `netflow.restart`, `netflow.start`, `netflow.stop`
- **openssh** `openssh.restart`, `openssh.start`, `openssh.stop`
- **openvpn** `openvpn.configure`, `openvpn.connections`, `openvpn.restart`, `openvpn.start`, `openvpn.stop`
- **radvd** `radvd.configure`, `radvd.restart`, `radvd.start`, `radvd.stop`
- **shaper** `shaper.reload`, `shaper.stats`
- **syslog** `syslog.archive`, `syslog.reload`, `syslog.reset`, `syslog.restart`, `syslog.start`, `syslog.stats`, `syslog.stop`
- **system** `system.clear.log`, `system.diag.activity`, `system.diag.log`, `system.diag.log_live`, `system.diag.log_stream`, `system.flush.config_history`, `system.trust.configure`, `system.trust.crl`, `system.trust.download_crls`
- **unbound** `unbound.dnsbl`, `unbound.domain.test`, `unbound.qstats.clients`, `unbound.qstats.details`, `unbound.qstats.query`, `unbound.qstats.reset`, `unbound.qstats.rolling`, `unbound.qstats.totals`, `unbound.restart`, `unbound.start`, `unbound.stop`
- **wireguard** `wireguard.configure`, `wireguard.restart`, `wireguard.show`, `wireguard.showconf`, `wireguard.showhandshake`, `wireguard.start`, `wireguard.stop`
- **zfs** `zfs.scrub`, `zfs.snapshot.activate`, `zfs.snapshot.clone`, `zfs.snapshot.create`, `zfs.snapshot.destroy`, `zfs.snapshot.list`, `zfs.snapshot.rename`, `zfs.trim`

## Catalog only (46)

- **auth** `auth.ldap.cleanup`
- **captiveportal** `captiveportal.allow`, `captiveportal.disconnect`, `captiveportal.set.session_restrictions`, `captiveportal.strip_template`
- **filter** `filter.kill.gateway_states`, `filter.kill.states`, `filter.sync`
- **firmware** `firmware.audit`, `firmware.configure`, `firmware.feed`, `firmware.poweroff`, `firmware.reboot`, `firmware.reload`
- **interface** `interface.carp`, `interface.carp_set_status`, `interface.invoke.registration`, `interface.legacy.apply`, `interface.portprobe`, `interface.ppp.configure`, `interface.routes.alarm`, `interface.traceroute`, `interface.update.carp.service_status`
- **ipsec** `ipsec.connect`, `ipsec.disconnect`, `ipsec.saddelete`, `ipsec.spddelete`
- **openvpn** `openvpn.genkey`, `openvpn.kill`
- **plugins** `plugins.configure.dhcp`, `plugins.configure.dns`
- **system** `system.dismiss.status`, `system.event.config_changed`, `system.ha.exec`, `system.ha.services_cached`, `system.ha_reconfigure_backup`, `system.halt`, `system.reboot`, `system.remote.backup`, `system.reset_factory_defaults`
- **unbound** `unbound.cache`, `unbound.dnsblquick`
- **webgui** `webgui.restart`
- **wireguard** `wireguard.gen_keypair`, `wireguard.gen_psk`, `wireguard.renew`
