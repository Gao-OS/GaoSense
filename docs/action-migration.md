# OPNsense action migration

[Core baseline](https://github.com/opnsense/core/tree/48ca8f6ecebc48f008502ae357315ab1094d610a/src/opnsense/service/conf/actions.d) · 366 distinct actions · 31 definition files

| Topic | Native | Partial | Local CLI | Catalog only | Total |
| --- | ---: | ---: | ---: | ---: | ---: |
| **Total** | 41 | 34 | 155 | 136 | 366 |
| auth | 0 | 0 | 1 | 5 | 6 |
| captiveportal | 0 | 0 | 6 | 4 | 10 |
| configd | 1 | 2 | 0 | 0 | 3 |
| cron | 0 | 0 | 0 | 1 | 1 |
| dhcrelay | 0 | 0 | 1 | 0 | 1 |
| dns | 0 | 0 | 1 | 1 | 2 |
| dnsmasq | 3 | 0 | 4 | 0 | 7 |
| filter | 1 | 1 | 22 | 11 | 35 |
| firmware | 7 | 0 | 10 | 26 | 43 |
| health | 0 | 0 | 2 | 1 | 3 |
| hostwatch | 1 | 2 | 3 | 0 | 6 |
| ids | 2 | 0 | 8 | 4 | 14 |
| interface | 9 | 14 | 24 | 23 | 70 |
| ipfw | 0 | 0 | 0 | 2 | 2 |
| ipsec | 0 | 0 | 8 | 8 | 16 |
| kea | 3 | 0 | 5 | 1 | 9 |
| monit | 1 | 0 | 6 | 0 | 7 |
| netflow | 2 | 0 | 15 | 2 | 19 |
| ntpd | 0 | 0 | 1 | 0 | 1 |
| openssh | 1 | 0 | 0 | 3 | 4 |
| openvpn | 0 | 0 | 1 | 6 | 7 |
| plugins | 0 | 0 | 0 | 2 | 2 |
| radvd | 0 | 0 | 5 | 0 | 5 |
| shaper | 0 | 0 | 1 | 1 | 2 |
| syslog | 1 | 1 | 5 | 2 | 9 |
| system | 8 | 11 | 5 | 14 | 38 |
| template | 0 | 3 | 0 | 0 | 3 |
| unbound | 0 | 0 | 17 | 4 | 21 |
| webgui | 0 | 0 | 0 | 1 | 1 |
| wireguard | 0 | 0 | 3 | 7 | 10 |
| zfs | 1 | 0 | 1 | 7 | 9 |

- **Native** returns a normalized GaoSense result. Legacy wire and output formats may differ.
- **Partial** supports a subset of the arguments, output or effects. Template reload and cleanup affect private previews.
  Hostwatch uses current ARP and NDP entries. TLS inventory lists the local library's reported choices.
  System alerts cover root disk space. Sysctl defaults exclude values derived from configuration.
  Traffic ranks interfaces over one interval. Environment reads expose locale settings only.
  HA, trust and Syslog catalogs use core options, source IDs and literal program names.
- **Local CLI** requires matching definitions and privileged execution. Includes firewall, interface and DNS reads,
  gateway trials and service operations. The dedicated edit socket can also request selected service operations.
  Kea lease reads return address metadata only. DNS queries use the system resolver for A and AAAA records.
  The four network configuration actions gate static IPv4, VLAN and route changes. The gateway also checks them for [coordinated trials](../opnsense/sysutils/gaosense#gateway-bundles).
  `filter.reload` updates the reserved GaoSense anchor only.
  The 15 additional `*.configure` previews in [network planning](../configd#network-configuration-previews) generate plans only.
  Captive Portal, NetFlow aggregate, Radvd and Syslog controls require a local operator.
  The Unbound blocklist test evaluates one domain for a loopback client.
  Local firmware queries use cached metadata. Log streams return bounded samples and omit messages.
  Network and VPN reads project measurements and selected configuration fields without keys.
  DNS history uses a bounded offline export. NetFlow reports cover one hour of interface totals.
  IDS, portal and NetFlow database reports require SQLite. Capture reports count lengths only.
- **Catalog only** can be inspected. GaoSense will refuse execution.

Each name appears once. Separate GaoSense operations such as system overview, service discovery,
configuration trials and offline XML edits contribute zero to these totals.

See the [execution contract](../configd#migration-boundary) and [operator guide](../opnsense/sysutils/gaosense#local-operator-commands).
Regenerate from `configd/` with `mix run --no-start ../test/action_report.exs --write /path/to/core/src/opnsense/service/conf/actions.d`.
CI verifies this report against the pinned checkout.

## Native (41)

- **configd** `configd.lookup`
- **dnsmasq** `dnsmasq.list.dhcp_options`, `dnsmasq.list.dhcp_options6`, `dnsmasq.status`
- **filter** `filter.list.diverts`
- **firmware** `firmware.changelog.current`, `firmware.changelog.date`, `firmware.changelog.html`, `firmware.changelog.latest`, `firmware.changelog.list`, `firmware.changelog.text`, `firmware.product`
- **hostwatch** `hostwatch.status`
- **ids** `ids.list.installablerulesets`, `ids.status`
- **interface** `interface.capture.macinfo`, `interface.list.media-opts`, `interface.list.wlan-adapters`, `interface.show.interfaces`, `interface.show.memory`, `interface.show.netisr`, `interface.show.protocol`, `interface.show.traffic`, `interface.wlan.regdomain`
- **kea** `kea.list.dhcp_options`, `kea.list.dhcp_options6`, `kea.status`
- **monit** `monit.status`
- **netflow** `netflow.collect.status`, `netflow.status`
- **openssh** `openssh.query`
- **syslog** `syslog.status`
- **system** `system.diag.disk`, `system.list.locales`, `system.list.shells`, `system.openssl.version`, `system.sensors`, `system.show.mbuf`, `system.show.swapinfo`, `system.show.vmstat_mem`
- **zfs** `zfs.snapshot.supported`

## Partial (34)

- **configd** `configd.actions`, `configd.environment`
- **filter** `filter.geoip.stats`
- **hostwatch** `hostwatch.dump`, `hostwatch.dump_full`
- **interface** `interface.address`, `interface.dump.sockstat`, `interface.list.arp`, `interface.list.assign-opts`, `interface.list.ifconfig`, `interface.list.macdb`, `interface.list.ndp`, `interface.list.stats`, `interface.routes.list`, `interface.settings.gen_duid`, `interface.show.carp`, `interface.show.sockets`, `interface.show.top`, `interface.stream.traffic`
- **syslog** `syslog.list.applications`
- **system** `system.cpu.stream`, `system.ha.options`, `system.list.timezones`, `system.ssl.ciphers`, `system.ssl.ciphers-keyval`, `system.status`, `system.sysctl.defaults`, `system.sysctl.gather`, `system.sysctl.values`, `system.tls.groups`, `system.trust.ext_sources`
- **template** `template.cleanup`, `template.list`, `template.reload`

## Local CLI (155)

- **auth** `auth.list.groups`
- **captiveportal** `captiveportal.fetch_template`, `captiveportal.list_clients`, `captiveportal.restart`, `captiveportal.start`, `captiveportal.status`, `captiveportal.stop`
- **dhcrelay** `dhcrelay.configure`
- **dns** `dns.query`
- **dnsmasq** `dnsmasq.list.leases`, `dnsmasq.restart`, `dnsmasq.start`, `dnsmasq.stop`
- **filter** `filter.add.table`, `filter.delete.table`, `filter.diag.info`, `filter.diag.state_size`, `filter.diag.table_size`, `filter.diag.top`, `filter.find_table_references`, `filter.list.automatic_destination_nat`, `filter.list.automatic_source_nat`, `filter.list.legacy_outbound_nat`, `filter.list.legacy_rules`, `filter.list.non_mvc_rules`, `filter.list.osfp`, `filter.list.pfsync`, `filter.list.rule_ids`, `filter.list.states`, `filter.list.table`, `filter.list.tables`, `filter.read.log`, `filter.reload`, `filter.rule.stats`, `filter.stream.log`
- **firmware** `firmware.details`, `firmware.health`, `firmware.license`, `firmware.local`, `firmware.log.show`, `firmware.plugin`, `firmware.remote`, `firmware.running`, `firmware.status`, `firmware.tiers`
- **health** `health.fetch`, `health.list`
- **hostwatch** `hostwatch.restart`, `hostwatch.start`, `hostwatch.stop`
- **ids** `ids.list.alertlogs`, `ids.list.rulemetadata`, `ids.list.rules`, `ids.query.alerts`, `ids.query.rules`, `ids.restart`, `ids.start`, `ids.stop`
- **interface** `interface.bridge.configure`, `interface.capture.list`, `interface.capture.view`, `interface.gateways.list`, `interface.gateways.status`, `interface.gif.configure`, `interface.gre.configure`, `interface.lagg.configure`, `interface.loopback.configure`, `interface.monitor.configure`, `interface.neighbor.configure`, `interface.pfsync.configure`, `interface.ping.list`, `interface.ping.view`, `interface.reconfigure`, `interface.route.del`, `interface.routes.configure`, `interface.settings.configure`, `interface.show.bpf`, `interface.tap.configure`, `interface.vip.configure`, `interface.vlan.configure`, `interface.vxlan.configure`, `interface.wlan.configure`
- **ipsec** `ipsec.get.swanctl`, `ipsec.list.leases`, `ipsec.list.legacy_vti`, `ipsec.list.pools`, `ipsec.list.sad`, `ipsec.list.spd`, `ipsec.list.status`, `ipsec.status`
- **kea** `kea.list.leases4`, `kea.list.leases6`, `kea.restart`, `kea.start`, `kea.stop`
- **monit** `monit.check`, `monit.fetch`, `monit.reload`, `monit.restart`, `monit.start`, `monit.stop`
- **netflow** `netflow.aggregate.export`, `netflow.aggregate.fetch`, `netflow.aggregate.metadata`, `netflow.aggregate.restart`, `netflow.aggregate.start`, `netflow.aggregate.status`, `netflow.aggregate.stop`, `netflow.aggregate.top`, `netflow.cache.stats`, `netflow.collect.restart`, `netflow.collect.start`, `netflow.collect.stop`, `netflow.restart`, `netflow.start`, `netflow.stop`
- **ntpd** `ntpd.status`
- **openvpn** `openvpn.connections`
- **radvd** `radvd.configure`, `radvd.restart`, `radvd.start`, `radvd.status`, `radvd.stop`
- **shaper** `shaper.stats`
- **syslog** `syslog.reload`, `syslog.restart`, `syslog.start`, `syslog.stats`, `syslog.stop`
- **system** `system.diag.activity`, `system.diag.log`, `system.diag.log_live`, `system.diag.log_stream`, `system.list.nameservers`
- **unbound** `unbound.check`, `unbound.domain.test`, `unbound.dumpcache`, `unbound.dumpinfra`, `unbound.listinsecure`, `unbound.listlocaldata`, `unbound.listlocalzones`, `unbound.qstats.clients`, `unbound.qstats.details`, `unbound.qstats.query`, `unbound.qstats.rolling`, `unbound.qstats.totals`, `unbound.restart`, `unbound.start`, `unbound.stats`, `unbound.status`, `unbound.stop`
- **wireguard** `wireguard.show`, `wireguard.showconf`, `wireguard.showhandshake`
- **zfs** `zfs.snapshot.list`

## Catalog only (136)

- **auth** `auth.add.user`, `auth.ldap.cleanup`, `auth.sync.group`, `auth.sync.user`, `auth.user.changed`
- **captiveportal** `captiveportal.allow`, `captiveportal.disconnect`, `captiveportal.set.session_restrictions`, `captiveportal.strip_template`
- **cron** `cron.restart`
- **dns** `dns.reload`
- **filter** `filter.flush.sources`, `filter.flush.states`, `filter.kill.gateway_states`, `filter.kill.state`, `filter.kill.states`, `filter.kill.table`, `filter.refresh_aliases`, `filter.schedule.bogons`, `filter.sync`, `filter.update.bogons`, `filter.update.geoip`
- **firmware** `firmware.audit`, `firmware.auto-update`, `firmware.changelog.cron`, `firmware.changelog.fetch`, `firmware.changelog.remove`, `firmware.check`, `firmware.cleanup`, `firmware.configure`, `firmware.connection`, `firmware.feed`, `firmware.flush`, `firmware.install`, `firmware.lock`, `firmware.log.clear`, `firmware.poll`, `firmware.poweroff`, `firmware.probe`, `firmware.reboot`, `firmware.reinstall`, `firmware.reload`, `firmware.remove`, `firmware.resync`, `firmware.sync`, `firmware.unlock`, `firmware.update`, `firmware.upgrade`
- **health** `health.flush`
- **ids** `ids.drop.alertlog`, `ids.install.rules`, `ids.reload`, `ids.update`
- **interface** `interface.apply`, `interface.capture.archive`, `interface.capture.remove`, `interface.capture.start`, `interface.capture.stop`, `interface.carp`, `interface.carp_set_status`, `interface.flush.arp`, `interface.invoke.registration`, `interface.legacy.apply`, `interface.linkup.start`, `interface.linkup.stop`, `interface.newip`, `interface.newipv6`, `interface.ping.remove`, `interface.ping.start`, `interface.ping.stop`, `interface.portprobe`, `interface.ppp.configure`, `interface.remove.arp`, `interface.routes.alarm`, `interface.traceroute`, `interface.update.carp.service_status`
- **ipfw** `ipfw.flush`, `ipfw.reload`
- **ipsec** `ipsec.connect`, `ipsec.disconnect`, `ipsec.reload`, `ipsec.restart`, `ipsec.saddelete`, `ipsec.spddelete`, `ipsec.start`, `ipsec.stop`
- **kea** `kea.delete.lease`
- **netflow** `netflow.aggregate.repair`, `netflow.flush`
- **openssh** `openssh.restart`, `openssh.start`, `openssh.stop`
- **openvpn** `openvpn.configure`, `openvpn.genkey`, `openvpn.kill`, `openvpn.restart`, `openvpn.start`, `openvpn.stop`
- **plugins** `plugins.configure.dhcp`, `plugins.configure.dns`
- **shaper** `shaper.reload`
- **syslog** `syslog.archive`, `syslog.reset`
- **system** `system.clear.log`, `system.dismiss.status`, `system.event.config_changed`, `system.flush.config_history`, `system.ha.exec`, `system.ha.services_cached`, `system.ha_reconfigure_backup`, `system.halt`, `system.reboot`, `system.remote.backup`, `system.reset_factory_defaults`, `system.trust.configure`, `system.trust.crl`, `system.trust.download_crls`
- **unbound** `unbound.cache`, `unbound.dnsbl`, `unbound.dnsblquick`, `unbound.qstats.reset`
- **webgui** `webgui.restart`
- **wireguard** `wireguard.configure`, `wireguard.gen_keypair`, `wireguard.gen_psk`, `wireguard.renew`, `wireguard.restart`, `wireguard.start`, `wireguard.stop`
- **zfs** `zfs.scrub`, `zfs.snapshot.activate`, `zfs.snapshot.clone`, `zfs.snapshot.create`, `zfs.snapshot.destroy`, `zfs.snapshot.rename`, `zfs.trim`
