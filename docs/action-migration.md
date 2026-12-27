# OPNsense action migration

[Core baseline](https://github.com/opnsense/core/tree/48ca8f6ecebc48f008502ae357315ab1094d610a/src/opnsense/service/conf/actions.d) · 366 distinct actions · 31 definition files

| Topic | Native | Partial | Local CLI | Catalog only | Total |
| --- | ---: | ---: | ---: | ---: | ---: |
| **Total** | 30 | 26 | 76 | 234 | 366 |
| auth | 0 | 0 | 0 | 6 | 6 |
| captiveportal | 0 | 0 | 0 | 10 | 10 |
| configd | 1 | 1 | 0 | 1 | 3 |
| cron | 0 | 0 | 0 | 1 | 1 |
| dhcrelay | 0 | 0 | 0 | 1 | 1 |
| dns | 0 | 0 | 1 | 1 | 2 |
| dnsmasq | 3 | 0 | 4 | 0 | 7 |
| filter | 1 | 1 | 20 | 13 | 35 |
| firmware | 0 | 0 | 1 | 42 | 43 |
| health | 0 | 0 | 0 | 3 | 3 |
| hostwatch | 1 | 2 | 3 | 0 | 6 |
| ids | 1 | 0 | 3 | 10 | 14 |
| interface | 9 | 13 | 6 | 42 | 70 |
| ipfw | 0 | 0 | 0 | 2 | 2 |
| ipsec | 0 | 0 | 1 | 15 | 16 |
| kea | 3 | 0 | 5 | 1 | 9 |
| monit | 1 | 0 | 4 | 2 | 7 |
| netflow | 2 | 0 | 7 | 10 | 19 |
| ntpd | 0 | 0 | 1 | 0 | 1 |
| openssh | 0 | 0 | 0 | 4 | 4 |
| openvpn | 0 | 0 | 0 | 7 | 7 |
| plugins | 0 | 0 | 0 | 2 | 2 |
| radvd | 0 | 0 | 1 | 4 | 5 |
| shaper | 0 | 0 | 0 | 2 | 2 |
| syslog | 1 | 0 | 1 | 7 | 9 |
| system | 7 | 7 | 3 | 21 | 38 |
| template | 0 | 2 | 0 | 1 | 3 |
| unbound | 0 | 0 | 11 | 10 | 21 |
| webgui | 0 | 0 | 0 | 1 | 1 |
| wireguard | 0 | 0 | 2 | 8 | 10 |
| zfs | 0 | 0 | 2 | 7 | 9 |

- **Native** returns a normalized GaoSense result. Legacy wire and output formats may differ.
- **Partial** supports a subset of the arguments, output or effects. Template reload stages a preview.
  Hostwatch uses current ARP and NDP entries. TLS inventory lists the local library's reported choices.
- **Local CLI** requires matching definitions and privileged execution. Includes firewall, interface and DNS reads,
  gateway trials and service operations. The dedicated edit socket can also request selected service operations.
  Kea lease reads return address metadata only. DNS queries use the system resolver for A and AAAA records.
  The four network configuration actions cover individual static IPv4, VLAN and route changes only.
  `filter.reload` updates the reserved GaoSense anchor only.
- **Catalog only** can be inspected. GaoSense will refuse execution.

Each name appears once. Separate GaoSense operations such as system overview, service discovery,
configuration trials and offline XML edits contribute zero to these totals.

See the [execution contract](../configd#migration-boundary) and [operator guide](../opnsense/sysutils/gaosense#local-operator-commands).
Regenerate from `configd/` with `mix run --no-start ../test/action_report.exs --write /path/to/core/src/opnsense/service/conf/actions.d`.
CI verifies this report against the pinned checkout.

## Native (30)

- **configd** `configd.lookup`
- **dnsmasq** `dnsmasq.list.dhcp_options`, `dnsmasq.list.dhcp_options6`, `dnsmasq.status`
- **filter** `filter.list.diverts`
- **hostwatch** `hostwatch.status`
- **ids** `ids.status`
- **interface** `interface.capture.macinfo`, `interface.list.media-opts`, `interface.list.wlan-adapters`, `interface.show.interfaces`, `interface.show.memory`, `interface.show.netisr`, `interface.show.protocol`, `interface.show.traffic`, `interface.wlan.regdomain`
- **kea** `kea.list.dhcp_options`, `kea.list.dhcp_options6`, `kea.status`
- **monit** `monit.status`
- **netflow** `netflow.collect.status`, `netflow.status`
- **syslog** `syslog.status`
- **system** `system.diag.disk`, `system.list.locales`, `system.list.shells`, `system.openssl.version`, `system.show.mbuf`, `system.show.swapinfo`, `system.show.vmstat_mem`

## Partial (26)

- **configd** `configd.actions`
- **filter** `filter.geoip.stats`
- **hostwatch** `hostwatch.dump`, `hostwatch.dump_full`
- **interface** `interface.address`, `interface.dump.sockstat`, `interface.list.arp`, `interface.list.assign-opts`, `interface.list.ifconfig`, `interface.list.macdb`, `interface.list.ndp`, `interface.list.stats`, `interface.routes.list`, `interface.settings.gen_duid`, `interface.show.carp`, `interface.show.sockets`, `interface.stream.traffic`
- **system** `system.cpu.stream`, `system.list.timezones`, `system.ssl.ciphers`, `system.ssl.ciphers-keyval`, `system.sysctl.gather`, `system.sysctl.values`, `system.tls.groups`
- **template** `template.list`, `template.reload`

## Local CLI (76)

- **dns** `dns.query`
- **dnsmasq** `dnsmasq.list.leases`, `dnsmasq.restart`, `dnsmasq.start`, `dnsmasq.stop`
- **filter** `filter.add.table`, `filter.delete.table`, `filter.diag.info`, `filter.diag.state_size`, `filter.diag.table_size`, `filter.diag.top`, `filter.find_table_references`, `filter.list.automatic_destination_nat`, `filter.list.automatic_source_nat`, `filter.list.legacy_outbound_nat`, `filter.list.legacy_rules`, `filter.list.non_mvc_rules`, `filter.list.osfp`, `filter.list.pfsync`, `filter.list.rule_ids`, `filter.list.states`, `filter.list.table`, `filter.list.tables`, `filter.reload`, `filter.rule.stats`
- **firmware** `firmware.local`
- **hostwatch** `hostwatch.restart`, `hostwatch.start`, `hostwatch.stop`
- **ids** `ids.restart`, `ids.start`, `ids.stop`
- **interface** `interface.gateways.list`, `interface.reconfigure`, `interface.route.del`, `interface.routes.configure`, `interface.show.bpf`, `interface.vlan.configure`
- **ipsec** `ipsec.status`
- **kea** `kea.list.leases4`, `kea.list.leases6`, `kea.restart`, `kea.start`, `kea.stop`
- **monit** `monit.reload`, `monit.restart`, `monit.start`, `monit.stop`
- **netflow** `netflow.aggregate.status`, `netflow.collect.restart`, `netflow.collect.start`, `netflow.collect.stop`, `netflow.restart`, `netflow.start`, `netflow.stop`
- **ntpd** `ntpd.status`
- **radvd** `radvd.status`
- **syslog** `syslog.stats`
- **system** `system.diag.activity`, `system.list.nameservers`, `system.sensors`
- **unbound** `unbound.check`, `unbound.dumpcache`, `unbound.dumpinfra`, `unbound.listinsecure`, `unbound.listlocaldata`, `unbound.listlocalzones`, `unbound.restart`, `unbound.start`, `unbound.stats`, `unbound.status`, `unbound.stop`
- **wireguard** `wireguard.show`, `wireguard.showhandshake`
- **zfs** `zfs.snapshot.list`, `zfs.snapshot.supported`

## Catalog only (234)

- **auth** `auth.add.user`, `auth.ldap.cleanup`, `auth.list.groups`, `auth.sync.group`, `auth.sync.user`, `auth.user.changed`
- **captiveportal** `captiveportal.allow`, `captiveportal.disconnect`, `captiveportal.fetch_template`, `captiveportal.list_clients`, `captiveportal.restart`, `captiveportal.set.session_restrictions`, `captiveportal.start`, `captiveportal.status`, `captiveportal.stop`, `captiveportal.strip_template`
- **configd** `configd.environment`
- **cron** `cron.restart`
- **dhcrelay** `dhcrelay.configure`
- **dns** `dns.reload`
- **filter** `filter.flush.sources`, `filter.flush.states`, `filter.kill.gateway_states`, `filter.kill.state`, `filter.kill.states`, `filter.kill.table`, `filter.read.log`, `filter.refresh_aliases`, `filter.schedule.bogons`, `filter.stream.log`, `filter.sync`, `filter.update.bogons`, `filter.update.geoip`
- **firmware** `firmware.audit`, `firmware.auto-update`, `firmware.changelog.cron`, `firmware.changelog.current`, `firmware.changelog.date`, `firmware.changelog.fetch`, `firmware.changelog.html`, `firmware.changelog.latest`, `firmware.changelog.list`, `firmware.changelog.remove`, `firmware.changelog.text`, `firmware.check`, `firmware.cleanup`, `firmware.configure`, `firmware.connection`, `firmware.details`, `firmware.feed`, `firmware.flush`, `firmware.health`, `firmware.install`, `firmware.license`, `firmware.lock`, `firmware.log.clear`, `firmware.log.show`, `firmware.plugin`, `firmware.poll`, `firmware.poweroff`, `firmware.probe`, `firmware.product`, `firmware.reboot`, `firmware.reinstall`, `firmware.reload`, `firmware.remote`, `firmware.remove`, `firmware.resync`, `firmware.running`, `firmware.status`, `firmware.sync`, `firmware.tiers`, `firmware.unlock`, `firmware.update`, `firmware.upgrade`
- **health** `health.fetch`, `health.flush`, `health.list`
- **ids** `ids.drop.alertlog`, `ids.install.rules`, `ids.list.alertlogs`, `ids.list.installablerulesets`, `ids.list.rulemetadata`, `ids.list.rules`, `ids.query.alerts`, `ids.query.rules`, `ids.reload`, `ids.update`
- **interface** `interface.apply`, `interface.bridge.configure`, `interface.capture.archive`, `interface.capture.list`, `interface.capture.remove`, `interface.capture.start`, `interface.capture.stop`, `interface.capture.view`, `interface.carp`, `interface.carp_set_status`, `interface.flush.arp`, `interface.gateways.status`, `interface.gif.configure`, `interface.gre.configure`, `interface.invoke.registration`, `interface.lagg.configure`, `interface.legacy.apply`, `interface.linkup.start`, `interface.linkup.stop`, `interface.loopback.configure`, `interface.monitor.configure`, `interface.neighbor.configure`, `interface.newip`, `interface.newipv6`, `interface.pfsync.configure`, `interface.ping.list`, `interface.ping.remove`, `interface.ping.start`, `interface.ping.stop`, `interface.ping.view`, `interface.portprobe`, `interface.ppp.configure`, `interface.remove.arp`, `interface.routes.alarm`, `interface.settings.configure`, `interface.show.top`, `interface.tap.configure`, `interface.traceroute`, `interface.update.carp.service_status`, `interface.vip.configure`, `interface.vxlan.configure`, `interface.wlan.configure`
- **ipfw** `ipfw.flush`, `ipfw.reload`
- **ipsec** `ipsec.connect`, `ipsec.disconnect`, `ipsec.get.swanctl`, `ipsec.list.leases`, `ipsec.list.legacy_vti`, `ipsec.list.pools`, `ipsec.list.sad`, `ipsec.list.spd`, `ipsec.list.status`, `ipsec.reload`, `ipsec.restart`, `ipsec.saddelete`, `ipsec.spddelete`, `ipsec.start`, `ipsec.stop`
- **kea** `kea.delete.lease`
- **monit** `monit.check`, `monit.fetch`
- **netflow** `netflow.aggregate.export`, `netflow.aggregate.fetch`, `netflow.aggregate.metadata`, `netflow.aggregate.repair`, `netflow.aggregate.restart`, `netflow.aggregate.start`, `netflow.aggregate.stop`, `netflow.aggregate.top`, `netflow.cache.stats`, `netflow.flush`
- **openssh** `openssh.query`, `openssh.restart`, `openssh.start`, `openssh.stop`
- **openvpn** `openvpn.configure`, `openvpn.connections`, `openvpn.genkey`, `openvpn.kill`, `openvpn.restart`, `openvpn.start`, `openvpn.stop`
- **plugins** `plugins.configure.dhcp`, `plugins.configure.dns`
- **radvd** `radvd.configure`, `radvd.restart`, `radvd.start`, `radvd.stop`
- **shaper** `shaper.reload`, `shaper.stats`
- **syslog** `syslog.archive`, `syslog.list.applications`, `syslog.reload`, `syslog.reset`, `syslog.restart`, `syslog.start`, `syslog.stop`
- **system** `system.clear.log`, `system.diag.log`, `system.diag.log_live`, `system.diag.log_stream`, `system.dismiss.status`, `system.event.config_changed`, `system.flush.config_history`, `system.ha.exec`, `system.ha.options`, `system.ha.services_cached`, `system.ha_reconfigure_backup`, `system.halt`, `system.reboot`, `system.remote.backup`, `system.reset_factory_defaults`, `system.status`, `system.sysctl.defaults`, `system.trust.configure`, `system.trust.crl`, `system.trust.download_crls`, `system.trust.ext_sources`
- **template** `template.cleanup`
- **unbound** `unbound.cache`, `unbound.dnsbl`, `unbound.dnsblquick`, `unbound.domain.test`, `unbound.qstats.clients`, `unbound.qstats.details`, `unbound.qstats.query`, `unbound.qstats.reset`, `unbound.qstats.rolling`, `unbound.qstats.totals`
- **webgui** `webgui.restart`
- **wireguard** `wireguard.configure`, `wireguard.gen_keypair`, `wireguard.gen_psk`, `wireguard.renew`, `wireguard.restart`, `wireguard.showconf`, `wireguard.start`, `wireguard.stop`
- **zfs** `zfs.scrub`, `zfs.snapshot.activate`, `zfs.snapshot.clone`, `zfs.snapshot.create`, `zfs.snapshot.destroy`, `zfs.snapshot.rename`, `zfs.trim`
