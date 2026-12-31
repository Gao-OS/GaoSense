# GaoSense.Configd

The `gao_sense_configd` OTP release runs as its own unprivileged service.
It collects local measurements, owns the monitor settings and runs a fixed
set of diagnostic actions and template previews. It runs independently of Phoenix and the stock OPNsense backend.
See [installation and switching providers](../opnsense/sysutils/gaosense#separate-daemon)
for the rc.d services and their permissions. The optional [gateway watchdog](../opnsense/sysutils/gaosense#gateway-trials)
uses the same release in a separate root process with its own private socket.

![Monitor panel with sample data](../docs/images/monitor.png)

## Migration boundary

Keep stock configd running. Existing configctl clients continue to use the
OPNsense control socket. GaoSense uses its own socket and normalized results.
The [migration report](../docs/action-migration.md) counts unique matched
definitions. A match does not guarantee an installed service, available
kernel data or legacy output compatibility.

| Operation | Inputs and result |
| --- | --- |
| `system.overview` | Independent of import. CPU usage over 200 ms, CPU count, memory totals, FreeBSD release and uptime |
| `system.status [URI]` | Root disk result, 11 passive indicators and scoped [stock alerts](../docs/native-reads.md#system-status). Unobservable sources remain unknown. |
| `system.sysctl.defaults` | 58 defaults including IPv6 and shared forwarding flags from the validated import. |
| `openssh.query` | Five lists from the local SSH client, covering key exchange, MACs, ciphers, keys and key signatures |
| `system.diag.disk`, `system.show.swapinfo`, `system.show.vmstat_mem` | Mounted filesystem usage, swap devices and allocator or zone data from fixed FreeBSD probes |
| `system.cpu.stream` | CPU percentages from two readings of `kern.cp_time`. Accepts a one to three second interval. See [bounded streams](../docs/native-reads.md#bounded-streams). |
| `system.sysctl.values`, `system.sysctl.gather` | Select a comma-separated subset of 69 [permitted fields](lib/gao_sense/configd/system_info.ex), or gather installed fields with descriptions and access modes |
| `system.list.shells`, `system.list.locales`, `system.list.timezones` | Login shells, 26.7 locale IDs with English display names, or installed regional time zones plus Etc entries |
| `system.openssl.version`, `system.ssl.ciphers`, `system.ssl.ciphers-keyval`, `system.tls.groups` | Installed OpenSSL version, cipher IDs, properties and locally installed RFC labels, cipher names with optional `TLSv1.3` or `pre-TLSv1.3` selection, or the seven core groups plus local EC curves |
| `interface.show.interfaces`, `interface.show.memory`, `system.show.mbuf` | Sampled RX/TX bytes per link and network buffer counts |
| `interface.address`, `interface.list.ifconfig`, `interface.list.stats` | Optional kernel interface name or imported logical ID. Address defaults to configured assignments. Includes flags, primary addresses, peer and broadcast metadata, link index and counters. |
| `interface.routes.list`, `interface.list.arp`, `interface.list.ndp` | Group multipath routes by family and destination. Pass `-n` or `json` for flat routes. Neighbors include local vendor data. ARP `-r` resolves static hosts only. |
| `interface.show.traffic`, `interface.show.protocol` | Current counters for enabled, mapped interfaces and numeric protocol statistics |
| `interface.list.assign-opts`, `interface.list.media-opts` | Local hardware and virtual candidates, current assignments and carrier state excluding LAGG members, or kernel media options. |
| `interface.list.wlan-adapters`, `interface.wlan.regdomain` | Wireless adapter names or regulatory data selected by `country` or `domain` |
| `interface.show.netisr`, `interface.show.carp` | Network queues and dispatch counters, or CARP module presence, demotion, imported VIP count and maintenance state |
| `interface.stream.traffic` | Stream deltas for enabled assignments with counter reset detection and a one to three second interval. |
| `interface.show.sockets`, `interface.dump.sockstat` | Per-row protocol, state and queue telemetry for visible kernel sockets or descriptors. Peer addresses, ports and processes are omitted. |
| `interface.settings.gen_duid` | Generate four DUID forms using an unambiguous ARP match or a local MAC on a miss. No client file is installed. |
| `services.list` | Independent of import. Discover installed programs from the fixed registry. Operations describe capabilities, subject to definition checks. |
| `*.status` for eight [registered names](../docs/action-migration.md#native-175) | Fixed rc.d status read. Missing processes under restricted visibility can return unknown. |
| `captiveportal.status`, `ipsec.status`, `netflow.aggregate.status`, `radvd.status`, `unbound.status` | Check the service PID and kernel process name. Missing processes under restricted visibility return unknown. The listener never opens Unbound's control channel. |
| `ntpd.status`, `health.fetch NAME`, `ids.list.alertlogs` | Numeric NTP peer view, an hour of RRD averages for one exact report name, or file sizes and timestamps for Suricata alert logs. No alert contents. |
| `firmware.local`, `firmware.health` | Local package metadata, or installed core version comparison and package locks. No update or integrity scan. |
| `firmware.status`, `firmware.log.show`, `firmware.running` | Recognized event types only from the progress or retained log, or observed descriptor count. Under restricted visibility, no visible descriptor means an unknown busy flag (`null`). |
| `interface.show.top [--hosts] [LIST]`, `interface.show.top --recent` | Top 20 mapped interfaces by combined byte deltas over one second, or top device and host pairs in the last closed five-minute NetFlow bucket with `--hosts`. Use `--recent` for a manual [host rate report](../docs/native-reads.md#live-host-rates) up to 30 seconds old. Only root starts a capture. |
| `configd.environment` | Configd base and override settings alongside runtime locale and proxy flags. URLs, credentials, paths and custom variable names remain private. |
| `system.ha.options`, `system.trust.ext_sources` | 32 core sync options plus OpenDNS when installed, or local certificate source IDs. Trust `inventory` adds source memberships, SHA-256 fingerprints and validity periods from fixed public locations. No plugin evaluation or configurable file reads. |
| `syslog.list.applications` | Core plugin facilities and additional literal programs from installed Syslog templates |
| `ids.list.installablerulesets` | Installable rule filenames, property names and source manifests in the installed IDS metadata. No download. |
| `firmware.product`, `firmware.changelog.current`, `firmware.changelog.latest`, `firmware.changelog.list`, `firmware.changelog.date VERSION` | Public product and release metadata. Also available via the local CLI. |
| `firmware.changelog.text VERSION`, `firmware.changelog.html VERSION` | Indexed installed release documents returned as data only. Escape HTML if displaying the result. |
| `firmware.plugin NAME`, `firmware.details PACKAGE` | Presence of a version marker or cached name, version and summary from pkg |
| `firmware.license PACKAGE` | Up to 16 readable installed license files from the package metadata. No online lookups. |
| `firmware.remote [PACKAGE]`, `firmware.tiers [PACKAGE]` | Cached package versions and origins or numeric tier annotations. Select one exact package on large repositories. No update or mirror access. |
| `firmware.check`, `firmware.connection`, `firmware.probe` | Use retained firmware state. No network check or mirror access. |
| [Published reports](lib/gao_sense/configd/published.ex) | 59 [report actions](../docs/action-migration.md#optional-report-snapshots) from a root export or the [optional gateway sampler](#report-sampler). Check `sampled_at` (Unix milliseconds) and `origin`. Most samples expire after 30 seconds. Policy data lasts five minutes. Archived results last 5 to 1,800 seconds. See [operator instructions](../opnsense/sysutils/gaosense#operator-published-reports). |
| [Passive reports](lib/gao_sense/configd/passive.ex) | Twenty local reads also run under Configd. Kea uses readable memfile CSVs, never the control socket. Dnsmasq returns only expiry and address. Job, NAT, PF, IDS, portal and NetFlow summaries require access under the daemon UID. A private or missing source returns unavailable. Keep the original permissions. |
| `health.list`, `system.list.nameservers` | Installed RRD names and topics or numeric resolver addresses from resolv.conf. No report data, gateway mapping or search domains. |
| `zfs.snapshot.supported`, `system.sensors` | Root filesystem ZFS support or sorted temperature sensor names. Also available through the operator CLI. |
| `configd.lookup`, `configd.actions` | Look up a dotted or space-separated name, or list the sanitized catalog including labels and support mode with no argument or `json` |
| `dnsmasq.list.dhcp_options`, `dnsmasq.list.dhcp_options6`, `kea.list.dhcp_options`, `kea.list.dhcp_options6` | Installed IANA DHCP option catalogs for IPv4 and IPv6. Dnsmasq also merges its own help output. |
| `hostwatch.dump`, `hostwatch.dump_full` | Read-only Hostwatch discovery or current ARP/NDP neighbors when disabled. Full rows include vendor and discovery timestamps when available. |
| `filter.list.diverts`, `filter.geoip.stats` | Divert targets or GeoIP counts with optional timestamp and CSV basenames |
| `interface.capture.macinfo`, `interface.list.macdb` | Local neighbor and vendor lookup, or the sorted MAC vendor index in pages of 100. Pass `next` as a decimal offset and restart if `sha256` changes between pages. |
| `template.list`, `template.reload`, `template.cleanup` | Enumerate installed namespaces and target counts, stage or remove a set of private EEx previews. |

See [native read contracts](../docs/native-reads.md) for the import upgrade,
source selection and visibility limits.

The [registry](../lib/gao_sense/configd/action_registry.ex) fixes the set
of handlers at compilation. OPNsense command strings are comparison data
only. The [probes](lib/gao_sense/configd/probe.ex) use fixed executables,
flags, two-second timeouts and a 2 MiB output limit. Service status uses a
three-second timeout and a 64 KiB output limit.

Of five [offline reports](../docs/native-reads.md#offline-action-reports),
the ordinary listener can read the count from a completed firmware audit.
Root can share four more bounded summaries with `gaosense-filter publish-report ACTION` on standard input.
The private `cache-report` command still shares nothing. These actions never contact a peer or accept destinations.

### Service changes

Run [`gaosense-service`](../opnsense/sysutils/gaosense#local-operator-commands)
locally as root or use [Web approvals](../opnsense/sysutils/gaosense#web-approvals)
on the gateway. The optional Phoenix path uses the watchdog's separate
Unix socket `/var/run/gaosense-control/edit.sock` and requires the
operator password for each request. Neither interface runs arbitrary
commands. The ordinary Configd listener only reads service status.

[Services](lib/gao_sense/configd/services.ex) checks the installed
definition and executable, performs one approved operation, then checks
status. Operations take effect immediately. Check the actual service
before retrying any unconfirmed request. Dnsmasq and Kea use their installed
rc.d scripts. Unbound lifecycle management is limited to the local CLI and operates on the existing generated configuration
and checks its syntax before startup or restart. Service commands do not
install configuration previews. Re-run `gaosense-import` after upgrading.

The 26.7 release omits `allowed_groups` on several definitions. For 59
otherwise identical signatures, GaoSense checks the SHA-256 digest of the
entire source file against the stock 26.7 tag and compares every executable
option. A modified or partial file loses this exception. The 26.7 WireGuard restart
parameter variant requires the same source identity check. The command
text never supplies executable arguments. The root and web gates still apply.
The 26.7 two-argument `interface.route.del` signature is matched separately.
The watchdog only accepts its own typed IPv4 operation. The 26.7
`filter.list.non_mvc_rules` query returns a labeled legacy XML subset
without running PHP plugins.

The [operator](../lib/gao_sense/configd/reconcile_registry.ex) and
[maintenance](../lib/gao_sense/configd/maintenance_registry.ex) registries add the following operations to `gaosense-service SERVICE OPERATION`.
They use already generated service files. These verbs are local by default.
Only the [seven listed operations](../opnsense/sysutils/gaosense#service-approvals-and-audit)
can also be granted individually on the edit socket. A successful restart can interrupt clients.

| Service | Local operations | Verification |
| --- | --- | --- |
| `cron` | restart | FreeBSD cron rc.d service using the already installed crontab |
| `ipsec` | start, restart, stop, reload | Use the existing generated strongSwan configuration with rc.d. Verify stopped state before starting again on restart. |
| `captiveportal` | start, restart, stop | Stock rc.d script and the lighttpd dispatcher PID. The rc.d script still runs upstream helpers. |
| `netflow.aggregate` | start, restart, stop | `flowd_aggregate` rc.d status after allowing the aggregator to fork |
| `syslog` | start, restart, reload, stop | `syslog-ng` rc.d status |
| `radvd` | start, restart, stop | Validate `/var/etc/radvd.conf` before start or restart. Check process identity against the root-owned PID file. |

The three OpenSSH operations use a separate [local adapter](lib/gao_sense/configd/open_ssh.ex).
A matching imported definition or Web password cannot authorize them. Use a recovery
console and follow the [local grant procedure](../opnsense/sysutils/gaosense#local-openssh-control).
Inspect the outcome before retrying an interrupted restart. The operation can leave the listener stopped.

### Local diagnostic reads

The normal listener rejects all `local` definitions, including gateway writes.
Use the [local diagnostic operator](../opnsense/sysutils/gaosense#local-operator-commands)
for PF diagnostics, `interface.show.bpf` and these bounded reads.

| Operation | Local projection |
| --- | --- |
| `unbound.domain.test DOMAIN` | Evaluate one A lookup for 127.0.0.1 against the installed DNS blocklist, including wildcard labels and source networks. Reads at most 2 MiB as the Unbound user. An applicable pass regex returns unavailable. No DNS traffic. |
| `kea.list.leases4`, `kea.list.leases6` | Query the corresponding Kea socket for addresses, prefixes, lifetimes, subnet IDs and state. Limit 2 MiB and 8192 leases. No hostname, DUID, hardware address or client ID. |
| `dns.query HOST`, `system.list.nameservers` | Query A and AAAA through the system resolver with no server override, or list numeric servers in resolv.conf |
| `system.sensors`, `system.diag.activity` | Temperature sensor names and up to 100 processes by CPU, with no command arguments |
| `ipsec.status`, `radvd.status`, `netflow.aggregate.status` | Compare the service PID file against a kernel process snapshot |
| `ntpd.status`, `syslog.stats` | Numeric NTP peer view or syslog-ng counters without source IDs |
| `wireguard.show`, `wireguard.showhandshake` | Peer transfer bytes or latest handshake timestamps. Never requests a key dump. |
| `firmware.local`, `zfs.snapshot.supported`, `zfs.snapshot.list` | Installed package metadata, root filesystem support or boot environments. No remote package checks or ZFS writes. |

The following operator reads also require exact action definitions. Run
`gaosense-filter ACTION [ARG]` on the appliance as root. Each call returns one
JSON value. The [operator](lib/gao_sense/configd/operator_probe.ex) and
[reporting](lib/gao_sense/configd/report_probe.ex) probes fix every source. An absent package, insufficient permissions or an oversized
response may make a diagnostic unavailable.

| Operation | Result and optional limits |
| --- | --- |
| `auth.list.groups` | Local groups, numeric GIDs and resolved member names from XML |
| `captiveportal.status`, `monit.check` | Captive portal API dispatcher process status, or syntax check on the existing Monit file. No setup, chmod or restart. |
| `interface.gateways.status` | Read up to 32 dpinger sockets for measured delay, variation and packet loss. No threshold inference for gateways without a sample. |
| `interface.capture.list`, `interface.ping.list`, `interface.ping.view UUID` | Job UUIDs, settings file sizes and timestamps, or up to 100 ping summaries from the local log. No new packets or signals. |
| `ipsec.list.pools`, `ipsec.list.leases` | Pool counts or assigned addresses and online flags. No lease identities. |
| `ipsec.list.legacy_vti`, `ipsec.list.status`, `ipsec.list.spd` | Enabled legacy route-based XML pairs, active IKE association headers or policy selectors |
| `wireguard.showconf` | Interface names, listen ports and marks. Reads individual fields without requesting keys. |
| `shaper.stats`, `netflow.cache.stats` | IPFW pipe and queue rule counters, or counts of distinct sources, destinations and packets for up to 16 NetFlow nodes |
| `health.list`, `health.fetch NAME` | Installed RRD names and topics, or one hour of AVERAGE samples. Unknown values remain null. |
| `ids.list.alertlogs`, `ids.query.alerts [N]` | Suricata file metadata, or recent event times, signature IDs, actions and severities |
| `filter.read.log [N]`, `filter.stream.log [N]` | Recent filter decisions or one second of new decisions. Omits endpoints, ruleset labels and payloads. |
| `system.diag.log [N]`, `system.diag.log_stream [N]`, `system.diag.log_live [N]` | Recent RFC 5424 headers, a tabular text projection or a one-second sample. |

Log samples use the newest file and up to 512 KiB of complete lines.
`N` defaults to 50 and may range from 1 to 200. The stream operations
finish after a single bounded response.

| Local report | Scope |
| --- | --- |
| `captiveportal.fetch_template [default]`, `captiveportal.list_clients [ZONE]` | Stock portal assets as a base64 ZIP in memory, or active addresses with zone and start time. No custom templates or session tokens. |
| `ids.list.rules`, `ids.list.rulemetadata`, `ids.query.rules [N]` | First 200 rule IDs with revision and source, top 200 metadata values by count, or first N rules with effective enabled flags and actions |
| `netflow.aggregate.metadata [json]` | Core aggregation intervals and most recent database sync time |
| `netflow.aggregate.fetch`, `netflow.aggregate.top`, `netflow.aggregate.export` | Last hour of five-minute interface totals, top 20 interface/direction pairs, or JSON rows. Only the `FlowInterfaceTotals` provider is accepted. |
| `ipsec.get.swanctl`, `ipsec.list.sad` | Counts from the generated configuration or strongSwan CHILD_SA state headers. Excludes identities, secrets and the raw kernel SAD. |
| `openvpn.connections [server\|client]` | Server client counts or client byte counters from up to 16 local management sockets |
| `monit.fetch [text]` | Monitored object names, types and health flags from Monit status |
| `interface.capture.view UUID` | Packet counts and total wire and captured bytes for up to eight existing classic pcap files (2 MiB each). No packet bodies. |
| `unbound.qstats.totals`, `unbound.qstats.details [N]`, `unbound.qstats.query IP` | Archived counters, newest N events, or up to 100 events from one client. No domain names. |
| `unbound.qstats.rolling`, `unbound.qstats.clients` | Five-minute totals or ten busiest clients per bucket over the hour ending at the latest archived event |

IDS rule reports, portal clients and NetFlow aggregates require the optional
`/usr/local/bin/sqlite3` with `-safe -readonly -json` support and the stock
root-owned databases. [Six fixed queries](lib/gao_sense/configd/report_tables.ex)
take no caller input. Client and flow reports reject more than 2,000 rows.
DNS reports require Unbound’s periodic DuckDB export at
`/var/cache/unbound.duckdb/query.csv` (up to 2 MiB and 25,000 rows).
They include the newest archived timestamp. For IDS and DNS reports, N defaults
to 100 and ranges from 1 to 200. Stock 26.7 lacks the Monit fetch definition.

| Offline firmware read | Result |
| --- | --- |
| `firmware.product`, `firmware.plugin NAME` | Public product identity fields or a named installed version marker |
| `firmware.changelog.current`, `firmware.changelog.latest`, `firmware.changelog.list` | Installed version without patch suffix, highest local version in the current series or the cached index |
| `firmware.changelog.date VERSION`, `firmware.changelog.text VERSION`, `firmware.changelog.html VERSION` | Date or document for an indexed version. Treat document content as data. |
| `firmware.details PACKAGE`, `firmware.remote`, `firmware.tiers` | Package summary, repository inventory or product-tier annotations. Uses cached pkg metadata with updates disabled. |
| `firmware.license PACKAGE` | Installed package license texts, up to 16 files |
| `firmware.running`, `firmware.health` | Open descriptors on the progress file as a busy indicator, or installed versus expected core version and package locks. No package audit or update. |
| `firmware.status`, `firmware.log.show` | Up to 100 recognized events from the progress file or retained log. Excludes log lines, URLs and credentials. |

### Report sampler

The gateway can refresh up to four report groups without polling from the
web process. Enable this only where both service accounts may see the selected
fields. Import the appliance configuration first. Create a regular file at
`/usr/local/etc/gaosense-reports.conf` owned by `root:wheel`, mode 0600, with one
[group name](../docs/action-migration.md#optional-report-snapshots) per line,
for example `gateways` and `bpf` on separate lines. Start or restart the gateway.
The parent directory must be root-owned and only writable by root. Invalid,
duplicate or unknown groups, links and unsafe permissions disable sampling.
Listing any manual group (`traffic`, `capture`, `dns`, `dnsbl`, `feed`, `ha`, `probe`, `trace`) disables sampling. A root
operator must run `gaosense-filter publish-traffic LIST` separately for
each host rate report. This makes numeric host addresses and rates visible
to the service accounts. The sampler cannot start packet collection.

The sampler reads the marker before each cycle and before replacing a file.
It runs every ten seconds with at most two concurrent group collections and
a four-second collection deadline per group. Failures leave the last completed
group in place until expiry. Removing the marker stops subsequent publications.
Restart the gateway after enabling the sampler if it started without a valid
marker. The ordinary Configd socket cannot select groups, request a refresh or bypass expiry.
Responses carry `origin` as `sampler` or `operator`. No group is enabled by default.
WireGuard reports contain per-device aggregates and interface settings only.
IPsec leases expose per-pool counts. SPD and VTI rows omit tunnel and selector
addresses. Configured names and XML policy fields may still identify networks. Review group membership before enabling publication.

Use the following optional groups after reviewing what is visible to both service users.

| Group | Ordinary listener scope |
| --- | --- |
| `membership` | Numeric group ID and count of distinct resolved users. Group and account names stay private. |
| `activity` | CPU rank, CPU percentage and resident memory for up to 100 processes. Names and PIDs stay private. |
| `events` | Counts by numeric facility and severity for 50 recent system events or a one-second sample. The text view uses tab-separated numbers. No raw messages or process identities. |
| `queries` | One offline DNS export. Counts, 100 recent event outcomes, five-minute client distribution and totals, and the top 100 clients by volume with a per-sample rank only. No address, name or permanent identifier. |
| `states` | PF state measurements and top 20 by bytes from the same sample. No connection addresses. |
| `tables` | **All PF table names and addresses**, up to 16 tables and 4,096 entries. `filter.list.table` takes an optional exact name. `filter.find_table_references` takes an optional numeric address and checks longest prefixes and exclusions within each table. Without a parameter these return the forward or reverse index. |
| `internal`, `fingerprints` | Selected generated rule fields or legacy XML on 26.7, and loaded PF operating system fingerprints. |

See [manual diagnostics](../docs/native-reads.md#operator-selected-reports) for
single-job capture summaries, DNS results and local blocklist checks.

The nine upstream actions behind `activity`, `events` and `queries` retain their
strict action matching and root-only collection. Their ordinary socket views
read only the explicitly published summaries. They have no direct live path.

### Live report reads

With [Web approvals](../opnsense/sysutils/gaosense) enabled, select **Live**
on a **Monitor → OPNsense snapshot** action in the `pf`, `policy`, `unbound`, `states`,
`internal` or `fingerprints` group. The selected group must be enabled in the report marker. Enter the
change password once for each read. The 21 eligible actions query one live
projection through the separate edit socket. Results have origin `live`.
The action must match the installed definition before and after collection.
The current XML can differ from the last import. Reimport to update the
ordinary views. Live reads neither consume nor replace published snapshots.

Only one live read runs at a time. The watchdog gives it eight seconds and
caps the projected value at 128 KiB. An unavailable probe fails without
returning cached data. Automated and live Unbound probes run as the
`unbound` account against the local resolver at `127.0.0.1@953`.
The gateway writer does not wait for these probes.

### Private operator utilities

The [local utility contracts](../docs/native-reads.md#private-operator-utilities)
cover WireGuard and OpenVPN key generation in a private runtime directory
and a bounded portal template conversion. No service or configuration changes.
The console and Configd sockets cannot stage keys or convert uploads.

### Maintenance previews

Use `gaosense-filter ACTION [ARG]` locally as root. The 116 maintenance actions and three OpenSSH service previews set
`preview` to true. They take no locks, change no live state and never
return an apply ticket. They cannot establish whether an operation will
succeed. Recheck on the appliance before making any independent change.

| Action | Input and impact |
| --- | --- |
| `interface.carp`, `interface.carp_set_status` | One `VHID@DEVICE:MASTER`, `:BACKUP` or `:INIT` event for matching VIPs and hook count. For status use `enable`, `disable` or `maintenance` to preview VIP and demotion changes. |
| `interface.update.carp.service_status`, `interface.invoke.registration` | Count checks and calculate demotion deltas for failure and recovery, or compare enabled assignments with devices. |
| `interface.routes.alarm` | Comma-separated gateway names. Match dpinger observations and count direct route and rule references. |
| `filter.sync`, `system.ha_reconfigure_backup` | Count selected routes and VIPs, list selected core sections, flag required master checks and service restarts. Never contact the backup. |
| `firmware.configure`, `firmware.reload` | Count local executable repository scripts. The full configuration preview also counts users and authorities. |
| `ipsec.connect`, `ipsec.disconnect` | A connection name selects matching CHILD definitions or active IKE associations. |
| `wireguard.renew` | Count configured endpoint bindings with missing handshakes or handshakes older than 135 seconds. No peer keys, DNS lookups or allowed-IP changes. |
| `webgui.restart` | Optional delay from 0 to 300 seconds or `renew`. Show protocol, port, binding count and certificate renewal intent. |
| `unbound.cache`, `unbound.dnsblquick` | For `dump`, `load` or `flush`, inspect archive metadata and count records on dump. For quick changes use `UUID:allow:DOMAIN` or `UUID:block:DOMAIN`. Compare exact literal entries only and never evaluate policy regexes. |
| `firmware.install`, `firmware.reinstall`, `firmware.remove`, `firmware.lock`, `firmware.unlock` | One exact package. Compare installed versions and lock state with the local cache as applicable. No dependency solving. |
| `firmware.update`, `firmware.upgrade` | Cached package changes with lock and version conflicts, or cached major release sets and reboot requirement. No new check. |
| `zfs.scrub`, `zfs.trim` | One pool. Inspect pool health and byte counts. Does not verify device TRIM support. |
| `zfs.snapshot.activate`, `zfs.snapshot.create`, `zfs.snapshot.destroy` | One boot environment name. Detect the running and next-boot environment, mounts and conflicting names. |
| `zfs.snapshot.clone`, `zfs.snapshot.rename` | A single `SOURCE:TARGET` argument. Check for an existing source, target collisions and protected environments. |
| `system.halt`, `system.reboot`, `firmware.poweroff`, `firmware.reboot` | Count assigned interfaces, enabled devices with addresses and missing enabled devices. No shutdown or reboot. |
| `system.reset_factory_defaults` | Also count selected configured records, including users, certificates, authorities and firewall rules. No reset or backup. |
| `filter.kill.states LABEL` | Match an exact literal PF rule label. Count affected states, packets, bytes and protocols. No wildcard or unfiltered operation. |
| `filter.kill.gateway_states IP` | Match a numeric address in PF gateway, route-to, reply-to or dup-to fields and summarize matching states. |
| `filter.flush.states`, `filter.flush.sources` | Count tracked PF states or source nodes independently. |
| `filter.kill.state`, `filter.kill.table` | A hexadecimal `STATEID/CREATORID` pair (16 and 8 digits) or one table name. Return counters for the exact match. No PF flush, packet endpoints or alias-file changes. |
| `interface.flush.arp`, `interface.remove.arp` | All complete entries or one numeric IPv4 address. Separate dynamic and permanent entries and flag ambiguous addresses. |
| `wireguard.configure`, `openvpn.configure` | No argument. Compare configured MVC devices to kernel device presence and count unavailable WireGuard peer references. Never read key files or show peer identities. |

The [maintenance review](lib/gao_sense/configd/maintenance_review.ex)
handles 15 of these operations. Only `system.clear.log` accepts an argument.

| Action | Input and impact |
| --- | --- |
| `firmware.poll`, `firmware.auto-update` | Schedule and cached update state or proposed packages and blockers |
| `firmware.sync`, `firmware.resync` | Compare configured plugins against installed packages |
| `firmware.changelog.cron`, `firmware.changelog.fetch` | Timing, archive status and files subject to replacement |
| `ids.install.rules`, `ids.reload`, `ids.update` | Rules, overrides, service state and available files where applicable |
| `syslog.archive`, `syslog.reset`, `system.clear.log NAME` | Log retention and file sizes for system, filter, dhcpd, resolver, routing and vpn. Use one of these six names for `system.clear.log`. |
| `netflow.flush`, `ipfw.flush`, `system.trust.crl` | Flow database and log sizes, mutable IPFW counters, or CRL references and revocations |

These 15 [local impact reviews](lib/gao_sense/configd/impact_review.ex)
are included. Each argument is a single string. The session results exclude
client identities. They do not issue changes, grant access or terminate sessions.
The root watchdog also checks the two `plugins.configure` contracts
before deploying [dynamic WAN services](../docs/wan-services.md).

| Action | Input and impact |
| --- | --- |
| `plugins.configure.dns`, `plugins.configure.dhcp` | Configured core providers, DNS hosts, DHCP ranges and Kea subnet totals |
| `interface.ppp.configure ID`, `interface.legacy.apply` | WAN, LAN or OPT assignment in lowercase. Check PPP parents and whether CARP needs review. The legacy preview reads marker size only and flags a pending PF reload and GUI restart. |
| `auth.ldap.cleanup` | Configured sync sources and automation account count. Deletion eligibility is unknown without external provider verification. |
| `system.remote.backup [DELAY]` | Maximum random delay in seconds up to 86,400, XML size and candidate provider files. No provider code or uploads. |
| `system.event.config_changed`, `system.dismiss.status firewall` | Backup candidates, event marker presence and available hooks, or the presence and size of the PF error marker |
| `system.ha.exec ACTION` | For `exec_sync` or `reload_templates` check the configured peer and selected section count. No XML-RPC. |
| `openvpn.kill SERVER` | Active client count for one local server name |
| `ipsec.saddelete CHILD`, `ipsec.spddelete DIRECTION` | Matching strongSwan child ID and installed counts, or policy counts for `in`, `out` or `fwd`. No raw key material. |
| `captiveportal.allow`, `captiveportal.disconnect`, `captiveportal.set.session_restrictions` | Pass `ZONE,IP` as one argument. Count active sessions in the zone and matching rows, and flag duplicate or missing sessions. |

Twenty [change previews](lib/gao_sense/configd/change_impact.ex) are
included. Give one kernel device for link events or an address refresh,
or one job UUID for diagnostic start/stop. DNS reload, blocklists, pending
interfaces, GeoIP, alias refresh, traffic shaping, flow repair, trust stores
and CRL maintenance take no argument. These calls only summarize local
state. They never trigger upstream scripts or downloads. The watchdog independently
checks `filter.refresh_aliases` before a managed alias trial and
`interface.newipv6` for WAN prefix changes.

The following entries also support previews. Account and service
plans can flag conflicts. No hook, signal or service operation follows
a preview. File totals cover regular files directly in the selected
directory and exclude symlinks. They report logical bytes. Actual disk space reclaimed may differ.

| Action | Input and impact |
| --- | --- |
| `auth.add.user`, `auth.sync.user`, `auth.sync.group`, `auth.user.changed` | One exact name. Compare configured IDs to public passwd or group entries, find a free automation UID, or count configured memberships. No password data or unrelated account changes. |
| `openssh.start`, `openssh.stop`, `openssh.restart` | SSH enable flag, port, process count and disconnect risk. |
| `openvpn.start`, `openvpn.stop`, `openvpn.restart`, `wireguard.start`, `wireguard.stop`, `wireguard.restart` | One MVC instance UUID. Compare enabled state with device presence to derive proposed stop and start steps. No bulk or VHID selection. |
| `kea.delete.lease` | One numeric IPv4 or IPv6 address. Report matching lease metadata and flag absent or ambiguous matches. |
| `health.flush`, `ids.drop.alertlog` | One exact `.rrd` filename or `eve.json` with optional numeric suffix. Distinguish truncating an active alert log from deleting an archive. |
| `interface.capture.archive`, `interface.capture.remove`, `interface.ping.remove` | One existing job UUID. Count matching files, excluding existing ZIP files for archive estimates. No payload access. |
| `firmware.changelog.remove`, `firmware.cleanup`, `firmware.flush`, `firmware.log.clear` | Changelog files excluding the signed archive, cached package archives only, the solver result, or the updater log. No package removal or cache changes. |
| `system.flush.config_history`, `unbound.qstats.reset` | Backup and event file totals or query database size and a restart warning. No database access, history deletion or resolver restart. |

Three more local reports use the version 2 `/tmp/pkg_upgrade.json` cache.
`firmware.connection` shows the previous connection and repository result,
`firmware.check` counts changes by category and `firmware.probe` compares
the previous solver result against current installed versions and locks.
All three include the last check time. Missing caches, failed repository
checks or unknown fields needed by a plan can make a report unavailable.

### Network configuration previews

Use `gaosense-filter ACTION` as root with no arguments for these 15
[network previews](lib/gao_sense/configd/network_preview.ex). The result
combines current XML and observed kernel devices. Each step describes its
target, requested operation, dependencies and selected parameters.
`missing_devices` lists unresolved kernel dependencies. These dry runs
do not publish configuration, remove unlisted devices, generate shell
commands, start services or reserve a ticket. They count as local CLI
handlers with preview scope. The separate watchdog owns live changes.

Five of these definitions also authorize bounded operations through
[coordinated trials](../opnsense/sysutils/gaosense#gateway-bundles) or
[runtime repair](../opnsense/sysutils/gaosense#review-and-repair-a-missing-resource). Each
name counts once, even when both paths are available.

| Required definition | Watchdog operations |
| --- | --- |
| `radvd.configure` | Deploy the reviewed private RA profile in a coordinated trial |
| `interface.bridge.configure` | `bridge-add` and `bridge-delete` for a pair of eligible ports with existing logical assignments |
| `interface.lagg.configure` | `lagg-add` and `lagg-delete` for two unused physical ports in failover mode, primary first |
| `interface.loopback.configure` | Restore one missing, unassigned `lo1` through `lo999` from the native model using a runtime repair |
| `interface.vip.configure` | `vip-add` and `vip-delete` for a single on-link IPv4 /32 alias on a static interface |

The watchdog rechecks the inventory and kernel state, stages the requested
operations and publishes bundle XML only after confirmation. A runtime
repair leaves the XML untouched. These operations
do not import arbitrary CLI previews or reconfigure all existing devices.

| Action | Preview |
| --- | --- |
| `interface.bridge.configure`, `interface.lagg.configure` | Resolve logical members, check spanning-tree membership and choose primary failover port |
| `interface.gif.configure`, `interface.gre.configure`, `interface.vxlan.configure` | Resolve outer endpoints, tunnel prefixes or VNI and port defaults |
| `interface.loopback.configure`, `interface.tap.configure`, `interface.wlan.configure` | Derive clone names and check device presence or radio dependencies. Omit wireless credentials. |
| `interface.neighbor.configure`, `interface.vip.configure` | Static ARP or NDP entries, IP aliases, CARP timing and proxy ARP |
| `interface.pfsync.configure`, `interface.monitor.configure` | State-sync interface, optional IPv4 peer and defer flag, or enabled static gateway monitors and host-route requirements |
| `interface.settings.configure` | Global checksum, TSO, LRO and VLAN filtering preferences per assigned device. Device capabilities and overrides may differ. |
| `dhcrelay.configure`, `radvd.configure` | Resolve enabled relay destinations and family, or map advertisement mode to DHCPv6 and prefix flags |

The stock 26.7 checkout lacks matching TAP and WLAN definitions.
Previews support up to 256 rows per model. Ambiguous targets, duplicate
members or invalid fields fail the request.

### Local network operations

The [watchdog](lib/gao_sense/configd/gateway.ex) checks the exact installed
definition at admission and again before publishing a persistent change.
The four standalone matches below are narrow local operations. They do not perform the
full upstream reconfiguration sequence or accept stock configctl arguments.

| Definition | Operation in `gaosense-gateway persist` |
| --- | --- |
| `interface.reconfigure` | `address-set` replaces a single static primary IPv4 address in its current subnet |
| `interface.vlan.configure` | `vlan-add` and `vlan-delete` manage one unassigned 802.1Q interface |
| `interface.routes.configure` | `route-add` adds a single IPv4 prefix through an existing named gateway |
| `interface.route.del` | `route-delete` removes an exact managed route |

The [network adapter](lib/gao_sense/configd/network_adapter.ex) uses fixed
FreeBSD tools and verifies the kernel before and after each step. The
[XML editor](lib/gao_sense/configd/network_xml.ex) computes the expected
ordered tree, splices only the selected bytes and parses the result again.
The [publisher](lib/gao_sense/configd/network_config.ex) rechecks both
digests and saves the preimage. See [crash recovery](../docs/architecture.md#network-transactions)
and the [operator guide](../opnsense/sysutils/gaosense#gateway-trials).

### Managed firewall policy

`filter.reload` has one local implementation for the reserved `gaosense`
anchor. It requires a matching installed action. The normal Configd socket
has no load or restore capability. An optional [second listener](lib/gao_sense/configd/edit_control.ex)
in the privileged watchdog handles only reviewed changes. See
[Web approvals](../opnsense/sysutils/gaosense#web-approvals).

- [PFPolicy](lib/gao_sense/configd/pf_policy.ex) compiles explicit OPNsense
  user rules. It accepts static host, network and port aliases, quick IPv4 and
  IPv6 filters, manual or hybrid source translations and manual destination
  translations. Unsupported active rules fail the complete build.
- [PFPlan](lib/gao_sense/configd/pf_plan.ex) binds a portable JSON policy to
  current XML interface assignments. The browser uses the same [input
  validator](../lib/gao_sense/firewall_plan.ex). The compiler independently
  checks the result, including rule expansion limits.
- [PFAnchor](lib/gao_sense/configd/pf_anchor.ex) checks the parent hooks,
  compares a numeric dry run with the active policy and replaces only the
  reserved anchor. [Gateway](lib/gao_sense/configd/gateway.ex) owns one
  pending change across all adapters, including previous-snapshot restores.

- [PFCheckpoint](lib/gao_sense/configd/pf_checkpoint.ex) persists a confirmed
  policy and its inverse on opted-in appliances. Recovery compares the
  compiled result with current assignments before loading an empty anchor.

See the [operator contract](../opnsense/sysutils/gaosense#pf-preview) and
[three-VNET test](../test/freebsd/pf_preview.sh). Automatic rules, generated
NAT, advanced routing options, dynamic aliases, plugins and service hooks
remain outside the compiler. The original filter-only `PFPreview.compile/1`
API remains available for existing callers.

### Template previews and private generations

`template.list` enumerates installed modules and counts distinct target
sources. The browser exposes the inventory only. The socket also supports
`template.reload` and `template.cleanup` for one of ten compiled namespaces,
a comma-separated subset or all fourteen private previews with the literal selector `OPNsense.*`.
Netflow includes the capture and both collection files. The separate root command
`gaosense-template` publishes and restores fourteen files together in a private,
versioned directory. It leaves live rc files and services untouched.
For timed deployment of compiled service profiles, use
`gaosense-gateway template_plan` and `template_trial` as root.
See [EEx targets, operator commands and recovery](../docs/templates.md).

## Native import

[Run the local importer](../opnsense/sysutils/gaosense#native-import) to
publish an operator-controlled snapshot without changing OPNsense files.
Importing is optional. Neither the socket nor the web application accepts
uploads, input paths, XML queries or command strings.

After upgrading to 0.22, run `gaosense-import` again if using imported
actions, then republish any selected reports. Older snapshots lack the
system status inputs or use earlier support flags and fail validation.
Leave private file permissions unchanged. Unreadable sources are reported
as unknown or unavailable.

| Layer | Support | Boundaries |
| --- | --- | --- |
| [Config](lib/gao_sense/configd/config.ex) | UTF-8 `opnsense` root, case-sensitive plugin nodes, ordered repeated elements, empty values, UUID attributes, CDATA and escaped text | Isolated OTP SAX parser, 8 MiB input, 64 levels, 100,000 elements, 10-second deadline and 8,388,608-word heap threshold at GC. Reject DTDs, external entities, namespaces and processing instructions |
| [Actions](lib/gao_sense/configd/actions.ex) | Legacy `conf/actions_*.conf` and `conf/actions.d/actions_*.conf`, topic suffixes, dotted sections, `[DEFAULT]`, case-insensitive options, continuations and literal percent signs | 256 files, 1 MiB per file, 8 MiB combined, 2,048 actions. Reject symlinks, conflicting paths and malformed definitions |
| [Import](lib/gao_sense/configd/import.ex) | Validate both inputs and publish one private file with an atomic rename | 512 interface assignments and 384 KiB of projected JSON. Failure leaves the preceding snapshot in place |

The private import file includes the XML digest to bind report samples to the imported configuration. Configd removes that digest before returning the catalog.

During import the full tree and command metadata stay in the one-shot reader. The exported
fields are the import time, hostname, domain, top-level section count, interface
IDs, devices, enabled flags, eight template conditions, validated IDS and Hostdiscovery options, action names,
normalized types, presence of a `%s` parameter and the support level. Absent or ambiguous identity fields
produce null. No generic XML accessor is exposed over the socket.

Native support requires the expected source filename, name, action type,
command, parameter pattern and execution metadata. Only messages and
descriptions are ignored. A mismatched definition stays in the catalog. No imported command is executed. Additional
groups, environment overrides and caching policies are not emulated.
Global `configd.conf.d` defaults and third-party action implementations
remain with OPNsense. The local socket permission model still applies.
The two pre-existing direct diagnostics are independent of the import.

CI uses the [pinned core sample](https://github.com/opnsense/core/blob/48ca8f6ecebc48f008502ae357315ab1094d610a/src/etc/config.xml.sample)
and [31 action files](https://github.com/opnsense/core/tree/48ca8f6ecebc48f008502ae357315ab1094d610a/src/opnsense/service/conf/actions.d).
A [test-only comparison](../test/compare_actions.py) checks 366 names and
1,563 properties against Python RawConfigParser. The deployed parser runs
entirely on the BEAM. Additional plugins or versions may yield different counts.

## Local protocol v1

The [Elixir client](../lib/gao_sense/configd/client.ex) opens
`/var/run/gaosense-configd/control.sock` once per request. Each direction
uses a four-byte unsigned big-endian byte count followed by UTF-8 JSON.
Eight acceptors handle requests of up to 4 KiB with a two-second read
deadline. Replies are limited to 1 MiB. The listener accepts local
connections only. Every account with socket access can request **all**
socket operations. Restrict its group to the two service accounts.

| Request array | Success payload |
| --- | --- |
| `[1,"monitor.snapshot"]` | Latest sample with Unix timestamp in milliseconds and current settings |
| `[1,"compat.snapshot"]` | Latest imported projection, independent of the live sampler |
| `[1,"compat.invoke",name]` or `[1,"compat.invoke",name,args]` | Normalized value and timestamp. Each action accepts a subset of up to three strings of 1–256 bytes. |
| `[1,"system.overview"]` | Current CPU, memory, uptime and OS data |
| `[1,"services.list"]` | Installed service names and known operations |
| `[1,"monitor.refresh"]` | `true` when a sample is scheduled or already in progress |
| `[1,"interface.show.interfaces"]` | `value` list with name, rx and tx, plus `sampled_at` |
| `[1,"system.show.mbuf"]` | `value` with used, cached and total, plus `sampled_at` |
| `[1,"settings.status"]` | revision, interval, confirmed, counters, confirmed_counters, pending and remaining_ms |
| `[1,"settings.stage",revision,change]` | Trial ticket for an interval in seconds or an object with `interval` and/or boolean `counters` |
| `[1,"settings.history"]` | Up to 16 confirmed revisions, newest first |
| `[1,"settings.restore",revision,target]` | Trial ticket for a retained revision |
| `[1,"settings.confirm",ticket]` | `true` after publishing the confirmed revision |
| `[1,"settings.cancel",ticket]` | `true` after restoring the confirmed settings |

The optional `compat` field of `monitor.snapshot` contains the same projection,
null before import or `"invalid"` when unreadable. Import problems leave
other diagnostics available. Compatibility requests distinguish
`not_imported`, `invalid_import`, `catalog_only`, `local_only`,
`invalid_parameters` and `unknown_action`.

The reply envelope is `[1,"ok",payload]` or `[1,"error",code]`. Unknown
actions and malformed arguments return `invalid_request`. A broken
connection can leave a write outcome unknown. Read status before acting
again. The client never replays a write automatically.

## Trial and recovery

Defaults are 30 seconds with network counters enabled at revision zero. One writer checks the revision
and admits one trial at a time. Allowed intervals are 5, 10, 15, 30 and
60 seconds. A trial applies immediately and expires after 60 seconds on
the daemon's monotonic clock. The initiating LiveView keeps the ticket
server-side. Losing the tab or the entire web service leaves the timer
running. Other viewers see the countdown without the ticket.

Disabling counter collection masks stored interface byte and mbuf counts
immediately. The next sample skips those probes. Restoring history stages
the older values under the same deadline. Confirmation creates a new
revision. Upgrading from version 0.3 preserves its saved interval and
enables counters. The next confirmation writes the new history format.

Only a confirmation increments the revision. The writer syncs a private
temporary file, checks the prior revision and deadline, then atomically
renames it to `/var/db/gaosense-configd/settings` with mode `0600`.
Directory sync is best effort. A missing file at startup initializes
defaults. Invalid permissions or a damaged checksum prevent startup.
Only confirmed settings survive restart. Storage persistence across
reboot depends on the appliance's /var configuration.

The settings writer, sampling supervisor and socket start in that order
under `rest_for_one`. A writer restart resets any pending trial. The
sampler and its task supervisor restart together to retire orphaned
probes while keeping the writer alive. Each collection has a ten-second
deadline. Manual refreshes join an active collection. The next interval
starts after completion. The daemon logs state transitions locally.
These monitor settings are independent of the watchdog's [change history](lib/gao_sense/configd/change_audit.ex).
The private history retains up to 256 events for gateway operations.
It records the origin (local, Web or system) and outcome, without operator
passwords, tickets, configuration content or individual user identities.

## Development

With OTP 27 and Elixir 1.18.4, run from this directory on a host that
allows Unix sockets.

```sh
mix format --check-formatted
mix compile --warnings-as-errors
mix test --warnings-as-errors
MIX_ENV=prod mix release
```

Tests use temporary private directories and injected probes. The
[FreeBSD package test](../test/freebsd/appliance.sh) uses real kernel
counters, pinned core files, disposable rc.d fixtures and a fixture product version. It runs only in a disposable
FreeBSD guest. The [separate boot lab](../docs/opnsense-lab.md) uses a
pinned OPNsense 26.7 Nano image. Firmware upgrade testing remains pending.
