# os-gaosense

Version 0.26.0 ships two independently supervised Elixir releases for an
OPNsense 26.7 lab gateway. All services are disabled on first install.

| rc.d service | Runs as | Role |
| --- | --- | --- |
| `gaosense` | `_gaosense` | Phoenix and Duskmoon on IPv4 loopback, port 4080 |
| `gaosense_configd` | `_gsconfigd` | Diagnostics, EEx previews and versioned monitor settings |
| `gaosense_gateway` | root | Optional watchdog for network trials, XML commits and the managed PF anchor |

The console reads the host directly by default. Opting into
`GaoSense.Configd` moves observation and interval management into a separate
BEAM process. Neither path needs an API key, ACL plugin, PHP call or stock
configd action. Keep the original OPNsense configd, UI and console available.
The privileged watchdog owns all PF, routing and live XML changes.
Only a local root operator can request a service change through the plugin.

Local mode reads the product version and network interface flags. Process
visibility depends on the host policy. With OPNsense's usual restrictions
on other users' processes, missing daemons appear as **unknown**. Keep
those restrictions in place. Neither a visible process nor an interface
marked up proves that a service or link is healthy.

## Build in a disposable matching environment

Build both releases on the same FreeBSD ABI and architecture as the target
with the target's runtime libraries available. Review native shared-library
dependencies before transferring a package. This package embeds ERTS and
Elixir. It does not bundle every system library. Rebuild both releases for
runtime security updates or ABI changes.

Use a fresh tree of the [pinned plugin framework](https://github.com/opnsense/plugins/tree/79dbe8caaa0445850861a360923566638a10ec7f)
at `/usr/plugins` with FreeBSD make, pkg, Erlang/OTP 27+, Elixir 1.18.4+,
Hex and Rebar available. From the GaoSense repository root, use a clean
build with no local credentials or release overlays.

```sh
set -eu
release="$PWD/console/_build/prod/rel/gao_sense_web"
daemon_release="$PWD/configd/_build/prod/rel/gao_sense_configd"
export MIX_ENV=prod
(cd console && mix deps.get --only prod --check-locked && mix release)
(cd configd && mix release)
target=/usr/plugins/sysutils/gaosense
test ! -e "$target"
cp -R opnsense/sysutils/gaosense "$target"
cd "$target"
make check
make GAOSENSE_RELEASE="$release" GAOSENSE_CONFIGD_RELEASE="$daemon_release" package
set -- work/pkg/os-gaosense-*.pkg
test "$#" -eq 1
test -s "$1"
pkg info -l -F "$1"
```

Review the generated package scripts and inventory under `work/src`.
Each release includes its own runtime under `/usr/local/libexec/gaosense`
or `/usr/local/libexec/gaosense-configd`. Both omit the builder's
`releases/COOKIE` and temporary directory. Use `ldd` to check shared
libraries on the target before startup. The local package has no
automatic update channel.

## Test on an isolated appliance

Snapshot the lab VM and keep out-of-band console access. Install the
reviewed package with the lab's package tooling. Installation creates
the locked accounts and their shared group `_gaosense`. The launcher
rejects other group members, shared UIDs and additional service groups.

### Console only

1. Provision a unique password from a password manager as one line of
   at least 16 bytes in `/usr/local/etc/gaosense.password`. Use a regular
   file owned by `root:wheel` with mode `0600`. Keep the password out of
   command arguments, shell history and rc.conf.
2. Run `service gaosense onestart` and `service gaosense onestatus`. The
   supervisor starts asynchronously. Check the actual HTTP response too.
3. Access `http://127.0.0.1:4080/` on the host or over an SSH tunnel
   forwarding the same loopback port. Verify HTTP 401 without credentials,
   then sign in as `operator` and check the interface list. Keep the HTTP
   listener private.
4. Run `service gaosense onestop`. Verify that the listener disappears
   while the gateway and stock administration tools still work.

### Separate daemon

1. Run `service gaosense_configd onestart` and check
   `service gaosense_configd onestatus`. The daemon requires no password
   or API credentials. Verify the Unix socket permissions below.
2. Set `gaosense_use_configd="YES"` in `/etc/rc.conf.d/gaosense`.
   Start the console with `service gaosense onestart` or use
   `service gaosense onerestart` if it is already running. The rc script
   passes `GAOSENSE_CONFIGD=1` to the web release.
3. Verify the reported version and interfaces. Try changing the monitor
   interval and let a trial time out. Then confirm another interval,
   restart only the daemon and verify the confirmed value is restored.
4. To return to direct observation, set `gaosense_use_configd="NO"`
   and restart the web service. Stop the daemon independently with
   `service gaosense_configd onestop`.

The socket is a local authorization boundary. Only the daemon can replace
entries in its socket directory. The web service has permission to connect
and request the daemon's supported operations. It cannot read or modify
the daemon's private state directory.

| Path | Owner | Mode |
| --- | --- | --- |
| `/var/run/gaosense-configd` | `_gsconfigd:_gaosense` | `0750` |
| `/var/run/gaosense-configd/control.sock` | `_gsconfigd:_gaosense` | `0660` |
| `/var/db/gaosense-configd` | `_gsconfigd:_gaosense` | `0700` |
| `/var/run/gaosense-configd-tmp` | `_gsconfigd:_gaosense` | `0700` |
| `/var/run/gaosense` | `_gaosense:_gaosense` | `0700` |

Confirmed settings survive a daemon restart. Verify that `/var/db` is
persistent on your appliance before relying on them across reboots.

### Native import

After upgrading to 0.26.0, refresh the snapshot. The action inventory now includes four additional native reports. Reimport before invoking actions, then
republish the report groups you use. For private configuration generations
and rollback, see [gaosense-template](../../../docs/templates.md).

Once the separate daemon is selected, run `/usr/local/sbin/gaosense-import`
as root on the lab appliance. The command takes no arguments. It reads
`/conf/config.xml` and the installed action definitions under
`/usr/local/opnsense/service/conf`. Use a regular, single-link XML file. On
stock OPNsense 26.7 the importer verifies the installed `wwwonly` identity,
UID 789, and `wwwonly:wheel` ownership of both `/conf` and `config.xml`.
An owner-privileged reader pipes the private XML to the importer. The
root-owned FreeBSD fixture uses a read-only descriptor. Preserve the
appliance ownership and permissions. Neither service account needs
direct access to the source XML.

The short-lived importer runs as `_gsconfigd`. That process needs read access to the action files.
Only the [selected fields](../../../configd#native-import) are published to
`/var/db/gaosense-configd/compatibility.json` with mode 0600. The entire
operation is local and can run with both services stopped.

Open **Monitor → OPNsense snapshot** to check the timestamp, configured
interfaces and action counts. Live sampling continues independently. Rerun
the import after configuration changes, plugin changes or upgrades. The
snapshot is manual. An import error keeps the previous successful result.
Remove the snapshot to withdraw it without changing the source. It survives
package removal along with the monitor settings.

#### Operator-published reports

After import, root can run `gaosense-filter publish GROUP` to collect
one of the [25 groups without manual inputs](../../../docs/action-migration.md).
Each needs matching action definitions and local data sources. The
ordinary socket cannot initiate collection. Of 59 report actions, 55 accept
samples up to 30 seconds old, or 300 seconds for the XML policy group.
The other four accept [offline results](../../../docs/native-reads.md#offline-action-reports)
published on standard input via `gaosense-filter publish-report ACTION`.
The groups `ha`, `probe`, `trace` and `feed` expire after 5, 300, 300 and
1,800 seconds respectively. Never include them in the sampler file.
Use local read commands for a fresh query. Check the sample time and
reimport and republish after configuration changes.

The optional `membership` report publishes numeric group IDs and distinct
resolved user counts. The [three manual diagnostics](../../../docs/native-reads.md#operator-selected-reports)
require root to select a capture job, DNS question or blocklist test.
Do not list `capture`, `dns` or `dnsbl` in the marker below.

A separate manual group supports `interface.show.top --recent`. Run
`gaosense-filter publish-traffic wan,lan` only when sharing the top 20
numeric host addresses and rates per interface is acceptable. The command
samples the selected devices for two seconds. The reader accepts the result
for 30 seconds. No peer pairs are shared. Do not list `traffic` in the
marker below. Doing so disables all automatic sampling.

To sample automatically, place one to four distinct group names on separate
lines in `/usr/local/etc/gaosense-reports.conf` (regular file, root:wheel,
0600, one link). Start the gateway with this file in place. For example,
choose `pf` and `gateways` on separate lines. The sampler aims for one
cycle every ten seconds and allows two concurrent jobs with a four-second
timeout per job. Remove the group to stop sampling it, then remove its
`/var/run/gaosense-reports-GROUP.json` to withdraw the last sample.
The service group can read these files (0640). Package removal clears them.
Before enabling any group, check the [projected fields](../../../configd#report-sampler).
The optional `tables` group publishes all names and addresses in the sampled PF tables.
The `activity`, `events` and `queries` groups publish de-identified measurements only.

With [Web approvals](#web-approvals) enabled, the **Live** button can also
query 21 actions from the `pf`, `policy`, `unbound`, `states`, `internal` and `fingerprints` groups on demand.
Provide the operator password per read and enable the selected group in the
same root-owned marker. A failed [live read](../../../configd#live-report-reads)
reports an error and leaves the shared report untouched.

Reimport after upgrading to enable new matches and EEx inputs.
The Monitor tab shows [support levels](../../../docs/action-migration.md).
Read buttons use fixed arguments and display a preview of up to 8 KiB.
Trials cover both the sampling interval and network counter collection.
Confirm within 60 seconds to save the new revision. Restore begins another
trial. The daemon retains up to 16 confirmed revisions.

### Local operator commands

The commands below run as root from `/usr/local/sbin`. Each uses a separate
non-distributed VM. Service changes and XML edits take separate locks.
The ordinary Configd socket exposes none of these commands. Use a disposable lab appliance with console access. Changing DHCP
or inspection services may affect connectivity.

**Offline reports** · `gaosense-filter firmware.audit` reads the completed
audit summary from the stock progress file. For the other four
[offline actions](../../../docs/native-reads.md#offline-action-reports),
use `gaosense-filter cache-report ACTION` with the stock result on standard
input. Then use `gaosense-filter ACTION` to read its sanitized projection.
No action starts a diagnostic, accesses a remote peer or refreshes the feed.

**Private utilities** · [VPN key generation and portal conversion](../../../docs/native-reads.md#private-operator-utilities)
are available through `gaosense-filter`. New keys go only to root-owned 0600
JSON files in `/var/run/gaosense-keys`. Pick up each file securely and remove
it after use. Portal ZIP conversion takes base64 input on stdin. Both workflows
leave the active configuration unchanged.

**Local reads** · `gaosense-filter ACTION [ARG]` loads the original action files
and admits these and the additional [local diagnostic reads](../../../configd#local-diagnostic-reads). Results are normalized JSON.
The tool returns aggregate or filtered data and does not delegate to stock
configd. The FreeBSD account needs access to PF or BPF kernel data.

| Action | Result and arguments |
| --- | --- |
| `filter.diag.info`, `filter.diag.state_size`, `filter.diag.table_size` | PF counters and limits, state occupancy or table counts |
| `filter.list.tables`, `filter.list.table` | Table names or entries in one named table |
| `filter.find_table_references` | Membership of one literal IP across at most 64 tables |
| `filter.list.states`, `filter.diag.top` | State summaries with optional limit 1–200 (default 50), or top 20 by cumulative bytes |
| `filter.list.rule_ids`, `filter.rule.stats` | Recognized rule labels and counters grouped by ID |
| `filter.list.pfsync` | Host and state creator IDs |
| `interface.show.bpf` | BPF counters with process identities omitted |
| `interface.gateways.list`, `dnsmasq.list.leases` | Configured gateway and local lease information |
| `filter.list.osfp`, `filter.list.legacy_rules`, `filter.list.legacy_outbound_nat` | OS fingerprint, legacy filter and NAT projections |
| `filter.list.automatic_source_nat`, `filter.list.automatic_destination_nat`, `filter.list.non_mvc_rules` | Generated rule projections |
| `unbound.status`, `unbound.check`, `unbound.stats` | Status, configuration validation and counters without reset |
| `unbound.dumpinfra`, `unbound.dumpcache`, `unbound.listinsecure`, `unbound.listlocaldata`, `unbound.listlocalzones` | Bounded resolver diagnostics without cache or record payloads |

**Service lifecycle** · `gaosense-service NAME OPERATION` checks the original
installed definitions independently of the imported snapshot. The rc.d
program must be a regular root-owned executable without group or world
write permission. No operator-supplied flags or program paths are accepted.

| Name | Fixed program | Operations |
| --- | --- | --- |
| `monit` | `monit` | start, stop, restart, reload |
| `ids` | `suricata` | start, stop, restart |
| `netflow` | `netflow` | start, stop, restart |
| `netflow.collect` | `flowd` | start, stop, restart |
| `hostwatch` | `hostwatch` | start, stop, restart |
| `kea` | `kea` | start, stop, restart |
| `dnsmasq` | `dnsmasq` | start, stop, restart |
| `unbound` | `unbound-control`, `unbound-checkconf`, `unbound` | start, stop, restart, local CLI only |
| `captiveportal` | `captiveportal` | start, stop, restart |
| `netflow.aggregate` | `flowd_aggregate` | start, stop, restart |
| `radvd` | `radvd` | start, stop, restart |
| `syslog` | `syslog-ng` | start, stop, restart, reload |
| `ipsec` | `strongswan` | start, stop, restart, reload |
| `cron` | `/etc/rc.d/cron` | restart |
| `openssh` | `/usr/local/sbin/sshd` | start, restart, stop with an explicit local grant |

Each operation needs its own matching action. Several stock 26.7 stop
definitions omit `allowed_groups`. For these older variants the whole
source file must match the pinned 26.7 digest. An edited file does not
gain permission by dropping the field. See [service approvals](#service-approvals-and-audit) for the optional Web grants.
IPsec reuses the existing strongSwan configuration. Regenerate files in the
stock GUI after changing settings. The optional edit socket
also denies all Unbound lifecycle requests. Its generated config tree
is owned by the resolver account. Review that tree locally before invoking
the CLI. Unbound uses the existing /var/unbound/unbound.conf. The adapter
does not regenerate the configuration or initialize keys, leases or watchers.
Dnsmasq and Kea also use the configuration already installed.

The tool checks the script's exit status and then runs its status verb.
This only checks the resulting running state. If the outcome is unconfirmed,
inspect the service before retrying. The tool never retries automatically.

**Offline XML candidates** · `gaosense-config` reads the same protected
`/conf/config.xml` source as the importer. Both identity fields must be
present as single plain values. Changes are checked by reparsing the complete
candidate. Other bytes are preserved. No operation installs the result.

| Arguments | Effect |
| --- | --- |
| `history` | Show revision, retained values and pending trial. Revision 0 is the original. |
| `stage REV HOST DOMAIN` | Check the current revision and DNS labels, then return a trial ID. |
| `confirm ID` or `cancel ID` | Commit the trial to local history or discard it. |
| `restore REV TARGET` | Stage an earlier retained revision as a new trial. |
| `export REV` | Write a confirmed positive revision once as `candidate-REV.xml`. |

Trials expire after 60 seconds of wall time and are discarded on the next
access. A trial never affects the appliance. History stores up to 16
identity pairs bound to a fingerprint of the original XML. A changed source
returns `base_changed`. After reviewing that change, securely archive the
workspace with both tools idle before starting a fresh history.

The workspace `/var/db/gaosense-candidates` is root-only (0700).
**Each 0600 export contains the entire original configuration including
credentials.** Protect exports like gateway backups and retire them
separately. They survive package removal. Never upload them to CI.

### PF preview

Use **Changes → Firewall** in delegated mode with an imported snapshot.
The draft starts empty and represents a **complete replacement of the
managed anchor**. It does not import running rules. Filter order matters.
Use **Review policy** and export `policy.json` before closing the session.
By default, run operator commands from a separate, trusted console.
Opted-in delegated sessions can use [Web approvals](#web-approvals).

| Local root command | Effect |
| --- | --- |
| `gaosense-pf preview` | Compile explicit supported user rules from the current `/conf/config.xml` |
| `gaosense-pf plan < policy.json` | Validate the exported JSON using local interface assignments |
| `gaosense-gateway firewall REV SHA256` | Trial the reviewed preview using the returned digest |
| `gaosense-gateway restore REV` | Trial the previous confirmed anchor snapshot |

The first two commands perform an offline syntax check with `pfctl -nf`.
Both report counts and a digest, replacing `/var/db/gaosense-pf/filter.preview`
(mode 0600) only on success. Inspect the file and verify its digest. It
includes private draft data in comments. **Never load this file as a
complete gateway ruleset.** The source XML digest and a fresh compilation
must still match on admission.

The [portable format](../../../test/freebsd/policy.json) supports up to 64
entries per list, 32 values per alias and 64 KiB per file. Rules are
inbound quick passes or blocks. TCP and UDP can match source and destination
ports, including inclusive ranges. Outbound NAT supports protocol and port
matches and optional source port preservation.
For ICMP use `icmp` with `inet`, or `ipv6-icmp` with `inet6`, and port `any`.
A [translation](../../../test/freebsd/policy-alias.json) can name a
single IPv4 host alias for its SNAT or forward target. Either forward
port can be a single-value alias. The [portable mapping rules](../../../docs/policy-history.md#portable-port-matching-and-translation)
allow up to 64 consecutive ports per mapping and 256 across the policy.
Mixed families, networks and groups cannot supply a translation value. Review and trial the complete draft
again when an alias changes. Alias expansion is fixed at compile time.
A forward translates the address and port only. Include a separate permit
for the translated destination. The XML compiler also accepts supported
outbound filters, dual-stack rules and rejects. It limits the generated
policy to 256 KiB and 16,384 estimated expansions. Unsupported active
entries fail the build. Dynamic aliases, automatic service rules,
automatic NAT, policy routing, reflection and plugins are outside scope.

**Lab prerequisite** · PF must already be enabled with exactly one
unconditional `nat-anchor "gaosense"`, `rdr-anchor "gaosense"` and
`anchor "gaosense"` at operator-reviewed points in the parent policy.
The first trial requires an empty reserved anchor. The [isolated fixture](../../../test/freebsd/pf_preview.sh)
shows a lab policy. Never replace a live parent policy with that fixture.
To register the call sites through OPNsense, use the option below.

### Persistent managed policy

This is an isolated lab feature. Keep an independent recovery console.
The stock policy must provide safe defaults by itself during startup and
reload. Review the placement of all four hooks before approving a rule.
The fourth hook is a separate filter anchor, `gaosense_uplink`, reserved for
[monitored routing](../../../docs/uplink-routing.md). It remains empty by
default. The optional version 2 grant enables multiple rules and weighted
groups. Review every exact source, destination and port before activation.
Earlier quick rules can affect access to the appliance.

1. Before starting the watchdog, create an empty regular file at
   `/usr/local/etc/gaosense-persist` owned by root:wheel, mode 0600.
   Enable `gaosense_gateway_enable="YES"` in
   `/etc/rc.conf.d/gaosense_gateway` for startup.
2. Reload the parent with OPNsense's own `/usr/local/etc/rc.filter_configure`.
   Check `pfctl -P -sn` and `pfctl -P -sr` for exactly one call of each
   kind. The [plugin](src/etc/inc/plugins.inc.d/gaosense.inc) contributes
   fixed hooks only. Start the watchdog and check `gaosense-gateway status`
   for `policy_persistent` and `policy_ready`.
3. Confirm only after testing **fresh** management and transit connections.
   PF states are preserved. Confirmation retains up to eight programs
   in `/usr/local/etc/gaosense-policy/confirmed` (root, 0600). Back up any
   GPF1 checkpoint offline before the first GPF2 write. Follow the
   [history guide](../../../docs/policy-history.md) for inspection,
   trial and downgrade. The revision can reset on reboot.
4. The watchdog rechecks the checkpoint on startup and every 15 seconds
   while idle. If the parent is not ready it retries after five seconds.
   A changed compilation, unknown nonempty policy or unreadable checkpoint
   blocks new trials. Inspect the local status and PF before proceeding.
5. To disable, restore and confirm the intended previous policy, stop
   the watchdog, disable its automatic startup, remove the opt-in marker
   and reload the stock parent. Check recovery access and the absence of
   the four hooks. Preserve or securely retire the private checkpoint
   before re-enabling. Package removal does not erase operator data.

Without the marker, snapshots are boot-local and an operator supplies
the parent hooks. See the [reboot lab](../../../docs/opnsense-lab.md).

### Configuration drift

When the watchdog is enabled it samples every 30 seconds. Run
`gaosense-gateway drift` for the latest report, or use the operator
approval in **Changes**. `gaosense-gateway drift_refresh` requests an
asynchronous check. A response of `checking` means read the report again
after a few seconds. Each result has a Unix timestamp and gateway revision.

- The network comparison covers enabled static IPv4 and IPv6 /64 assignments, VLAN
  tags, parents, protocols and priorities, bridge members, failover LAGG
  ports and primary, loopback presence, IPv4 aliases and named IPv4 and
  IPv6 static routes.
- PF compares the reserved anchor with its confirmed rules and checks the
  delegation hooks. Services compare the installed managed files against
  their deployment journals, including the Unbound chroot copy. An
  undeployed draft has no effect. These checks do not prove daemon health.
- `drift` indicates a difference. `unknown` means the probe could not
  establish a result. `pending` pauses checks during a trial or recovery.
  At most 128 checks are shown, with changes first. Dynamic addresses,
  transient routes, unrelated PF rules and unconfigured devices are outside
  the comparison. No configuration is written by this sampler.

#### Review and repair a missing resource

Use **Changes** with Web approvals or the root CLI. Missing VLANs,
two-port bridges, failover LAGGs, static IPv4 and IPv6 routes and single IPv4
host aliases require matching GaoSense model fields and UUIDs. A missing
static IPv6 /64 requires an unambiguous enabled assignment in XML. Review the expected state and the
current revision before requesting a trial. Specify the VLAN device, route
prefix or alias interface exactly as shown in the report.

```sh
gaosense-gateway repair_plan "$rev" vlan vlan0.43
gaosense-gateway repair_trial "$rev" vlan vlan0.43 "$reviewed_sha256"
gaosense-gateway status
gaosense-gateway confirm "$ticket"
gaosense-gateway drift_refresh
```

For a missing loopback use `loopback lo37`. This restores one unnumbered,
down clone from a unique version 1.0.0 OPNsense loopback declaration.
Only `lo1` through `lo999` are eligible. The watchdog rejects existing
devices, references outside the declaration, ambiguous IDs and `lo0`.
Keep the clone down and unassigned throughout review. The watchdog writes
a fresh ownership marker to the interface description. If that marker is
lost, an address appears or the device becomes active, rollback refuses
to destroy the device. Inspect the clone from a separate console before
continuing. This repair never removes undeclared interfaces.

For a bridge or failover LAGG use `bridge bridge13` or `lagg lagg13`.
Both restore the declared membership on an unassigned, down clone.
They never reassign or enable member ports. A bridge requires its original
unnumbered OPT assignments. LAGG preserves primary order and requires
unassigned ports. Check activation separately after boot.
For a route use `route 203.0.113.0/24` or `route6 2001:db8:2::/64`.
For an IP alias use `vip vtnet0`. Use `interface6 vtnet0` only on an
existing port with no other global or ULA address. The same static
address checks apply as for an edit, including DAD, no dependent IPv6
gateway on this port and no conflicting DHCPv6 or RA configuration.
The CLI derives the address and next hop from XML.
The trial rechecks the installed action, XML, live device and routing
context. If the preview is stale or the target ambiguous, review again.
Confirm only after verifying connectivity. Use `gaosense-gateway cancel "$ticket"`
or let the 60-second deadline expire to revert. Confirmation
records a new watchdog revision. It leaves `config.xml` and backups
untouched. Unrecognized or changed devices, conflicting primary addresses, link
groups, firewall rules and service file differences require separate review.

### Static IPv6

Use a dedicated, enabled Ethernet assignment on a lab appliance with
IPv6 enabled and duplicate address detection active (1–3 probes). Use
canonical, lowercase unicast addresses in `2000::/3` or `fc00::/7`.
Only static /64s with one nonzero host identifier are supported.
Keep uplink DHCPv6 clients and SLAAC under stock management. See the
[IPv6 service guide](../../../docs/service-ipv6.md) for downstream DHCPv6
and RA. Address trials reject overlapping prefixes and conflicts
with configured pools, active profiles or reserved addresses.

| Individual trial | Precondition |
| --- | --- |
| `persist REV address6-add NIC HOST/64` | No IPv6 address or subnet settings in XML and no existing global or ULA address on the device |
| `persist REV address6-set NIC HOST/64` | One static address on the same prefix. The replacement must pass duplicate address detection before removal of the original |
| `persist REV address6-delete NIC HOST/64` | Exact match, free of dependencies |

Use the normal confirm or cancel operation. A trial never disables DAD.
Use a separate management path. An independently changed kernel device
may require manual recovery instead of automatic removal.

For a [bundle](#gateway-bundles), queue `gateway6-add` with a `GS_`
name and directly connected IPv6 next hop. Then queue `route6-add` with
a canonical destination network (/16 through /124) and the same next hop.
Remove owned rows in reverse dependency order with `route6-delete` then
`gateway6-delete`. Link-local gateways, default routes, multipath and
overlapping prefixes are excluded. Review fallback gateway selection on
the next stock reload. IPv6 drift checks are read-only.

### Gateway bundles

Use only an isolated appliance with a separate recovery console. Start the
[gateway watchdog](#gateway-trials) and keep the stock console available.
In **Changes → Network**, add one to eight operations in execution order.
**Deployment** shows the interface topology and ordered operations. Optionally
include the current **Firewall** draft and saved service profiles. A PF change
requires [persistent managed policy](#persistent-managed-policy). Each service
needs its own [live marker](#coordinated-deployment). Use Unbound, Dnsmasq,
Kea DHCPv4 or Unbound followed by either DHCPv4 provider. [IPv6 trials](../../../docs/service-ipv6.md#joint-deployment)
accept Kea6 alone, SLAAC advertisements alone, or Kea6 followed by managed
or assisted advertisements, optionally preceded by Unbound.

The same request can be prepared as a local JSON file. Replace the example
values with a verified LAN, unused VLAN ID and reachable router. Use a
non-overlapping destination network. The example changes only the network.

```json
{
  "network": [
    {"action": "vlan-add", "target": "igb0", "address": "120"},
    {"action": "gateway-add", "target": "GS_LAN", "address": "192.0.2.2"},
    {"action": "route-add", "target": "203.0.113.0/24", "address": "192.0.2.2"}
  ],
  "policy": null,
  "services": []
}
```

`policy` accepts a [portable plan](../../../test/freebsd/policy.json).
For saved profiles use, for example, `"services": ["unbound","kea"]`.
The input limit is 65,536 bytes. Review both stages from the same management
session. Check the current revision, inspect the proposed changes and pass
the returned digest with the same file.

```sh
gaosense-gateway status
gaosense-gateway bundle_plan "$revision" < bundle.json
gaosense-gateway bundle_trial "$revision" "$reviewed_sha256" < bundle.json
```

Test management access over a fresh connection. Check routing, policy and
service behavior. Within 60 seconds use `gaosense-gateway confirm "$ticket"`
or `gaosense-gateway cancel "$ticket"` with the returned ID. Never retry a
lost submission automatically. Check status, history, audit, the XML and
the actual services. The trial can expose intermediate changes to clients.
The 60-second window includes activation time. At expiry, the watchdog
starts no further operations and rolls back after the in-flight command returns.

- Add a `GS_` gateway before routes using it. Use uppercase letters, digits
  and underscores with at most 29 characters after the prefix. An unambiguous
  assigned static IPv4 subnet determines the interface. Gateways are metadata
  until confirmation. New entries use priority 255 with monitoring and
  default selection flags off. Stock OPNsense may still select one as a
  fallback during a later routing reload.
- Remove dependent routes before `gateway-delete`. The writer checks managed
  ownership and references. The exact 26.7 two-parameter `interface.route.del`
  definition is accepted for managed IPv4 and IPv6 routes. The adapter never executes
  the imported command. VLAN removal requires an idle, unassigned,
  down interface. OPNsense may bring it up during boot.
- `bridge-add` and `bridge-delete` take a target such as `bridge13` and
  an address field containing two comma-separated ports such as `igb2,igb3`.
  Use enabled, unnumbered OPT assignments on isolated links. Keep the ports
  disconnected from any path that could form a loop after reboot.
- `lagg-add` and `lagg-delete` take a target such as `lagg13` and two
  unassigned physical ports, with the primary first. Only failover is supported.
  Both link types require idle 1500 MTU ports without IPv4 or IPv6 addresses.
  Load the corresponding FreeBSD modules first. The trial leaves the clone
  down. Removal requires an unchanged, marked clone, still down. Recheck
  state after boot or a stock reload.
- `vip-add` and `vip-delete` take a static interface such as `igb0` and an
  IPv4 host alias such as `192.0.2.8/32` in the primary subnet. Only a
  trailing alias can be removed. Admission checks stock DHCP configuration
  and the deployed private DHCP pools and reservations. These three pairs
  of operations use bundles, including for a single change.
- The PF program targets the reserved anchor, using existing interface
  assignments. `gaosense-gateway policy_current` retrieves the last confirmed
  portable plan and its compiled digest. The editor requires a fresh review
  before the imported policy can replace a draft or go live.

The private `/usr/local/etc/gaosense-services/bundle.json` records durable
progress and publication intent. Confirmation replaces XML once under the
configuration lock. The watchdog finishes PF and service records after that
commit point. An interrupted publication is resolved against the old and
new XML hashes before further changes. Preserve the journal and backups
when recovery cannot be verified. See [recovery details](../../../docs/architecture.md#coordinated-gateway-trials).

### Web approvals

Enable only on a trusted loopback console with an authenticated delegated
session, for example over a private SSH tunnel. Require a different
random password for changes, stored as one printable ASCII line of
24–128 characters in `/usr/local/etc/gaosense.operator`, root:wheel mode
0600. Keep the normal console password separate. Both files must be
regular single-link files. The web account cannot read the operator file.

Set `gaosense_gateway_web_edits="YES"` in `/etc/rc.conf.d/gaosense_gateway`
and both `gaosense_use_configd="YES"` and `gaosense_web_edits="YES"` in
`/etc/rc.conf.d/gaosense`. Restart both services with no trial pending.
The gateway opens `/var/run/gaosense-control/edit.sock` for the web UID
only. Its other socket remains private to root. The ordinary Configd
listener has no write route to the watchdog.

In **Changes**, check status and review the target revision. For firewall
changes, obtain a digest of the draft before starting a trial. The
watchdog recompiles against live XML. The CLI preview stays separate.
Each edit and private read requires the change password. The shared
LiveView poller can read up to 16 recent service events from the last 50
audit entries without it. This restricted view includes only sequence,
time, action, service and outcome. Reconnect through the expected
management path, then confirm or cancel in the originating LiveView
within 60 seconds. Losing the session leaves the watchdog to roll back
the trial. Do not retry an uncertain submission automatically. Disable
both flags and restart both services to return to local approvals.

### Service profiles

With the [watchdog](#gateway-trials) running, use **Manage → DNS & DHCP**
through the [Web approvals](#web-approvals) setup, or use the root CLI.
The planner reads one JSON object of at most 4096 bytes on stdin. Use
strings for all scalar values, including lease times and TTLs. Each save
replaces the entire selected private profile.

| Profile | Fields | Native syntax check |
| --- | --- | --- |
| `unbound` | `hosts` with up to 16 objects containing `domain`, `address` and `ttl` (60–86400 seconds). `forwards` with up to 8 objects containing `domain` and `address`. Supply both arrays with at least one entry overall. | `unbound-checkconf` |
| `dnsmasq` | Optional [DHCPv6 pool](../../../docs/service-ipv6.md), `interface`, `dns`, optional `domain`, `lease` (600–604800 seconds), `pools` with 1–8 `start` and `end` pairs, and `reservations` with up to 16 `mac`, `address` and `hostname` entries | `dnsmasq --test` |
| `kea` | Same IPv4 fields as Dnsmasq, without `dhcp6`, for a standalone DHCPv4 file | `kea-dhcp4 -t` |
| `kea6` | Static /64 interface, DHCPv6 pool, lease and optional downstream prefix delegation as described in the [profile examples](../../../docs/service-ipv6.md) | `kea-dhcp6 -t` |
| `radvd` | Static /64 interface, managed, assisted or SLAAC mode and RDNSS address | `radvd -c -C` |

For `kea6` and `radvd`, publish private files first. Enable each
[deployment](../../../docs/service-ipv6.md#deploying-independent-ipv6-services)
separately and check the live services after activation. To install routes
for downstream delegations, [bind the downstream routers](../../../docs/delegated-prefixes.md)
and verify `gaosense-gateway pd_status`. ISP prefix acquisition stays outside
the gateway.

Use one enabled static LAN or OPT assignment per DHCP profile and supply
an empty array for unused reservations. Keep reservations outside all
dynamic ranges. Check the other DHCP servers and outstanding leases on the
segment independently. Unbound forwarding uses plain DNS to IPv4 or IPv6 port 53.
A host name can have one A and one AAAA record. For IPv6, supply an
unscoped address in `2000::/3` or `fc00::/7`. An optional fully qualified
`domain` sets DHCPv4 option 15 on the selected subnet or range tag. Omit
the key to preserve previous output. The original single-record and
single-pool inputs remain supported.

```json
{"hosts":[{"domain":"edge.example.test","address":"192.168.1.10","ttl":"300"},{"domain":"edge.example.test","address":"2001:db8::77","ttl":"300"}],"forwards":[{"domain":"corp.example.org","address":"192.168.1.2"}]}
```

```json
{"interface":"lan","dns":"192.168.1.9","domain":"lab.example.test","lease":"3600","pools":[{"start":"192.168.1.210","end":"192.168.1.229"}],"reservations":[{"mac":"02:00:00:00:00:42","address":"192.168.1.42","hostname":"printer"}]}
```

```sh
gaosense-gateway profile_plan unbound < record.json
gaosense-gateway profile_publish unbound "$reviewed_sha256" < record.json
gaosense-gateway profile_history unbound
gaosense-gateway profile_compare unbound 1
gaosense-gateway profile_restore unbound 1 "$restore_sha256"
gaosense-gateway audit
```

Review each plan before submitting the returned digest. Publication
rechecks the JSON bytes, XML, output and previous private file. Under
`/usr/local/etc/gaosense-services/<service>` the watchdog keeps
`current.conf`, up to 16 prior `revision-N.conf` files and the typed
inputs that generated them, all mode 0600. Compare returns both files.
Restore re-renders the archived inputs against current XML, checks the
exact output with the installed validator and saves it as a new private
version. Older revisions without inputs can only be compared. Neither
save nor restore activates a service. The private Kea file omits unrelated
subnets, control sockets and hooks. The live adapter adds fixed settings.

**Manage → Leases** and `gaosense-gateway leases dnsmasq` or
`gaosense-gateway leases kea` return up to 128 active IPv4 leases.
A zero expiry indicates an unlimited lease. The Dnsmasq lease file or
the Kea DHCPv4 control socket with lease commands must be available.
Client IDs and free-form client metadata are omitted.

### Coordinated deployment

Use a disposable gateway and a separate recovery console. A deployment
changes live DNS or DHCP and can interrupt clients. Leave the markers
absent on production gateways. Keep the stock configuration stable until
verification finishes. Enable the gateway watchdog at boot for recovery.

After saving private profiles, create a root-owned mode 0600 `enable-live`
in each selected profile directory. The content must be the service name
followed by `-v1` and one newline. For example, to review and activate
Unbound with the running Dnsmasq service, check the
[Dnsmasq prerequisites](#live-dnsmasq-deployment) and run as root.

```sh
cd /usr/local/etc/gaosense-services
(umask 077 && printf '%s\n' unbound-v1 > unbound/enable-live)
(umask 077 && printf '%s\n' dnsmasq-v1 > dnsmasq/enable-live)
gaosense-gateway batch_preview unbound dnsmasq
gaosense-gateway batch_deploy unbound dnsmasq "$reviewed_sha256"
rm unbound/enable-live dnsmasq/enable-live
```

For standalone DHCPv4 use `unbound kea`, with `kea-v1` in `kea/enable-live`
and the exclusive setup below. The IPv6 groups are `kea6 radvd` and
`unbound kea6 radvd`. Follow the [IPv6 prerequisites](../../../docs/service-ipv6.md#joint-deployment).
Each draft must differ from its live version. For a single change use `profile_preview NAME` followed by
`profile_deploy NAME SHA256`. Web operators can use **Manage → Versions**.
Check the previous and proposed versions before approving either flow.

The watchdog checks the entire group before changing any service. DNS goes
first and is checked again after DHCP. RA starts last. A client can briefly see a mixed
configuration. The shared `transaction.json` records the undo order before
each change. Failure or a watchdog restart with an open transaction triggers
restoration in reverse order. `rolled_back` leaves the private drafts
available for correction. If an external edit or a failed health check
prevents recovery, inspect the shared journal, each `deployment.json` and
the running services locally. Resolve the conflict and restart the watchdog.
Do not discard a pending journal. Removing markers prevents further
deployments and leaves the active configuration in place.

#### Unbound

Start with the stock resolver running on loopback port 53 and its local
control service on port 953. GaoSense owns only
`/usr/local/etc/unbound.opnsense.d/gaosense.conf` and its runtime copy
`/var/unbound/etc/gaosense.conf`. A helper running as `unbound` checks
syntax and reloads the resolver. Health checks cover localhost, each A and AAAA
answer and the registration of forwarding rules. Test upstream reachability
separately. The persistent include survives package removal. To retire it
after completing recovery, stop the watchdog, archive the managed include
and journal outside the include path and regenerate the stock resolver
configuration. Verify that both copies are gone and test local DNS.

#### Standalone Kea DHCPv4

Disable the stock Kea DHCPv4 service, legacy DHCPv4 and Dnsmasq in
OPNsense. Check for other DHCP servers on the LAN. Stop conflicting
processes and verify UDP 67 and the Kea control socket are free. Use a
fresh lab subnet or account for existing leases before changing providers.
GaoSense does not transfer the previous server's lease database.

`gaosense_kea` runs a single subnet from `kea/active.conf` with
`/var/db/kea/gaosense-leases4.csv`, the packaged `libdhcp_lease_cmds.so`
hook and `/var/run/kea/kea4-ctrl-socket`. The watchdog checks the owned PID,
listener conflicts and a lease query. Verify a real client lease on the LAN.
GaoSense refuses to start competing stock DHCP services while the private
instance is configured. OPNsense administrators can still change the host
outside this guard.

After a successful deployment, set `gaosense_kea_enable="YES"` in
`/etc/rc.conf.d/gaosense_kea` to opt in to boot startup. The boot check
requires matching committed bytes, no pending transaction and exclusive
DHCP ownership. To hand service back, finish recovery, remove the marker,
disable startup and stop `gaosense_kea` before enabling any stock server.
With the watchdog stopped, archive the private active file, deployment
journal and lease state outside the managed directories. Check the LAN
again after enabling the replacement.

### Live Dnsmasq deployment

Use an isolated appliance with a recovery console. Deploying interrupts
service. The stock daemon must already serve DHCPv4 on the selected
interface using `/usr/local/etc/dnsmasq.conf` with its default
`conf-dir`. The include directory must be root-owned and contain no
other `.conf` files. Preserve the stock rc.d script and configuration
path. Avoid concurrent changes from the stock GUI, CLI or other writers.

After saving a private Dnsmasq profile, explicitly opt in as root.
The marker is a single-link root-owned 0600 file. Enable it only for
the deployment window.

```sh
cd /usr/local/etc/gaosense-services/dnsmasq
(umask 077 && printf '%s\n' dnsmasq-v1 > enable-live)
gaosense-gateway profile_preview dnsmasq
gaosense-gateway profile_deploy dnsmasq "$deployment_sha256"
rm enable-live
```

The same review is available under **Manage → Versions** with Web
approvals enabled. Check the live and proposed fragments before using the
deployment digest. Only `/usr/local/etc/dnsmasq.conf.d/gaosense.conf`
changes in the live configuration. The watchdog validates the combined
configuration, saves a durable rollback record, switches the fragment,
checks the installed configuration and restarts Dnsmasq. It verifies the
new PID, service status and UDP 67 listener. Verify a client lease on
the intended LAN as well.

A failed deployment returns `rolled_back` only after verifying the previous
service. The private draft is retained. A watchdog restart recovers a
pending transaction. If the outcome is `unconfirmed`, inspect the audit,
`deployment.json`, file ownership and installed fragment locally before
retrying. Unknown external changes block automatic replacement. Resolve
the conflict at the recovery console and restart the watchdog to retry
pending recovery. Never delete a pending journal to bypass this check.

Removing the marker disables further deployments. A confirmed fragment
survives reboot and package removal. To revert to another managed version,
restore it privately and deploy it separately. To retire management, first
resolve pending recovery and remove the marker. Stop the watchdog, archive
the confirmed journal and matching fragment outside the include path,
validate the stock configuration and restart Dnsmasq from the console.

### Local OpenSSH control

Use an independent recovery console. A restart stops the listener before
starting it again. If startup fails, it stays stopped. There is no automatic
rollback or retry. Web approval is never sufficient for these three operations.

1. Check the local impact using `gaosense-filter openssh.restart` (or the
   corresponding start or stop action). Review `/usr/local/etc/ssh/sshd_config`
   and the SSH port in the appliance XML. Use the existing OPNsense-generated
   file, enabled SSH and no additional `sshd_config.d/*.conf` fragments.
2. In the root-owned 0700 directory `/var/run/gaosense-gateway`, create a
   regular root-owned 0600 file named `enable-openssh`. Write one line
   containing the exact action, a space, the lowercase SHA-256 of the
   reviewed configuration and LF. For example, use `openssh.restart` and
   the output of `sha256 -q /usr/local/etc/ssh/sshd_config`.
3. Run `gaosense-service openssh restart` locally for that grant.
   Remove the marker immediately after use. It remains valid for the
   same action and configuration until removal or reboot.

The adapter refuses ambiguous processes or observed SSH sessions. Before
start or restart it checks syntax, effective port and PID file. A stop
targets only the root listener matching the PID file and local TCP listener.
A successful start also requires a matching listener. It never regenerates keys
or changes authentication settings. Do not permit new sessions during the
operation. The checks cannot exclude a concurrent connection.

### Service approvals and audit

**Manage → Lifecycle** lists the intersection of reviewed operations
and the imported definitions. The root process checks the actual installed
definition again. Confirming a lifecycle action immediately changes the
running service. There is no automatic service rollback. Use an independent
console. The watchdog refuses service and profile requests during a network
or firewall trial, shutdown or pending recovery.

The optional root-owned 0600 file `/var/run/gaosense-gateway/enable-service-web`
can grant any subset of the following actions, one exact action per line.
The directory must remain root-owned and 0700. Duplicate lines, unknown names,
wildcards, links or unsafe permissions disable every extra grant.

| Service | Eligible entries |
| --- | --- |
| Cron | `cron.restart` |
| NetFlow aggregate | `netflow.aggregate.start`, `netflow.aggregate.restart`, `netflow.aggregate.stop` |
| Syslog | `syslog.start`, `syslog.restart`, `syslog.reload` |

These buttons require an imported match and the change password. The
watchdog reads the grant before resolving the operation and again after
writing its audit event. Remove the file to withdraw the extra grants.
This does not undo operations already launched. Syslog stop, OpenSSH,
Unbound, IPsec, Captive Portal and radvd lifecycle commands stay local.

**Manage → Audit log** and `gaosense-gateway audit` show the latest
50 entries from the 256 events under `/usr/local/etc/gaosense-audit`.
Each entry includes sequence, UTC epoch seconds, origin (web, local or
automatic), action, target and outcome. It records service operations,
profile publication, gateway trials, confirmations and rollbacks. A started
event with no outcome requires inspection. Neither the shared operator
password nor a trial ticket identifies an individual. This is local
operational history. Root can modify it. It excludes settings, offline
candidate edits and actions outside GaoSense.

### Gateway trials

The [network deployment order](../../../docs/network-order.md) is part
of the reviewed change. For a dynamic delegation, configure the separate
[WAN client](../../../docs/wan-prefix.md). Version 2 supports up to four
LANs, bounded deprecation and optional [DNS, stateless DHCPv6 and RA
coordination](../../../docs/wan-services.md). The console can read the last
check with operator approval. A [separate local grant](../../../docs/wan-prefix.md#web-approval)
permits refresh and withdrawal. WAN settings remain under local control.

**These are live runtime changes. Test only in a disposable lab with independent
console access.** Reserve each address beforehand. Keep it outside
DHCP pools, gateway assignments and other devices' addresses. The adapter
checks the local host only. Do not run competing network configuration tools.
The kernel does not provide an atomic compare-and-swap across these commands.

Start `service gaosense_gateway onestart` as root and wait for
`gaosense-gateway status` to return the current revision. The watchdog
runs in a separate non-distributed BEAM VM under `daemon(8)` with restart
enabled. Its directory `/var/run/gaosense-gateway` is root-owned (0700).
Its socket and journal use mode 0600. Keep this service disabled outside
the lab. The ordinary Configd listener cannot issue edits.

| Arguments to `gaosense-gateway` | Effect |
| --- | --- |
| `status` or `history` | Current revision, trial and recovery state, or up to 16 confirmed operations |
| `stage REV alias-add NIC IP/32` | Add an IPv4 secondary in the existing primary subnet of an active broadcast NIC |
| `stage REV alias-remove NIC IP/32` | Remove only the last eligible secondary, preserving the primary and order of other aliases |
| `stage REV filter.add.table TABLE IP` or `stage REV filter.delete.table TABLE IP` | Change one IPv4 host in an existing `gaosense_` table containing only plain IPv4 hosts. Requires the matching installed action. |
| `persist REV address-set NIC IP/PREFIX` | Replace the only primary static IPv4 address on an enabled Ethernet assignment within the same subnet |
| `persist REV vlan-add PARENT TAG` or `persist REV vlan-delete PARENT TAG` | Create or remove one managed, down, unassigned `vlan0.TAG` device |
| `persist REV route-add PREFIX IP` or `persist REV route-delete PREFIX IP` | Add or remove a managed IPv4 network route via an existing enabled on-link gateway |
| `bundle_plan REV` and `bundle_trial REV SHA256` | Review and stage a [gateway bundle](#gateway-bundles) from standard input |
| `alias_read` or `alias_save SHA256` | Inspect the [private alias library](../../../docs/policy-history.md#independent-alias-library) or replace it from a JSON array on stdin |
| `packet_read` or `packet_save SHA256` | Review or replace [up to 16 persistent packet tests](../../../docs/firewall-analysis.md) from a JSON array on stdin |
| `alias_plan` or `alias_trial REV SHA256` | Review or trial the complete saved alias set against the current portable policy |
| `policy_current` | Reopen a confirmed portable policy after checking the current XML |
| `policy_history` or `policy_version SHA256` | List up to eight confirmed versions or reopen one [portable plan](../../../docs/policy-history.md) |
| `policy_trial REV SHA256` | Recompile and trial a retained plan with the current gateway revision |
| `pd_status`, `pd_refresh` or `pd_drain` | Inspect, reconcile or withdraw [leased IPv6 routes](../../../docs/delegated-prefixes.md) |
| `firewall REV SHA256` or `restore REV` | Trial the reviewed managed policy or the previous snapshot |
| `confirm ID` or `cancel ID` | Confirm the operation or verify restoration of the original kernel state |

Only one operation may be pending. The watchdog journals the precondition
before changing the kernel. Reconnect through the expected management path
and check reachability before confirming the returned ID. Confirmation is
an explicit operator decision. Without confirmation the monotonic deadline
triggers rollback after 60 seconds, even if the client never reconnects.
A failed or lost reply requires a status check. Avoid automatic retries.

After a process crash the replacement writer waits for in-flight commands
and resolves any pending change according to the [journal and XML digests](../../../docs/architecture.md#network-transactions). If verification fails, `recovery_required`
is set, new trials are blocked and recovery retries every five seconds.
Resolve conflicting changes from the local console. Keep the journal intact.
`service gaosense_gateway onestop` drains new requests and attempts to
restore any unconfirmed edit before stopping. Check that it succeeds
before package removal.

**Runtime trials** use `stage`. Confirmation keeps the current kernel change
until a ruleset reload, network reconfiguration or reboot discards it.
Revision numbers and history assume a boot-local `/var/run` cleared at startup.

**Persistent trials** use `persist`. The watchdog requires matching installed
[network definitions](../../../configd#local-network-operations). Use the
stock or root-owned profile described above and a regular single-link `config.xml`
with mode 0600 or 0640. Symlinked paths are rejected. Keep a separate
working backup and close other configuration writers, including GUI
sessions. An open PHP file handle can refer to the old inode after rename.

- Use kernel interface names. Static IPv4 addresses and IPv4 route prefixes are limited
  to /8 through /30. Address swaps add the replacement before removing
  the original, which requires same-prefix aliases on the host.
- Use tags 1–4094 on an enabled physical parent. The temporary name
  `PARENT.TAG` must fit in 15 bytes. Only idle managed VLANs may be removed.
- Use a canonical destination prefix and an existing numeric IPv4 next
  hop. The XML stores the corresponding gateway name. Default routes,
  multipath and arbitrary route deletion are unsupported.

The live XML stays unchanged during the 60-second trial. Confirmation
rechecks the source bytes under flock, syncs a backup, and atomically
replaces the file while retaining ownership and mode. The last 16 backup
copies contain **complete XML including credentials**. Stock appliances use
`/var/db/gaosense-backups` and private staging in `/.gaosense-stage` on the
same filesystem as `/conf`. The root-owned fixture uses `/conf/.gaosense`.
They are independent of native OPNsense backup history, can include failed
commit attempts, and survive package removal. Secure them accordingly.

A conflicting source edit before publication cancels the change and triggers
kernel rollback. Once the rename has occurred, recovery completes the
revision. An ambiguous state blocks further writes. Always inspect `status`
after a lost response. No automatic service reload, OPNsense revision hook,
DHCP adjustment or stock GUI refresh occurs. Reopen configuration consumers,
verify the stored XML and rerun `gaosense-import`. An existing offline
hostname workspace will report `base_changed` after a successful commit.

### Boot and shutdown

For an optional boot test, set `gaosense_enable="YES"` in
`/etc/rc.conf.d/gaosense`. Set `gaosense_port` there to override 4080.
To start the daemon at boot, also set `gaosense_configd_enable="YES"` in
`/etc/rc.conf.d/gaosense_configd`. Enabling a service and selecting the
console provider are separate decisions.
[OPNsense rc.freebsd](https://github.com/opnsense/core/blob/48ca8f6ecebc48f008502ae357315ab1094d610a/src/etc/rc.freebsd)
uses rc.d order, with the daemon first at startup and the console first
at shutdown. Check the settings after an upgrade or restore. They are
outside `config.xml`.

FreeBSD `daemon(8)` drops privileges before executing each release.
Each BEAM uses a separate temporary directory and fresh transient cookie
with distribution disabled. Check logs tagged `gaosense` and
`gaosense-configd` on startup failure. A supervisor PID alone does not
prove HTTP or socket readiness. There is no automatic retry loop.

Before replacing or removing the package, disable boot startup and stop
the web service followed by the daemon. The pre-deinstall hook also stops
running services. Accounts, daemon state, the password and operator-managed
settings survive removal. Retire credentials separately when decommissioning.

## CI lab build

The [Gateway checks workflow](https://github.com/Gao-OS/GaoSense/actions/workflows/ci.yml)
retains the native amd64 test package and SHA256 file for seven days after
the FreeBSD lifecycle test passes on a main push. Choose the run for the
desired commit and download `os-gaosense-freebsd-15.1-amd64`. Compare the
package hash with the checksum in the successful job log before a lab test.

These are unsigned, short-lived CI builds. Check that the FreeBSD 15.1
package, managed PF traffic and [OPNsense reboot](../../../docs/opnsense-lab.md)
jobs all passed for the same commit before using one in a lab. Hardware
deployment and in-place firmware upgrades remain untested.
Bundled component notices are under `/usr/local/libexec/gaosense/licenses`.
