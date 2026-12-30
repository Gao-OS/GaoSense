# Native read contracts in 0.21

The [366-action baseline](action-migration.md) and pinned 26.7 tree use the
same unprivileged Configd socket. No command, path, SQL or executable argument comes
from an imported action or a client.

Run `gaosense-import` after upgrading. The registry rejects stale support labels.
The projection contains the IPv6, shared forwarding and CARP maintenance
flags, a CARP VIP count, five booleans for scoped system alerts and a
version flag derived from the reviewed 26.7 system action file. The ordinary daemon never opens
`config.xml`. Imported settings describe the last successful import. Re-import
after changing them through another manager.

## Bounded streams

`GaoSense.Configd.Client.stream/3` accepts `system.cpu.stream` or
`interface.stream.traffic`, an interval in whole seconds (1–3) and a sample
count (1–30). The returned lazy stream opens a fresh one-request connection
for each sample, finishing after the first error. Each demand checks the
current import. The traffic handler also checks the collection setting
before and after sampling. It flags a counter reset without returning
negative deltas. Each CPU sample uses the change in five kernel counters.

`Client.invoke` returns one observation with the same optional interval,
defaulting to one second. This keeps the per-request eight-second deadline.
Separate reads can have gaps. GaoSense does not hold a legacy SSE connection.
**Read** in the native panel shows five successive one-second observations.
Clearing the result, changing the filter or leaving the panel stops demand.
An already running read may finish under its own deadline.

## System status

`system.status` returns the root disk `severity` and 12 individual `checks`
for existing clients. The `statuses` map covers the seven global detectors
for disk space, firewall, crash reports, live media, root lock, boot and
the Unbound blocklist. Pass one UI path such as `/ui/unbound/general`
to include matching scoped checks. The 11 additional detectors cover
Captive Portal, host discovery, configuration overrides and the IKEv1
deprecation. The pinned 26.7 release omits IKEv1 and excludes reserved
blocks from disk threshold calculations.

`alerts` contains only observed problems sorted by priority and ID. Each
entry includes severity, banner and persistence flags. `unknown` names
unobservable detectors. An empty alert list cannot establish system health.
No PHP or plugin runs. No log contents or localized messages are returned.
The live media check reads the existing probe marker and mount flags
without attempting a write. Boot detection tests the existing boot lock
with a nonblocking shared lock. Inaccessible data remains unknown.
The socket cannot dismiss alerts.

## Action environment

`configd.environment` preserves recognized runtime locale values and proxy
presence flags. Its `action_environment` field describes the case-sensitive
`[environment]` section of `configd.conf` and sorted `configd.conf.d/*.conf`
overrides. The supported subset uses simple assignments. The limit is 32
drop-ins and 16 KiB per file. With no section, `inherited` reports the
local runtime projection. Missing, unreadable or malformed configuration
returns `unavailable`. A configured section reports the variable count,
recognized locales, proxy presence and whether PATH, HOME and
REQUESTS_CA_BUNDLE are set and match the stock defaults. Values for those
paths, proxy URLs, credentials and custom variable names stay private.

## Live host rates

`interface.show.top` remains partial. The socket ranks enabled mappings
using one second of counters. `--hosts` ranks up to 20 device and address
pairs in the last closed five-minute UTC bucket of `src_addr_000300.sqlite`.
An optional list selects up to 16 logical IDs or device names. Collection
must be on. The database must be readable and the query rejects more than
2,000 rows. An empty bucket produces no rankings.

A local root operator can run `gaosense-filter interface.show.top wan,lan`
to sample two seconds of current traffic with the installed `iftop`. This
can disclose numeric host addresses and communicating peers to that
operator. One to four distinct selectors must match enabled assignments
and existing kernel devices before sampling starts. The command groups
paired rows by numeric address and returns up to 200 hosts per interface,
with directional bit rates and cumulative bytes, local and private tags
(RFC 1918 and IPv6 unique local), and numeric peer details. It discards
incomplete pairs, bounds each child output to 128 KiB and performs no DNS
lookups. No packets or reports are saved. The daemon and web UI cannot
trigger this diagnostic.

## External certificate inventory

`system.trust.ext_sources` remains partial. The default lists source IDs.
`inventory` reports restricted sources and deduplicates public certificates
by SHA-256 of DER, returning byte length, UTC validity bounds and whether
the current clock falls in that period. This performs no chain validation.

Allowed sources cover the stock managed-domain example
`/usr/local/md/domains/<name>/pubcert.pem` and public files directly under
`/usr/local/etc/ssl/certs` for the literal manifest patterns `.*\.crt$`
and `.*\.pem$` with an optional leading `^`. Configured regular expressions
never run. Directory and file ownership and permissions are checked.
The limits are 32 entries per directory, 32 files total, 32 KiB per file
and eight certificates per file. Mixed bundles are rejected. No private
key decoding, certificate payload, subject names or file paths are exposed.

## System and catalog reads

| Action | Source and contract |
| --- | --- |
| `configd.actions` | A catalog row for each imported name. The space-separated action, generated display label and support mode use validated identifiers. Imported descriptions, messages and commands stay private. The timestamp is the import time. |
| `system.ha.options` | 32 stock synchronization IDs and English labels. The 26.7 OpenDNS ID is included when its stock plugin file is installed. The historical `syslog` ID for Netflow is distinct from `syslog-ng`. |
| `syslog.list.applications` | Stock program-to-facility mappings and additional literal program names in installed local templates. The stock mapping wins duplicate names. No PHP or template code runs. |
| `system.list.timezones` | Regional identifiers in the installed IANA zone table and local Etc entries. Historic regional aliases are omitted. |
| `system.sysctl.defaults` | 55 literal defaults plus `net.inet6.ip6.rfc6204w3`, `net.pf.share_forward` and `net.pf.share_forward6` from the validated import. |
| `system.sysctl.values` | A single comma-separated list of unique names from the 11 existing system fields and 58 tunables. Unknown names are rejected before any local read. |
| `system.sysctl.gather` | Installed fields from the same fixed list, with descriptions and read-only, boot-tunable or writable type codes. No whole-kernel dump. A writable type does not grant write access. |

## Interfaces

| Action | Source and contract |
| --- | --- |
| `interface.address` | Imported assignments or one selected device. Retains prefix, network, broadcast and peer where present. Skips link-local and unspecified primaries. Prefers global IPv6 over unique local. |
| `interface.list.ifconfig` | Kernel devices, administrative state, flags, hardware address and all address records via OTP. |
| `interface.list.stats` | One link row per device with index, available MTU and counters. Address rows never inflate totals. Disabled traffic collection remains disabled. |
| `interface.list.assign-opts` | Runtime hardware and recognized virtual devices with current assignments and carrier state. Excludes LAGG member ports and system loopback. Plugin-defined eligibility remains outside the runtime view. |
| `interface.routes.list` | Groups equal-cost paths by family and destination under `_children`. The `-n` or `json` option preserves flat numeric rows, including the 26.7 two-option form. |
| `interface.list.arp`, `interface.list.ndp` | Complete numeric neighbors joined against the installed IEEE OUI catalog. Unknown vendors are null. ARP `-r` adds a static name from `/etc/hosts` only. No DNS queries or lease reads. NDP preserves scope. |
| `interface.settings.gen_duid` | Returns LL, LLT, enterprise and UUID identifiers. An optional IPv4 address selects a unique cached neighbor MAC. A miss falls back to local hardware. Conflicts fail closed. This generation action never installs the result. |
| `interface.show.carp` | Kernel availability, allow and demotion together with imported maintenance state and CARP VIP count. Missing kernel support is distinguished from disabled CARP. |
| `interface.show.sockets`, `interface.dump.sockstat` | Visible kernel endpoints or open descriptors. Per-row protocol, available state and queue sizes, protocol totals and visibility. Listener queues are joined locally using the structured `netstat -anLW` output. This also works when only UNIX sockets are visible. Processes, addresses, ports and socket paths stay private. |

## Host discovery

`hostwatch.dump` and `hostwatch.dump_full` use the fixed Hostwatch rc setting.
When enabled, Configd reads the stock `v_hosts` view in read-only SQLite
mode, newest first. The basic query selects interface, IP, family and MAC.
Full rows add vendor and UTC first/last seen times. More than 2,000 rows or
a result larger than 512 KiB fails as a unit. A private or missing enabled
database reports unavailable. Leave file permissions unchanged.

When Hostwatch is absent or explicitly disabled, the source is `arp-ndp`.
The full fallback adds local OUI names with null discovery timestamps.
Neither path starts discovery or writes a cache.
