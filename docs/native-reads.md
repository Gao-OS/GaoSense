# Native read contracts in 0.20

The [366-action baseline](action-migration.md) and pinned 26.7 tree use the
same unprivileged Configd socket. No command, path, SQL or executable argument comes
from an imported action or a client.

Run `gaosense-import` after upgrading. The registry rejects stale support labels.
The projection now contains three booleans for IPv6, shared forwarding and
CARP maintenance plus a CARP VIP count. The ordinary daemon never opens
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

## Restricted read projections

These four actions retain partial status.

| Action | Available data | Limits |
| --- | --- | --- |
| `system.status` | `severity` remains the root disk result. `checks` includes disk space, firewall error, crash files, PHP error log presence, Unbound blocklist warning, resolver override and six service override directories. | Inaccessible sources are `unknown`. GaoSense reads no alert contents, runs no PHP and cannot dismiss alerts. An empty set of observed warnings does not establish system health. |
| `interface.show.top` | Default ranking uses one second of interface counters. **Top hosts** (`--hosts`) ranks up to 20 device and address pairs by combined bytes, using the last closed 300-second UTC bucket of `src_addr_000300.sqlite`. Either mode accepts an optional comma-separated list of up to 16 assignment IDs or device names. | Only enabled mappings with collection on. Host data needs a readable stock NetFlow database. An empty bucket gives no rankings. The query rejects more than 2,000 rows. No packet capture, live flow inference or DNS resolution. |
| `configd.environment` | Recognized locale values and boolean presence of HTTP, HTTPS and bypass proxy settings. | All names are fixed. Proxy URLs, paths, unrecognized values and unrelated variables stay private. |
| `system.trust.ext_sources` | The default lists source IDs. The panel uses `inventory` to distinguish restricted locations and fingerprint managed public certificates. | Only the stock example layout `/usr/local/md/domains/<name>/pubcert.pem` is readable. Directory checks require trusted ownership and permissions. At most 32 entries, 32 KiB per file and eight certificates per file. Returns SHA-256 of DER and byte length only. No configured regular expression, private key decoding or chain validation. |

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
