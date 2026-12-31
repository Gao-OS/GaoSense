# Native read contracts in 0.22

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

`interface.show.top` ranks enabled mappings by default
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

To share the top 20 numeric hosts per interface with the service accounts,
root can instead run `gaosense-filter publish-traffic wan,lan`. This is
an explicit disclosure of host addresses and rates. The report omits peer
pairs and ports. The socket request `interface.show.top --recent` and the
**Host rates** button read that report for at most 30 seconds. Counter
collection must be enabled. The report must match the current XML and import
generation. Remove `/var/run/gaosense-reports-traffic.json` to withdraw
the data immediately. Adding `traffic` to the sampler marker invalidates
the marker, so this command is always manual.

## Private operator utilities

Only root can use the following `gaosense-filter` commands. Each requires
a matching definition on disk. The ordinary and edit sockets, the report
sampler and the console cannot run them.

| Action | Local result |
| --- | --- |
| `wireguard.gen_keypair` | Generate a fresh WireGuard private key with `/usr/bin/wg` and derive its public key with OTP X25519. Store `privkey` and `pubkey`. |
| `wireguard.gen_psk` | Generate a preshared key with `/usr/bin/wg genpsk` and store `psk`. |
| `openvpn.genkey TYPE` | Use `/usr/local/sbin/openvpn --genkey` for `secret`, `tls-auth` or `tls-crypt`. Store `type` and `key`. Server-key input and v2 client wrapping are unsupported. |
| `captiveportal.strip_template` | Read a base64 ZIP from standard input and emit JSON containing the stripped ZIP as `payload` and its encoded `size`. |

For key generation the response gives only a success flag and a filename.
Collect the JSON in `/var/run/gaosense-keys` from a trusted root session.
The directory is mode 0700 with eight slots for new 0600 files. Existing
files are never replaced. Keep secrets out of terminal logs and remove
each file after secure pickup. Files in this runtime directory can be lost
on reboot. Generation never updates a tunnel, service or XML document.

Portal stripping accepts a classic, single-disk ZIP with stored or
deflated files, one `index.html` and a common root directory. Paths use
ASCII letters, digits, dots, underscores and hyphens. The command checks
the installed `htdocs_default/exclude.list` and removes excluded assets,
unchanged files and macOS metadata. Both the base64 input and total
inflated size are capped at 2 MiB with at most 128 entries. The launcher
uses a temporary private input file, removed on exit. No archive entry
is extracted to disk or installed. The result may still contain active
HTML or scripts. Review it as untrusted content.

## Offline action reports

These five handlers work with existing results. No URL,
target, path or command is accepted. They never fetch advisories, contact
a peer, start an audit or send diagnostic packets. The native socket can
read the completed audit count when the Configd user can already read the
root-owned, single-link progress file. A partial last line, multiple jobs,
unsafe permissions or a file over 2 MiB makes the count unavailable.
No socket can import data or retrieve the private cache. Root can publish a separate summary.

| Action | Required stock result | Retained summary | Lifetime |
| --- | --- | --- | --- |
| `firmware.audit` | The last job in `/tmp/pkg_upgrade.progress` must be a completed AUDIT SECURITY request | Problem count from a recognized package summary | Until the stock log changes |
| `firmware.feed` | UTF-8 product RSS with at most 32 items | Plain titles and optional publication dates, no descriptions or links | 30 minutes |
| `system.ha.services_cached` | Successful JSON response with at most 128 services | Service names, instance IDs, running flags and totals | 5 seconds |
| `interface.portprobe` | Archived JSON containing a payload and optional message | Response byte count and presence flags, no banner or endpoint | 5 minutes |
| `interface.traceroute` | Archived JSON with at most 256 rows | Counts of rows with replies and silent rows, plus timeout flag | 5 minutes |

As root, use `gaosense-filter firmware.audit` directly. An incomplete,
unrecognized or unrelated progress record is unavailable. For the other
four actions, supply a trusted, recent result to `gaosense-filter cache-report ACTION`
on standard input. Read it with `gaosense-filter ACTION`. The product feed
action is absent from stock 26.7. The matching action definition must be
installed on both import and read. The collector never searches anonymous
temporary files written by the Python daemon.

Limit input to 128 KiB. The CLI stages the input in a private temporary
directory and removes it on exit. Only a projection up to 64 KiB remains
under `/var/run/gaosense-offline`, one fixed 0600 file per action. A changed
XML digest, a reversed clock or expiry blocks reads. Remove the specific
file to withdraw the result immediately. The age measures time since
import in seconds. It cannot verify when the source data was collected.
The presence or absence of a response body alone cannot establish service
availability.

To disclose a result to both service accounts, pipe the same input format to
`gaosense-filter publish-report ACTION` as root. This independent operation
does not copy, refresh or replace an existing private cache. The four
[report groups](action-migration.md#optional-report-snapshots) are `feed`, `ha`,
`probe` and `trace` in table order, excluding the audit. The HA projection
contains only `total` and `running`. Instance IDs and names stay private.
The other three use the fields listed above. Each result is labeled
`live: false`. Expiry runs from publication. A rejected refresh leaves the
previous publication readable only until its original deadline.
Remove the corresponding `/var/run/gaosense-reports-GROUP.json` to withdraw
it. The shared files remain on disk after expiry. None of these four reports
can be collected by the gateway sampler or the Live button.

## Operator-selected reports

After importing the gateway configuration, root may share one result with
both service accounts for 30 seconds. These commands publish distinct groups.
They replace only the prior sample in the same group. Check the sample time
and selected job or domain on **Monitor → OPNsense snapshot** before use.

| Local command | Socket action | Shared fields |
| --- | --- | --- |
| `gaosense-filter publish-capture UUID` | `interface.capture.view` | The selected job ID, device names, packet count, captured bytes and wire bytes from up to eight existing classic pcap files. No packet content. |
| `gaosense-filter publish-dns DOMAIN` | `dns.query` | The selected domain and its A and AAAA answers. This command **performs DNS lookups** through the system resolver. |
| `gaosense-filter publish-dnsbl DOMAIN` | `unbound.domain.test` | The normalized domain, loopback client, verdict and matching suffix from local Unbound data. This check sends no DNS request. |
| `gaosense-filter publish membership` | `auth.list.groups` | Numeric GIDs and distinct resolved member counts from XML. Unresolved UIDs are excluded. Only the root CLI can list member names. |

The ordinary socket takes **no arguments** for these actions. It cannot
start a query, choose a job, read a capture or request a new sample. Only
`membership` can also use the optional sampler. None has a Live button.
The files remain in `/var/run/gaosense-reports-GROUP.json` until replacement
or removal. Failed publication leaves the preceding sample available until
expiry. Remove the corresponding file to withdraw it immediately.

## External certificate inventory

`system.trust.ext_sources` remains partial. The default lists source IDs.
`inventory` reports restricted sources and deduplicates public certificates
by SHA-256 of DER, returning byte length, UTC validity bounds and whether
the current clock falls in that period. The `memberships` field links
source IDs with the fingerprints observed in each approved directory or
file class. A source with no certificates has an empty fingerprint list.
No chain validation is performed.

Allowed sources cover the stock managed-domain example
`/usr/local/md/domains/<name>/pubcert.pem` and public files directly under
`/usr/local/etc/ssl/certs` for the literal manifest patterns `.*\.crt$`
and `.*\.pem$` with an optional leading `^`. Configured regular expressions
never run. Directory and file ownership and permissions are checked.
The limits are 32 entries per directory, 32 files total, 32 KiB per file
and eight certificates per file. Mixed bundles are rejected. No private
key decoding, certificate payload, subject names or file paths are exposed
through the socket.

For a local migration, run `gaosense-filter system.trust.ext_sources opnsense`
as root. The matched action definition is mandatory. This CLI-only export
returns public PEM and descriptions, which may identify internal domains.
Keep the output private. Each matching file has the stock `cert`, `descr`
and `id` fields. As in the pinned Python reader the ID is the lowercase
MD5 of the PEM after text newline conversion. It is a compatibility key
only. Use the inventory's SHA-256 fingerprint to identify DER content.

An unsupported manifest or invalid certificate blocks the entire export.
Only simple location assignments and literal descriptions up to 256 bytes
without control characters or percent interpolation are accepted. The
32-file limit includes duplicate memberships and encoded JSON is limited
to 512 KiB. This command never changes a trust store.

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
