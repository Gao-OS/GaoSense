# GaoSense.Configd

The `gao_sense_configd` OTP release runs as its own unprivileged service.
It collects local measurements and owns one setting, the monitor's sampling
interval. It runs independently of Phoenix and the stock OPNsense backend.
See [installation and switching providers](../opnsense/sysutils/gaosense#separate-daemon)
for the two rc.d services and their permissions.

![Monitor panel with sample data](../docs/images/monitor.png)

## Migration boundary

The native provider implements selected diagnostics in Elixir. It leaves the
OPNsense control socket, action files, config.xml and system services
untouched. Keep the stock configd running. Existing configctl clients
still use it. The new socket speaks a GaoSense protocol and returns
selected fields. It does not implement the legacy wire format.

| Upstream action | Native source | GaoSense result |
| --- | --- | --- |
| [interface.show.interfaces](https://github.com/opnsense/core/blob/48ca8f6ecebc48f008502ae357315ab1094d610a/src/opnsense/service/conf/actions.d/actions_interface.conf) | FreeBSD netstat interface statistics | RX and TX bytes per link, excluding duplicate address rows |
| [system.show.mbuf](https://github.com/opnsense/core/blob/48ca8f6ecebc48f008502ae357315ab1094d610a/src/opnsense/service/conf/actions.d/actions_system.conf) | FreeBSD netstat memory statistics | Current, cached and total network buffers |

The pinned `interface.show.memory` definition also maps to the mbuf probe
through `compat.invoke`. The native metrics share one sample and return
normalized counters rather than full libxo documents.

The probes use fixed executables, flags and timeouts. Each netstat read
accepts up to 2 MiB. Missing counters are unavailable in a snapshot and
produce an error when requested individually. A failure to read firmware
or interfaces fails the sample. No caller can supply a command, target,
filesystem path or template to the dispatcher.

## Native import

[Run the local importer](../opnsense/sysutils/gaosense#native-import) to
publish an operator-controlled snapshot without changing OPNsense files.
Importing is optional. Neither the socket nor the web application accepts
uploads, input paths, XML queries or command strings.

| Layer | Support | Boundaries |
| --- | --- | --- |
| [Config](lib/gao_sense/configd/config.ex) | UTF-8 `opnsense` root, case-sensitive plugin nodes, ordered repeated elements, empty values, UUID attributes, CDATA and escaped text | OTP SAX parser, 8 MiB, 64 levels, 100,000 elements. Reject DTDs, external entities, namespaces and processing instructions |
| [Actions](lib/gao_sense/configd/actions.ex) | Legacy `conf/actions_*.conf` and `conf/actions.d/actions_*.conf`, topic suffixes, dotted sections, `[DEFAULT]`, case-insensitive options, continuations and literal percent signs | 256 files, 1 MiB per file, 8 MiB combined, 2,048 actions. Reject symlinks, conflicting paths and malformed definitions |
| [Import](lib/gao_sense/configd/import.ex) | Validate both inputs and publish one private file with an atomic rename | 512 interface assignments and 384 KiB of projected JSON. Failure leaves the preceding snapshot in place |

The full tree and command metadata stay in the one-shot reader. The exported
fields are the import time, hostname, domain, top-level section count, interface
IDs, devices and enabled flags, plus action names, normalized types, presence
of a `%s` parameter and native support. Absent or ambiguous identity fields
produce null. No generic XML accessor is exposed over the socket.

Native support requires the expected source filename, name, action type,
command, empty parameters and a restricted set of metadata keys. A changed
definition stays in the catalog. No imported command is executed. Additional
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
supported actions. Restrict its group to the two service accounts.

| Request array | Success payload |
| --- | --- |
| `[1,"monitor.snapshot"]` | Latest sample with Unix timestamp in milliseconds and current settings |
| `[1,"compat.snapshot"]` | Latest imported projection, independent of the live sampler |
| `[1,"compat.invoke",name]` | Normalized metric with original sample time for an eligible dotted action name |
| `[1,"monitor.refresh"]` | `true` when a sample is scheduled or already in progress |
| `[1,"interface.show.interfaces"]` | `value` list with name, rx and tx, plus `sampled_at` |
| `[1,"system.show.mbuf"]` | `value` with used, cached and total, plus `sampled_at` |
| `[1,"settings.status"]` | revision, interval, confirmed, pending and remaining_ms |
| `[1,"settings.stage",revision,seconds]` | One-use ticket returned to the requesting client |
| `[1,"settings.confirm",ticket]` | `true` after publishing the confirmed revision |
| `[1,"settings.cancel",ticket]` | `true` after restoring the confirmed interval |

The optional `compat` field of `monitor.snapshot` contains the same projection,
null before import or `"invalid"` when unreadable. Import problems leave
other diagnostics available. Compatibility requests distinguish
`not_imported`, `invalid_import`, `catalog_only` and `unknown_action`.

The reply envelope is `[1,"ok",payload]` or `[1,"error",code]`. Unknown
actions and malformed arguments return `invalid_request`. A broken
connection can leave a write outcome unknown. Read status before acting
again. The client never replays a write automatically.

## Trial and recovery

The default is 30 seconds at revision zero. One writer checks the revision
and admits one trial at a time. Allowed intervals are 5, 10, 15, 30 and
60 seconds. A trial applies immediately and expires after 60 seconds on
the daemon's monotonic clock. The initiating LiveView keeps the ticket
server-side. Losing the tab or the entire web service leaves the timer
running. Other viewers see the countdown without the ticket.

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
There is no durable per-operator audit trail.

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
counters, pinned core files and a fixture product version. It runs only in a disposable
FreeBSD guest. A full OPNsense boot and upgrade test is still pending.
