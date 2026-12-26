# GaoSense on OPNsense

The deployment target is OPNsense 26.7. Keep the appliance bootable, usable
and recoverable when the management host and the BEAM are offline. The original
OPNsense UI and console remain independent recovery paths.

## Ownership

| Area | Owner |
| --- | --- |
| FreeBSD, persistent interface configuration, routing, PF rulesets and NAT | OPNsense |
| Timed runtime changes to secondary IPv4 addresses and dedicated PF host tables | [Optional gateway watchdog](../opnsense/sysutils/gaosense#gateway-trials) |
| Live config.xml, installed service scripts and stock configd | OPNsense |
| Updates, backups, installed plugins and console recovery | OPNsense |
| Native data collection, network counters and sampling policy in delegated mode | [GaoSense.Configd](../configd) |
| Selected rc.d operations and offline XML candidates | [Local root operator](../opnsense/sysutils/gaosense#local-operator-commands) |
| Direct and remote polling, recent observations and command admission | GaoSense web release |
| Browser session, filters, notifications and confirmation | Phoenix LiveView with Duskmoon Phoenix |

```mermaid
flowchart TD
    Browser["Local browser"] --> Web["Phoenix LiveView"]
    Web --> Monitor["OTP poller"]
    Monitor -->|Direct| Local["Local BEAM sampler"]
    Monitor -->|Unix socket| Daemon["GaoSense.Configd"]
    Daemon --> Local
    Daemon --> Policy["Monitor settings"]
    Daemon --> OS
    Local --> Version["Core version file"]
    Local --> OS["FreeBSD interfaces and processes"]
    Web --> Action["Remote NTP command gate"]
    Monitor --> Read["Remote HTTPS client"]
    Action --> Read
    Action --> Write["HTTPS action client"]
    Read --> API["OPNsense API and ACL"]
    Write --> API
    API --> Core["OPNsense core and configd"]
    Core --> Base["FreeBSD, PF and services"]
```

Only the server selects an appliance, API path and service. Browser input
cannot supply an origin, executable, service identifier or raw rule. The
GaoSense console has no privileged shell, direct PF access or config.xml writer.
The existing PHP API and configd remain part of OPNsense.

## Native reads

The [native plugin](../opnsense/sysutils/gaosense) runs the same application
as the remote console. Startup selects a single data source. The rc.d launcher
clears the environment before selecting local mode. The web client cannot
choose a backend or supply command arguments. Demo and native mode together
fail startup. Local mode rejects the NTP write flag.

| Observation | Local source | Interpretation |
| --- | --- | --- |
| Firmware | [Core version metadata](https://github.com/opnsense/core/blob/48ca8f6ecebc48f008502ae357315ab1094d610a/src/opnsense/version/core.in) | Installed product package version |
| Interfaces | Erlang `:inet.getifaddrs/0` | Kernel names, IPv4 and IPv6 addresses, administrative up flag |
| Processes | FreeBSD `ps` JSON and two visibility sysctls | Fixed daemon names, limited to what the service account can see |

The process visibility probes have fixed paths, arguments, deadlines and an empty
environment. They collect no command lines. The process list is a narrow
observation of selected daemons. Its scope differs from the remote API's
service inventory. A running process can still be unhealthy. If process
visibility cannot be verified, the absence of a process yields **Unknown**.
Probe failure still allows the interface list to refresh. Keep the appliance's
[hardening settings](https://docs.opnsense.org/troubleshooting/hardening.html)
intact. No local action starts, stops or reloads a gateway service.

### Separate daemon

The optional [Configd provider](../configd) reuses the native sampler and
adds network counters. The console fetches cached state every two seconds
and preserves the original sampling timestamp. The daemon takes the next
sample after the effective interval, even with the web release stopped.
Repeated reads of the same healthy sample update the countdown without
adding points to history. When the socket is unavailable, the console
shows the error and disables monitor changes and action reads. Returning to direct reads
requires an explicit change to the [service configuration](../opnsense/sysutils/gaosense#separate-daemon).

### Action migration

An operator starts [gaosense-import](../opnsense/sysutils/gaosense#native-import)
locally. The launcher opens the installed XML, drops privileges and starts a
one-shot Elixir process. The process reads the action files and publishes a
private, filtered snapshot. Configd serves the latest successful import to
the console alongside live diagnostics. The [registry](../lib/gao_sense/configd/action_registry.ex)
matches names, source files and normalized execution properties. Each match
selects a compiled handler. The daemon never interprets imported code or
forwards unhandled operations to stock configd. CI compares the
[migration report](action-migration.md) with a pinned upstream tree.

The daemon can save confirmed sampling settings and private EEx previews.
The local root service tool independently checks installed definitions
before calling a fixed rc.d script and verifying its status. A separate
root tool edits only offline XML candidates. Neither tool accepts requests
from the web process. The service scripts themselves can affect live traffic.

### Runtime network changes

The root-only gateway service runs a third BEAM process with distribution
disabled. Its private socket is separate from the Configd listener. It
accepts one operation and one expected revision at a time. Browser sessions
and ordinary service accounts cannot submit a trial or confirm one.

The [writer](../configd/lib/gao_sense/configd/gateway.ex) saves an
[undo record](../configd/lib/gao_sense/configd/gateway_journal.ex) before
the [adapter](../configd/lib/gao_sense/configd/gateway_adapter.ex) calls
ifconfig or pfctl. It verifies the observed change before handing out the
ticket. Confirmation checks the deadline, the live state and the on-disk
record. Recovery is idempotent if the target already has its original state.

The watchdog and its supervisor are independent of the control plane.
A replacement writer handles a pending journal before admitting requests.
If a third party changes the same interface or table, the rollback may
require operator intervention. This is a boot-local recovery mechanism.
It neither persists edits in OPNsense nor guarantees recovery from a lost
journal, host failure or a competing configuration writer.

## OTP supervision

A single console instance manages one appliance. Phoenix.PubSub, the task
supervisor, poller, NTP command coordinator and endpoint start under a
`rest_for_one` supervisor. The poller starts a monitored task immediately.
Manual refreshes join any current read. A successful result replaces the
snapshot when both remote queries succeed, or when local version and
interface reads succeed. A timeout or failure preserves the
previous timestamp, records a sanitized result and broadcasts stale state.
In direct and remote modes, the next poll starts 30 seconds later. The web worker
has an eight-second deadline. History is bounded to 12 observations in RAM.

In remote mode, an enabled NTP restart requires typing `ntpd` within 30 seconds. The coordinator
serializes requests across all views, performs a fresh read and requires exactly
one unlocked, running ntpd. It submits one fixed POST over a separate verified
TLS connection without following redirects or automatically replaying a write.
A response can confirm dispatch only. An ambiguous result must be checked at
the appliance. Polling resumes independently. The 30-second cooldown is local
to this process and resets on restart. There is no distributed deduplication
or durable audit log. Run a single instance for this prototype.

## Deployment and next checks

The [FreeBSD test](../test/freebsd/appliance.sh) builds both native releases
on a clean guest and packages them with the OPNsense plugin framework.
The test uses fixture product metadata, real FreeBSD interfaces and a
local process table. It removes the builder's Erlang and Elixir packages
before starting either service. This checks both bundled runtimes on stock
FreeBSD. OPNsense library availability, boot and upgrades need separate
appliance validation.

The [remote deployment](console.md) can remain on a separate host. Its
optional ACL extension provides API privileges only. The native plugin
requires neither the ACL extension nor a separate management host.

Before enabling more writes, test the API and privilege boundaries on a
disposable OPNsense VM. Verify that forwarding, the stock GUI and console
continue working through BEAM restarts, disconnection and appliance reboot.
The [VNET management test](../test/freebsd/gateway_checks.sh) uses
a separate peer and a real TCP listener to check management reachability
before and after loss of the confirmation channel. The [local trial](policy-lab.md) is an experiment
and has no authority over the appliance.

See the [OPNsense API guide](https://docs.opnsense.org/development/how-tos/api.html),
[core API](https://docs.opnsense.org/development/api/core/core.html) and
[OPNsense architecture](https://docs.opnsense.org/development/architecture.html).
