# GaoSense on OPNsense

The deployment target is OPNsense 26.7. Keep the appliance bootable, usable
and recoverable when the management host and the BEAM are offline. The original
OPNsense UI and console remain independent recovery paths.

## Ownership

| Area | Owner |
| --- | --- |
| FreeBSD, boot configuration, network reconciliation, parent PF rules and automatic NAT | OPNsense |
| Draft filter, alias, outbound NAT and port forward sets | Phoenix Changes workspace, one draft per LiveView |
| Reserved `gaosense` PF anchor, snapshots and timed restore | Local root operator and gateway watchdog |
| Confirmed static IPv4/IPv6, VLAN, bridge, LAGG, VIP and route XML edits in the lab | [Gateway transactions](#network-transactions) |
| Timed runtime changes to secondary IPv4 addresses and dedicated PF host tables | [Optional gateway watchdog](../opnsense/sysutils/gaosense#gateway-trials) |
| General config.xml management, installed service scripts and stock configd | OPNsense |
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
intact. The sampler never changes service state.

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
The local root service tool and the optional authenticated edit listener
share the same lifecycle implementation. It reopens the installed definitions,
checks a fixed executable and verifies the postcondition. Unbound control is
restricted to the local CLI. The separate offline XML candidate editor
continues to accept local commands only.

### Service profiles and audit

The [profile compiler](../configd/lib/gao_sense/configd/service_profile.ex)
binds typed inputs to the current appliance XML. The
[profile store](../configd/lib/gao_sense/configd/profile_store.ex) adds
the current private file digest to the review token. It runs the installed
parser before preview and again before publication. A rename publishes
the checked bytes. Typed inputs are indexed by the digest of their output.
Compare returns the two private files and a restore token bound to the chosen
revision. Restoring requires the original inputs to regenerate the same bytes
from current XML. Only the watchdog can read the source files directly.

The [deployment coordinator](../configd/lib/gao_sense/configd/profile_deploy.ex)
accepts a single profile, Unbound followed by one DHCPv4 profile, or
Kea6 and radvd optionally preceded by Unbound. The console and gateway
share the [ordered group list](../lib/gao_sense/configd/profile_groups.ex).
A digest
binds the ordered set, private drafts, XML, predecessors and live context.
Each adapter requires a separate root opt-in. The watchdog rechecks inputs
and syncs a reverse undo stack to `transaction.json` before each activation.

- [Unbound](../configd/lib/gao_sense/configd/unbound_live.ex) manages a persistent
  include and an unprivileged helper inside the daemon's configuration tree.
  It checks configuration syntax, A and AAAA answers independently, and registered forwarding zones.
- [Dnsmasq](../configd/lib/gao_sense/configd/dnsmasq_live.ex) verifies the parent
  configuration and checks that a new PID owns the DHCPv4 listener.
- [Kea](../configd/lib/gao_sense/configd/kea_live.ex) requires both stock services
  disabled. It checks process ownership and a live lease query before success.

The watchdog checks DNS again after DHCP activation. Before and after RA
activation it verifies earlier providers, including Kea6 ownership and
the UDP/547 listener. Each service-only batch commits by recording all
active versions and removing the shared undo file. Clients can observe
intermediate changes. Any failure or process restart before commit triggers
reverse-order recovery. Unknown external edits are preserved. Failure to
verify one restoration leaves the journal in place and blocks new changes,
while the remaining restorations are still attempted.

[Lease views](../configd/lib/gao_sense/configd/lease_view.ex) read the existing
Dnsmasq lease file and Kea control socket through fixed probes. Only approved
operator requests can retrieve normalized IPv4 addresses, MAC addresses,
hostnames and expirations. They never enter the shared monitor snapshot.

The watchdog serializes service commands and profile saves with gateway
trials. A pending trial prevents new service commands from occupying the
writer while its rollback deadline approaches. New mutations require a
durable start record. Recovery can proceed when the audit disk is unavailable.
[Audit entries](../configd/lib/gao_sense/configd/change_audit.ex) survive
reboot independently of the boot-local gateway journal. They omit command
output, addresses, raw configuration, credentials and tickets. The persistent
history is separate from the records needed to complete a rollback.

### Downstream IPv6 and policy history

[IPv6 service deployment](service-ipv6.md) uses separate opt-ins for Kea6
and radvd. The same gateway writer reconciles [delegated routes](delegated-prefixes.md)
only outside pending trials and recovery. The committed profile fixes the
interface and aggregate. Local bindings select the next hop and Kea supplies
the prefix and lifetime. FreeBSD bounds each forwarding entry's lifetime
even during a watchdog outage. A separate supervised sampler can publish
[short-lived reports](action-migration.md) without holding the gateway writer.
The edit socket checks operator credentials separately for each live read
of a PF, XML policy or Unbound result. It checks the local permission and
installed definition before and after the probe.

The drift sampler observes IPv6 daemon owners as well as file contents.
An administrator can separately grant [one restart](service-ipv6.md#one-shot-recovery-after-process-exit)
of a specific deployed file for this boot. Only the serialized gateway
writer can consume a grant. A pending trial or recovery blocks the attempt.

The [managed policy checkpoint](policy-history.md) stores up to eight full
programs in GPF2 format. Reads support GPF1. A historical policy goes through
current compilation, drift checks and a timed trial before confirmation.

### Coordinated gateway trials

The [bundle coordinator](../configd/lib/gao_sense/configd/gateway_bundle.ex)
prepares an ordered [network batch](../configd/lib/gao_sense/configd/network_batch.ex),
an optional portable policy and up to three saved profiles against one XML
snapshot. The [dependency graph](network-order.md) orders gateway and
route changes, PF and supported service groups before validation. The
same policy and private profiles must resolve identically against the
projected assignments. The review binds the gateway revision, both XML
hashes, ordered steps and prerequisites, prepared operations, kernel
baselines and service digests.
The authenticated trial repeats preflight. Only the ticket digest stays in
the writer's memory.

The [progress file](../configd/lib/gao_sense/configd/bundle_journal.ex)
tracks the attempted network prefix and whether PF activation was attempted.
The service journal records each daemon separately. Until confirmation,
the operator can observe intermediate kernel and service states while the
appliance XML and confirmed PF checkpoint stay unchanged. Cancellation,
deadline expiry or a failed step restores services, the anchor and the
attempted network operations in reverse order. Unknown state blocks further
writes. The writer still tries to restore independent members.

Confirmation rechecks installed definitions, kernel state, profile ownership
and daemon health. Under the native XML lock the writer regenerates the edits,
saves a private preimage and syncs the publication intent with the PF programs.
The atomic XML rename commits the bundle. The writer then publishes the
PF checkpoint and seals active service profiles. A lost response can leave
these final steps unfinished.

On restart resolve the intent before independent service recovery. The old
XML digest permits rollback. The new digest requires completing publication.
An unrelated digest needs operator investigation. After a cold boot the kernel
is rebuilt by OPNsense and the durable intent remains available even when the
boot-local trial journal is gone. Until reconciliation completes the stock PF
parent must provide adequate protection on its own.

### Network transactions

The root-only gateway service runs a third BEAM process with distribution
disabled. Its private socket is separate from the Configd listener. It
accepts one operation and one expected revision at a time. A separate
[edit listener](../configd/lib/gao_sense/configd/edit_control.ex) can be
enabled for the console UID. The root-owned parent directory prevents
socket replacement. The root process authenticates a distinct operator
password on edit requests and private reads. The only password-free frame
on this UID-restricted socket returns a bounded projection of service events
to the shared LiveView poller. It excludes caller details, private profile
content, credentials and leases. A web session retains the opaque trial ID
server-side and must supply a fresh approval to confirm or cancel.
Ordinary Configd, remote API and demo sessions have no edit capability.

The [drift sampler](../configd/lib/gao_sense/configd/gateway_drift.ex)
runs one monitored read worker at a time. A 25-second deadline bounds a
sample. Probes use fixed reads outside the writer lock. The worker rechecks
the XML bytes before returning. The writer discards a pending observation
when a trial begins, including trials cancelled at the same revision.
Only the root CLI and separately authenticated edit requests can read
[the bounded result](../configd/lib/gao_sense/configd/drift_report.ex).
The sampler cannot trigger repairs. The existing PF checkpoint recovery
continues to operate independently.

[Runtime repair](../configd/lib/gao_sense/configd/gateway_repair.ex) uses
only a kind and a target from the caller. The watchdog resolves the original
VLAN, bridge, failover LAGG, static route or IPv4 alias from XML, then runs the normal ownership
and dependency checks in memory. Static IPv6 addresses have no row UUID.
Their authority is a unique enabled XML assignment with a literal /64,
subject to the static edit restrictions and duplicate address detection. The network adapter must observe absence.
A digest binds the watchdog revision, source bytes, operation and live
baseline. Staging repeats the lookup and checks. Confirmation holds the
XML lock while validating the trial and committing the boot-local journal.
No XML write or persistent recovery intent is needed. The previous absence
is restored on cancellation, timeout or a watchdog restart during the trial.
A conflicting live state blocks further writes until verified recovery.

The [writer](../configd/lib/gao_sense/configd/gateway.ex) saves an
[undo record](../configd/lib/gao_sense/configd/gateway_journal.ex) before
any kernel change. The [runtime adapter](../configd/lib/gao_sense/configd/gateway_adapter.ex)
handles secondary IPs and dedicated PF tables. The
[network adapter](../configd/lib/gao_sense/configd/network_adapter.ex)
also recognizes interrupted address swaps and VLAN renames. Both verify
the live state before returning the one-time ticket. Recovery tolerates a
target already restored to its original state.

For a `persist` trial, the journal contains the operation and two SHA-256
digests of the source and intended XML. Both XML documents stay out of the
journal, history API and console. On confirmation, the watchdog takes the
native file lock, regenerates the edit, syncs a private backup and a
private temporary file on the same filesystem, verifies the kernel and
definition again, then journals publication intent. Rename is the commit point. After
syncing the directory it finalizes the boot-local revision.

On FreeBSD a rename can be followed by a delayed change to the inode's
status timestamp. When only `ctime` advances before intent, the writer
requires a second stable read of the same inode, bytes and metadata.
After intent even a `ctime` change stops publication.

If intent fails or a deadline expires after backup, an identical retry
can reuse the newest private preimage. This requires a single-link file
owned by the expected UID, mode 0600 and byte-for-byte equality. A
different image advances the serial. The directory retains the newest
16 copies. Reusing a backup never skips a lock, source or deadline check.
[Transaction tests](../configd/test/network_transaction_test.exs)
exercise 192 consecutive publications, 18 failed journal callbacks,
permission changes and replacement of the locked inode.

| Pending state when the watchdog restarts | Recovery |
| --- | --- |
| Ordinary trial, no publication intent | Undo the kernel change even if another writer has edited XML |
| Publication intent, original XML | Undo the kernel change |
| Publication intent, intended XML | Finish the revision without replaying the mutation |
| Publication intent, unknown or unreadable XML | Block new trials and retry observation, leaving the files untouched |

Separate service supervision protects the trial from web and Configd
restarts. The journal in `/var/run` is boot-local. It cannot guarantee
recovery from host failure or a lost journal. OPNsense can keep open
descriptors to an older inode across atomic rename. Exclude concurrent
writers, reload configuration consumers and verify the result in a
disposable appliance before using this path elsewhere.

## Managed PF transactions

A draft contains logical interface IDs and typed values. Phoenix can export
a complete replacement for the managed anchor. The local compiler binds it
to current XML, expands static aliases without mutable tables, bounds the
expansion and checks the generated policy with `pfctl -nf`. The operator
reviews the file and submits its SHA-256 along with the gateway revision.

The [adapter](../configd/lib/gao_sense/configd/pf_anchor.ex) rebuilds the
candidate and compares bytes, verifies the three parent call sites and
requires an empty anchor on first use. Every later admission compares the
active filter and translation rules to the last confirmed canonical digest.
Both the previous and next programs reside in private, content-addressed
files. The journal records their hashes before one anchor-specific pfctl
load. Numeric dry-run output and the filter and translation readbacks
must agree. Unknown live changes block further work until recovery is safe.

A timeout, cancellation or watchdog crash restores the old anchor if the
observed state matches the trial. Confirmation retains the previous
snapshot even when 16 later network edits roll the visible history.
Restoring it starts another trial. Existing connections may survive a
policy change. Always verify with fresh connections.

With persistence enabled, the stock plugin callback registers the three
fixed anchor call sites. The watchdog journals confirmation intent, syncs
a private checkpoint containing the current and previous programs, and
publishes it by rename. On restart a matching checkpoint completes the
interrupted confirmation. An older one triggers rollback. Unreadable or
inconsistent state blocks admission. The journal and revision are still
boot-local. Only confirmed policy programs cross a reboot.

After startup and periodically the watchdog checks the installed action,
recompiles the approved input with the current interface assignments and
compares the numeric PF dry run. It can refill an empty anchor under the
current hooks. If a stock reload empties the anchor during a trial, rollback
also checks the checkpoint against both the source and kernel digests of
the trial's predecessor. It keeps the journal pending until the confirmed
rules are back. It leaves unknown nonempty rules untouched. There may be
an interval before the policy returns after boot or reload. The stock
parent policy must be safe on its own throughout that interval.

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
FreeBSD. The [OPNsense boot lab](opnsense-lab.md) uses the exact same
package in a fresh QEMU guest. Firmware upgrades and hardware drivers
need separate validation.

The [remote deployment](console.md) can remain on a separate host. Its
optional ACL extension provides API privileges only. The native plugin
requires neither the ACL extension nor a separate management host.

Before enabling more writes, test the API and privilege boundaries on a
disposable OPNsense VM. Verify that forwarding, the stock GUI and console
continue working through BEAM restarts, disconnection and appliance reboot.
The [VNET management test](../test/freebsd/gateway_checks.sh) uses
a separate peer and a real TCP listener to check management reachability
before and after loss of the confirmation channel. It also verifies VLAN
and routed traffic changes, bridge membership, LAGG MAC restoration and
TCP access on a persistent alias. It removes a static IPv6 address and an
IPv6 route separately and checks the recovery and cancellation paths over TCP. A [second VNET test](../test/freebsd/pf_preview.sh)
checks user filters, outbound NAT and port forwarding using isolated peers.
Changing one port alias must update both the redirect and its filter permit. The [local trial](policy-lab.md) is an experiment
and has no authority over the appliance.

See the [OPNsense API guide](https://docs.opnsense.org/development/how-tos/api.html),
[core API](https://docs.opnsense.org/development/api/core/core.html) and
[OPNsense architecture](https://docs.opnsense.org/development/architecture.html).
