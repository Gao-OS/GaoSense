# GaoSense on OPNsense

The deployment target is OPNsense 26.7. Keep the appliance bootable, usable
and recoverable when the management host and the BEAM are offline. The original
OPNsense UI and console remain independent recovery paths.

## Ownership

| Area | Owner |
| --- | --- |
| FreeBSD, interface configuration, routing, PF and NAT | OPNsense |
| Configuration validation, config.xml, service actions and configd | OPNsense |
| Updates, backups, installed plugins and console recovery | OPNsense |
| Poll scheduling, service model, recent observations and command admission | GaoSense on the BEAM |
| Browser session, filters, notifications and confirmation | Phoenix LiveView with Duskmoon Phoenix |

```mermaid
flowchart TD
    Browser["Local browser"] --> Web["Phoenix LiveView"]
    Web --> Monitor["OTP poller"]
    Web --> Action["NTP command gate"]
    Monitor --> Read["HTTPS monitoring client"]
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

## OTP supervision

A single console instance manages one appliance. Phoenix.PubSub, the task
supervisor, poller, NTP command coordinator and endpoint start under a
`rest_for_one` supervisor. The poller starts a monitored task immediately.
Manual refreshes join any current read. A successful result replaces the
snapshot only when both queries succeed. A timeout or failure preserves the
previous timestamp, records a sanitized result and broadcasts stale state.
After each attempt the next poll is scheduled 30 seconds later. The worker
has an eight-second deadline. History is bounded to 12 observations in RAM.

An enabled NTP restart requires typing `ntpd` within 30 seconds. The coordinator
serializes requests across all views, performs a fresh read and requires exactly
one unlocked, running ntpd. It submits one fixed POST over a separate verified
TLS connection without following redirects or automatically replaying a write.
A response can confirm dispatch only. An ambiguous result must be checked at
the appliance. Polling resumes independently. The 30-second cooldown is local
to this process and resets on restart. There is no distributed deduplication
or durable audit log. Run a single instance for this prototype.

## Deployment and next checks

Start with an external unprivileged management host. The optional appliance
package supplies only XML privileges. A future on-box deployment would require
a release built for the matching FreeBSD ABI, with ERTS and native dependencies,
an unprivileged service account and a boot path that does not block OPNsense.
No such on-box package is shipped today.

Before enabling more writes, test the API and privilege boundaries on a
disposable OPNsense VM. Verify that forwarding, the stock GUI and console
continue working through BEAM restarts, disconnection and appliance reboot.
Future network changes need an appliance-side recovery mechanism that survives
loss of the management link. The [local trial](policy-lab.md) is an experiment
and has no authority over the appliance.

See the [OPNsense API guide](https://docs.opnsense.org/development/how-tos/api.html),
[core API](https://docs.opnsense.org/development/api/core/core.html) and
[OPNsense architecture](https://docs.opnsense.org/development/architecture.html).
