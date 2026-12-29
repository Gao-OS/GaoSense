# Remote management over HTTPS

For local operation without API credentials, use the [native plugin](../opnsense/sysutils/gaosense).

Use a disposable OPNsense 26.7 lab appliance, a trusted management host and
an independent console path. The web endpoint binds to IPv4 loopback. The
browser connects locally or through an SSH tunnel to the same loopback port.
Keep the original OPNsense web interface available.

## Monitor

Create a dedicated API account. The [optional ACL plugin](../opnsense/sysutils/gaosense-acl)
provides exact privileges for the two monitoring paths. Inspect inherited
group access as well. The stock firmware and service privileges include
other operations. OPNsense ACLs match URI patterns and do not enforce verbs.
To enforce GET-only traffic for monitoring keys, use a trusted method-filtering
intermediary and prevent direct access around it.

Inject the following variables into the service process at runtime. Keep
credentials out of source, command arguments, browser settings and shell history.

| Variable | Purpose |
| --- | --- |
| `OPNSENSE_URL` | HTTPS origin such as `https://gateway.example.net:8443`, with no path or credentials |
| `OPNSENSE_KEY`, `OPNSENSE_SECRET` | Dedicated monitoring account for the two GETs |
| `OPNSENSE_CA_FILE` | Optional PEM file for the issuing CA. Otherwise use the OS trust store |
| `GAOSENSE_CONSOLE_PASSWORD` | Separate password of at least 16 bytes for the local `operator` login |
| `GAOSENSE_PORT` | Optional console port, default 4080 |
| `GAOSENSE_LOCAL` | Leave unset for API mode. The native plugin sets this to 1 |
| `GAOSENSE_CONFIGD` | Leave unset. The native plugin can set this to 1 with `GAOSENSE_LOCAL=1` to use the separate daemon |
| `GAOSENSE_DEMO` | Leave unset. Setting to 1 selects unauthenticated, fixture-only mode |

The appliance must present a certificate trusted by the selected CA, with a
DNS name or IP SAN matching the URL. There is no insecure switch. A self-signed
leaf may fail validation. Use a certificate issued by a trusted CA.

From `console/`, run `mix deps.get --check-locked` followed by `mix phx.server`.
For a release built on the same target OS and architecture, use the commands below.

```sh
MIX_ENV=prod mix release
PHX_SERVER=true RELEASE_DISTRIBUTION=none _build/prod/rel/gao_sense_web/bin/gao_sense_web start
```

Browse to [127.0.0.1:4080](http://127.0.0.1:4080/) and sign in as `operator`.
The local console uses HTTP Basic authentication over loopback. Never forward
this HTTP listener to a LAN or WAN. Sessions are invalidated on restart.

| Request | Fields used |
| --- | --- |
| `GET /api/core/firmware/status` | `product.product_version` |
| `GET /api/core/service/search` | `rows` with service names, instance IDs, descriptions, running and locked indicators |

A partial page, invalid response or failed request leaves the last complete
snapshot marked stale. Read responses are checked against a 2 MiB limit after
the HTTP client receives them. Treat the appliance as a trusted upstream.

## Optional NTP operation

Leave this disabled for monitoring. To test it, create a second user with
only the exact `api/core/service/restart/ntpd` privilege. Set
`OPNSENSE_ACTION_KEY`, `OPNSENSE_ACTION_SECRET` and
`GAOSENSE_ENABLE_NTP_RESTART=1` in the service environment. The application
rejects reuse of the monitoring key. Verify user separation on the appliance.

A restart may briefly interrupt time synchronization. First test **Cancel**.
For an intentional lab restart, check the target and type `ntpd` to confirm.
The only command is `POST /api/core/service/restart/ntpd` with an empty JSON
object. A successful API acknowledgement means OPNsense accepted the request.
Verify actual service health and process lifecycle separately before retrying
an uncertain outcome. Disable the flag and revoke the action key when done.

Upstream source for [firmware status](https://github.com/opnsense/core/blob/48ca8f6ecebc48f008502ae357315ab1094d610a/src/opnsense/mvc/app/controllers/OPNsense/Core/Api/FirmwareController.php)
and [service dispatch](https://github.com/opnsense/core/blob/48ca8f6ecebc48f008502ae357315ab1094d610a/src/opnsense/mvc/app/controllers/OPNsense/Core/Api/ServiceController.php).

## Local network and firewall changes

The **Changes** tab requires the delegated native console or demo mode.
The remote HTTPS monitor has no access to these controls. Follow the
[local operator setup](../opnsense/sysutils/gaosense#gateway-bundles)
before using a disposable appliance. Keep a separate recovery console open.

Under **Network**, queue up to eight operations in the order they should run.
**Deployment** separates current assignments from proposed changes. A trial
can include a firewall draft and saved service profiles. Leave **Saved
profiles** at **None** for a network-only change.

| Operation | Inputs and limits |
| --- | --- |
| Bridge | Choose two distinct, unnumbered OPT ports and a name from `bridge0` to `bridge999`. |
| Failover LAGG | Choose two unassigned, unnumbered physical ports and a name from `lagg0` to `lagg999`. Order the primary before the standby. |
| IPv4 alias | Enter a `/32` host in the selected interface's static IPv4 subnet. Use one alias per interface in a deployment. |

A shortlist in the browser cannot establish that a port is safe to use.
The watchdog checks the live devices, assignments and XML again. Use isolated
links. Newly created bridges and aggregates stay down for the trial and can
come up after a later configuration reload.

![Draft links and member roles in a sample deployment](images/deployment.png)

Under **Firewall**, review the draft counts per interface, then follow each
filter, outbound translation or forward from source to destination. Expand
the aliases on a rule to check its referenced values. Counts describe the
draft, not packet statistics. The managed anchor and stock policy both
affect actual traffic.

[Firewall draft](images/policy.png) · [Mobile deployment](images/deployment-mobile.png)

### Checking configuration drift

With web approvals enabled, open **Changes → Drift** and select **Read
snapshot**. The watchdog checks saved settings against runtime state every
30 seconds. **Request check** starts a new observation. Read again after
it finishes. Each request needs a fresh change password. The page shows
the sample time and revision and discards the report when you navigate away.

Filter changed, unknown and matched resources separately. An unknown state
indicates that the check was inconclusive. A partial report contains at
most 128 rows. Checks pause during pending trials and recovery. Confirm
differences from the recovery console before planning a correction.
Drift inspection does not apply changes.

![Sample drift report](images/drift.png)

[Mobile drift report](images/drift-mobile.png)
