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

## Local traffic and service health

In the delegated local console, open **Interfaces** and select a device.
The bars show average receive and transmit rates in bits per second between
successive Configd samples. Each pair spans one observation interval. The
calculation uses the actual elapsed time, including after a change to the
sampling interval. A reread of the same cached sample adds no new bars.
Missing or decreasing counters leave gaps. Enable counters under **Monitor**
if collection is off.

**Service health** shows the last 24 process observations for Unbound,
Dnsmasq and Kea, oldest first. Green, amber and grey mark running, stopped
and unknown states. Hover over a segment for its timestamp. Only direct
changes between running and stopped count as transitions. With web approvals
enabled, a separate line shows the latest deployment or rollback in the
available event feed. Test DNS resolution and DHCP lease allocation separately.

The shared window stays in memory. A failed poll marks it stale and the
first successful poll starts a new window. The remote HTTPS monitor never
reads the local counters or watchdog.

![Sample interface traffic and service history](images/telemetry.png)

[Mobile traffic and service history](images/telemetry-mobile.png)

## Reading local diagnostic reports

Open **Monitor → OPNsense snapshot** in the delegated local console. Search
the imported actions by name or topic. The **Published** label identifies
the [report group and maximum age](action-migration.md#optional-report-snapshots).
**Read** displays the sample source, timestamp and up to 8 KiB of the result.
Reports expire after 30 seconds, except for the five-minute `policy` group.
If a report is unavailable, check the import and ask the operator to publish
a new sample or enable the gateway sampler. **Local firmware cache** uses
the previous package plan. Reading a stored result leaves it unchanged.

For `pf`, `policy` and `unbound` actions, **Live** opens a separate approval
when [Web approvals](../opnsense/sysutils/gaosense#web-approvals) are enabled.
The operator must allow the group locally. Verify the action name and enter
the change password for this read. A successful result shows **Live gateway**.
A failed live read reports an error without substituting a stored result.
See [live report reads](../configd#live-report-reads) for limits.

## Local DNS and DHCP profiles

Open **Manage → DNS & DHCP**. For Unbound, enter an IPv4 address for an A
record or a global unicast or unique local IPv6 address for an AAAA record.
To serve both families, add two rows with the same fully qualified name and
one address of each family. Domain overrides accept IPv4 and IPv6 resolvers.
For stateful DHCPv6, [add an IPv6 pool](service-ipv6.md) to a dual-stack
Dnsmasq profile.

Choose **Kea DHCPv6** or **Router advertisements** to prepare and save
separate IPv6 profiles. Use **Versions** to review and restore their private
revisions. After a local operator [enables live deployment](service-ipv6.md#deploying-independent-ipv6-services),
review either service individually or choose **Joint deployment**.
[Deploy together](service-ipv6.md#joint-deployment) to start DHCPv6
before advertising managed or assisted mode, optionally including Unbound.
Service-only approval deploys immediately. To include an IPv6 gateway,
routes or a managed PF change, review the group in **Changes → Deployment**
for a timed network trial. Saving a draft leaves running services unchanged.

For Dnsmasq or Kea DHCPv4, set **DHCP domain name** to advertise a domain such as
`lan.example.test` to clients. Leave it empty to omit the option. Review
the draft and check the rendered configuration before saving or deploying.
When comparing generated profiles, the console shows changes in the number
of pool addresses and reservations. Capacity counts both endpoints of each
dynamic pool. It does not estimate free leases or include delegated prefixes.

## Service trials

Use **Manage → Service trials** to try a saved DNS, DHCP or router
advertisement profile for up to one minute. First ask the gateway
administrator to [authorize Web trials](templates.md#authorizing-web-trials)
and enable each service. Keep an independent recovery console open.

1. Select a service or ordered group and choose **Compare service files**.
   Check each diff. Every saved profile must differ from the deployed file.
   A new comparison replaces the previous Web review, which expires after
   60 seconds.
2. Choose **Start 60s trial** to activate the reviewed changes. The
   watchdog starts a separate 60-second rollback timer before activation.
   The countdown shows the approximate time left.
3. Verify DNS answers, leases or router advertisements from a separate
   client. Choose **Confirm changes** to keep the deployment or **Roll
   back** to restore the previous files. If monitoring fails, only rollback
   remains available in the view.

Enter the separate change password at each step. Leaving the view discards
the session's ticket. An unconfirmed trial expires automatically. Check
**Manage → Audit log** and gateway status before retrying a lost response.
Rolling back restores the running configuration and keeps the saved drafts.

To remove managed Unbound records and forwarders, obtain the
[additional DNS grant](templates.md#withdrawing-managed-unbound-overrides).
Select **Withdraw Unbound overrides**, then **Review removal**. Check
every deletion before choosing **Withdraw for 60s**. Verify client DNS
before confirming. The saved draft remains available for a later trial.

For an established Kea IPv4 service, save **Static bindings** separately
from pool and DNS edits. With the [reservation grant](templates.md#editing-kea-ipv4-reservations),
select **Edit Kea IPv4 reservations**. Review added, edited and removed
bindings. Check the affected clients after Kea restarts. A conflicting
active lease blocks the change.

### Managed DNS blocks

Start with a deployed Unbound profile. In **Manage → DNS & DHCP**, keep its
records and forwarders unchanged, edit **Blocked domains**, then validate
and save the draft. Up to 16 distinct DNS domains fit within the 4 KiB
profile limit. Each entry blocks the whole subtree for every client of
this resolver. Wildcards, overlapping names, local system domains and
conflicting managed records are rejected.

In addition to the service and Web trial grants, a local administrator
must install a root-owned 0600 file named
`/var/run/gaosense-gateway/enable-dns-blocklist` containing
`dns-blocklist-v1` followed by one newline. Remove this temporary
grant when finished. Under **Manage → Service trials**, choose one of
these operations.

| Operation | Allowed change | Checked action |
| --- | --- | --- |
| **Change one DNS block** | Add or remove one domain | `unbound.dnsblquick` |
| **Replace DNS blocklist** | Replace the full managed set, including clearing it | `unbound.dnsbl` |

Review every domain. Try the change for 60 seconds and verify a blocked
name returns NXDOMAIN and an unrelated record still resolves. The watchdog
checks the running local zones after reload. Cancellation, timeout or a
failed check restores the previous profile and retains the saved draft.
Removing a block permits normal resolution subject to other DNS policies.
Clear the managed list before withdrawing the Unbound profile.

Both operations use local EEx output. They do not download feeds, modify
stock OPNsense lists or execute imported commands. Ordinary immediate
deployments and grouped trials cannot add or remove managed blocks.

## Dynamic IPv6

In the delegated local console, open **Manage → Dynamic IPv6** with
[Web approvals](../opnsense/sysutils/gaosense#web-approvals) enabled.
Enter the separate change password and choose **Read status**. This reads
the watchdog’s last DHCPv6 check without contacting the upstream server.
The page shows the lease deadlines and the preferred and kernel expiry
times for each current and deprecated LAN address. All times are UTC.
**Managed services** identifies the [dynamic service group](wan-services.md).
Check the actual DNS records, DHCPv6 listener and advertisements separately.

Web operations are off by default. Root retains control of the
[WAN client configuration](wan-prefix.md), service grants and LAN selection.
An eligible gateway with a separate [WAN Web grant](wan-prefix.md#web-approval)
offers two operations.
Keep an independent console open. Both take effect immediately without a
rollback timer.

| Review | Effect after confirmation |
| --- | --- |
| **Review refresh** | Run a WAN check. Success resumes automatic checks. The LANs can be renumbered and managed services can restart. |
| **Review withdrawal** | Remove all current and deprecated gateway addresses from the delegated LANs, stop managed radvd and Kea DHCPv6 and remove dynamic gateway AAAA records. Clients may lose IPv6 connectivity. Automatic checks pause until a successful refresh or watchdog restart. |

Review the impact and enter the change password again to confirm.
**Cancel** dismisses the review. Only one WAN approval can be open on
the gateway. A new read replaces it, including a read from another
session. The snapshot clears after one minute or on leaving the tab.
If the review expires or the WAN state changes, read status again.
For an unconfirmed result, inspect the gateway and **Manage → Audit log**
before retrying.

## Downstream IPv6 routes

With [Web approvals](../opnsense/sysutils/gaosense#web-approvals) enabled,
open **Manage → PD routes**. Enter the change password and choose **Read
routes** to see the last check for downstream DHCPv6 prefix delegations.
The read-only snapshot can be out of date. Verify the kernel table locally,
especially after a failed check.

To allow changes in an isolated lab, first [register the downstream
routers](delegated-prefixes.md#register-the-routers). Keep an independent
console open. As root, create `enable-pd-web` in the root-owned mode-0700
directory `/var/run/gaosense-gateway`. Use a regular root-owned file with
mode 0600, one hard link and exactly `pd-web-v1` followed by a single LF.
Remove this file to revoke access. The WAN Web grant is separate.

Read again with an idle gateway and a verified Kea DHCPv6 service. Compare
**Verified routes** with **Matching Kea leases** by prefix, interface and
next hop. The kernel and lease deadlines are in UTC. Router DUIDs and IAIDs
stay on the gateway. Choose an operation and enter the change password
again to confirm.

| Review | Effect after confirmation |
| --- | --- |
| **Review refresh** | Reconcile routes with matching leases and resume automatic checks on success. Withdraw released routes and old next hops. Kernel lifetimes are capped at 180 seconds. Leases with five seconds or less left cannot renew a route. |
| **Review withdrawal** | Remove all managed downstream routes and pause automatic checks until a successful refresh or watchdog restart. Downstream routers may lose connectivity. |

Both operations take effect immediately without a rollback timer. They
leave Kea leases, WAN delegation and `config.xml` unchanged. The gateway
allows one route review at a time for up to 60 seconds. A new read in any
session, an approval attempt or a watchdog restart invalidates it. Before
applying, the gateway rechecks the grant, revision, router bindings, active
profile, matching leases and ownership of the saved routes. If the review
expires or changes, read again. A failed operation may have changed some
routes. Inspect the kernel table and **Manage → Audit log** before retrying.

## Local network and firewall changes

The **Changes** tab requires the delegated native console or demo mode.
The remote HTTPS monitor has no access to these controls. Follow the
[local operator setup](../opnsense/sysutils/gaosense#gateway-bundles)
before using a disposable appliance. Keep a separate recovery console open.

Under **Network**, queue up to eight operations in your preferred order.
**Deployment** separates current assignments from proposed changes. A trial
can include a firewall draft and saved service profiles. Leave **Saved
profiles** at **None** for a network-only change.

| Operation | Inputs and limits |
| --- | --- |
| Bridge | Choose two distinct, unnumbered OPT ports and a name from `bridge0` to `bridge999`. |
| Failover LAGG | Choose two unassigned, unnumbered physical ports and a name from `lagg0` to `lagg999`. Order the primary before the standby. |
| IPv4 alias | Enter a `/32` host in the selected interface's static IPv4 subnet. Use one alias per interface in a deployment. |
| IPv6 gateway | Choose a unique `GS_` name and a next hop on a directly connected `/64`. Queue dependent routes in the same deployment. |
| Static IPv6 route | Queue a canonical network from `/16` through `/124` and its gateway address. Overlapping destinations are rejected. |

Static IPv6 addresses use individual trials. Enter a global unicast or
unique local host in lowercase compressed notation with `/64`. To add
one, select a physical port without an existing global or unique local
address. To change one, stay within its current prefix. To remove it,
supply the exact current address. The trial leaves link-local addresses
alone. Approve and verify the change before queuing routes on that subnet.

A shortlist in the browser cannot establish that a port is safe to use.
The watchdog checks the live devices, assignments and XML again. Use isolated
links. Newly created bridges and aggregates stay down for the trial and can
come up after a later configuration reload.

Expand an interface in **Network topology** to see proposed link membership
and direct references in the firewall draft. Under **Deployment**, firewall
references appear only when replacing the anchor. They include interface,
source, destination and translation fields that name the assignment or its
IP. Literal addresses and alias members do not imply interface ownership.

Select a numbered change to focus its queue entry. **Next hops** groups
routes and gateways by exact address. Choose **Reorder gateways and routes**
to see the [execution order](network-order.md) early. Reviewing the deployment
also sorts the queue, placing each gateway addition before its routes and
each gateway deletion after its last route. Resolve opposing changes on
the same next hop manually. With no queued gateway, verify the existing
next hop on the appliance.

Check **Execution order** and each step's prerequisites before approval.
The queue numbers and downloaded JSON follow this order. The live console
checks the watchdog's plan against the reviewed steps. Editing the queue
invalidates the review and any pending approval.

![IPv6 route queued before its gateway and direct LAN references](images/topology.png)

[Mobile topology](images/topology-mobile.png) · [Bridge and LAGG membership](images/deployment.png)

### Reopening a confirmed firewall policy

Under **Changes → Firewall**, check gateway status with Web approvals enabled.
[Persistent policy mode](policy-history.md) adds **Browse versions** beside
**Read confirmed policy**. The newest entry is current. The list shows a
digest prefix and counts for aliases, filters and both kinds of translation.
An empty anchor or a policy generated from XML has no editable draft.

Select a portable version, enter the operator password again and choose
**Open selected version**. Inspect the full SHA-256, the JSON and any
conflicting rules. **Replace draft** is local to this browser session.
Review and check the draft again before starting a trial. Reopening a
version never starts a firewall load. Changes to the imported interface
assignments can invalidate an old preview.

### Reviewing firewall order

Under **Firewall**, review the draft counts per interface, then follow each
filter, outbound translation or forward from source to destination. Expand
the aliases on a rule to check its referenced values. Select a number in
**Filter order** to jump to its rule. An exclamation mark means an earlier
quick rule covers every match. The console distinguishes redundant entries
from entries with conflicting actions. For example, blocking a client
network before allowing a host in it prevents that exception from taking effect.

Select **Move rule** to put an exception before its covering rule. Check
all intervening entries, since the change can affect their priority too.
**Undo last draft change** restores the previous draft once. Both actions
invalidate prior review and approval. Neither changes the running firewall.

Checks compare one earlier filter at a time. They use interface, address
family, protocol, IP and CIDR containment, ports and static alias values.
Dynamic interface references match only the same reference or a wildcard.
Partial overlaps and coverage spread across several earlier rules can go
unreported. Stock rules, translations and existing states also affect
actual traffic.

![A host exception below a network block in a sample draft](images/policy-order.png)

[Mobile filter order](images/policy-order-mobile.png) · [Firewall draft](images/policy.png) · [Mobile deployment](images/deployment-mobile.png)

### Inspecting aliases and translations

With persistent policy enabled, **Aliases → Compare saved aliases** opens
the [independent library](policy-history.md#independent-alias-library).
Review its differences before replacing the draft aliases or saving the
complete draft set. Only the separate PF trial changes live traffic.

Choose **ICMP** for IPv4 or **ICMPv6** for IPv6. The editor keeps the port
at `any` for those protocols. Specific ports require TCP or UDP.

Expand **Used in** on an alias to jump to each dependent entry. The editor
lists affected fields before saving. Renaming an alias rewrites all of its
references in the draft. Removing a referenced alias or changing it to an
incompatible type or size fails validation.

TCP and UDP filters and outbound NAT match source and destination ports.
Use a single port, an inclusive range such as `8000:8010`, a port alias or
`any`. The optional forward source port uses the same syntax. **Preserve
original** keeps the source port during outbound NAT. Clients sharing an
address can then compete for the same translated connection.

Outbound NAT and forward targets accept an IPv4 host alias containing one
address. Forward one port or [map two equal-length ranges](policy-history.md#portable-port-matching-and-translation).
The order buttons show resolved targets and ports, while exported JSON
retains alias names. Include a separate inbound permit for the translated
destination and port.

The console checks outbound NAT and forward order separately. An earlier
entry with a covering match can make a later translation redundant or send
the traffic to a different target. Inspect the warning on import, during
editing and under **Deployment**. Use **Move NAT** or **Move forward** to
prioritize an exception and review the resulting order. As with filters,
partial overlaps can go unreported.

![Alias impact and competing redirects in the firewall draft](images/policy-translations.png)

[Mobile alias and translation review](images/policy-translations-mobile.png)

### Testing a packet against a draft

Under **Changes → Firewall**, add at least one filter rule, then select
**Test a packet** in the managed policy panel. The check runs in this
LiveView session. It sends no packets and makes no Configd request.
Only rows already in the draft participate. Save the row being edited or
finish replacing an imported draft before testing it.

Choose an ingress, enter two IPv4 or two IPv6 host addresses and pick
TCP, UDP or ICMP. Supply both ports for TCP or UDP. Choose an assumed
egress to check outbound NAT, or leave **Skip NAT** selected. The console
never infers a route. Select **Check packet** and follow the numbered
links to inspect the matching entries.

1. A matching IPv4 port forward rewrites the destination before filtering.
   For example, with a WAN address of `198.51.100.1`, forwarding
   `9442:9444` to `192.168.1.2` on `8442:8444` maps an incoming connection
   on `9443` to `192.168.1.2` on `8443`.
2. The first matching inbound quick rule determines the draft's result.
   In the example, check the permit for the translated host and port.
   **No match** leaves the decision to the parent policy.
3. After a pass, the first matching NAT entry on the selected egress
   shows the translated source. A static port preserves the original
   source port. With automatic translation PF selects the port at runtime.

The check resolves literal CIDRs, host, network and port aliases, and
interface addresses such as `wanip` from the current snapshot. Interface
networks such as `lan` need a prefix length that the snapshot does not
provide. **Uncertain** marks the first unresolved match that could change
the outcome. The check also reports uncertainty when a NAT target has no
unique primary address. Parent rules, existing states and actual routing
can change live traffic. Verify connectivity independently during a trial.

Changing the packet or editing a draft row clears the old result. Leaving
the firewall editor, closing the test or receiving a changed interface
snapshot also clears the sample packet. Testing never starts a trial or
changes an approval.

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

### Restoring a missing resource

In the delegated local console with web approvals enabled, **Review repair**
appears for a single identifiable missing VLAN, bridge, failover LAGG,
IPv4 alias, static IPv6 address or IPv4 or IPv6 route in a complete drift
report. A restored bridge or aggregate starts down. Check both member ports
and the LAGG primary before confirming. For IPv6, verify the saved /64 on
the physical interface or the exact route prefix, gateway and outgoing
device. An existing resource with different settings, a partial report or
an inconclusive observation cannot start a repair.

1. Select **Review repair** and verify the resource, saved settings and time.
2. Enter the separate change password and choose **Check repair plan**.
   The watchdog checks the current revision, ownership and runtime state.
   The page discards a plan that differs from the selected observation.
3. Review the returned digest. Authorize **Start 60s trial** separately.
   The watchdog rechecks the plan before changing runtime state.
4. Check connectivity and the restored resource from a second session.
   Enter the change password again and choose **Confirm change** or
   **Roll back**. Leaving the browser disconnected lets the timer expire.
   Keep an independent console available and verify the final state.

The ticket remains in the original LiveView. An unexpected reply or lost
connection calls for checking the appliance before another attempt. No
repair starts automatically. Request a new check after the trial ends.

![Sample repair plan before the timed trial](images/repair.png)

[Mobile repair plan](images/repair-mobile.png)
