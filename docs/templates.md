# EEx templates and service trials

The gateway watchdog runs timed trials of five compiled service templates.
Start a trial from the root CLI or through a separately authorized local
Web console. The Configd template actions and `gaosense-template` operate on
private rc and service files. These paths leave installed Jinja templates and boot
policy alone.

## Timed service deployment

Use a disposable gateway with an independent console. A trial **changes
running services immediately**. The gateway can activate one saved EEx
profile or an ordered group without editing XML, routes or firewall rules.

| Service | Managed files |
| --- | --- |
| `unbound` | `/usr/local/etc/unbound.opnsense.d/gaosense.conf` and `/var/unbound/etc/gaosense.conf` |
| `dnsmasq` | `/usr/local/etc/dnsmasq.conf.d/gaosense.conf` |
| `kea`, `kea6`, `radvd` | `/usr/local/etc/gaosense-services/<service>/active.conf` |

1. Follow the [service prerequisites](../opnsense/sysutils/gaosense#coordinated-deployment)
   and [IPv6 restrictions](service-ipv6.md#joint-deployment). Save each draft
   using **Manage → DNS & DHCP** or `gaosense-gateway profile_plan NAME` and
   `gaosense-gateway profile_publish NAME SHA256` with the same JSON on stdin.
   Each draft must differ from its deployed predecessor. Each service needs
   its own root-owned mode 0600 `enable-live` file.
2. As root, run `gaosense-gateway status` and take the current `revision`.
   Use `gaosense-gateway template_plan REV GROUP`. For `GROUP` use one name
   from the table or exactly `unbound,dnsmasq`, `unbound,kea`, `kea6,radvd`
   or `unbound,kea6,radvd`. Managed and assisted RA require a matching Kea6
   profile. Check each `previous` and `content` value. Kea adapters add
   fixed runtime settings when installing the validated profile.
3. Run `gaosense-gateway template_trial REV SHA256 GROUP` with the reviewed
   digest. The gateway re-renders the saved inputs and verifies the revision,
   XML, installed action definitions, service context and old and new bytes.
   The **60-second window includes activation**. Keep the returned `id`
   private and check `remaining_ms`. Test DNS, leases or advertisements
   from an independent client as appropriate.
4. Run `gaosense-gateway confirm ID` while the window is open, or
   `gaosense-gateway cancel ID` to revert. Confirmation rechecks the
   drafts, services and permissions and takes the native XML lock.
   Check `status`, `history` and `audit` before retrying a lost reply.
   Remove the live markers when finished.

The watchdog records each predecessor in the private `transaction.json`
before changing that service. Failed activation, failed confirmation checks,
cancellation, expiry or a writer crash before commit triggers reverse-order
restoration. Private drafts remain available. A successful confirmation
persists all `deployment.json` records before removing the undo file.
After this commit point recovery finishes recording the gateway revision.
History includes the service group and digest. It omits profile contents.
If a service has drifted or restoration cannot be verified, `recovery_required`
blocks additional trials. Preserve the journals and inspect the services
locally. A rollback cannot recall leases or advertisements already received
by clients.

### Authorizing Web trials

With [Web approvals](../opnsense/sysutils/gaosense#web-approvals) enabled
and the service prerequisites above met, root can grant access by creating
`/var/run/gaosense-gateway/enable-template-web`. Use a regular root-owned
mode 0600 file with one hard link inside the root-owned mode 0700 watchdog
directory. Its exact contents are `template-web-v1` and a single LF.
Remove the file when finished. The grant is independent of WAN and PD
permissions. It also gates reading service files through this trial view.

Open [Manage → Service trials](console.md#service-trials). Each comparison
replaces the watchdog's last Web review. The one-use proof expires after
60 seconds and binds the ordered group, gateway revision, digest and
permission file. An activation attempt consumes the proof. The watchdog
rebuilds the plan and rechecks authorization before staging. Replacing or
removing the grant invalidates the review and blocks confirmation.
An authorized operator can still roll back a pending Web trial.

The edit socket accepts `template_review` and `template_apply` with the
change password. The CLI's `template_plan` and `template_trial` remain
local to root. Each channel can confirm or cancel only its own service
trials. Neither the proof nor the trial ticket is included in the page,
history or audit log. Losing the session leaves automatic rollback in
effect for any unconfirmed trial.

### Editing Kea IPv4 reservations

An initial deployment can include reservations. Once the independent
Kea DHCPv4 service is deployed, all ordinary profile deployments,
network bundles and template trials must preserve its bindings.
Use the dedicated Web operation for any addition, removal or edit.

1. Keep Kea enabled for live deployment and enable Web trials. As root,
   create `/var/run/gaosense-gateway/enable-kea-reservations` with the
   ownership, mode and link restrictions of `enable-template-web`.
   Its exact contents are `kea-reservations-v1` followed by a single LF.
2. In **Manage → DNS & DHCP**, start from the deployed profile. Edit
   **Static bindings** and save the draft. Use at most 16 unique MAC
   addresses, hostnames and IPv4 addresses outside the dynamic pools.
   Keep every other setting unchanged. The watchdog rebuilds both
   versions using the current XML and checks `template.reload`,
   `kea.start` and `kea.restart` against the installed definitions.
3. Select **Manage → Service trials → Edit Kea IPv4 reservations**.
   Compare the generated files and start the 60-second trial. Kea
   restarts. Verify the intended offer from an independent client
   before confirming. Remove the grant when finished.

The watchdog checks active leases at review, application and confirmation.
It refuses an unavailable or truncated snapshot (more than 128 active
leases), an unidentified MAC, or a lease touching an edited MAC or IP
unless the proposed binding already matches that pair. Let conflicting
leases expire before retrying. These checks are snapshots and cannot
reserve the lease database against concurrent DHCP requests.

The audit target is `kea.reservations`. Losing either grant prevents
confirmation. Cancellation, expiry or a pre-commit crash restores the
previous deployment and leaves the draft available. Rollback cannot
recall an issued lease. Neither the stock Kea configuration nor the
lease database is edited by the watchdog.

### Editing Kea IPv6 reservations

Use the independent Kea DHCPv6 service on a static LAN or OPT /64.
Start with an empty binding list so the gateway can verify the running
service and its lease database before any address is reserved. Existing
profiles with no reservations render exactly as before.

1. Enable live deployment for `kea6` and Web trials. Root must also
   create `/var/run/gaosense-gateway/enable-kea6-reservations` with the
   same ownership and mode as `enable-template-web`. Write exactly
   `kea6-reservations-v1` followed by one LF. The IPv4 grant is separate.
2. Under **Manage → DNS & DHCP → Kea DHCPv6**, edit **Static IPv6
   bindings**. The optional `reservations` list accepts up to 16 rows
   within the 4 KiB profile limit. Each contains a `duid` (4–128 hex
   octets separated by colons), an `address` outside the dynamic pool
   and a single-label `hostname`. Each value must be unique. The editor
   reserves one IA_NA address per DUID. The DNS server, router, virtual
   IPs and imported reservations are excluded. Save the draft without
   changing other settings, including delegated prefixes.
3. Choose **Manage → Service trials → Edit Kea IPv6 reservations**.
   Review each DUID and address change. Start the 60-second trial,
   check the client's offered address and confirm or roll back.
   Remove the grant when finished.

The gateway queries `lease6-get-all` at review, before activation and at
confirmation. It rejects an unavailable or incomplete snapshot, more than
128 active address leases or a conflicting active DUID or address.
A lease matching the new DUID and address can be confirmed. Prefix
delegation leases are independent. The live lease identifiers stay inside
the writer. The audit target is `kea6.reservations`. A rollback restores
the deployed configuration and keeps the saved draft. It cannot recall
an address already leased during the trial.

### Withdrawing managed Unbound overrides

This Web operation covers the GaoSense Unbound portion of `dns.reload`.
It removes only the startup and chroot copies of `gaosense.conf` listed
above, checks the configuration and reloads Unbound. XML, system resolver
files, other services and the saved draft stay intact. The watchdog
requires the installed `dns.reload`, `unbound.restart` and `template.reload`
Action definitions to match their supported contracts. Both copies must
match the active deployment, and the saved draft and deployed version
must be reproducible. A managed WAN dependency can block this operation.

1. Enable Web trials and Unbound as described above. Root must also
   create `/var/run/gaosense-gateway/enable-dns-withdraw` with the same
   ownership, mode and link restrictions as `enable-template-web`. Write
   exactly `dns-withdraw-v1` followed by one LF.
2. In **Manage → Service trials**, select **Withdraw Unbound overrides**.
   Choose **Review removal** and inspect the deleted records and forwarding
   rules. Local clients may depend on these answers.
3. Choose **Withdraw for 60s**. The watchdog verifies localhost resolution
   and checks for leftover managed records and forwarders. Check client
   resolution independently. Choose **Confirm changes** to keep the
   removal across restarts or **Roll back** to restore the active version.
   Each step requires the change password. The audit target is
   `unbound.withdraw`.
4. Remove the extra grant when finished. Removing either Web grant
   prevents confirmation. Cancellation, expiry or a pre-commit crash
   restores the previously deployed files even if the draft differs.

After confirmation, use the ordinary Unbound comparison and trial to
redeploy. Review the saved draft first. If it differs from the removed
version, restore the desired revision before starting that trial.

## Installed template inventory

`template.list` walks `/usr/local/opnsense/service/templates` and returns
sorted rows such as `OPNsense/Monit [2]`. The count includes distinct source
keys from `+TARGETS` and `+TARGETS.D/*.TARGET`. Strict entries count, duplicate
source keys count once, and different sources sharing a destination count
separately. Nested modules and empty directories are included. Target paths,
cleanup expressions and template contents stay off the socket.

A missing installation returns an empty list. Unsafe or unreadable trees fail
the whole read. Limits are eight directory levels, 8,192 entries, 512 modules,
256 overlay entries per module, 64 KiB per manifest and 1 MiB of manifests
in total. The inventory covers installed plugins as well as core modules.
Listing a module gives it no execution rights.

## Compiled rc targets

The release embeds twelve [EEx templates](../configd/priv/templates) for the
twelve rc.conf.d files and two companion files in both pinned core trees. The presence of
`/usr/local/opnsense/scripts/kea/setup.sh` selects the newer layout for
Kea and supervised Suricata. The 26.7 layout uses `pluginctl -c kea_sync`
and daemonized Suricata. The same distinction selects the Flowd source,
`127.0.0.1` for the newer layout and `0.0.0.0/0` for 26.7. Both layouts
listen on loopback. No script runs. Review these files in preview
if the appliance mixes versions.

| Namespace under OPNsense | Bundle files | Condition |
| --- | --- | --- |
| Captiveportal | `captiveportal` | Any enabled zone |
| Dnsmasq | `dnsmasq` | Legacy enable flag |
| Hostdiscovery | `hostwatch` | Enable, promiscuous mode, IPv4 and IPv6 expiry, assigned interfaces and private exclusions |
| IDS | `suricata` | Enable, verbosity, pcap interfaces, netmap or divert mode with up to 16 listeners |
| IPFW | `ipfw` | Any enabled zone or enabled shaper rule |
| Kea | `kea`, `keactrl.conf` | rc startup checks assigned interfaces. The control file uses independent switches for DHCPv4, DHCPv6, DDNS and the control agent. |
| Monit | `monit` | General enable flag |
| Netflow | `netflow`, `flowd`, `flowd_aggregate`, `flowd.conf` | Capture interfaces and targets for Netflow, collection flag for both Flowd rc files and layout-specific Flowd source |
| Shaper | `dnctl` | Any enabled pipe |
| Syslog | `syslog_ng` | Fixed stock values |

The socket accepts `template.reload` or `template.cleanup` with one namespace
such as `OPNsense/Kea` or `OPNsense.Kea`. For a subset, pass a single
comma-separated selector such as `OPNsense.Monit,OPNsense.Kea`. Up to ten
distinct IDs are accepted, in order, with no spaces, repeated IDs, mixed-in
wildcards or empty elements. The literal selector `OPNsense.*`
selects exactly the fourteen compiled files. No pattern or path lookup is
performed. Reload uses the **last import** and stages mode-0600 previews in
`/var/db/gaosense-configd`. Kea stages `keactrl.conf.preview` alongside
`rc.kea.preview`. Netflow stages `flowd.conf.preview` alongside the rc files
including `rc.flowd.preview` and
`rc.flowd_aggregate.preview` using the independent collection flag. Group
results include `outputs`. Named requests retain their primary fields.

The import retains twelve boolean conditions plus typed options for IDS
and Hostdiscovery. The socket allows up to 32 previously imported device
names per service. Hostwatch expiry intervals range from 3,600 to
2,147,483,647 seconds. Direct unmapped pcap devices and Hostwatch network
exclusions require the root-only bundle. Exclusions are limited to 32
numeric CIDRs and 1,024 bytes, and never enter the import. A reload that
needs unavailable options fails as a group before staging. Cleanup still
works without those options.

The writer checks the whole set before reload or cleanup, rejecting symlinks,
hard links and unexpected modes or owners. An I/O failure during a group
triggers best-effort restoration. Use the local publication command for
durable revisions. Both socket actions remain partial because they cover only
these private outputs. Run `gaosense-import` again after upgrading.

## Private rc publication and rollback

The root-only command works in `/var/db/gaosense-templates`. It reads the current
appliance XML directly. Preview and apply require an accepted owner, a private
single-link `/conf/config.xml` in mode 0600 or 0640 and a safe parent directory.
History and restore work without the XML. The CLI takes an exclusive FreeBSD
lock for every operation. It accepts no input or destination paths.

1. Run `gaosense-template preview`. Inspect all fourteen files and record
   `revision` and `sha256`. The digest binds that revision, the exact XML
   bytes and the rendered generation. The generation ID alone identifies
   file content and cannot authorize publication.
2. Run `gaosense-template apply REV SHA256` using the values just reviewed.
   The command regenerates the output, checks for drift, stages private files
   and rechecks the XML under its native lock before switching the manifest.
   Applying the already selected generation leaves the revision unchanged.
3. Run `gaosense-template history` to review the active generation and up to
   eight retained revisions. Files live under `<generation>/<file>` in the
   private directory. No filesystem symlink selects the active generation.
4. Run `gaosense-template restore REV TARGET` with the current and desired
   revision numbers. It selects the prior file set as a new revision.
   Revision zero represents no selection and is available until evicted.

Directories use mode 0700. Files use mode 0600. The command verifies exact
filenames, ownership, type, link count and the digest of each retained
generation. A single rename publishes `current.json` with the active revision
and history after the new files and directories are synchronized. A crash
before this switch leaves the prior selection active. The next invocation
validates retained content before removing known staging files and discarded
generations. Existing ten- and twelve-file generations retain their original hashes and
can be restored. The next publication generates fourteen files. If the switch returns `unconfirmed`, inspect history before
retrying. Missing metadata alongside existing generations or corrupt content
blocks further publication. Preserve the private directory for investigation.

## Compatibility checks

[The optional comparison](../test/compare_templates.py) needs Python with
Jinja2 and both full pinned source trees used by the action migration report.
After `MIX_ENV=test mix compile` in `configd`, run
`python3 test/compare_templates.py` at the project root. The test compares
installed counts against upstream and checks all fourteen targets byte for byte.
Both trees use their sample XML, enabled and disabled fixtures three IDS
modes with Hostwatch options and all sixteen Kea switch combinations,
for 308 comparisons per tree. The release has no Python dependency.

[ExUnit tests](../configd/test/template_bundle_test.exs) exercise stale
approvals, interruption after staging, restart cleanup, rollback with the
XML offline and unsafe paths. The [FreeBSD appliance test](../test/freebsd/appliance.sh)
also exercises the packaged CLI in a disposable guest.
[Gateway tests](../configd/test/profile_batch_test.exs) cover the timed
service trial, failed activation and recovery on both sides of commit.
