# OPNsense reboot lab

The [boot job](../.github/workflows/ci.yml) on a push to `main` uses the exact
package built by the FreeBSD 15.1 job in that run. It boots a fresh
[OPNsense 26.7 Nano image](https://pkg.opnsense.org/releases/26.7/README)
on amd64 under QEMU. Nano is the preinstalled serial edition. The test
covers a running OPNsense installation and its boot scripts. DVD
installation, in-place firmware upgrades and physical NICs remain untested.

## Persistence checks

1. Boot with seven isolated VirtIO adapters. Let the stock
   [automatic assignment](https://github.com/opnsense/core/blob/26.7/src/etc/inc/console.inc)
   select LAN and WAN. Leave five adapters free for the next boot.
   Check the installed OPNsense release, stock configd socket, active PF
   and the stock HTTPS GUI on loopback. Verify the factory ownership
   of `/conf` and `config.xml` before import, after confirmation and on reboot.
2. Verify the package hash on the host and again in the guest. Install it,
   flush the installed BEAM releases and their directories to disk,
   check that all six services start disabled and import the appliance's
   own XML and action definitions. Run the native `interface.gateways.list`
   action on the installed XML. Start Configd and the console with
   separate locked accounts. Check the authenticated delegated page,
   anonymous denial and process UIDs.
3. Lint the installed firewall callback. Reload the stock rules with the
   marker absent and with an invalid mode. Both cases must produce zero
   GaoSense call sites. With the private marker in place require exactly
   two filter hooks, one outbound NAT hook and one redirect hook. Check the empty managed anchor.
4. Start the local watchdog. Pause WAN solicitation and exercise the
   dedicated edit protocol under the console UID. Require a separate root
   grant and change password, reject a reused withdrawal ticket and verify
   revocation. Verify the WAN grant cannot authorize downstream route edits.
   Remove the test client before resuming automatic checks.
   Trial a LAN address change from
   `192.168.1.1/24` to `192.168.1.9/24` and compare the unchanged XML
   digest with the updated kernel address. Confirm and verify that the
   private backup under `/var/db/gaosense-backups` matches the original bytes.
5. Compile a [TCP block rule](../test/opnsense/policy.json) between two
   test addresses. Use an [independent client](../test/opnsense/edit.py)
   under the Configd account to check that the kernel denies access to
   the edit socket. Under the console account verify login password
   rejection, then use the separate operator credential to preview the
   same digest, stage the rule and cancel. Require an empty anchor.
   Validate host records, a forward zone, two DHCP pools and a reservation
   with the installed parsers. Save private files, compare and restore a
   revision, reject stale approvals and check audit origins and ordering.
6. Trial and confirm the same rule with the local CLI. Check the private
   checkpoint and capture the active rule from PF. Trial a second port,
   empty the guest's managed anchor and cancel. Verify restoration of
   the first rule. Add an isolated route and a named gateway, check the kernel
   next hop, then remove them with the 26.7 route contract. Reload the stock parent and check for the same policy
   and a single set of call sites. Enable Unbound and Dnsmasq. Read the confirmed PF plan through the
   authenticated console socket. Query PF status, gateway definitions and
   Unbound counters directly as the web user with operator approval. Check
   that removing the group marker revokes access and that no report file
   was published. Then stage a VLAN, a changed PF rule and
   Unbound together. Cancel, check the previous rule and XML, and verify
   the trial VLAN is gone. Publish Unbound and Dnsmasq under one digest and check a real A lookup. Change the record
   and lease lifetime, then inject a failed Dnsmasq restart. The guest
   restores the original rc.d script before returning that failure.
   Check rollback ordering, the activity feed and the previous A answer.
   Request a lease from
   the [isolated LAN client](../test/opnsense/dhcp.py). Verify the reserved
   address, router, DNS, domain (option 15) and restored 3600-second lifetime, including the
   address in the authenticated lease view. Enable the watchdog and
   disable both Web edit flags for the next boot.
7. Sync the confirmed baseline and stage the temporary secondary LAN address
   `192.168.1.19/32`. Check that the address and an unconfirmed trial are
   both present. Kill the disposable QEMU process without guest shutdown.
   Boot a new emulator on the same disk and check the alias has disappeared
   before any operator request. Verify the pending record clears.
   Require a new boot time, matching installed package checksums,
   the confirmed address in both XML and the kernel, and automatic startup
   of the console, Configd and watchdog. Check the kernel rule against the previous boot
   before issuing any operator request. Require the edit listener to be
   offline. Verify that the private profile and service and firewall
   change records survived. Check the saved Unbound revision, Dnsmasq
   fragment, live DNS response and running daemon. Temporarily start the
   edit listener for the service and PD checks. Trial and confirm restoration of the
   previous empty snapshot. Inspect the saved rule by version, trial it,
   cancel and require the empty snapshot again.
8. Save the guest XML, check all five spare MAC addresses and assign
   the three OPT ports listed below. Stop and disable Dnsmasq. Stage an
   Unbound EEx draft. Check that the console UID needs a separate Web
   grant and change password. Compare, activate and cancel via the edit
   socket. Check live A answers during and after the trial, reject replay
   and verify access is revoked. Require the extra DNS grant, withdraw
   the managed Unbound files, query localhost and cancel. Check that the
   previous live answer and the newer draft both survive. Revoke the
   withdrawal grant and check denial. Start a root CLI trial of the same
   draft, check its live A and AAAA answers, let the ticket
   expire and verify the previous answer. Reject late confirmation, then
   run a new trial and confirm it. Check the revision, undo state and
   unchanged XML. Deploy Unbound and standalone Kea together. Inject a failed Kea start with a changed lease
   lifetime. Require automatic restoration. Trial a second reservation
   through the separately authorized Web socket and require an offer of
   `192.168.1.43` to the new client without requesting a lease. Cancel,
   verify the previous runtime file and XML, query the same host for A and
   AAAA records and check the DHCP reservation, lease lifetime and domain
   (option 15) in the ACK.
9. Use the root CLI to combine four network operations, the managed PF
   policy and a DNS update. Check the live results while the XML digest
   is unchanged. Confirm with one ticket. Check the saved model rows,
   file ownership and journal cleanup. Trial and confirm a static IPv6 /64 on OPT3 while retaining its IPv4 primary and host alias.
10. Save [Kea DHCPv6 and managed RA](service-ipv6.md) on OPT3. Check
    validation and private publication before adding each deployment
    marker. Trial a gateway and IPv6 route with Unbound, Kea6 and radvd.
    Require the new DNS answer, both running daemons and the route before
    cancelling. Check the previous answer, withdrawal of the new route,
    absence of first-install service files and an unchanged XML digest.
    Start each daemon through its own approval and verify PID
    ownership, UDP/547 and the Unix control socket. Inject a failed Radvd
    start during an assisted-mode update. Verify the recovered managed
    configuration by receiving a periodic advertisement on a passive
    peer. Check the M/O flags, on-link /64 without autonomous addressing,
    RDNSS address and both 90-second lifetimes. Grant one recovery per
    service and signal each child to exit. Require a new PID, matching
    deployed digest, healthy listeners and a successful audit record.
11. Seed one synthetic IA_PD lease through the isolated Kea6 control socket.
    Pin its DUID and IAID to `2001:db8:6::2`, refresh and check the route
    for `2001:db8:7:2::/64` in the kernel. Enable the separate PD grant. Use
    the console UID to withdraw and refresh the route. Check the FIB after
    each change and reject replay. Revoke access. Delete the lease and verify
    withdrawal. This tests route installation and removal. The separate
    [packet trial](../test/profiles) requests actual IA_NA and IA_PD leases.
12. Reboot with independent Kea4, Kea6 and Radvd enabled. Verify that the stock
    [interface configuration](https://github.com/opnsense/core/blob/26.7/src/etc/inc/interfaces.inc)
    rebuilt the links, IP alias and static IPv6 address. Recheck DNS, DHCP, the lease view, the
    restored PF rule and the editable policy. Recheck service ownership
    after boot with deployment markers removed. Compare the drift report with
    the actual interfaces, PF and deployed files.
13. Destroy only the guest VLAN and require detection without any automatic
    repair. Review and trial its repair, then cancel and check that the VLAN
    disappears again. Review a fresh trial, confirm it and verify the VLAN
    parent, tag and drift report. The original XML digest must survive both
    trials.
14. Stop Radvd, both Kea services and the watchdog. Remove the test links,
    restore the guest XML,
    remove managed fragments and return DHCP to Dnsmasq. Remove the PF opt-in
    marker and reload the stock rules. Verify the hooks are gone. Uninstall
    the package and recheck the LAN, stock configd, PF and the GUI.

### Network changes across the second reboot

| Change | Guest fixture | Required after stock startup |
| --- | --- | --- |
| VLAN 43 | Existing LAN on vtnet0 or vtnet1 | vlan0.43 on the same parent |
| Bridge | Unnumbered OPT1 and OPT2 | bridge13 up with exactly vtnet2 and vtnet3 |
| Failover LAGG | Unassigned vtnet4 and vtnet5 | lagg13 up with vtnet4 as primary and vtnet5 as standby |
| Static IPv6 | OPT3 on vtnet6 | 2001:db8:6::1/64, also checked by the drift sampler |
| IP Alias | OPT3 on vtnet6 with 198.18.0.1/24 | Original primary followed by 198.18.0.77/32 |

The bridge and LAGG stay down during the trial. OPNsense raises both
on boot. The guest checks membership and failover priority. Traffic
failover under physical link loss remains untested. The alias uses a
dedicated subnet to keep a single DHCP server address on the LAN.

The [fixed plugin callback](../opnsense/sysutils/gaosense/src/etc/inc/plugins.inc.d/gaosense.inc)
uses [OPNsense discovery](https://github.com/opnsense/core/blob/26.7/src/etc/inc/plugins.inc)
and [registerAnchor](https://github.com/opnsense/core/blob/26.7/src/opnsense/mvc/app/library/OPNsense/Firewall/Plugin.php).
It supplies four fixed call sites, including the independent [uplink filter](uplink-routing.md). The [stock generator](https://github.com/opnsense/core/blob/26.7/src/etc/inc/filter.inc)
places them at the head of their respective sections before stock rules.
This ordering can affect matching traffic. Only enable it on a disposable
gateway with an independent console. The Elixir watchdog owns the anchor
contents. OPNsense continues to generate and load the parent policy.

The [26.7 boot script](https://github.com/opnsense/core/blob/26.7/src/etc/rc.subr.d/php)
assigns these paths to the [core web user](https://github.com/opnsense/core/blob/26.7/Mk/version.mk)
and group `wheel`. The test does not change their ownership or permissions.
It checks the numerical user and group IDs, file mode and link count.
The XML must remain a single-link regular file owned by `wwwonly:wheel`
with mode 0640.

The separate [WAN integration tests](../configd/test/wan_gateway_test.exs)
use real gateway and service transactions with simulated device I/O. They
interrupt the writer after Kea starts, drop renewals, advance lease deadlines
and emulate loss of volatile state. In the FreeBSD VNET lab, after the peer
exits the test kills the writer and requires removal of current and retiring
prefixes on both LANs before contacting the watchdog. The Nano power cut
tests the unconfirmed LAN trial. It does not emulate physical storage faults
or power loss during a disk write.

For live packet tests, see the separate FreeBSD VNET checks for
[managed PF traffic](../test/freebsd/pf_preview.sh) and
[network rollback](../test/freebsd/gateway_checks.sh). The QEMU guest
has one isolated hub per interface. The first two hubs have private Unix
sockets. The DHCP client connects only to the hub identified by the guest
as LAN. OPT3 has a separate private Unix socket for passive RA capture.
Each remaining hub has one port and no peer.
There is no TAP, routed host connection, port forward or uplink. A read-only CD carries the package and
[guest checks](../test/opnsense/guest.sh). The [serial driver](../test/opnsense/serial.py)
uses the factory console and prints progress markers and filtered diagnostics
only. The guest generates separate random login and operator passwords.
The client receives its test credentials over a pipe. No guest disk, raw
transcript, XML, credential or backup is uploaded.

## Dynamic IPv6 and restart checks

A separate job uses a fresh Nano disk and the same package. Four private
QEMU streams connect [two DHCPv6 providers and two clients](../test/opnsense/wan.py)
to vtnet4 (primary), vtnet3 (backup), vtnet5 and vtnet6. The [guest](../test/opnsense/wan.sh) assigns
the ports only on this disk. It stops the stock WAN client and its delayed
RA fallback, verifies UDP/546 is free, permits DHCPv6 and ICMPv6 and enables
the private service instances. The primary delegates a /56, then returns
a different /56 at renewal. Withhold its next reply and verify that the
backup receives a new solicitation with its own identity and no previous
prefix. After the third /56 arrives, require the oldest aliases to be gone.
On **each** LAN check all three generations of
kernel addresses, Unbound AAAA answers, autonomous prefixes, RDNSS and
stateless Kea6 replies. Require the former prefix to have zero preferred
lifetime on renumbering.

Take 25 watchdog samples five seconds apart while checking both services
and DNS. Require an unchanged PID and limit end-to-start growth to 64 MiB
RSS and 24 descriptors. Log the peaks. Kill only the disposable gateway
worker, stop replying upstream and check that the restarted writer removes
both generations of aliases, the runtime services and DNS records. Repeat
two more worker restarts with the test configuration removed. This is a
short regression check. It cannot establish long-term memory stability.

## Reproduce on Ubuntu 24.04

Use an unprivileged amd64 account on a disposable development machine.
Allow about 8 GiB of free space and 3 GiB of guest RAM. Install
`qemu-system-x86`, `genisoimage`, `python3-pexpect`, `bzip2` and `curl`.
The runner rechecks access to `/dev/kvm` on each launch, including the
restart after power loss. The GitHub-hosted job can renew its existing
per-user device ACL between launches. Local runs never request privileges.
If access is missing or QEMU reports permission
denied during KVM initialization, it uses TCG with the same disk and NICs.
Guest failures are never retried. The TCG runner allows extra time
for boot, shutdown and console readiness. Trial deadlines remain 60 seconds.

Extract the `os-gaosense-freebsd-15.1-amd64` artifact from the matching run
into `dist/` at the repository root. It must contain one `os-gaosense-*.pkg`
and `SHA256`. This unsigned lab package should only come from a trusted
build. Check its SHA-256 against that run's build log.

```sh
bash test/opnsense/run.sh --ephemeral-ci persistence
bash test/opnsense/run.sh --ephemeral-ci wan
```

The [runner](../test/opnsense/run.sh) checks the compressed image against
the SHA-256 published in the [release manifest](https://pkg.opnsense.org/releases/26.7/OPNsense-26.7-checksums-amd64.sha256)
and the [release announcement](https://github.com/opnsense/changelog/blob/master/community/26.7/26.7).
For offline use, set `GAOSENSE_NANO_BZ2` to the absolute path of that same
`OPNsense-26.7-nano-amd64.img.bz2`. The digest check still applies.
The runner expands the verified image into a private temporary directory,
extends the disk, and removes its local copy on exit. Never execute
`guest.sh` separately or attach a production console or disk to the test.
