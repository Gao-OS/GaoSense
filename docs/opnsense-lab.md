# OPNsense reboot lab

The [boot job](../.github/workflows/ci.yml) on a push to `main` uses the exact
package built by the FreeBSD 15.1 job in that run. It boots a fresh
[OPNsense 26.7 Nano image](https://pkg.opnsense.org/releases/26.7/README)
on amd64 under QEMU. Nano is the preinstalled serial edition. The test
covers a running OPNsense installation and its boot scripts. DVD
installation, in-place firmware upgrades and physical NICs remain untested.

## Acceptance checks

1. Boot with two isolated VirtIO adapters and allow automatic assignment.
   Check the installed OPNsense release, stock configd socket, active PF
   and the stock HTTPS GUI on loopback. Verify the factory ownership
   of `/conf` and `config.xml` before import, after confirmation and on reboot.
2. Verify the package hash on the host and again in the guest. Install it,
   check that all three services start disabled and import the appliance's
   own XML and action definitions. Start Configd and the console with
   separate locked accounts. Check the authenticated delegated page,
   anonymous denial and process UIDs.
3. Start the local watchdog for this boot only. Trial a LAN address change
   from `192.168.1.1/24` to `192.168.1.9/24` and compare the unchanged XML
   digest with the updated kernel address. Confirm and verify that the
   private backup under `/var/db/gaosense-backups` matches the original
   bytes. Stop the watchdog.
4. Request a clean guest reboot on the same disk. Require a new boot time,
   the confirmed address in both XML and the kernel, and automatic startup
   of the two unprivileged services. The watchdog must remain stopped.
   Remove the package and recheck the LAN configuration, stock configd,
   PF and the GUI.

The [26.7 boot script](https://github.com/opnsense/core/blob/26.7/src/etc/rc.subr.d/php)
assigns these paths to the [core web user](https://github.com/opnsense/core/blob/26.7/Mk/version.mk)
and group `wheel`. The test does not change their ownership or permissions.
It checks the numerical user and group IDs, file mode and link count.
The XML must remain a single-link regular file owned by `wwwonly:wheel`
with mode 0640.

For traffic and rollback checks, see the separate
[FreeBSD VNET tests](../test/freebsd/gateway_checks.sh). The QEMU guest
has one isolated hub per interface. Neither hub has a peer, host network
connection, port forward or uplink. A read-only CD carries the package and
[guest checks](../test/opnsense/guest.sh). The [serial driver](../test/opnsense/serial.py)
uses the factory console and prints progress markers and filtered diagnostics
only. The guest creates a random console password locally. No guest disk,
raw transcript, XML, credential or backup is uploaded.

## Reproduce on Ubuntu 24.04

Use an unprivileged amd64 account on a disposable development machine.
Allow about 8 GiB of free space and 3 GiB of guest RAM. Install
`qemu-system-x86`, `genisoimage`, `python3-pexpect`, `bzip2` and `curl`.
The runner uses KVM when the account can access `/dev/kvm`, and falls back
to slower software emulation otherwise.

Extract the `os-gaosense-freebsd-15.1-amd64` artifact from the matching run
into `dist/` at the repository root. It must contain one `os-gaosense-*.pkg`
and `SHA256`. This unsigned lab package should only come from a trusted
build. Check its SHA-256 against that run's build log.

```sh
bash test/opnsense/run.sh --ephemeral-ci
```

The [runner](../test/opnsense/run.sh) checks the compressed image against
the SHA-256 published in the [release manifest](https://pkg.opnsense.org/releases/26.7/OPNsense-26.7-checksums-amd64.sha256)
and the [release announcement](https://github.com/opnsense/changelog/blob/master/community/26.7/26.7).
For offline use, set `GAOSENSE_NANO_BZ2` to the absolute path of that same
`OPNsense-26.7-nano-amd64.img.bz2`. The digest check still applies.
The runner expands the verified image into a private temporary directory,
extends the disk, and removes its local copy on exit. Never execute
`guest.sh` separately or attach a production console or disk to the test.
