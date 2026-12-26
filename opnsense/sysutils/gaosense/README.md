# os-gaosense

Version 0.3.0 ships two independently supervised Elixir releases for an
OPNsense 26.7 lab gateway. Both services are disabled on first install.

| rc.d service | Runs as | Role |
| --- | --- | --- |
| `gaosense` | `_gaosense` | Phoenix and Duskmoon on IPv4 loopback, port 4080 |
| `gaosense_configd` | `_gsconfigd` | Local measurements and staged changes to the monitor's poll interval |

The console reads the host directly by default. Opting into
`GaoSense.Configd` moves observation and interval management into a separate
BEAM process. Neither path needs an API key, ACL plugin, PHP call or stock
configd action. Keep the original OPNsense configd, UI and console available.
The plugin leaves PF, routing, `config.xml` and system services alone.

Local mode reads the product version and network interface flags. Process
visibility depends on the host policy. With OPNsense's usual restrictions
on other users' processes, missing daemons appear as **unknown**. Keep
those restrictions in place. Neither a visible process nor an interface
marked up proves that a service or link is healthy.

## Build in a disposable matching environment

Build both releases on the same FreeBSD ABI and architecture as the target
with the target's runtime libraries available. Review native shared-library
dependencies before transferring a package. This package embeds ERTS and
Elixir. It does not bundle every system library. Rebuild both releases for
runtime security updates or ABI changes.

Use a fresh tree of the [pinned plugin framework](https://github.com/opnsense/plugins/tree/79dbe8caaa0445850861a360923566638a10ec7f)
at `/usr/plugins` with FreeBSD make, pkg, Erlang/OTP 27+, Elixir 1.18.4+,
Hex and Rebar available. From the GaoSense repository root, use a clean
build with no local credentials or release overlays.

```sh
set -eu
release="$PWD/console/_build/prod/rel/gao_sense_web"
daemon_release="$PWD/configd/_build/prod/rel/gao_sense_configd"
export MIX_ENV=prod
(cd console && mix deps.get --only prod --check-locked && mix release)
(cd configd && mix release)
target=/usr/plugins/sysutils/gaosense
test ! -e "$target"
cp -R opnsense/sysutils/gaosense "$target"
cd "$target"
make check
make GAOSENSE_RELEASE="$release" GAOSENSE_CONFIGD_RELEASE="$daemon_release" package
set -- work/pkg/os-gaosense-*.pkg
test "$#" -eq 1
test -s "$1"
pkg info -l -F "$1"
```

Review the generated package scripts and inventory under `work/src`.
Each release includes its own runtime under `/usr/local/libexec/gaosense`
or `/usr/local/libexec/gaosense-configd`. Both omit the builder's
`releases/COOKIE` and temporary directory. Use `ldd` to check shared
libraries on the target before startup. The local package has no
automatic update channel.

## Test on an isolated appliance

Snapshot the lab VM and keep out-of-band console access. Install the
reviewed package with the lab's package tooling. Installation creates
the locked accounts and their shared group `_gaosense`. The launcher
rejects other group members, shared UIDs and additional service groups.

### Console only

1. Provision a unique password from a password manager as one line of
   at least 16 bytes in `/usr/local/etc/gaosense.password`. Use a regular
   file owned by `root:wheel` with mode `0600`. Keep the password out of
   command arguments, shell history and rc.conf.
2. Run `service gaosense onestart` and `service gaosense onestatus`. The
   supervisor starts asynchronously. Check the actual HTTP response too.
3. Access `http://127.0.0.1:4080/` on the host or over an SSH tunnel
   forwarding the same loopback port. Verify HTTP 401 without credentials,
   then sign in as `operator` and check the interface list. Keep the HTTP
   listener private.
4. Run `service gaosense onestop`. Verify that the listener disappears
   while the gateway and stock administration tools still work.

### Separate daemon

1. Run `service gaosense_configd onestart` and check
   `service gaosense_configd onestatus`. The daemon requires no password
   or API credentials. Verify the Unix socket permissions below.
2. Set `gaosense_use_configd="YES"` in `/etc/rc.conf.d/gaosense`.
   Start the console with `service gaosense onestart` or use
   `service gaosense onerestart` if it is already running. The rc script
   passes `GAOSENSE_CONFIGD=1` to the web release.
3. Verify the reported version and interfaces. Try changing the monitor
   interval and let a trial time out. Then confirm another interval,
   restart only the daemon and verify the confirmed value is restored.
4. To return to direct observation, set `gaosense_use_configd="NO"`
   and restart the web service. Stop the daemon independently with
   `service gaosense_configd onestop`.

The socket is a local authorization boundary. Only the daemon can replace
entries in its socket directory. The web service has permission to connect
and request the daemon's supported operations. It cannot read or modify
the daemon's private state directory.

| Path | Owner | Mode |
| --- | --- | --- |
| `/var/run/gaosense-configd` | `_gsconfigd:_gaosense` | `0750` |
| `/var/run/gaosense-configd/control.sock` | `_gsconfigd:_gaosense` | `0660` |
| `/var/db/gaosense-configd` | `_gsconfigd:_gaosense` | `0700` |
| `/var/run/gaosense-configd-tmp` | `_gsconfigd:_gaosense` | `0700` |
| `/var/run/gaosense` | `_gaosense:_gaosense` | `0700` |

Confirmed settings survive a daemon restart. Verify that `/var/db` is
persistent on your appliance before relying on them across reboots.

### Native import

Once the separate daemon is selected, run `/usr/local/sbin/gaosense-import`
as root on the lab appliance. The command takes no arguments. It reads
`/conf/config.xml` and the installed action definitions under
`/usr/local/opnsense/service/conf`. The launcher requires a regular,
root-owned XML file with mode 0400, 0440, 0600 or 0640. Keep its original
permissions. If a check fails, inspect the source and installation locally.
Do not grant either service account direct read access.

The launcher passes an open read-only descriptor to a short-lived importer
running as `_gsconfigd`. That process needs read access to the action files.
Only the [selected fields](../../../configd#native-import) are published to
`/var/db/gaosense-configd/compatibility.json` with mode 0600. The entire
operation is local and can run with both services stopped.

Open **Monitor → OPNsense snapshot** to check the timestamp, configured
interfaces and action counts. Live sampling continues independently. Rerun
the import after configuration changes, plugin changes or upgrades. The
snapshot is manual. An import error keeps the previous successful result.
Remove the snapshot to withdraw it without changing the source. It survives
package removal along with the monitor settings.

### Boot and shutdown

For an optional boot test, set `gaosense_enable="YES"` in
`/etc/rc.conf.d/gaosense`. Set `gaosense_port` there to override 4080.
To start the daemon at boot, also set `gaosense_configd_enable="YES"` in
`/etc/rc.conf.d/gaosense_configd`. Enabling a service and selecting the
console provider are separate decisions.
[OPNsense rc.freebsd](https://github.com/opnsense/core/blob/48ca8f6ecebc48f008502ae357315ab1094d610a/src/etc/rc.freebsd)
uses rc.d order, with the daemon first at startup and the console first
at shutdown. Check the settings after an upgrade or restore. They are
outside `config.xml`.

FreeBSD `daemon(8)` drops privileges before executing each release.
Each BEAM uses a separate temporary directory and fresh transient cookie
with distribution disabled. Check logs tagged `gaosense` and
`gaosense-configd` on startup failure. A supervisor PID alone does not
prove HTTP or socket readiness. There is no automatic retry loop.

Before replacing or removing the package, disable boot startup and stop
the web service followed by the daemon. The pre-deinstall hook also stops
running services. Accounts, daemon state, the password and operator-managed
settings survive removal. Retire credentials separately when decommissioning.

## CI lab build

The [Gateway checks workflow](https://github.com/Gao-OS/GaoSense/actions/workflows/ci.yml)
retains the native amd64 test package and SHA256 file for seven days after
the FreeBSD lifecycle test passes on a main push. Choose the run for the
desired commit and download `os-gaosense-freebsd-15.1-amd64`. Compare the
package hash with the checksum in the successful job log before a lab test.

These are unsigned, short-lived CI builds. The test OS is FreeBSD 15.1 with
a fixture core version file and real interfaces. Production deployment,
OPNsense boot integration and updates still require appliance validation.
Bundled component notices are under `/usr/local/libexec/gaosense/licenses`.
