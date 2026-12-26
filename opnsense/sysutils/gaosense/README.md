# os-gaosense

This experimental plugin runs the GaoSense console on an OPNsense 26.7
gateway. It uses the local observation provider and requires no API keys,
ACL plugin, PHP service calls or configd actions. The stock management UI,
filter rules, service configuration and recovery console stay in place.

Local mode reads the product version and network interface flags. Process
visibility depends on the host policy. With OPNsense's usual restrictions
on other users' processes, missing daemons appear as **unknown**. Keep
those restrictions in place. Neither a visible process nor an interface
marked up proves that a service or link is healthy.

## Build in a disposable matching environment

Build the release on the same FreeBSD ABI and architecture as the target
with the target's runtime libraries available. Review native shared-library
dependencies before transferring a package. This package embeds ERTS and
Elixir. It does not bundle every system library. Rebuild the release for
runtime security updates or ABI changes.

Use a fresh tree of the [pinned plugin framework](https://github.com/opnsense/plugins/tree/79dbe8caaa0445850861a360923566638a10ec7f)
at `/usr/plugins` with FreeBSD make, pkg, Erlang/OTP 27+, Elixir 1.18.4+,
Hex and Rebar available. From the GaoSense repository root, use a clean
build with no local credentials or release overlays.

```sh
set -eu
release="$PWD/console/_build/prod/rel/gao_sense_web"
(
    cd console
    export MIX_ENV=prod
    mix deps.get --only prod --check-locked
    mix release
)
target=/usr/plugins/sysutils/gaosense
test ! -e "$target"
cp -R opnsense/sysutils/gaosense "$target"
cd "$target"
make check
make GAOSENSE_RELEASE="$release" package
set -- work/pkg/os-gaosense-*.pkg
test "$#" -eq 1
test -s "$1"
pkg info -l -F "$1"
```

Review the generated package scripts and inventory under `work/src`.
The staged release omits the builder's `releases/COOKIE` and temporary
directory. The local package has no automatic update channel.

## Test on an isolated appliance

Snapshot the lab VM and keep out-of-band console access. Install the
reviewed package with the lab's package tooling. Installation creates a
locked `_gaosense` account and group and leaves the service disabled.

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

For an optional boot test, configure `gaosense_enable="YES"` in
`/etc/rc.conf.d/gaosense`. Set `gaosense_port` there to override 4080.
[OPNsense rc.freebsd](https://github.com/opnsense/core/blob/48ca8f6ecebc48f008502ae357315ab1094d610a/src/etc/rc.freebsd)
already discovers enabled rc.d services. Check these settings after an
upgrade or restore. They are outside `config.xml`.

The root launcher reads the password as data and starts FreeBSD
`daemon(8)`, which drops privileges before executing the release.
The BEAM runs as `_gaosense` with distribution disabled, a new transient
cookie per start and a private runtime directory under `/var/run`.
Check system logs tagged `gaosense` on startup failure. A supervisor
PID alone does not imply HTTP readiness. There is no automatic retry loop.

Before replacing or removing the package, disable boot startup and run
`service gaosense onestop`. The pre-deinstall hook also stops a running
instance. The account, password and operator-managed settings survive
removal. Retire the credentials separately when decommissioning.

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
