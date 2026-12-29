# DNS and DHCP packet trial

Run `bash test/profiles/run.sh` from the repository root on a Debian 13
amd64 development host with Elixir 1.18+ and OTP 27+. The script renders
three profiles through Configd, builds a temporary initramfs and boots it
with QEMU TCG. The guest has no disk, uplink, host network bridge or shared
directory. All DHCP traffic stays on a veth pair inside the guest. Run as
an ordinary user. Allow 384 MiB guest RAM and at least 250 MiB of scratch
space. The test has a 90 second guest timeout.

## Dependencies

Use Debian packages from a trusted APT archive. The tested versions were
Linux `6.12.117+deb13-cloud-amd64`, QEMU 10.0.13, BusyBox 1.37.0,
Unbound 1.26.2, dnsmasq 2.91 and Kea 2.6.3. The runner needs a readable
kernel and its matching `veth.ko.xz`, `busybox-static`, `cpio`, `xz-utils`,
`qemu-system-x86`, `qemu-system-data`, `seabios`, `unbound`, `dnsmasq-base`,
`kea-common`, `kea-dhcp4-server` and their runtime libraries. It reads
installed files by default. `PROFILE_KERNEL` defaults to `uname -r`.

For a separate package tree, the following Bash example extracts the
executables and kernel without installing or starting services. Use a
matching Debian host with the runtime libraries available. For a different
kernel revision, change `version` to the image available in the APT index.

```bash
(
  set -eu
  work=$(mktemp -d)
  trap 'rm -rf "$work"' EXIT
  version=6.12.117+deb13-cloud-amd64
  (
    cd "$work"
    apt-get download "linux-image-$version" busybox-static cpio qemu-system-x86 \
      qemu-system-common qemu-system-data seabios unbound dnsmasq-base \
      kea-common kea-dhcp4-server
    for pkg in ./*.deb; do dpkg-deb -x "$pkg" root; done
  )
  PROFILE_ROOT="$work/root" PROFILE_KERNEL="$version" bash test/profiles/run.sh
)
```

Additional libraries may also be extracted into `$work/root` before the
trial. The runner uses the host dynamic loader and checks daemon library
resolution with `ldd`. Always use trusted binaries.

## Verified responses

The guest checks all three rendered files with the corresponding native
validators. It then queries Unbound over IPv4 for two A records and one
AAAA record. A local dnsmasq stub answers one forwarded query over IPv4 and another over IPv6. The fixture
uses the iterator module with synthetic zones. It does not exercise DNSSEC
or public DNS resolution.
Dnsmasq loads the fragment through a `conf-dir` alongside an untagged DNS
default and an untagged IPv6 option 23. BusyBox `udhcpc6` acquires one
stateful lease and checks the scoped DNS option and lifetime. The guest
requests that lease directly, without router advertisements. Dnsmasq exits
before Kea starts. Each DHCPv4 server completes four
client exchanges with a 3600 second lease, gateway and DNS `192.168.1.9`
and domain `lab.example.test` (DHCP option 15).

| Request | Expected result |
| --- | --- |
| `edge.example.test` and `printer.example.test` | `192.168.1.10` and `192.168.1.42` |
| AAAA for `edge.example.test` | `2001:db8::77` |
| `web.corp.example.org` via `192.168.1.2` | `192.168.1.47` |
| `web.office.example.com` via `2001:db8:1::2` | `192.168.1.48` |
| DHCPv6 IA_NA | `2001:db8:1::100`, DNS `2001:db8:1::53`, 3600 seconds |
| MACs ending in `42` and `43` | `192.168.1.42` (printer) and `192.168.1.43` (fax) |
| MACs ending in `44` and `45` | `192.168.1.210` and `192.168.1.235` in either order |

The runner requires the final serial marker
`GaoSense profile packet trial passed`. This optional Linux test validates
generated configuration behavior. FreeBSD service deployment and recovery
are separate appliance tests.
