# DNS and DHCP packet trial

Run `bash test/profiles/run.sh` from the repository root on a Debian 13
amd64 development host with Elixir 1.18+ and OTP 27+. The script renders
five profiles and a WAN renumbering plan through Configd. It builds a
temporary initramfs and boots it with QEMU TCG. The guest has no disk,
uplink, host network bridge or shared directory. All DHCP and router
advertisement traffic stays on a veth pair inside the guest. Run as an
ordinary user. Allow 384 MiB guest RAM and at least 250 MiB of scratch
space. Set `PROFILE_MEMORY=180M` for a smaller guest. The test has a
90 second guest timeout.

## Dependencies

Use Debian packages from a trusted APT archive. The tested versions were
Linux `6.12.117+deb13-cloud-amd64`, QEMU 10.0.13, BusyBox 1.37.0,
Unbound 1.26.2, dnsmasq 2.91, Kea 2.6.3 and radvd 2.20. The runner needs a readable
kernel and its matching `veth.ko.xz`, `busybox-static`, `cpio`, `gzip`, `xz-utils`,
`qemu-system-x86`, `qemu-system-data`, `seabios`, `unbound`, `dnsmasq-base`,
`kea-common`, `kea-dhcp4-server`, `kea-dhcp6-server`, `radvd` and their runtime
libraries. Install `gcc` and `libc6-dev` on the development host to compile
the static packet checker used inside the guest. The runner reads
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
  version=6.12.122+deb13-cloud-amd64
  (
    cd "$work"
    apt-get download "linux-image-$version" busybox-static cpio qemu-system-x86 \
      qemu-system-common qemu-system-data seabios unbound dnsmasq-base \
      kea-common kea-dhcp4-server kea-dhcp6-server radvd
    for pkg in ./*.deb; do dpkg-deb -x "$pkg" root; done
  )
  PROFILE_ROOT="$work/root" PROFILE_KERNEL="$version" bash test/profiles/run.sh
)
```

Additional libraries may also be extracted into `$work/root` before the
trial. The runner uses the host dynamic loader and checks daemon library
resolution with `ldd`. Always use trusted binaries.

## Verified responses

The guest checks all five static profiles and both generated WAN daemon
files with the corresponding native validators. It then queries Unbound
over IPv4 for two A records and one AAAA record. A local dnsmasq stub
answers one forwarded query over IPv4 and another over IPv6. The fixture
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
| Dnsmasq and Kea DHCPv6 IA_NA | `2001:db8:1::100`, DNS `2001:db8:1::53`, 3600 seconds |
| Kea IA_PD | One /64 inside `2001:db8:2::/56`, 3600 seconds |
| Managed advertisement | M and O flags set, on-link `2001:db8:1::/64`, no autonomous flag, router lifetime 90 seconds, RDNSS `2001:db8:1::53` for 90 seconds |
| WAN advertisement | M clear, O set, 30-second router lifetime, SLAAC on both /64s, RDNSS `2001:db8:41::1` for 20 seconds |
| WAN stateless DHCPv6 | Information-request returns DNS `2001:db8:41::1` without an address or delegated prefix |
| WAN Unbound | `gw-vtnet0.pd.home.arpa.` maps to `2001:db8:41::1` with a 20-second TTL |
| MACs ending in `42` and `43` | `192.168.1.42` (printer) and `192.168.1.43` (fax) |
| MACs ending in `44` and `45` | `192.168.1.210` and `192.168.1.235` in either order |

After DHCPv4 exits, `check-ra` listens on the receiving end of the veth pair
and checks an actual ICMPv6 advertisement from radvd. BusyBox `udhcpc6 -d`
then requests both an address and a delegated prefix from Kea DHCPv6.
This verifies the assigned prefix and lifetime. The guest has no downstream
routing topology and does not test return traffic through the delegated prefix.

The WAN phase uses [WanServicePlan](../../configd/lib/gao_sense/configd/wan_service_plan.ex)
with one active and one retiring prefix on the same LAN. The receiver verifies
that `2001:db8:41::/64` has a positive preferred lifetime and
`2001:db8:31::/64` advertises a 20-second valid lifetime and zero preferred
lifetime. The active prefix counts down. The retired prefix uses
`DecrementLifetimes off` because radvd 2.20 omits a prefix with zero
preferred lifetime when decrementing it.

Debian Kea confines its control socket to `/run/kea` with mode `0750`.
The guest validates the original file first, then changes only the
OPNsense socket directory from `/var/run/kea` to `/run/kea` for startup.

BusyBox `udhcpc6 -l -r no` requests DNS through DHCPv6 option 23. The
checker matches request and reply transaction IDs on `veth0`, checks the
DNS address and rejects IA_NA, IA_TA and IA_PD in the reply. The guest
also adds the generated AAAA record using Unbound's control socket, checks
its TTL and queries it over IPv6, then removes the record and verifies its
absence. A fixed delegated prefix fixture supplies the WAN input.

The runner requires the final serial marker
`GaoSense profile packet trial passed`. This optional Linux test validates
generated configuration behavior. FreeBSD service deployment and recovery
are separate appliance tests.
