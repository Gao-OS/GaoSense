"""Boot only the throwaway Nano disk created by run.sh. No uplink."""

import os
import re
import signal
import socket
import stat
import struct
import subprocess
import sys
import time
from contextlib import contextmanager

import pexpect

from dhcp import read, verify_lease
from wan import Links, verify_reservation


def qemu_args(kvm, wan=False):
    print("QEMU accelerator", "KVM" if kvm else "TCG", flush=True)
    args = [
        "-machine", "pc,accel=kvm" if kvm else "pc,accel=tcg",
        "-cpu", "host" if kvm else "max",
        "-m", "3072", "-smp", "2", "-boot", "c",
        "-display", "none", "-monitor", "none", "-serial", "stdio",
        "-smbios", "type=1,product=GaoSense-Disposable-26.7",
        "-drive", "file=system.raw,format=raw,if=virtio",
        "-drive", "file=trial.iso,format=raw,if=ide,index=2,media=cdrom,readonly=on",
        # Isolated hubs. The LAN and OPT3 receive private Unix test peers.
        "-netdev", "stream,id=client0,server=on,addr.type=unix,addr.path=nic0.sock",
        "-netdev", "hubport,id=probe0,hubid=1,netdev=client0",
        "-netdev", "stream,id=client1,server=on,addr.type=unix,addr.path=nic1.sock",
        "-netdev", "hubport,id=probe1,hubid=2,netdev=client1",
        "-netdev", "stream,id=collector,server=on,addr.type=unix,addr.path=ra.sock",
        "-netdev", "hubport,id=ra_probe,hubid=7,netdev=collector",
        "-netdev", "hubport,id=lan,hubid=1",
        "-device", "virtio-net-pci,netdev=lan,mac=52:54:00:12:00:01",
        "-netdev", "hubport,id=wan,hubid=2",
        "-device", "virtio-net-pci,netdev=wan,mac=52:54:00:12:00:02",
    ]
    # Separate hubs. Preserve PCI order across boots. The dynamic WAN
    # scenario alone adds peers for vtnet3/4 (upstreams), vtnet5 and vtnet6.
    if wan:
        for n in (3, 4, 5, 6):
            args.extend([
                "-netdev", f"stream,id=pd{n},server=on,addr.type=unix,addr.path=pd{n}.sock",
                "-netdev", f"hubport,id=pdprobe{n},hubid={n + 1},netdev=pd{n}",
            ])
    for n in range(2, 7):
        args.extend([
            "-netdev", f"hubport,id=spare{n},hubid={n + 1}",
            "-device", f"virtio-net-pci,netdev=spare{n},mac=52:54:00:12:00:0{n + 1}",
        ])
    return args


def login(vm, kvm):
    # Leave the importer and default interface assignment countdown alone.
    which = vm.expect([r"(?i)\blogin:\s*", r"Enter an option:"], timeout=360 if kvm else 1200)
    if which == 0:
        vm.send("root\r")
        vm.expect(r"(?i)password:", timeout=30)
        vm.send("opnsense\r")  # factory console on the image with the pinned digest
        vm.expect("Enter an option:", timeout=60)
    vm.send("8\r")
    vm.expect(r"#\s", timeout=30)


def observe_ra(path, kvm):
    """Receive a periodic advertisement without soliciting or injecting packets."""
    prefix = socket.inet_pton(socket.AF_INET6, "2001:db8:6::")
    dns = socket.inet_pton(socket.AF_INET6, "2001:db8:6::53")
    deadline = time.monotonic() + (70 if kvm else 140)
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as peer:
        peer.connect(path)
        while time.monotonic() < deadline:
            size, = struct.unpack("!I", read(peer, 4, deadline))
            if not 0 < size <= 65536:
                raise RuntimeError("unexpected Ethernet frame size")
            data = read(peer, size, deadline)
            if (data[12:14] != b"\x86\xdd" or data[20:22] != b"\x3a\xff" or
                    data[54:56] != b"\x86\0"):
                continue
            if (data[6:12] != bytes.fromhex("525400120007") or
                    data[59] & 0xc0 != 0xc0 or data[60:62] != b"\x00\x5a"):
                raise RuntimeError("unexpected router identity, flags or lifetime")
            opts = data[70:54 + int.from_bytes(data[18:20], "big")]
            on_link = resolver = False
            while opts:
                if len(opts) < 2 or not 0 < opts[1] * 8 <= len(opts):
                    raise RuntimeError("invalid ICMPv6 option")
                item, opts = opts[:opts[1] * 8], opts[opts[1] * 8:]
                if item[0] == 3:
                    on_link = (item[2] == 64 and item[3] & 0xc0 == 0x80 and item[16:] == prefix)
                elif item[0] == 25:
                    resolver = item[4:8] == struct.pack("!I", 90) and item[8:] == dns
            if on_link and resolver:
                return
            raise RuntimeError("unexpected on-link prefix or advertised DNS")
    raise RuntimeError("missing router advertisement")


def guest(vm, phase, directory, kvm, links=None):
    accel = "kvm" if kvm else "tcg"
    print(f"OPNsense {phase} boot reached the local console", flush=True)
    vm.send("/bin/sh -c 'mkdir -p /tmp/gslab && "
            "mount -t cd9660 -o ro /dev/cd0 /tmp/gslab && "
            f"/bin/sh /tmp/gslab/guest.sh {phase} {accel} || {{ echo; echo GS-ERROR; }}'\r")
    until = time.monotonic() + (680 if kvm else 1750)
    armed = False
    checked_blocks = False
    offered = checked_reservations = False
    advertised6 = checked_reservations6 = False
    while True:
        result = vm.expect([r"\nGS-STEP ([a-zA-Z0-9._ /-]{1,120})\r*\n",
                            rf"\nGS-DONE {phase}\r*\n", r"\nGS-ERROR\r*\n"],
                           timeout=max(1, until - time.monotonic()))
        if result == 0:
            label = vm.match.group(1)
            print("   ", label, flush=True)
            client = re.fullmatch(r"DHCP client on vtnet([01])(?: remaining ([0-9]+))?", label)
            if label == "Unconfirmed LAN alias present for power cut":
                armed = True
            if label == "Verified NXDOMAIN and rollback for single and full DNS blocklist trials":
                checked_blocks = True
            trial = re.fullmatch(r"Check Kea reservation offer on vtnet([01])", label)
            if trial:
                verify_lease(os.path.join(directory, f"nic{trial[1]}.sock"), trial=True)
                offered = True
                vm.send("GS-OFFER\r")
            if label == "Verified Kea reservation trial and rollback":
                checked_reservations = offered
            if label == "Check Kea6 reservation advertisement on vtnet6":
                verify_reservation(os.path.join(directory, "ra.sock"))
                advertised6 = True
                vm.send("GS-ADVERTISE6\r")
            if label == "Verified Kea6 address trial and rollback":
                checked_reservations6 = advertised6
            if links and label in ("WAN exchange b", "WAN exchange c", "WAN exchange ab01"):
                try:
                    links.exchange(vm, label.split()[-1])
                except (TimeoutError, RuntimeError):
                    # Drain a guest-side failure marker before filtering diagnostics.
                    vm.expect([r"\nGS-ERROR\r*\n", pexpect.TIMEOUT], timeout=2)
                    raise
            if links and label in ("Observe both LANs b", "Observe both LANs c", "Observe both LANs ab01"):
                links.verify(vm, label.split()[-1])
            if label == "Observe managed router advertisement":
                observe_ra(os.path.join(directory, "ra.sock"), kvm)
                print("    Verified managed RA, on-link /64, RDNSS and lifetimes", flush=True)
                vm.send("GS-ADVERTISED\r")
            if client:
                remaining = int(client[2] or 0)
                if remaining and (phase != "third" or remaining > 3600):
                    raise RuntimeError("unexpected persisted Kea lease lifetime")
                verify_lease(os.path.join(directory, f"nic{client[1]}.sock"),
                             remaining or None, b"lab.example.test")
                print("    Verified DHCP reservation, router, DNS, domain and lifetime", flush=True)
                vm.send("GS-LEASED\r")
        elif result == 1:
            if phase == "first" and not armed:
                raise RuntimeError("missing power loss checkpoint")
            if phase == "second" and not checked_blocks:
                raise RuntimeError("missing DNS blocklist rollback checkpoint")
            if phase == "second" and not checked_reservations:
                raise RuntimeError("missing Kea reservation offer or rollback checkpoint")
            if phase == "second" and not checked_reservations6:
                raise RuntimeError("missing Kea6 reservation advertisement or rollback checkpoint")
            vm.expect(r"#\s", timeout=30)
            return
        else:
            raise RuntimeError("guest check failed")


def diagnostic(output):
    # No raw transcript. Exclude private configuration, login material,
    # HTML, tickets, service logs and cloud runner command sequences.
    pattern = re.compile(
        r"^(?:qemu-system-x86_64:|OPNsense [0-9]|FreeBSD [0-9]|GS-|"
        r"mount(?:_cd9660)?:|ld-elf\.so\.1:|pkg:|kldload:|vtnet[0-6]:|"
        r"Gateway request failed|GaoSense import failed|PF preview failed|gaosense:|"
        r"ifconfig:|procstat:|Fatal error:|Parse error:|PHP (?:Fatal|Parse) error:|pfctl:|"
        r'  File "<string>", line [0-9]+|RuntimeError: operator check failed|'
        r"PermissionError:|ConnectionRefusedError:|FileNotFoundError:|chroot:|"
        r"Loading kernel|Mounting filesystems|Launching the init|Starting |"
        r"Enter an option|login:|Login incorrect|No interfaces found|"
        r"panic:|mountroot>|Enter the WAN|Enter the LAN|Press any key|"
        r"Do you want|Configuring |Rebooting|Trying to mount|"
        r"/tmp/gslab/guest.sh:|/bin/sh:|/dev/cd0:|sh:)")
    lines = []
    for line in output.splitlines():
        if pattern.search(line) and not re.search(r"secret|password|cookie|token|key:", line, re.I):
            lines.append(re.sub(r"[^a-zA-Z0-9._ /:=()?-]", "", line[:180]))
    for line in lines[-18:]:
        print("  guest |", line)


@contextmanager
def boot(directory, wan=False):
    # The runner can lose access to KVM between emulator processes. Only
    # retry a failed accelerator initialization, never a failed guest test.
    kvm = os.access("/dev/kvm", os.R_OK | os.W_OK)
    while True:
        vm = pexpect.spawn("qemu-system-x86_64", qemu_args(kvm, wan), cwd=directory,
                           encoding="utf-8", codec_errors="replace", echo=False)
        try:
            try:
                login(vm, kvm)
            except pexpect.EOF:
                if not kvm or "failed to initialize kvm: Permission denied" not in (vm.before or ""):
                    raise
                print("KVM access denied during startup. Retrying with TCG.", flush=True)
                kvm = False
                continue
            yield vm, kvm
            return
        except (pexpect.TIMEOUT, pexpect.EOF, RuntimeError, OSError):
            diagnostic(vm.before or "")
            raise
        finally:
            if not vm.closed:
                vm.close(force=True)


def power_cut(vm, directory):
    # Kill only the emulator we spawned, keeping the same disposable disk.
    vm.kill(signal.SIGKILL)
    vm.expect(pexpect.EOF, timeout=30)
    vm.close()
    if vm.signalstatus != signal.SIGKILL:
        raise RuntimeError("emulator did not stop at the power loss checkpoint")
    for name in ("nic0.sock", "nic1.sock", "ra.sock"):
        path = os.path.join(directory, name)
        if os.path.lexists(path):
            if not stat.S_ISSOCK(os.lstat(path).st_mode):
                raise RuntimeError("unexpected lab path after power cut")
            os.unlink(path)


def refresh_hosted_kvm():
    # Repeat the hosted job's per-user ACL if device permissions reverted
    # after the first process exited. QEMU itself always runs unprivileged.
    if (os.environ.get("GAOSENSE_HOSTED_KVM") != "github-hosted"
            or os.environ.get("GITHUB_ACTIONS") != "true"
            or os.environ.get("GITHUB_JOB") != "opnsense"
            or os.getuid() == 0 or os.access("/dev/kvm", os.R_OK | os.W_OK)):
        return
    try:
        if stat.S_ISCHR(os.lstat("/dev/kvm").st_mode):
            subprocess.run(["/usr/bin/sudo", "-n", "/usr/bin/setfacl", "-m",
                            f"u:{os.getuid()}:rw", "/dev/kvm"], check=True, timeout=10)
    except (OSError, subprocess.SubprocessError):
        print("Hosted KVM unavailable. Rechecking acceleration.", flush=True)


def shutdown(vm, kvm):
    vm.send("/sbin/shutdown -p now\r")
    vm.expect(pexpect.EOF, timeout=120 if kvm else 360)
    vm.close()
    if vm.exitstatus != 0:
        raise RuntimeError("unexpected emulator exit")


def main(directory, scenario="persistence"):
    try:
        if scenario == "wan":
            with boot(directory, wan=True) as (vm, kvm):
                with Links(directory, kvm) as links:
                    guest(vm, "wan", directory, kvm, links)
                shutdown(vm, kvm)
            return 0
        if scenario != "persistence":
            raise RuntimeError("unknown Nano scenario")
        with boot(directory) as (vm, kvm):
            guest(vm, "first", directory, kvm)
            print("Cutting guest power during the unconfirmed LAN trial", flush=True)
            power_cut(vm, directory)
        if kvm:
            refresh_hosted_kvm()
        with boot(directory) as (vm, kvm):
            guest(vm, "second", directory, kvm)
            print("Rebooting with independent Kea enabled", flush=True)
            vm.send("/sbin/shutdown -r now\r")
            login(vm, kvm)
            guest(vm, "third", directory, kvm)
            shutdown(vm, kvm)
        print("Verified DNS, DHCP, LAN, PF, VLAN, bridge, failover LAGG, VIP and drift repair "
              "across three OPNsense boots")
    except (pexpect.TIMEOUT, pexpect.EOF, RuntimeError, OSError) as error:
        print("OPNsense lab stopped", type(error).__name__, file=sys.stderr)
        if isinstance(error, RuntimeError):
            print(str(error)[:100], file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
