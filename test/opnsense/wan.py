"""Two DHCPv6-PD servers and two clients on four private QEMU streams."""

from contextlib import ExitStack
import os
import socket
import struct
import time

from dhcp import read


def ip(text):
    return socket.inet_pton(socket.AF_INET6, text)


CLIENT = bytes.fromhex("00030001020000000001")
SERVER = bytes.fromhex("00030001020000000002")
BACKUP_CLIENT = bytes.fromhex("00030001020000000003")
BACKUP_SERVER = bytes.fromhex("00030001020000000004")
MAC = bytes.fromhex("020000000042")
LOCAL = ip("fe80::42")
MULTICAST = ip("ff02::1:2")
GROUP = bytes.fromhex("333300010002")


def option(code, value):
    return struct.pack("!HH", code, len(value)) + value


def options(data):
    result = {}
    while data:
        if len(data) < 4:
            raise RuntimeError("truncated DHCPv6 option")
        code, length = struct.unpack("!HH", data[:4])
        if code in result or length + 4 > len(data):
            raise RuntimeError("ambiguous DHCPv6 option")
        result[code], data = data[4:4 + length], data[4 + length:]
    return result


def frame(mac, source, dest, proto, packet, offset):
    pseudo = source + dest + struct.pack("!II", len(packet), proto)
    padded = pseudo + packet + bytes(len(packet) % 2)
    total = sum(n for n, in struct.iter_unpack("!H", padded))
    while total >> 16:
        total = (total & 65535) + (total >> 16)
    check = struct.pack("!H", total ^ 65535 or 65535)
    payload = packet[:offset] + check + packet[offset + 2:]
    header = struct.pack("!IHBB", 6 << 28, len(payload), proto, 255 if proto == 58 else 1)
    raw = mac + MAC + b"\x86\xdd" + header + source + dest + payload
    return struct.pack("!I", len(raw)) + raw


def udp(mac, dest, port, data):
    head = struct.pack("!HHHH", port, 547 if port == 546 else 546, len(data) + 8, 0)
    return frame(mac, LOCAL, dest, 17, head + data, 6)


def receive(stream, deadline, port):
    while time.monotonic() < deadline:
        size, = struct.unpack("!I", read(stream, 4, deadline))
        if not 0 < size <= 65536:
            raise RuntimeError("invalid QEMU frame")
        data = read(stream, size, deadline)
        if data[12:14] != b"\x86\xdd" or len(data) < 54:
            continue
        mac, src = data[6:12], data[22:38]
        if mac != bytes.fromhex("5254001200") + bytes([port + 1]):
            raise RuntimeError("unexpected peer on isolated IPv6 link")
        packet = data[54:54 + int.from_bytes(data[18:20], "big")]
        if data[20:22] == b"\x3a\xff" and packet[:2] == b"\x87\0" and packet[8:24] == LOCAL:
            # Neighbor discovery for Kea's unicast Information-Reply.
            na = b"\x88\0\0\0\x60\0\0\0" + LOCAL + b"\x02\x01" + MAC
            stream.sendall(frame(mac, LOCAL, src, 58, na, 2))
        else:
            return mac, src, data[20:22], packet
    raise TimeoutError("IPv6 peer deadline")


def check_reservation(data, xid):
    """Only accept ADVERTISE for this SOLICIT, DUID and IA_NA."""
    if data[:4] != b"\x02" + xid:
        return False
    opts = options(data[4:])
    ia = opts.get(3, b"")
    if (opts.get(1) != b"\x00\x03\x00\x01" + MAC or not opts.get(2)
            or len(ia) < 12 or ia[:4] != struct.pack("!I", 42)):
        raise RuntimeError("unexpected DHCPv6 reservation identity")
    address = options(ia[12:]).get(5, b"")
    if (address[:16] != ip("2001:db8:6::42") or
            address[16:24] != struct.pack("!II", 1800, 3600)):
        raise RuntimeError("unexpected DHCPv6 reservation address or lifetime")
    return True


def verify_reservation(path):
    # One disconnected client. No REQUEST or Rapid Commit, so a test
    # reservation never persists as a new lease after cancellation.
    xid = os.urandom(3)
    msg = (b"\x01" + xid + option(1, b"\x00\x03\x00\x01" + MAC)
           + option(8, b"\0\0") + option(3, struct.pack("!III", 42, 0, 0)))
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as stream:
        stream.connect(path)
        deadline = time.monotonic() + 25
        retry = 0
        while time.monotonic() < deadline:
            now = time.monotonic()
            if now >= retry:
                stream.sendall(udp(GROUP, MULTICAST, 546, msg))
                retry = now + 2
            try:
                _, _, tag, data = receive(stream, min(deadline, now + 2), 6)
            except TimeoutError:
                continue
            if (tag[0] == 17 and data[:4] == struct.pack("!HH", 547, 546) and
                    check_reservation(data[8:], xid)):
                return
    raise RuntimeError("missing DHCPv6 reservation advertisement")


def grant(kind, payload, generation):
    if (len(payload) < 4 or payload[0] != kind or
            (generation, kind) not in (("b", 1), ("b", 3), ("c", 5), ("ab01", 1), ("ab01", 3))):
        raise RuntimeError("wrong DHCPv6 exchange")
    request = options(payload[4:])
    client, server, iaid = ((BACKUP_CLIENT, BACKUP_SERVER, 8) if generation == "ab01"
                            else (CLIENT, SERVER, 7))
    if request.get(1) != client or request.get(2) != (None if kind == 1 else server):
        raise RuntimeError("unexpected delegation identity")
    if kind == 1:
        hint = ip("::")
    elif kind == 3:
        hint = ip(f"2001:db8:{generation}::")
    else:
        hint = ip("2001:db8:b::")
    ia = struct.pack("!III", iaid, 0, 0)
    if request.get(25) != ia + option(26, bytes(8) + b"\x38" + hint):
        raise RuntimeError("unexpected requesting router prefix hint")
    prefix = struct.pack("!IIB", 275, 295, 56) + ip(f"2001:db8:{generation}::")
    timers = struct.pack("!III", iaid, {"b": 40, "c": 45, "ab01": 240}[generation], 260)
    return (bytes([2 if kind == 1 else 7]) + payload[1:4] + option(1, client) +
            option(2, server) + option(25, timers + option(26, prefix)))


def advertisement(data, generation, subnet, dns):
    if len(data) < 16 or data[:2] != b"\x86\0" or data[5] & 0xc0 != 0x40:
        return False
    if data[6:8] != struct.pack("!H", 30):
        return False
    active = resolver = False
    previous = {"c": "b", "ab01": "c"}.get(generation)
    retiring = previous is None
    tail = data[16:]
    while tail:
        if len(tail) < 2 or not 0 < tail[1] * 8 <= len(tail):
            raise RuntimeError("invalid RA option")
        opt, tail = tail[:tail[1] * 8], tail[tail[1] * 8:]
        if opt[0] == 3 and len(opt) == 32 and opt[2] == 64 and opt[3] & 0xc0 == 0xc0:
            valid, preferred = struct.unpack("!II", opt[4:12])
            if opt[16:] == ip(f"2001:db8:{generation}:{subnet}::"):
                active = 0 < preferred <= valid <= 275
            elif previous and opt[16:] == ip(f"2001:db8:{previous}:{subnet}::"):
                retiring = preferred == 0 and 0 < valid <= 20
            else:
                return False
        if opt[0] == 25 and opt[8:] == dns and opt[4:8] == struct.pack("!I", 20):
            resolver = True
    return active and retiring and resolver


class Links(ExitStack):
    def __init__(self, directory, kvm):
        super().__init__()
        self.directory = directory
        self.limit = 35 if kvm else 90

    def connect(self, port):
        stream = self.enter_context(socket.socket(socket.AF_UNIX, socket.SOCK_STREAM))
        stream.settimeout(5)
        stream.connect(os.path.join(self.directory, f"pd{port}.sock"))
        return stream

    @staticmethod
    def request(stream, port, deadline):
        while True:
            mac, src, tag, data = receive(stream, deadline, port)
            if tag[0] == 17 and data[:4] == struct.pack("!HH", 546, 547):
                return mac, src, data[8:]

    def exchange(self, vm, generation):
        if generation == "b":
            self.upstream = self.connect(4)
            self.backup = self.connect(3)
            self.lans = [(n, self.connect(n)) for n in (5, 6)]
            vm.send("GS-UPSTREAM\r")
        stream, port = self.upstream, 4
        if generation == "ab01":
            _, _, payload = self.request(stream, port, time.monotonic() + self.limit + 55)
            # The primary server fails to answer a valid renewal of C.
            previous = options(payload[4:])
            expected = struct.pack("!III", 7, 0, 0) + option(26, bytes(8) + b"\x38" + ip("2001:db8:c::"))
            if (payload[0] != 5 or previous.get(1) != CLIENT or
                    previous.get(2) != SERVER or previous.get(25) != expected):
                raise RuntimeError("unexpected primary renewal before failover")
            print("    Withholding the primary renewal and awaiting a fresh backup request", flush=True)
            stream, port = self.backup, 3
        for kind in ((5,) if generation == "c" else (1, 3)):
            deadline = time.monotonic() + self.limit + (50 if kind == 5 else 0)
            mac, src, payload = self.request(stream, port, deadline)
            packet = grant(kind, payload, generation)
            stream.sendall(udp(mac, src, 547, packet))
            print(f"    Replied on vtnet{port} to DHCPv6 message {kind} for /56 generation {generation}", flush=True)
        if generation != "b":
            vm.send("GS-RENEWED\r")

    def verify(self, vm, generation):
        for port, stream in self.lans:
            subnet = "13" if port == 5 else "14"
            dns = ip(f"2001:db8:{generation}:{subnet}::1")
            xid = os.urandom(3)
            info = b"\x0b" + xid + option(1, b"\x00\x03\x00\x01" + MAC) + option(6, b"\x00\x17")
            deadline = time.monotonic() + self.limit
            retry = 0
            ra = kea = False
            while not (ra and kea):
                now = time.monotonic()
                if now >= deadline:
                    raise RuntimeError(f"vtnet{port} did not verify RA={ra} Kea={kea}")
                if now >= retry and not kea:
                    stream.sendall(udp(GROUP, MULTICAST, 546, info))
                    retry = now + 2
                try:
                    _, _, tag, data = receive(stream, min(deadline, now + 2), port)
                except TimeoutError:
                    continue
                if tag == b"\x3a\xff":
                    ra |= advertisement(data, generation, subnet, dns)
                if (tag[0] == 17 and data[:4] == struct.pack("!HH", 547, 546)
                        and data[8:12] == b"\x07" + xid):
                    opts = options(data[12:])
                    if opts.get(23) != dns or 3 in opts or 25 in opts:
                        raise RuntimeError("unexpected stateless DHCPv6 response")
                    kea = True
            print(f"    Verified vtnet{port} generation {generation} SLAAC, RDNSS and Kea DNS", flush=True)
        vm.send("GS-OBSERVED\r")
