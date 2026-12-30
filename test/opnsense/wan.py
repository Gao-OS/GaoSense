"""One fixed DHCPv6-PD server and two clients on three private QEMU streams."""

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


def grant(kind, payload, generation):
    if len(payload) < 4 or payload[0] != kind:
        raise RuntimeError("wrong DHCPv6 exchange")
    request = options(payload[4:])
    if request.get(1) != CLIENT or request.get(2) != (None if kind == 1 else SERVER):
        raise RuntimeError("unexpected delegation identity")
    hint = ip("::" if kind == 1 else "2001:db8:b::")
    ia = struct.pack("!III", 7, 0, 0)
    if request.get(25) != ia + option(26, bytes(8) + b"\x38" + hint):
        raise RuntimeError("unexpected requesting router prefix hint")
    prefix = struct.pack("!IIB", 240, 360, 56) + ip(f"2001:db8:{generation}::")
    timers = struct.pack("!III", 7, 24 if generation == "b" else 180, 210)
    return (bytes([2 if kind == 1 else 7]) + payload[1:4] + option(1, CLIENT) +
            option(2, SERVER) + option(25, timers + option(26, prefix)))


def advertisement(data, generation, subnet, dns):
    if len(data) < 16 or data[:2] != b"\x86\0" or data[5] & 0xc0 != 0x40:
        return False
    if data[6:8] != struct.pack("!H", 30):
        return False
    active = resolver = False
    retiring = generation == "b"
    tail = data[16:]
    while tail:
        if len(tail) < 2 or not 0 < tail[1] * 8 <= len(tail):
            raise RuntimeError("invalid RA option")
        opt, tail = tail[:tail[1] * 8], tail[tail[1] * 8:]
        if opt[0] == 3 and len(opt) == 32 and opt[2] == 64 and opt[3] & 0xc0 == 0xc0:
            valid, preferred = struct.unpack("!II", opt[4:12])
            if opt[16:] == ip(f"2001:db8:{generation}:{subnet}::"):
                active = 0 < preferred <= valid <= 280
            elif generation == "c" and opt[16:] == ip(f"2001:db8:b:{subnet}::"):
                retiring = preferred == 0 and 0 < valid <= 20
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

    def exchange(self, vm, generation):
        if generation == "b":
            self.upstream = self.connect(4)
            self.lans = [(n, self.connect(n)) for n in (5, 6)]
            vm.send("GS-UPSTREAM\r")
        for kind in ((1, 3) if generation == "b" else (5,)):
            deadline = time.monotonic() + self.limit + (30 if kind == 5 else 0)
            while True:
                mac, src, tag, data = receive(self.upstream, deadline, 4)
                if tag[0] == 17 and data[:4] == struct.pack("!HH", 546, 547):
                    packet = grant(kind, data[8:], generation)
                    self.upstream.sendall(udp(mac, src, 547, packet))
                    print(f"    Replied to DHCPv6 message {kind} for /56 generation {generation}", flush=True)
                    break
        if generation == "c":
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
