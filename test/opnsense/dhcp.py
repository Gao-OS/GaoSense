"""DHCPv4 clients on the disposable Nano LAN. Only QEMU Unix sockets."""

import os
import socket
import struct
import time

MAC = bytes.fromhex("020000000042")
SERVER = socket.inet_aton("192.168.1.9")
RESERVED = socket.inet_aton("192.168.1.42")
COOKIE = bytes.fromhex("63825363")


def frame(xid, kind, mac):
    # BOOTP request with broadcast replies and pad to the minimum DHCP size.
    request = struct.pack("!BBBB4sHH16x6s202x", 1, 1, 6, 0, xid, 0, 0x8000, mac)
    options = COOKIE + bytes([53, 1, kind, 55, 5, 1, 3, 6, 15, 51])
    if kind == 3:
        options += bytes([50, 4]) + RESERVED + bytes([54, 4]) + SERVER
    body = (request + options + b"\xff").ljust(300, b"\0")
    udp = struct.pack("!HHHH", 68, 67, 8 + len(body), 0) + body
    header = struct.pack("!BBHHHBBHII", 0x45, 0, 20 + len(udp), 1, 0, 64, 17, 0, 0, 0xffffffff)
    total = sum(struct.unpack("!10H", header))
    while total > 65535:
        total = (total >> 16) + (total & 65535)
    ip = header[:10] + struct.pack("!H", total ^ 65535) + header[12:]
    data = b"\xff" * 6 + mac + b"\x08\x00" + ip + udp
    return struct.pack("!I", len(data)) + data


def read(stream, size, deadline):
    data = bytearray()
    while len(data) < size:
        stream.settimeout(max(0.01, deadline - time.monotonic()))
        chunk = stream.recv(size - len(data))
        if not chunk:
            raise RuntimeError("DHCP test peer closed")
        data.extend(chunk)
    return bytes(data)


def response(stream, xid, kind, deadline, remaining, domain, mac, reserved):
    while time.monotonic() < deadline:
        size, = struct.unpack("!I", read(stream, 4, deadline))
        if not 0 < size <= 65536:
            raise RuntimeError("unexpected Ethernet frame size")
        data = read(stream, size, deadline)
        if data[12:15] != b"\x08\x00\x45" or data[34:38] != struct.pack("!HH", 67, 68):
            continue
        reply = data[42:]
        if reply[4:8] != xid or reply[28:34] != mac or reply[236:240] != COOKIE:
            continue
        opts, offset = {}, 240
        while offset < len(reply):
            key = reply[offset]
            offset += 1
            if key == 255:
                break
            if key:
                length = reply[offset]
                offset += 1
                opts[key] = reply[offset:offset + length]
                offset += length
        if opts.get(53) == bytes([kind]):
            if reply[16:20] != reserved or opts.get(54) != SERVER:
                raise RuntimeError("reservation or server mismatch")
            if kind == 5:
                lifetime, = struct.unpack("!I", opts.get(51, b""))
                # A rebooted Kea can reuse the client's unexpired lease.
                # The first ACK after rollback must always grant 3600.
                cached = (remaining is not None and 0 < lifetime <= 3600
                          and remaining - 15 <= lifetime <= remaining + 1)
                if lifetime != 3600 and not cached:
                    raise RuntimeError("wrong rollback lifetime")
                if opts.get(3) != SERVER or opts.get(6) != SERVER:
                    raise RuntimeError("wrong router or DNS")
                if domain is not None and opts.get(15) != domain:
                    raise RuntimeError("wrong DHCP domain")
            return
    raise TimeoutError()


def verify_lease(path, remaining=None, domain=None, *, trial=False):
    # During a trial stop after DISCOVER to avoid committing a lease.
    mac = bytes.fromhex("020000000043") if trial else MAC
    reserved = socket.inet_aton("192.168.1.43") if trial else RESERVED
    xid = os.urandom(4)
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as stream:
        stream.settimeout(5)
        stream.connect(path)
        for kind in ((1,) if trial else (1, 3)):
            for _ in range(3):
                stream.sendall(frame(xid, kind, mac))
                try:
                    response(stream, xid, 2 if kind == 1 else 5, time.monotonic() + 10,
                             remaining, domain, mac, reserved)
                    break
                except TimeoutError:
                    continue
            else:
                raise RuntimeError("DHCP exchange timed out")
