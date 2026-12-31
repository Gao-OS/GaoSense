"""Exercise the Nano DHCPv4 peer without an interface or a listening socket."""

import socket
import struct
import unittest
from unittest.mock import patch

import dhcp


class LeaseTest(unittest.TestCase):
    def exchange(self, trial, address):
        mac = bytes.fromhex("020000000043" if trial else "020000000042")
        address = socket.inet_aton(address)
        pending = bytearray()
        sent = []

        def receive(length):
            data = bytes(pending[:length])
            del pending[:length]
            return data

        def respond(frame):
            size, = struct.unpack("!I", frame[:4])
            self.assertEqual(size, len(frame) - 4)
            self.assertEqual(frame[10:16], mac)
            request = frame[46:]
            self.assertEqual(request[28:34], mac)
            kind = request[242]
            sent.append(kind)
            if kind == 3:
                self.assertIn(bytes([50, 4]) + address, request[240:])
            packet = bytearray(frame[4:46])
            packet[34:38] = struct.pack("!HH", 67, 68)
            reply = bytearray(request[:240])
            reply[0] = 2
            reply[16:20] = address
            reply += bytes([53, 1, 2 if kind == 1 else 5, 54, 4]) + dhcp.SERVER
            reply += bytes([51, 4]) + struct.pack("!I", 3600)
            reply += bytes([3, 4]) + dhcp.SERVER + bytes([6, 4]) + dhcp.SERVER + b"\xff"
            packet += reply
            pending.extend(struct.pack("!I", len(packet)) + packet)

        with patch("dhcp.socket.socket") as client:
            stream = client.return_value.__enter__.return_value
            stream.recv.side_effect = receive
            stream.sendall.side_effect = respond
            dhcp.verify_lease("guest.sock", trial=trial)
        return sent

    def test_trial_stops_at_the_new_offer_and_rollback_requires_an_ack(self):
        self.assertEqual(self.exchange(True, "192.168.1.43"), [1])
        self.assertEqual(self.exchange(False, "192.168.1.42"), [1, 3])

    def test_trial_refuses_the_old_address(self):
        with self.assertRaisesRegex(RuntimeError, "reservation"):
            self.exchange(True, "192.168.1.42")
