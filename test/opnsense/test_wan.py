"""Offline checks for the independent Nano packet peer."""

import struct
import unittest

from wan import (BACKUP_CLIENT, BACKUP_SERVER, CLIENT, GROUP, MULTICAST, SERVER,
                 MAC, advertisement, check_reservation, grant, ip, option, options, udp)


class PeerTest(unittest.TestCase):
    def test_multicast_information_request_checksum_and_size(self):
        packet = udp(GROUP, MULTICAST, 546, b"\x0babc" + option(6, b"\0\x17"))
        data = packet[4:]
        self.assertEqual(int.from_bytes(packet[:4], "big"), len(data))
        self.assertEqual(data[:6], GROUP)
        self.assertEqual(data[38:54], MULTICAST)
        payload = data[54:]
        self.assertEqual(struct.unpack("!HHH", payload[:6]), (546, 547, len(payload)))
        pseudo = data[22:54] + struct.pack("!II", len(payload), 17)
        total = sum(v[0] for v in struct.iter_unpack("!H", pseudo + payload))
        self.assertEqual(total % 65535, 0)

    def test_advertise_is_bound_to_duid_address_iaid_and_lifetime(self):
        addr = ip("2001:db8:6::42")
        ia = struct.pack("!III", 42, 900, 1440) + option(5, addr + struct.pack("!II", 1800, 3600))
        response = (b"\x02abc" + option(1, b"\x00\x03\x00\x01" + MAC)
                    + option(2, SERVER) + option(3, ia))
        self.assertTrue(check_reservation(response, b"abc"))
        self.assertFalse(check_reservation(response, b"def"))
        self.assertFalse(check_reservation(b"\x07" + response[1:], b"abc"))
        for bad in (response.replace(addr, ip("2001:db8:6::100")),
                    response.replace(MAC, bytes(6)),
                    response.replace(ia, bytes(4) + ia[4:]),
                    response[:-1] + b"\x00", response + option(3, ia)):
            with self.assertRaises(RuntimeError):
                check_reservation(bad, b"abc")

    def test_renewal_binds_router_transaction_and_previous_prefix(self):
        header = b"\x05abc" + option(1, CLIENT) + option(2, SERVER)
        ia = struct.pack("!III", 7, 0, 0) + option(26, bytes(8) + b"\x38" + ip("2001:db8:b::"))
        reply = grant(5, header + option(25, ia), "c")
        self.assertEqual(reply[:4], b"\x07abc")
        delegated = options(reply[4:])[25]
        self.assertEqual(options(delegated[12:])[26][8:], b"\x38" + ip("2001:db8:c::"))
        for invalid in (header + option(25, ia[:-1] + b"\x01"),
                        header + option(25, ia) + option(1, CLIENT),
                        header + option(25, ia)[:-1]):
            with self.assertRaises(RuntimeError):
                grant(5, invalid, "c")

    def test_backup_requires_a_new_identity_and_empty_solicit_hint(self):
        def solicit(client, iaid, hint):
            ia = struct.pack("!III", iaid, 0, 0) + option(26, bytes(8) + b"\x38" + ip(hint))
            return b"\x01xyz" + option(1, client) + option(25, ia)

        reply = grant(1, solicit(BACKUP_CLIENT, 8, "::"), "ab01")
        self.assertEqual(options(reply[4:])[2], BACKUP_SERVER)
        self.assertEqual(options(reply[4:])[25][:4], struct.pack("!I", 8))
        for invalid in (solicit(CLIENT, 8, "::"), solicit(BACKUP_CLIENT, 7, "::"),
                        solicit(BACKUP_CLIENT, 8, "2001:db8:c::")):
            with self.assertRaises(RuntimeError):
                grant(1, invalid, "ab01")

    def test_backup_advertisement_drops_the_oldest_generation(self):
        dns = ip("2001:db8:ab01:14::1")
        header = struct.pack("!BBHBBHII", 134, 0, 0, 64, 0x40, 30, 0, 0)
        rdnss = struct.pack("!BBHI", 25, 3, 0, 20) + dns

        def prefix(gen, preferred):
            return (struct.pack("!BBBBIII", 3, 4, 64, 0xc0, 20, preferred, 0)
                    + ip(f"2001:db8:{gen}:14::"))

        current = header + rdnss + prefix("ab01", 10) + prefix("c", 0)
        self.assertTrue(advertisement(current, "ab01", "14", dns))
        self.assertFalse(advertisement(current + prefix("b", 0), "ab01", "14", dns))

    def test_advertisement_requires_new_dns_and_deprecated_old_prefix(self):
        header = struct.pack("!BBHBBHII", 134, 0, 0, 64, 0x40, 30, 0, 0)
        dns = ip("2001:db8:c:13::1")
        rdnss = struct.pack("!BBHI", 25, 3, 0, 20) + dns

        def prefix(gen, valid, preferred):
            return (struct.pack("!BBBBIII", 3, 4, 64, 0xc0, valid, preferred, 0)
                    + ip(f"2001:db8:{gen}:13::"))

        active = header + rdnss + prefix("c", 250, 140)
        valid = active + prefix("b", 20, 0)
        self.assertTrue(advertisement(valid, "c", "13", dns))
        self.assertFalse(advertisement(active, "c", "13", dns))
        self.assertFalse(advertisement(valid, "c", "14", dns))
        self.assertFalse(advertisement(valid, "c", "13", ip("2001:db8:b:13::1")))
        self.assertFalse(advertisement(active + prefix("b", 20, 10), "c", "13", dns))
        with self.assertRaises(RuntimeError):
            advertisement(valid[:-1], "c", "13", dns)
