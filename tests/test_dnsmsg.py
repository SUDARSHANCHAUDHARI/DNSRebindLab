import socket
import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from rebindlab import LAB_HOSTNAME, require_loopback  # noqa: E402
from rebindlab import dnsmsg  # noqa: E402
from rebindlab.dnsserver import (ATTACKER_IP, REBOUND_TTL, FIRST_TTL,  # noqa: E402
                                 RebindDNSServer, RebindResponder)


class NameTests(unittest.TestCase):
    def test_encode_known_bytes(self):
        self.assertEqual(dnsmsg.encode_name("a.bc"), b"\x01a\x02bc\x00")

    def test_trailing_dot_and_root(self):
        self.assertEqual(dnsmsg.encode_name("a.bc."), dnsmsg.encode_name("a.bc"))
        self.assertEqual(dnsmsg.encode_name(""), b"\x00")

    def test_round_trip(self):
        raw = dnsmsg.encode_name(LAB_HOSTNAME)
        self.assertEqual(dnsmsg.decode_name(raw, 0), (LAB_HOSTNAME, len(raw)))

    def test_rejects_long_label_and_empty_label(self):
        with self.assertRaises(dnsmsg.DNSError):
            dnsmsg.encode_name("a" * 64 + ".test")
        with self.assertRaises(dnsmsg.DNSError):
            dnsmsg.encode_name("a..test")

    def test_compression_pointer_is_followed(self):
        data = b"\x00" * 12 + dnsmsg.encode_name("x.test") + b"\x03www\xc0\x0c"
        name, end = dnsmsg.decode_name(data, 12 + len(dnsmsg.encode_name("x.test")))
        self.assertEqual(name, "www.x.test")
        self.assertEqual(end, len(data))

    def test_pointer_loop_is_rejected(self):
        with self.assertRaises(dnsmsg.DNSError):
            dnsmsg.decode_name(b"\xc0\x00", 0)

    def test_label_with_a_dot_or_non_ascii_byte_is_rejected(self):
        for bad in (b"\x03a.b\x00", b"\x02\xff\xfe\x00", b"\x01\x80\x00"):
            with self.assertRaises(dnsmsg.DNSError, msg=repr(bad)):
                dnsmsg.decode_name(bad, 0)

    def test_truncated_names_are_rejected(self):
        for bad in (b"", b"\x05ab", b"\x03abc", b"\xc0"):
            with self.assertRaises(dnsmsg.DNSError, msg=repr(bad)):
                dnsmsg.decode_name(bad, 0)


class PacketTests(unittest.TestCase):
    def test_query_round_trip(self):
        packet = dnsmsg.build_query("Rebind.Lab.Test", qid=0x1234)
        parsed = dnsmsg.parse_query(packet)
        self.assertEqual(parsed["id"], 0x1234)
        self.assertEqual(parsed["questions"], [("Rebind.Lab.Test", dnsmsg.TYPE_A, dnsmsg.CLASS_IN)])
        self.assertTrue(parsed["flags"] & dnsmsg.FLAG_RD)

    def test_query_wire_layout(self):
        packet = dnsmsg.build_query("a.b", qid=7)
        self.assertEqual(packet[:12], struct.pack("!HHHHHH", 7, 0x0100, 1, 0, 0, 0))
        self.assertEqual(packet[12:], b"\x01a\x01b\x00\x00\x01\x00\x01")

    def test_response_round_trip_with_two_answers(self):
        query = dnsmsg.parse_query(dnsmsg.build_query("x.test", qid=9))
        packet = dnsmsg.build_response(query, [("192.0.2.10", 5), ("127.0.0.1", 0)])
        reply = dnsmsg.parse_response(packet)
        self.assertEqual(reply["id"], 9)
        self.assertEqual(reply["rcode"], dnsmsg.RCODE_OK)
        self.assertEqual([(a["ip"], a["ttl"]) for a in reply["answers"]], [("192.0.2.10", 5), ("127.0.0.1", 0)])
        self.assertEqual(reply["answers"][0]["name"], "x.test")

    def test_response_flags(self):
        query = dnsmsg.parse_query(dnsmsg.build_query("x.test", qid=1))
        flags = struct.unpack_from("!H", dnsmsg.build_response(query, [], dnsmsg.RCODE_NXDOMAIN), 2)[0]
        self.assertTrue(flags & dnsmsg.FLAG_QR)
        self.assertTrue(flags & dnsmsg.FLAG_AA)
        self.assertEqual(flags & 0xF, dnsmsg.RCODE_NXDOMAIN)

    def test_garbage_is_rejected(self):
        for bad in (b"", b"\x00" * 5, b"\x00" * 12):
            with self.assertRaises(dnsmsg.DNSError, msg=repr(bad)):
                dnsmsg.parse_query(bad)

    def test_a_response_is_not_a_query(self):
        query = dnsmsg.parse_query(dnsmsg.build_query("x.test"))
        with self.assertRaises(dnsmsg.DNSError):
            dnsmsg.parse_query(dnsmsg.build_response(query, [("127.0.0.1", 0)]))

    def test_cut_short_answer_is_rejected(self):
        query = dnsmsg.parse_query(dnsmsg.build_query("x.test"))
        packet = dnsmsg.build_response(query, [("127.0.0.1", 0)])
        with self.assertRaises(dnsmsg.DNSError):
            dnsmsg.parse_response(packet[:-2])


class ResponderTests(unittest.TestCase):
    def test_first_answer_then_loopback_with_ttl_zero(self):
        responder = RebindResponder()
        self.assertEqual(responder.answer(LAB_HOSTNAME, dnsmsg.TYPE_A), (0, [(ATTACKER_IP, FIRST_TTL)]))
        for _ in range(3):
            self.assertEqual(responder.answer(LAB_HOSTNAME, dnsmsg.TYPE_A), (0, [("127.0.0.1", REBOUND_TTL)]))
        self.assertEqual(REBOUND_TTL, 0)

    def test_reset_restarts_the_sequence(self):
        responder = RebindResponder()
        responder.answer(LAB_HOSTNAME, dnsmsg.TYPE_A)
        responder.answer(LAB_HOSTNAME, dnsmsg.TYPE_A)
        responder.reset()
        self.assertEqual(responder.answer(LAB_HOSTNAME, dnsmsg.TYPE_A)[1][0][0], ATTACKER_IP)

    def test_each_name_has_its_own_counter_and_case_is_ignored(self):
        responder = RebindResponder()
        responder.answer("a." + LAB_HOSTNAME, dnsmsg.TYPE_A)
        self.assertEqual(responder.answer("A." + LAB_HOSTNAME.upper(), dnsmsg.TYPE_A)[1][0][0], "127.0.0.1")
        self.assertEqual(responder.answer("b." + LAB_HOSTNAME, dnsmsg.TYPE_A)[1][0][0], ATTACKER_IP)

    def test_other_names_get_nxdomain_and_no_answer(self):
        responder = RebindResponder()
        for name in ("example.com", "evil-" + LAB_HOSTNAME, "lab.test"):
            self.assertEqual(responder.answer(name, dnsmsg.TYPE_A), (dnsmsg.RCODE_NXDOMAIN, []), name)

    def test_aaaa_gets_empty_answer_and_does_not_advance(self):
        responder = RebindResponder()
        self.assertEqual(responder.answer(LAB_HOSTNAME, dnsmsg.TYPE_AAAA), (dnsmsg.RCODE_OK, []))
        self.assertEqual(responder.answer(LAB_HOSTNAME, dnsmsg.TYPE_A)[1][0][0], ATTACKER_IP)

    def test_handle_ignores_garbage(self):
        self.assertIsNone(RebindResponder().handle(b"junk"))


class BadPacketTests(unittest.TestCase):
    def packet(self, name_bytes):
        return struct.pack("!HHHHHH", 1, 0x0100, 1, 0, 0, 0) + name_bytes + struct.pack("!HH", 1, 1)

    def test_handle_survives_unencodable_names(self):
        responder = RebindResponder()
        for name_bytes in (b"\x03a.b\x00", b"\x01\xff\x00", b"\x04lab\xe9\x00"):
            self.assertIsNone(responder.handle(self.packet(name_bytes)), repr(name_bytes))

    def test_server_keeps_answering_after_bad_packets(self):
        with RebindDNSServer(port=0) as server:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(2)
            try:
                for name_bytes in (b"\x03a.b\x00", b"\x01\xff\x00"):
                    sock.sendto(self.packet(name_bytes), ("127.0.0.1", server.port))
                sock.sendto(dnsmsg.build_query(LAB_HOSTNAME), ("127.0.0.1", server.port))
                reply = dnsmsg.parse_response(sock.recvfrom(512)[0])
            finally:
                sock.close()
            self.assertEqual(reply["answers"][0]["ip"], ATTACKER_IP)
            self.assertTrue(server._thread.is_alive())

    def test_loop_survives_an_exception_in_the_responder(self):
        class Boom(RebindResponder):
            calls = 0

            def handle(self, packet):
                Boom.calls += 1
                if Boom.calls == 1:
                    raise RuntimeError("boom")
                return super().handle(packet)

        with RebindDNSServer(port=0, responder=Boom()) as server:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(2)
            try:
                sock.sendto(dnsmsg.build_query(LAB_HOSTNAME), ("127.0.0.1", server.port))
                sock.sendto(dnsmsg.build_query(LAB_HOSTNAME), ("127.0.0.1", server.port))
                reply = dnsmsg.parse_response(sock.recvfrom(512)[0])
            finally:
                sock.close()
            self.assertEqual(reply["rcode"], dnsmsg.RCODE_OK)
            self.assertTrue(server._thread.is_alive())


class LoopbackGuardTests(unittest.TestCase):
    def test_only_127_0_0_1_is_accepted(self):
        self.assertEqual(require_loopback("127.0.0.1"), "127.0.0.1")
        for bad in ("0.0.0.0", "", "192.168.1.5", "localhost", "::", "127.0.0.2"):
            with self.assertRaises(ValueError, msg=bad):
                require_loopback(bad)

    def test_server_refuses_other_addresses(self):
        with self.assertRaises(ValueError):
            RebindDNSServer(port=0, host="0.0.0.0")


class ServerTests(unittest.TestCase):
    def ask(self, port, name, qtype=dnsmsg.TYPE_A):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(2)
        try:
            sock.sendto(dnsmsg.build_query(name, qtype), ("127.0.0.1", port))
            return dnsmsg.parse_response(sock.recvfrom(512)[0])
        finally:
            sock.close()

    def test_over_real_udp_on_loopback(self):
        with RebindDNSServer(port=0) as server:
            self.assertEqual(server.port > 1023, True)
            self.assertEqual(server._sock.getsockname()[0], "127.0.0.1")
            first = self.ask(server.port, LAB_HOSTNAME)
            second = self.ask(server.port, LAB_HOSTNAME)
            missing = self.ask(server.port, "example.com")
        self.assertEqual([(a["ip"], a["ttl"]) for a in first["answers"]], [(ATTACKER_IP, FIRST_TTL)])
        self.assertEqual([(a["ip"], a["ttl"]) for a in second["answers"]], [("127.0.0.1", 0)])
        self.assertEqual(missing["rcode"], dnsmsg.RCODE_NXDOMAIN)


if __name__ == "__main__":
    unittest.main()
