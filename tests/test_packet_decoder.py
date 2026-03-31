"""
test_packet_decoder.py - Tests for packet decoding module

Tests for:
  - Ethernet frame decoding
  - IPv4 header decoding
  - TCP segment decoding
  - UDP datagram decoding
  - ICMP message decoding
  - DNS message decoding
  - Full packet decode pipeline
  - Malformed packet handling
"""

import struct
import unittest
import sys
import os

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from netprobe.packet_decoder import (
    decode_ethernet, decode_ipv4, decode_tcp, decode_udp,
    decode_icmp, decode_dns, decode_packet,
    ETHERTYPE_IPV4, ETHERTYPE_ARP, IPPROTO_TCP, IPPROTO_UDP,
    TCP_FLAG_SYN, TCP_FLAG_ACK, TCP_FLAG_FIN, TCP_FLAG_RST,
    TCP_FLAG_PSH, TCP_FLAG_URG,
)


def build_ethernet(src_mac, dst_mac, ethertype, payload):
    """Build a minimal Ethernet II frame."""
    return (bytes.fromhex(dst_mac.replace(":", "")) +
            bytes.fromhex(src_mac.replace(":", "")) +
            struct.pack(">H", ethertype) + payload)


def build_ipv4(src_ip, dst_ip, protocol, payload, ttl=64):
    """Build a minimal IPv4 header."""
    def ip2b(ip): return bytes(int(x) for x in ip.split("."))
    total_len = 20 + len(payload)
    header = struct.pack(">BBHHHBBH4s4s",
        0x45, 0, total_len, 0x1234, 0, ttl, protocol, 0,
        ip2b(src_ip), ip2b(dst_ip)
    )
    return header + payload


def build_tcp(src_port, dst_port, flags, seq=1000, ack=0, payload=b""):
    """Build a minimal TCP segment."""
    data_offset_flags = (5 << 12) | (flags & 0xFF)
    header = struct.pack(">HHIIHHH",
        src_port, dst_port, seq, ack,
        data_offset_flags, 65535, 0
    ) + struct.pack(">H", 0)
    return header + payload


def build_udp(src_port, dst_port, payload):
    """Build a minimal UDP datagram."""
    return struct.pack(">HHHH", src_port, dst_port, 8 + len(payload), 0) + payload


def build_dns_query(domain, txid=0x1234, qtype=1):
    """Build a simple DNS A query."""
    header = struct.pack(">HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    name = b""
    for label in domain.split("."):
        enc = label.encode()
        name += bytes([len(enc)]) + enc
    name += b"\x00"
    question = name + struct.pack(">HH", qtype, 1)
    return header + question


class TestEthernetDecoding(unittest.TestCase):
    """Tests for Ethernet frame decoding."""

    def test_basic_ipv4_frame(self):
        payload = b"\x00" * 20
        frame = build_ethernet("aa:bb:cc:dd:ee:ff", "11:22:33:44:55:66",
                                ETHERTYPE_IPV4, payload)
        eth = decode_ethernet(frame)
        self.assertIsNotNone(eth)
        self.assertEqual(eth.src_mac, "aa:bb:cc:dd:ee:ff")
        self.assertEqual(eth.dst_mac, "11:22:33:44:55:66")
        self.assertEqual(eth.ethertype, ETHERTYPE_IPV4)
        self.assertEqual(eth.ethertype_name, "IPv4")

    def test_broadcast_detection(self):
        frame = build_ethernet("aa:bb:cc:dd:ee:ff", "ff:ff:ff:ff:ff:ff",
                                ETHERTYPE_ARP, b"\x00" * 28)
        eth = decode_ethernet(frame)
        self.assertIsNotNone(eth)
        self.assertTrue(eth.is_broadcast)

    def test_too_short_returns_none(self):
        short_frame = b"\x00" * 5  # Less than 14-byte Ethernet header
        eth = decode_ethernet(short_frame)
        self.assertIsNone(eth)

    def test_empty_bytes_returns_none(self):
        eth = decode_ethernet(b"")
        self.assertIsNone(eth)

    def test_payload_extracted(self):
        payload = b"\xDE\xAD\xBE\xEF"
        frame = build_ethernet("aa:bb:cc:dd:ee:ff", "11:22:33:44:55:66",
                                ETHERTYPE_IPV4, payload)
        eth = decode_ethernet(frame)
        self.assertEqual(eth.payload, payload)


class TestIPv4Decoding(unittest.TestCase):
    """Tests for IPv4 header decoding."""

    def test_basic_tcp_packet(self):
        tcp_payload = build_tcp(12345, 80, TCP_FLAG_SYN)
        ip_data = build_ipv4("192.168.1.1", "8.8.8.8", IPPROTO_TCP, tcp_payload)
        ip = decode_ipv4(ip_data)

        self.assertIsNotNone(ip)
        self.assertEqual(ip.version, 4)
        self.assertEqual(ip.src_ip, "192.168.1.1")
        self.assertEqual(ip.dst_ip, "8.8.8.8")
        self.assertEqual(ip.protocol, IPPROTO_TCP)
        self.assertEqual(ip.ttl, 64)
        self.assertEqual(ip.ihl, 5)
        self.assertEqual(ip.header_length, 20)

    def test_udp_protocol(self):
        udp_payload = build_udp(12345, 53, b"\x00" * 12)
        ip_data = build_ipv4("10.0.0.1", "1.1.1.1", IPPROTO_UDP, udp_payload)
        ip = decode_ipv4(ip_data)

        self.assertIsNotNone(ip)
        self.assertEqual(ip.protocol, IPPROTO_UDP)
        self.assertEqual(ip.protocol_name, "UDP")

    def test_too_short_returns_none(self):
        self.assertIsNone(decode_ipv4(b"\x45" * 10))

    def test_wrong_version_returns_none(self):
        # Version 6 packet (IPv6) - should return None
        ipv6_first_byte = b"\x60" + b"\x00" * 39
        self.assertIsNone(decode_ipv4(ipv6_first_byte))

    def test_ttl_preserved(self):
        tcp = build_tcp(1234, 80, TCP_FLAG_SYN)
        ip_data = build_ipv4("1.2.3.4", "5.6.7.8", IPPROTO_TCP, tcp, ttl=128)
        ip = decode_ipv4(ip_data)
        self.assertEqual(ip.ttl, 128)


class TestTCPDecoding(unittest.TestCase):
    """Tests for TCP segment decoding."""

    def test_syn_packet(self):
        tcp_data = build_tcp(49152, 443, TCP_FLAG_SYN)
        tcp = decode_tcp(tcp_data)

        self.assertIsNotNone(tcp)
        self.assertEqual(tcp.src_port, 49152)
        self.assertEqual(tcp.dst_port, 443)
        self.assertTrue(tcp.flag_syn)
        self.assertFalse(tcp.flag_ack)
        self.assertFalse(tcp.flag_fin)
        self.assertEqual(tcp.flag_string, "SYN")

    def test_syn_ack_packet(self):
        tcp_data = build_tcp(443, 49152, TCP_FLAG_SYN | TCP_FLAG_ACK)
        tcp = decode_tcp(tcp_data)
        self.assertTrue(tcp.flag_syn)
        self.assertTrue(tcp.flag_ack)
        self.assertEqual(tcp.flag_string, "SYN-ACK")

    def test_fin_ack(self):
        tcp_data = build_tcp(80, 49152, TCP_FLAG_FIN | TCP_FLAG_ACK)
        tcp = decode_tcp(tcp_data)
        self.assertTrue(tcp.flag_fin)
        self.assertTrue(tcp.flag_ack)

    def test_rst_detection(self):
        tcp_data = build_tcp(80, 12345, TCP_FLAG_RST)
        tcp = decode_tcp(tcp_data)
        self.assertTrue(tcp.flag_rst)

    def test_null_scan_detection(self):
        tcp_data = build_tcp(12345, 80, 0)  # No flags
        tcp = decode_tcp(tcp_data)
        self.assertIsNotNone(tcp)
        self.assertTrue(tcp.is_null_scan)

    def test_xmas_scan_detection(self):
        xmas_flags = TCP_FLAG_FIN | TCP_FLAG_PSH | TCP_FLAG_URG
        tcp_data = build_tcp(12345, 80, xmas_flags)
        tcp = decode_tcp(tcp_data)
        self.assertIsNotNone(tcp)
        self.assertTrue(tcp.is_xmas_scan)

    def test_fin_scan_detection(self):
        tcp_data = build_tcp(12345, 80, TCP_FLAG_FIN)
        tcp = decode_tcp(tcp_data)
        self.assertTrue(tcp.is_fin_scan)

    def test_payload_extracted(self):
        payload = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
        tcp_data = build_tcp(12345, 80, TCP_FLAG_PSH | TCP_FLAG_ACK, payload=payload)
        tcp = decode_tcp(tcp_data)
        self.assertEqual(tcp.payload, payload)

    def test_syn_only_property(self):
        tcp_data = build_tcp(12345, 80, TCP_FLAG_SYN)
        tcp = decode_tcp(tcp_data)
        self.assertTrue(tcp.is_syn_only)

        tcp_data2 = build_tcp(12345, 80, TCP_FLAG_SYN | TCP_FLAG_ACK)
        tcp2 = decode_tcp(tcp_data2)
        self.assertFalse(tcp2.is_syn_only)

    def test_too_short_returns_none(self):
        self.assertIsNone(decode_tcp(b"\x00" * 5))


class TestUDPDecoding(unittest.TestCase):
    """Tests for UDP datagram decoding."""

    def test_dns_udp(self):
        dns_payload = build_dns_query("example.com")
        udp_data = build_udp(54321, 53, dns_payload)
        udp = decode_udp(udp_data)

        self.assertIsNotNone(udp)
        self.assertEqual(udp.src_port, 54321)
        self.assertEqual(udp.dst_port, 53)
        self.assertEqual(udp.payload, dns_payload)

    def test_too_short_returns_none(self):
        self.assertIsNone(decode_udp(b"\x00" * 3))

    def test_ntp_port(self):
        udp_data = build_udp(12345, 123, b"\x00" * 48)
        udp = decode_udp(udp_data)
        self.assertEqual(udp.dst_port, 123)


class TestDNSDecoding(unittest.TestCase):
    """Tests for DNS message decoding."""

    def test_simple_a_query(self):
        dns_data = build_dns_query("example.com", txid=0x1234, qtype=1)
        dns = decode_dns(dns_data)

        self.assertIsNotNone(dns)
        self.assertEqual(dns.transaction_id, 0x1234)
        self.assertFalse(dns.is_response)
        self.assertEqual(len(dns.questions), 1)
        self.assertEqual(dns.questions[0].name.lower(), "example.com")
        self.assertEqual(dns.questions[0].qtype, 1)

    def test_txt_query(self):
        dns_data = build_dns_query("long-subdomain-label.tunnel.com", qtype=16)
        dns = decode_dns(dns_data)
        self.assertIsNotNone(dns)
        self.assertEqual(dns.questions[0].qtype, 16)
        self.assertEqual(dns.questions[0].type_name, "TXT")

    def test_too_short_returns_none(self):
        self.assertIsNone(decode_dns(b"\x00" * 5))

    def test_empty_returns_none(self):
        self.assertIsNone(decode_dns(b""))

    def test_question_name_property(self):
        dns_data = build_dns_query("test.example.com")
        dns = decode_dns(dns_data)
        self.assertIn("test.example.com", dns.question_name.lower())


class TestFullPacketDecode(unittest.TestCase):
    """Tests for the full packet decode pipeline."""

    def _build_full_packet(self, src_ip="192.168.1.1", dst_ip="8.8.8.8",
                            src_port=12345, dst_port=80, tcp_flags=TCP_FLAG_SYN,
                            payload=b""):
        """Build a complete Ethernet+IP+TCP packet."""
        tcp = build_tcp(src_port, dst_port, tcp_flags, payload=payload)
        ip = build_ipv4(src_ip, dst_ip, IPPROTO_TCP, tcp)
        eth = build_ethernet("aa:bb:cc:dd:ee:ff", "11:22:33:44:55:66",
                              ETHERTYPE_IPV4, ip)
        return eth

    def test_full_tcp_syn(self):
        raw = self._build_full_packet()
        pkt = decode_packet(raw, timestamp=1700000000.0, packet_number=1, link_type=1)

        self.assertIsNotNone(pkt.ethernet)
        self.assertIsNotNone(pkt.ip)
        self.assertIsNotNone(pkt.tcp)
        self.assertIsNone(pkt.udp)
        self.assertEqual(pkt.src_ip, "192.168.1.1")
        self.assertEqual(pkt.dst_ip, "8.8.8.8")
        self.assertEqual(pkt.src_port, 12345)
        self.assertEqual(pkt.dst_port, 80)
        self.assertEqual(pkt.protocol, "TCP")

    def test_connection_key_normalized(self):
        raw = self._build_full_packet("10.0.0.1", "10.0.0.2", 12345, 80)
        pkt = decode_packet(raw, link_type=1)
        key = pkt.connection_key(normalized=True)
        self.assertIsNotNone(key)

    def test_dns_udp_decoded(self):
        dns_data = build_dns_query("evil.tunnel.com", qtype=16)
        udp = build_udp(54321, 53, dns_data)
        ip = build_ipv4("192.168.1.100", "8.8.8.8", IPPROTO_UDP, udp)
        eth = build_ethernet("aa:bb:cc:dd:ee:ff", "11:22:33:44:55:66",
                              ETHERTYPE_IPV4, ip)

        pkt = decode_packet(eth, timestamp=1700000000.0, link_type=1)

        self.assertIsNotNone(pkt.udp)
        self.assertIsNotNone(pkt.dns)
        self.assertTrue(pkt.is_dns)
        self.assertIn("evil.tunnel.com", pkt.dns.question_name.lower())

    def test_malformed_packet_handled_gracefully(self):
        """Malformed data should return a DecodedPacket with errors, not raise."""
        pkt = decode_packet(b"\xFF" * 20, timestamp=0.0, link_type=1)
        # Should not raise; may have decode errors but returns a DecodedPacket
        self.assertIsNotNone(pkt)

    def test_empty_packet(self):
        pkt = decode_packet(b"", link_type=1)
        self.assertIsNotNone(pkt)
        self.assertIsNone(pkt.ethernet)

    def test_payload_size(self):
        payload = b"A" * 100
        raw = self._build_full_packet(payload=payload,
                                       tcp_flags=TCP_FLAG_PSH | TCP_FLAG_ACK)
        pkt = decode_packet(raw, link_type=1)
        self.assertEqual(pkt.payload_size, 100)


if __name__ == "__main__":
    unittest.main(verbosity=2)
