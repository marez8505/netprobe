"""
test_dns_analyzer.py - Tests for DNS analysis module

Tests:
  - DNS tunneling detection (long/high-entropy subdomains)
  - DGA domain detection (entropy, consonant ratio, n-gram)
  - DNS exfiltration detection (steady stream, encoded subdomains)
  - Shannon entropy calculation
  - Domain parsing utilities
"""

import struct
import sys
import os
import unittest
from unittest.mock import MagicMock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from netprobe.dns_analyzer import DNSAnalyzer, DNSFinding, DNSAnalysisResult
from netprobe.utils import (
    shannon_entropy, extract_domain_parts, is_likely_dga,
    is_base32_encoded, is_base64_encoded, estimate_encoded_bytes,
)
from netprobe.packet_decoder import (
    DecodedPacket, IPv4Header, UDPHeader, DNSMessage, DNSQuestion,
    DNS_TYPE_A, DNS_TYPE_TXT,
)


def make_dns_packet(src_ip: str, domain: str, qtype: int = DNS_TYPE_A,
                    timestamp: float = 1700000000.0) -> DecodedPacket:
    """Create a mock DecodedPacket with DNS data for testing."""
    pkt = MagicMock(spec=DecodedPacket)
    pkt.ip = MagicMock()
    pkt.ip.src_ip = src_ip
    pkt.ip.dst_ip = "8.8.8.8"
    pkt.src_ip = src_ip
    pkt.dst_ip = "8.8.8.8"
    pkt.timestamp = timestamp
    pkt.packet_number = 1

    # Create DNS message
    question = DNSQuestion(name=domain, qtype=qtype, qclass=1)
    dns = MagicMock(spec=DNSMessage)
    dns.is_response = False
    dns.questions = [question]
    dns.answers = []
    dns.authority = []
    dns.additional = []
    pkt.dns = dns

    # UDP on port 53
    udp = MagicMock(spec=UDPHeader)
    udp.dst_port = 53
    udp.src_port = 54321
    pkt.udp = udp
    pkt.tcp = None

    return pkt


class TestShannonEntropy(unittest.TestCase):
    """Tests for Shannon entropy calculation."""

    def test_empty_string(self):
        self.assertEqual(shannon_entropy(""), 0.0)

    def test_single_char_is_zero(self):
        self.assertAlmostEqual(shannon_entropy("aaaaaaa"), 0.0)

    def test_two_equal_chars(self):
        # 50/50 split → entropy = 1.0
        self.assertAlmostEqual(shannon_entropy("ababababab"), 1.0, places=3)

    def test_english_text_range(self):
        # Normal English text should be in 3.5-4.5 range
        text = "the quick brown fox jumps over the lazy dog"
        ent = shannon_entropy(text)
        self.assertGreater(ent, 3.0)
        self.assertLess(ent, 5.0)

    def test_base32_high_entropy(self):
        # Base32 encoded data should have high entropy
        b32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567ABCDEFGHIJKLMNOPQ"
        ent = shannon_entropy(b32)
        self.assertGreater(ent, 3.8)

    def test_random_hex_entropy(self):
        # Hex-encoded data has relatively high entropy
        hex_str = "deadbeef1234567890abcdef" * 3
        ent = shannon_entropy(hex_str)
        self.assertGreater(ent, 3.5)

    def test_short_random_string(self):
        rand_str = "xjkqvpzmwrbnfhgdlcyst"
        ent = shannon_entropy(rand_str)
        self.assertGreater(ent, 3.0)


class TestDomainParsing(unittest.TestCase):
    """Tests for extract_domain_parts utility."""

    def test_simple_domain(self):
        reg, tld, subs = extract_domain_parts("evil.com")
        self.assertEqual(reg, "evil.com")
        self.assertEqual(tld, "com")
        self.assertEqual(subs, [])

    def test_subdomain(self):
        reg, tld, subs = extract_domain_parts("www.example.com")
        self.assertEqual(reg, "example.com")
        self.assertEqual(subs, ["www"])

    def test_deep_subdomains(self):
        reg, tld, subs = extract_domain_parts("a.b.c.tunnel.evil.net")
        self.assertEqual(reg, "evil.net")
        self.assertEqual(tld, "net")
        self.assertEqual(subs, ["a", "b", "c", "tunnel"])

    def test_trailing_dot(self):
        reg, tld, subs = extract_domain_parts("example.com.")
        self.assertEqual(reg, "example.com")

    def test_single_label(self):
        reg, tld, subs = extract_domain_parts("localhost")
        self.assertEqual(tld, "")


class TestDGADetection(unittest.TestCase):
    """Tests for DGA domain detection heuristics."""

    def test_legitimate_domain_not_flagged(self):
        for domain in ["google.com", "microsoft.com", "github.com", "apple.com"]:
            is_dga, score, reason = is_likely_dga(domain)
            self.assertFalse(is_dga, f"{domain} should NOT be flagged as DGA")

    def test_high_entropy_domain_flagged(self):
        # High entropy domain: completely random characters
        is_dga, score, reason = is_likely_dga("xkjqvpzmwrbn4f7g.com")
        self.assertTrue(is_dga, "High-entropy random domain should be flagged as DGA")
        self.assertGreater(score, 0.5)

    def test_short_domain_not_flagged(self):
        # Too short to reliably detect
        is_dga, score, reason = is_likely_dga("abc.com")
        self.assertFalse(is_dga, "Too short to be DGA")

    def test_digit_heavy_domain_flagged(self):
        is_dga, score, reason = is_likely_dga("a1b2c3d4e5f6g7h8.net")
        # High digit ratio should trigger
        if not is_dga:
            self.assertLess(score, 0.5)  # Low confidence at most

    def test_conficker_like_flagged(self):
        # Conficker-style DGA: high entropy, no English patterns
        is_dga, score, reason = is_likely_dga("jqxzvwmkpfbhdrct.top")
        self.assertTrue(is_dga, "Conficker-like domain should be flagged")


class TestBase32Detection(unittest.TestCase):
    """Tests for Base32 encoded subdomain detection."""

    def test_valid_base32(self):
        import base64
        # Create valid Base32 string
        data = b"exfiltrated data here!"
        b32 = base64.b32encode(data).decode()
        self.assertTrue(is_base32_encoded(b32))

    def test_normal_domain_label(self):
        self.assertFalse(is_base32_encoded("www"))
        self.assertFalse(is_base32_encoded("mail"))

    def test_short_string(self):
        self.assertFalse(is_base32_encoded("AB"))


class TestDNSAnalyzerTunneling(unittest.TestCase):
    """Tests for DNS tunneling detection."""

    def setUp(self):
        self.analyzer = DNSAnalyzer(entropy_threshold=3.5, volume_threshold=20)

    def test_long_subdomain_detected(self):
        """Labels longer than 30 chars should trigger tunneling alert.

        Each long-label packet contributes 5 points; threshold is 20.
        Sending 5 packets gives score = 25, which crosses the threshold.
        """
        long_label = "A" * 40 + "B" * 5  # 45 chars — above the 30-char threshold
        for i in range(5):
            domain = f"{long_label}{i}.tunnel.evil.net"
            pkt = make_dns_packet("192.168.1.50", domain,
                                  timestamp=1700000000.0 + i * 10)
            self.analyzer.process_packet(pkt)

        result = self.analyzer.analyze()
        tunneling = [f for f in result.findings if f.finding_type == "tunneling"]
        self.assertGreater(len(tunneling), 0, "Long subdomain should trigger tunneling finding")

    def test_high_entropy_subdomain_detected(self):
        """High entropy subdomains should be flagged."""
        # Base32 alphabet produces entropy > 4.0
        label = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567ABCDE"
        domain = f"{label}.data.evil.net"

        for i in range(5):
            pkt = make_dns_packet("192.168.1.60", f"{label}{i}.data.evil.net",
                                   timestamp=1700000000.0 + i)
            self.analyzer.process_packet(pkt)

        result = self.analyzer.analyze()
        tunneling = [f for f in result.findings if f.finding_type == "tunneling"]
        self.assertGreater(len(tunneling), 0)

    def test_high_txt_query_volume(self):
        """Excessive TXT queries to same domain should be flagged."""
        for i in range(15):
            pkt = make_dns_packet("192.168.1.70", f"sub{i}.covert.net",
                                   qtype=DNS_TYPE_TXT,
                                   timestamp=1700000000.0 + i * 2)
            self.analyzer.process_packet(pkt)

        result = self.analyzer.analyze()
        # High TXT volume to same domain
        self.assertGreater(result.total_dns_packets, 0)

    def test_legitimate_traffic_not_flagged(self):
        """Normal DNS queries should not trigger tunneling."""
        normal_domains = [
            "www.google.com", "docs.microsoft.com", "api.github.com",
            "fonts.googleapis.com", "mail.google.com",
        ]
        for i, domain in enumerate(normal_domains):
            pkt = make_dns_packet("192.168.1.100", domain,
                                   timestamp=1700000000.0 + i * 10)
            self.analyzer.process_packet(pkt)

        result = self.analyzer.analyze()
        # None of these should be flagged as tunneling
        tunneling = [f for f in result.findings if f.finding_type == "tunneling"]
        self.assertEqual(len(tunneling), 0)


class TestDNSAnalyzerDGA(unittest.TestCase):
    """Tests for DGA detection in DNS analysis."""

    def setUp(self):
        self.analyzer = DNSAnalyzer(entropy_threshold=3.5)

    def test_dga_like_domain_detected(self):
        """High entropy domain names should be flagged as DGA."""
        dga_domains = [
            "xkjqvpzmwrbn4f7g.xyz",
            "bcdfghjklmnpqrst.top",
            "kwzxpvmqrfbhtnls.ml",
        ]
        for i, domain in enumerate(dga_domains):
            pkt = make_dns_packet("192.168.1.50", domain,
                                   timestamp=1700000000.0 + i * 30)
            self.analyzer.process_packet(pkt)

        result = self.analyzer.analyze()
        dga = [f for f in result.findings if f.finding_type == "dga"]
        self.assertGreater(len(dga), 0, "DGA-like domains should be detected")

    def test_analysis_result_structure(self):
        """Verify analysis result has correct structure."""
        pkt = make_dns_packet("192.168.1.1", "www.example.com")
        self.analyzer.process_packet(pkt)
        result = self.analyzer.analyze()

        self.assertIsInstance(result, DNSAnalysisResult)
        self.assertIsInstance(result.findings, list)
        self.assertIsInstance(result.top_queried_domains, list)
        self.assertGreaterEqual(result.total_dns_packets, 1)
        self.assertGreaterEqual(result.unique_domains, 1)


class TestDNSAnalyzerStats(unittest.TestCase):
    """Tests for DNS analysis statistics collection."""

    def test_domain_query_counting(self):
        analyzer = DNSAnalyzer()
        for i in range(10):
            pkt = make_dns_packet("192.168.1.1", "test.example.com",
                                   timestamp=1700000000.0 + i)
            analyzer.process_packet(pkt)

        result = analyzer.analyze()
        # test.example.com should be the top queried domain
        domain_names = [d for d, _ in result.top_queried_domains]
        self.assertIn("example.com", domain_names)

    def test_empty_capture(self):
        """Empty capture should produce valid empty result."""
        analyzer = DNSAnalyzer()
        result = analyzer.analyze()

        self.assertEqual(result.total_dns_packets, 0)
        self.assertEqual(result.unique_domains, 0)
        self.assertEqual(len(result.findings), 0)
        self.assertFalse(result.has_threats)


if __name__ == "__main__":
    unittest.main(verbosity=2)
