"""
test_scan_detector.py - Tests for port scan and reconnaissance detection

Tests:
  - SYN scan detection (vertical: many ports, one host)
  - Horizontal scan detection (one port, many hosts)
  - FIN scan detection
  - NULL scan detection
  - XMAS scan detection
  - ICMP sweep detection
  - Below-threshold traffic not flagged
  - Scan type classification
"""

import sys
import os
import unittest
from unittest.mock import MagicMock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from netprobe.scan_detector import ScanDetector, ScanFinding, ScanAnalysisResult
from netprobe.packet_decoder import (
    DecodedPacket, IPv4Header, TCPHeader, ICMPHeader,
    TCP_FLAG_SYN, TCP_FLAG_ACK, TCP_FLAG_FIN,
    TCP_FLAG_RST, TCP_FLAG_PSH, TCP_FLAG_URG,
)


def make_tcp_packet(src_ip: str, dst_ip: str, dst_port: int,
                     flags: int, src_port: int = 54321,
                     timestamp: float = 1700000000.0) -> DecodedPacket:
    """Create a mock TCP packet for scan detection testing."""
    pkt = MagicMock(spec=DecodedPacket)
    pkt.ip = MagicMock()
    pkt.ip.src_ip = src_ip
    pkt.ip.dst_ip = dst_ip
    pkt.ip.protocol = 6
    pkt.src_ip = src_ip
    pkt.dst_ip = dst_ip
    pkt.timestamp = timestamp

    tcp = MagicMock(spec=TCPHeader)
    tcp.src_port = src_port
    tcp.dst_port = dst_port
    tcp.flags = flags
    tcp.flag_syn = bool(flags & TCP_FLAG_SYN)
    tcp.flag_ack = bool(flags & TCP_FLAG_ACK)
    tcp.flag_fin = bool(flags & TCP_FLAG_FIN)
    tcp.flag_rst = bool(flags & TCP_FLAG_RST)
    tcp.payload = b""
    pkt.tcp = tcp
    pkt.udp = None
    pkt.icmp = None
    pkt.ethernet = None

    return pkt


def make_icmp_packet(src_ip: str, dst_ip: str,
                      icmp_type: int = 8,
                      timestamp: float = 1700000000.0) -> DecodedPacket:
    """Create a mock ICMP packet."""
    pkt = MagicMock(spec=DecodedPacket)
    pkt.ip = MagicMock()
    pkt.ip.src_ip = src_ip
    pkt.ip.dst_ip = dst_ip
    pkt.ip.protocol = 1
    pkt.src_ip = src_ip
    pkt.dst_ip = dst_ip
    pkt.timestamp = timestamp

    icmp = MagicMock(spec=ICMPHeader)
    icmp.icmp_type = icmp_type
    icmp.code = 0
    icmp.payload = b"\x00" * 32
    pkt.icmp = icmp
    pkt.tcp = None
    pkt.udp = None
    pkt.ethernet = None

    return pkt


class TestSynScanDetection(unittest.TestCase):
    """Tests for SYN port scan detection."""

    def test_vertical_syn_scan_detected(self):
        """SYN packets to many ports on one host should trigger port scan alert."""
        detector = ScanDetector(port_threshold=10, host_threshold=5)
        scanner_ip = "192.168.1.200"
        target_ip = "192.168.1.1"

        # Send SYN to 50 ports on the same target
        for port in range(1, 51):
            pkt = make_tcp_packet(scanner_ip, target_ip, port, TCP_FLAG_SYN,
                                   timestamp=1700000000.0 + port * 0.01)
            detector.process_packet(pkt)

        result = detector.analyze()
        self.assertTrue(result.has_scanners)

        syn_scans = [f for f in result.findings if f.scan_type == "syn_scan"]
        self.assertGreater(len(syn_scans), 0, "Vertical SYN scan should be detected")
        self.assertGreater(syn_scans[0].score, 40.0)

    def test_horizontal_syn_scan_detected(self):
        """Same port on many hosts should trigger horizontal scan alert."""
        detector = ScanDetector(port_threshold=10, host_threshold=8)
        scanner_ip = "10.0.0.99"

        # Scan port 22 (SSH) across 20 hosts
        for host in range(1, 21):
            target_ip = f"192.168.1.{host}"
            pkt = make_tcp_packet(scanner_ip, target_ip, 22, TCP_FLAG_SYN,
                                   timestamp=1700000000.0 + host * 0.05)
            detector.process_packet(pkt)

        result = detector.analyze()
        horizontal = [f for f in result.findings if f.scan_type == "horizontal_syn_scan"]
        self.assertGreater(len(horizontal), 0, "Horizontal SSH scan should be detected")

    def test_below_threshold_not_detected(self):
        """Fewer ports than threshold should NOT trigger a scan alert."""
        detector = ScanDetector(port_threshold=20)
        scanner_ip = "192.168.1.50"

        # Only scan 5 ports (well below 20 threshold)
        for port in [22, 80, 443, 8080, 8443]:
            pkt = make_tcp_packet(scanner_ip, "10.0.0.1", port, TCP_FLAG_SYN)
            detector.process_packet(pkt)

        result = detector.analyze()
        syn_scans = [f for f in result.findings
                     if f.scan_type == "syn_scan" and f.scanner_ip == scanner_ip]
        self.assertEqual(len(syn_scans), 0, "Below-threshold ports should not trigger alert")

    def test_syn_ack_not_counted(self):
        """SYN-ACK packets (responses) should not be counted as scanner probes."""
        detector = ScanDetector(port_threshold=5)

        # SYN-ACK packets from a server responding to legitimate scans
        for port in range(1, 30):
            pkt = make_tcp_packet(
                "10.0.0.1", "192.168.1.100",
                port, TCP_FLAG_SYN | TCP_FLAG_ACK  # SYN-ACK
            )
            detector.process_packet(pkt)

        result = detector.analyze()
        syn_scans = [f for f in result.findings
                     if f.scan_type == "syn_scan" and f.scanner_ip == "10.0.0.1"]
        self.assertEqual(len(syn_scans), 0, "SYN-ACK should not count as SYN scan")

    def test_sequential_ports_detected(self):
        """Sequential port numbers are a strong scan indicator."""
        detector = ScanDetector(port_threshold=10)
        scanner_ip = "1.2.3.4"
        target_ip = "5.6.7.8"

        # Sequential ports 1-50
        for port in range(1, 51):
            pkt = make_tcp_packet(scanner_ip, target_ip, port, TCP_FLAG_SYN,
                                   timestamp=1700000000.0 + port * 0.01)
            detector.process_packet(pkt)

        result = detector.analyze()
        if result.findings:
            finding = result.findings[0]
            has_sequential_evidence = any(
                "sequential" in ev.lower() for ev in finding.evidence
            )
            self.assertTrue(has_sequential_evidence,
                            "Sequential port access should be noted in evidence")


class TestFINScanDetection(unittest.TestCase):
    """Tests for FIN scan detection."""

    def test_fin_scan_detected(self):
        """FIN-only packets to multiple ports should trigger FIN scan alert."""
        detector = ScanDetector(port_threshold=15)
        scanner_ip = "192.168.100.200"
        target_ip = "192.168.100.1"

        for port in range(1, 30):
            pkt = make_tcp_packet(scanner_ip, target_ip, port,
                                   TCP_FLAG_FIN,  # FIN only
                                   timestamp=1700000000.0 + port * 0.01)
            detector.process_packet(pkt)

        result = detector.analyze()
        fin_scans = [f for f in result.findings if f.scan_type == "fin_scan"]
        self.assertGreater(len(fin_scans), 0, "FIN scan should be detected")
        self.assertGreater(fin_scans[0].score, 50.0, "FIN scan should have high score")


class TestNullScanDetection(unittest.TestCase):
    """Tests for NULL scan detection."""

    def test_null_scan_detected(self):
        """Packets with no TCP flags to multiple ports should be flagged."""
        detector = ScanDetector(port_threshold=5)
        scanner_ip = "172.16.0.99"
        target_ip = "172.16.0.1"

        for port in [22, 80, 443, 3389, 8080, 8443, 9090, 9999]:
            pkt = make_tcp_packet(scanner_ip, target_ip, port, 0,  # No flags
                                   timestamp=1700000000.0 + port * 0.02)
            detector.process_packet(pkt)

        result = detector.analyze()
        null_scans = [f for f in result.findings if f.scan_type == "null_scan"]
        self.assertGreater(len(null_scans), 0, "NULL scan should be detected")

    def test_null_scan_high_severity(self):
        """NULL scans should have MEDIUM or higher severity."""
        detector = ScanDetector(port_threshold=3)

        for port in range(1, 20):
            pkt = make_tcp_packet("10.0.0.1", "10.0.0.2", port, 0,
                                   timestamp=1700000000.0 + port * 0.01)
            detector.process_packet(pkt)

        result = detector.analyze()
        null_scans = [f for f in result.findings if f.scan_type == "null_scan"]
        if null_scans:
            self.assertIn(null_scans[0].severity,
                          ["CRITICAL", "HIGH", "MEDIUM"],
                          "NULL scan should be at least MEDIUM severity")


class TestXmasScanDetection(unittest.TestCase):
    """Tests for XMAS scan detection (FIN+PSH+URG)."""

    def test_xmas_scan_detected(self):
        """Packets with FIN+PSH+URG flags should trigger XMAS scan alert."""
        detector = ScanDetector(port_threshold=5)
        xmas_flags = TCP_FLAG_FIN | TCP_FLAG_PSH | TCP_FLAG_URG

        for port in [21, 22, 23, 25, 80, 443, 3389]:
            pkt = make_tcp_packet("1.1.1.1", "2.2.2.2", port, xmas_flags,
                                   timestamp=1700000000.0 + port * 0.01)
            detector.process_packet(pkt)

        result = detector.analyze()
        xmas_scans = [f for f in result.findings if f.scan_type == "xmas_scan"]
        self.assertGreater(len(xmas_scans), 0, "XMAS scan should be detected")
        self.assertGreater(xmas_scans[0].score, 55.0)


class TestICMPSweepDetection(unittest.TestCase):
    """Tests for ICMP host sweep detection."""

    def test_icmp_sweep_detected(self):
        """ICMP echo requests to many hosts should trigger sweep alert."""
        detector = ScanDetector(host_threshold=8)
        scanner_ip = "192.168.1.254"

        for host in range(1, 21):
            target_ip = f"192.168.1.{host}"
            pkt = make_icmp_packet(scanner_ip, target_ip, icmp_type=8,
                                    timestamp=1700000000.0 + host * 0.05)
            detector.process_packet(pkt)

        result = detector.analyze()
        sweeps = [f for f in result.findings if f.scan_type == "icmp_sweep"]
        self.assertGreater(len(sweeps), 0, "ICMP sweep should be detected")

    def test_icmp_echo_replies_not_counted(self):
        """ICMP echo REPLIES (type 0) should not trigger sweep detection."""
        detector = ScanDetector(host_threshold=5)

        for host in range(1, 20):
            pkt = make_icmp_packet("192.168.1.1", f"10.0.0.{host}",
                                    icmp_type=0)  # Echo Reply, not Request
            detector.process_packet(pkt)

        result = detector.analyze()
        sweeps = [f for f in result.findings if f.scan_type == "icmp_sweep"]
        self.assertEqual(len(sweeps), 0, "ICMP replies should not be flagged as sweeps")


class TestScanFindings(unittest.TestCase):
    """Tests for ScanFinding data structure and properties."""

    def test_vertical_scan_identification(self):
        finding = ScanFinding(
            scanner_ip="1.1.1.1",
            scan_type="syn_scan",
            target_ip="2.2.2.2",
            target_ports=list(range(1, 100)),
            target_ips=["2.2.2.2"],
            severity="HIGH",
            score=75.0,
        )
        self.assertTrue(finding.is_vertical_scan)
        self.assertFalse(finding.is_horizontal_scan)
        self.assertFalse(finding.is_sweep)

    def test_horizontal_scan_identification(self):
        finding = ScanFinding(
            scanner_ip="1.1.1.1",
            scan_type="horizontal_syn_scan",
            target_ip=None,
            target_ports=[22],
            target_ips=[f"10.0.0.{i}" for i in range(1, 20)],
            severity="HIGH",
            score=65.0,
        )
        self.assertTrue(finding.is_horizontal_scan)
        self.assertTrue(finding.is_sweep)
        self.assertFalse(finding.is_vertical_scan)

    def test_to_dict_structure(self):
        finding = ScanFinding(
            scanner_ip="192.168.1.1",
            scan_type="syn_scan",
            target_ip="10.0.0.1",
            target_ports=[22, 80, 443],
            target_ips=["10.0.0.1"],
            severity="MEDIUM",
            score=50.0,
            evidence=["Test evidence"],
        )
        d = finding.to_dict()
        self.assertIn("scanner_ip", d)
        self.assertIn("scan_type", d)
        self.assertIn("severity", d)
        self.assertIn("score", d)
        self.assertIn("unique_ports_hit", d)
        self.assertEqual(d["unique_ports_hit"], 3)


class TestAnalysisResult(unittest.TestCase):
    """Tests for ScanAnalysisResult structure."""

    def test_empty_analysis(self):
        detector = ScanDetector()
        result = detector.analyze()

        self.assertIsInstance(result, ScanAnalysisResult)
        self.assertFalse(result.has_scanners)
        self.assertEqual(result.max_score, 0.0)
        self.assertEqual(len(result.findings), 0)

    def test_findings_sorted_by_score(self):
        detector = ScanDetector(port_threshold=5)

        # Scanner A: 50 ports
        for port in range(1, 51):
            pkt = make_tcp_packet("192.168.1.10", "10.0.0.1", port, TCP_FLAG_SYN,
                                   timestamp=1700000000.0 + port * 0.01)
            detector.process_packet(pkt)

        # Scanner B: 20 ports  
        for port in range(1, 21):
            pkt = make_tcp_packet("192.168.1.20", "10.0.0.2", port, TCP_FLAG_SYN,
                                   timestamp=1700000000.0 + port * 0.01)
            detector.process_packet(pkt)

        result = detector.analyze()
        if len(result.findings) >= 2:
            # Results should be sorted by score descending
            for i in range(len(result.findings) - 1):
                self.assertGreaterEqual(
                    result.findings[i].score,
                    result.findings[i + 1].score,
                    "Findings should be sorted by score descending"
                )


if __name__ == "__main__":
    unittest.main(verbosity=2)
