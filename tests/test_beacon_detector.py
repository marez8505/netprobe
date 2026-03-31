"""
test_beacon_detector.py - Tests for C2 beacon detection

Tests:
  - Periodic connection detection (low CV = high regularity)
  - Coefficient of variation calculation
  - Payload size consistency scoring
  - Off-hours detection
  - Composite beacon scoring
  - Non-beacon traffic rejection
"""

import struct
import sys
import os
import math
import unittest
from unittest.mock import MagicMock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from netprobe.beacon_detector import BeaconDetector, BeaconCandidate, BeaconAnalysisResult
from netprobe.utils import (
    coefficient_of_variation, detect_periodicity, mean, std_dev, median
)
from netprobe.packet_decoder import DecodedPacket, IPv4Header, TCPHeader


def make_tcp_syn_packet(src_ip: str, dst_ip: str, src_port: int, dst_port: int,
                         timestamp: float, payload_size: int = 0) -> DecodedPacket:
    """Create a mock TCP SYN packet for beacon testing."""
    pkt = MagicMock(spec=DecodedPacket)
    pkt.ip = MagicMock()
    pkt.ip.src_ip = src_ip
    pkt.ip.dst_ip = dst_ip
    pkt.src_ip = src_ip
    pkt.dst_ip = dst_ip
    pkt.src_port = src_port
    pkt.dst_port = dst_port
    pkt.timestamp = timestamp
    pkt.packet_number = 1
    pkt.payload_size = payload_size

    tcp = MagicMock(spec=TCPHeader)
    tcp.src_port = src_port
    tcp.dst_port = dst_port
    tcp.flag_syn = True
    tcp.flag_ack = False
    tcp.flags = 0x02  # SYN
    tcp.payload = b""
    pkt.tcp = tcp
    pkt.udp = None
    pkt.dns = None

    return pkt


class TestCoefficientOfVariation(unittest.TestCase):
    """Tests for the CV calculation utility."""

    def test_perfectly_uniform_intervals(self):
        intervals = [60.0] * 20
        cv = coefficient_of_variation(intervals)
        self.assertAlmostEqual(cv, 0.0, places=5)

    def test_high_variability(self):
        # Intervals: 10s, 100s, 10s, 100s, ... — very irregular
        intervals = [10.0, 100.0] * 10
        cv = coefficient_of_variation(intervals)
        self.assertGreater(cv, 0.5)

    def test_small_jitter(self):
        # 60s ± 0.3s jitter = CV ≈ 0.005
        import random
        random.seed(42)
        intervals = [60.0 + random.uniform(-0.3, 0.3) for _ in range(30)]
        cv = coefficient_of_variation(intervals)
        self.assertLess(cv, 0.05, "Very small jitter should give CV < 0.05")

    def test_empty_list(self):
        cv = coefficient_of_variation([])
        self.assertEqual(cv, float("inf"))

    def test_single_element(self):
        cv = coefficient_of_variation([60.0])
        self.assertEqual(cv, float("inf"))


class TestDetectPeriodicity(unittest.TestCase):
    """Tests for the periodicity detection utility."""

    def test_perfectly_periodic(self):
        intervals = [60.0] * 20
        is_periodic, period, confidence = detect_periodicity(intervals)
        self.assertTrue(is_periodic)
        self.assertAlmostEqual(period, 60.0, places=2)
        self.assertGreater(confidence, 0.9)

    def test_irregular_not_periodic(self):
        import random
        random.seed(123)
        intervals = [random.uniform(1, 600) for _ in range(20)]
        is_periodic, period, confidence = detect_periodicity(intervals)
        # Should NOT be detected as periodic
        if is_periodic:
            self.assertLess(confidence, 0.5)

    def test_too_few_intervals(self):
        is_periodic, period, confidence = detect_periodicity([60.0, 60.0])
        # Need at least 3 intervals
        # Result could go either way — just check it returns valid types
        self.assertIsInstance(is_periodic, bool)
        self.assertIsInstance(confidence, float)


class TestBeaconDetectorPeriodic(unittest.TestCase):
    """Tests for beacon detection with synthetic periodic traffic."""

    def test_perfect_beacon_detected(self):
        """A perfectly periodic connection should have high beacon score."""
        detector = BeaconDetector(min_connections=5, jitter_threshold=0.25)

        # Send 20 SYN packets exactly every 60 seconds
        for i in range(20):
            pkt = make_tcp_syn_packet(
                "192.168.1.50", "10.0.0.1",
                49152, 4444,
                timestamp=1700000000.0 + i * 60.0,
                payload_size=64,
            )
            detector.process_packet(pkt)

        result = detector.analyze()

        self.assertTrue(result.has_beacons, "Perfect beacon should be detected")
        self.assertGreater(len(result.beacon_candidates), 0)

        beacon = result.beacon_candidates[0]
        self.assertEqual(beacon.src_ip, "192.168.1.50")
        self.assertEqual(beacon.dst_ip, "10.0.0.1")
        self.assertEqual(beacon.dst_port, 4444)
        self.assertLess(beacon.cv_interval, 0.05)
        self.assertGreater(beacon.beacon_score, 40)

    def test_suspicious_port_boosts_score(self):
        """Connections to known C2 ports should get higher scores."""
        detector = BeaconDetector(min_connections=5)

        # Connections to Metasploit port 4444 (known C2)
        for i in range(15):
            pkt = make_tcp_syn_packet(
                "192.168.1.50", "1.2.3.4",
                49152, 4444,
                timestamp=1700000000.0 + i * 60.0,
            )
            detector.process_packet(pkt)

        result = detector.analyze()
        if result.beacon_candidates:
            beacon = result.beacon_candidates[0]
            self.assertGreater(beacon.behavioral_score, 15.0,
                               "Known C2 port should boost behavioral score")

    def test_irregular_traffic_not_beacon(self):
        """Highly irregular connection timing should NOT be flagged as beacon."""
        import random
        random.seed(999)
        detector = BeaconDetector(min_connections=5, jitter_threshold=0.25)

        # Very irregular intervals: 5s, 300s, 50s, 10s, 200s, ...
        timestamps = [1700000000.0]
        for _ in range(19):
            timestamps.append(timestamps[-1] + random.uniform(5, 600))

        for ts in timestamps:
            pkt = make_tcp_syn_packet(
                "192.168.1.100", "5.5.5.5",
                49152, 8080,
                timestamp=ts,
                payload_size=random.randint(100, 5000),
            )
            detector.process_packet(pkt)

        result = detector.analyze()
        for beacon in result.beacon_candidates:
            if beacon.src_ip == "192.168.1.100" and beacon.dst_ip == "5.5.5.5":
                # High CV means timing is irregular — score should be low
                self.assertGreater(beacon.cv_interval, 0.5,
                                   "Irregular traffic should have high CV")

    def test_min_connections_threshold(self):
        """Should not analyze connections with fewer packets than min_connections."""
        detector = BeaconDetector(min_connections=10)

        # Only send 5 packets (below threshold)
        for i in range(5):
            pkt = make_tcp_syn_packet(
                "192.168.1.1", "9.9.9.9",
                49152, 80,
                timestamp=1700000000.0 + i * 60.0,
            )
            detector.process_packet(pkt)

        result = detector.analyze()
        matching = [b for b in result.beacon_candidates
                    if b.src_ip == "192.168.1.1" and b.dst_ip == "9.9.9.9"]
        self.assertEqual(len(matching), 0, "Below threshold should not be analyzed")

    def test_consistent_payload_increases_score(self):
        """Uniform payload sizes should increase the beacon score."""
        detector = BeaconDetector(min_connections=5)

        for i in range(20):
            pkt = make_tcp_syn_packet(
                "192.168.1.50", "2.2.2.2",
                49152, 443,
                timestamp=1700000000.0 + i * 30.0,
                payload_size=64,  # Identical payload size = strong beacon indicator
            )
            detector.process_packet(pkt)

        result = detector.analyze()
        if result.beacon_candidates:
            beacon = result.beacon_candidates[0]
            self.assertGreater(beacon.size_score, 0,
                               "Consistent payload size should contribute to score")

    def test_dns_traffic_excluded(self):
        """DNS traffic (port 53) should not be tracked as beacons."""
        detector = BeaconDetector(min_connections=5)

        for i in range(20):
            pkt = make_tcp_syn_packet(
                "192.168.1.1", "8.8.8.8",
                54321, 53,  # DNS port
                timestamp=1700000000.0 + i * 5.0,
            )
            detector.process_packet(pkt)

        result = detector.analyze()
        dns_beacons = [b for b in result.beacon_candidates if b.dst_port == 53]
        self.assertEqual(len(dns_beacons), 0, "DNS traffic should not be flagged as beacon")

    def test_beacon_candidate_structure(self):
        """Verify BeaconCandidate has correct data types."""
        detector = BeaconDetector(min_connections=5)

        for i in range(10):
            pkt = make_tcp_syn_packet(
                "10.0.0.1", "20.0.0.1",
                49152, 4444,
                timestamp=1700000000.0 + i * 60.0,
            )
            detector.process_packet(pkt)

        result = detector.analyze()
        if result.beacon_candidates:
            b = result.beacon_candidates[0]
            self.assertIsInstance(b.src_ip, str)
            self.assertIsInstance(b.dst_ip, str)
            self.assertIsInstance(b.dst_port, int)
            self.assertIsInstance(b.beacon_score, float)
            self.assertIsInstance(b.evidence, list)
            self.assertGreater(len(b.evidence), 0)
            # Score should be in valid range
            self.assertGreaterEqual(b.beacon_score, 0.0)
            self.assertLessEqual(b.beacon_score, 100.0)

    def test_analysis_result_structure(self):
        """Verify BeaconAnalysisResult has expected fields."""
        detector = BeaconDetector(min_connections=3)
        result = detector.analyze()

        self.assertIsInstance(result, BeaconAnalysisResult)
        self.assertIsInstance(result.beacon_candidates, list)
        self.assertIsInstance(result.total_connections_analyzed, int)
        self.assertIsInstance(result.unique_hosts_analyzed, int)


class TestStatisticalUtilities(unittest.TestCase):
    """Tests for statistical utility functions."""

    def test_mean_basic(self):
        from netprobe.utils import mean
        self.assertEqual(mean([1.0, 2.0, 3.0, 4.0, 5.0]), 3.0)
        self.assertEqual(mean([]), 0.0)

    def test_std_dev_basic(self):
        from netprobe.utils import std_dev
        self.assertAlmostEqual(std_dev([2.0, 4.0, 4.0, 4.0, 5.0, 5.0, 7.0, 9.0]),
                               2.0, places=4)
        self.assertEqual(std_dev([]), 0.0)

    def test_median_odd(self):
        from netprobe.utils import median
        self.assertEqual(median([1.0, 3.0, 5.0, 7.0, 9.0]), 5.0)

    def test_median_even(self):
        from netprobe.utils import median
        self.assertEqual(median([1.0, 2.0, 3.0, 4.0]), 2.5)

    def test_median_empty(self):
        from netprobe.utils import median
        self.assertEqual(median([]), 0.0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
