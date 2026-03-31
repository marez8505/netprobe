"""
beacon_detector.py - C2 Beacon Detection via Statistical Analysis

Command-and-Control (C2) beaconing is a hallmark of malware infections.
Infected hosts "phone home" to C2 servers at regular intervals to:
  - Receive commands from attackers
  - Report system status and stolen data
  - Confirm continued infection

Beaconing characteristics:
  - Highly periodic connections (low timing jitter)
  - Consistent payload sizes (check-in messages have fixed structure)
  - Often occur at off-hours (while legitimate users are inactive)
  - Usually target IPs without meaningful reverse DNS
  - Long-running sessions with periodic small data transfers

Detection methodology:
  1. Group connections by (src_ip, dst_ip, dst_port) tuple
  2. Calculate inter-arrival times between successive connections
  3. Compute coefficient of variation (CV = std_dev / mean)
     - CV < 0.10: Highly periodic, likely automated
     - CV < 0.25: Periodic, suspicious
     - CV > 0.50: Irregular, likely human-driven
  4. Combine with payload size consistency, time-of-day, and behavioral indicators
"""

import math
from collections import defaultdict
from dataclasses import dataclass, field
from typing import List, Dict, Optional, Tuple, Set

from .packet_decoder import DecodedPacket
from .utils import (
    coefficient_of_variation, mean, std_dev, median,
    detect_periodicity, score_to_severity,
    get_service_name, is_private_ip, classify_ip,
    format_duration, format_bytes, format_timestamp,
    SUSPICIOUS_C2_PORTS
)


# ─── Data structures ──────────────────────────────────────────────────────────

@dataclass
class BeaconCandidate:
    """
    A potential C2 beacon connection identified by timing analysis.
    """
    src_ip: str
    dst_ip: str
    dst_port: int
    connection_count: int

    # Timing statistics
    mean_interval: float       # Average seconds between connections
    std_interval: float        # Standard deviation of intervals
    cv_interval: float         # Coefficient of variation (key metric)
    min_interval: float
    max_interval: float

    # Payload analysis
    mean_payload_size: float
    payload_size_cv: float     # Payload size consistency
    unique_payload_sizes: int

    # Time-of-day analysis
    off_hours_ratio: float     # 0.0-1.0, proportion of connections during off hours

    # Composite scoring
    beacon_score: float        # 0-100 overall beacon likelihood
    timing_score: float        # Score component: timing regularity
    size_score: float          # Score component: payload consistency
    behavioral_score: float    # Score component: behavioral indicators
    severity: str

    evidence: List[str] = field(default_factory=list)
    first_seen: float = 0.0
    last_seen: float = 0.0
    total_bytes: int = 0

    @property
    def duration(self) -> float:
        """Total duration of observed beaconing in seconds."""
        return max(0.0, self.last_seen - self.first_seen)

    @property
    def service_name(self) -> str:
        return get_service_name(self.dst_port)

    @property
    def suspected_framework(self) -> Optional[str]:
        """Check if port matches known C2 framework defaults."""
        framework_ports = {
            4444: "Metasploit", 4445: "Metasploit",
            50050: "Cobalt Strike", 50051: "Cobalt Strike",
            8080: "Empire/generic C2", 8443: "Covenant/generic C2",
            1234: "Empire", 7443: "Covenant",
        }
        return framework_ports.get(self.dst_port)

    def to_dict(self) -> dict:
        return {
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "dst_port": self.dst_port,
            "service": self.service_name,
            "connection_count": self.connection_count,
            "beacon_score": round(self.beacon_score, 1),
            "severity": self.severity,
            "timing": {
                "mean_interval_sec": round(self.mean_interval, 2),
                "std_interval_sec": round(self.std_interval, 2),
                "cv_interval": round(self.cv_interval, 4),
                "min_interval_sec": round(self.min_interval, 2),
                "max_interval_sec": round(self.max_interval, 2),
                "formatted_period": format_duration(self.mean_interval),
            },
            "payload": {
                "mean_size_bytes": round(self.mean_payload_size, 1),
                "size_cv": round(self.payload_size_cv, 4),
                "unique_sizes": self.unique_payload_sizes,
            },
            "behavioral": {
                "off_hours_ratio": round(self.off_hours_ratio, 2),
                "duration": format_duration(self.duration),
                "total_bytes": format_bytes(self.total_bytes),
                "suspected_framework": self.suspected_framework,
            },
            "score_breakdown": {
                "timing_score": round(self.timing_score, 1),
                "size_score": round(self.size_score, 1),
                "behavioral_score": round(self.behavioral_score, 1),
            },
            "evidence": self.evidence,
            "first_seen": format_timestamp(self.first_seen),
            "last_seen": format_timestamp(self.last_seen),
        }


@dataclass
class BeaconAnalysisResult:
    """Complete beacon detection analysis output."""
    total_connections_analyzed: int = 0
    unique_hosts_analyzed: int = 0
    beacon_candidates: List[BeaconCandidate] = field(default_factory=list)

    @property
    def has_beacons(self) -> bool:
        return bool(self.beacon_candidates)

    @property
    def high_confidence_beacons(self) -> List[BeaconCandidate]:
        """Beacons with score >= 60."""
        return [b for b in self.beacon_candidates if b.beacon_score >= 60]

    @property
    def max_score(self) -> float:
        return max((b.beacon_score for b in self.beacon_candidates), default=0.0)

    def to_dict(self) -> dict:
        return {
            "summary": {
                "total_connections_analyzed": self.total_connections_analyzed,
                "unique_hosts_analyzed": self.unique_hosts_analyzed,
                "beacon_candidates_found": len(self.beacon_candidates),
                "high_confidence_beacons": len(self.high_confidence_beacons),
            },
            "beacons": [b.to_dict() for b in sorted(
                self.beacon_candidates, key=lambda x: x.beacon_score, reverse=True
            )],
        }


# ─── Beacon Detector ──────────────────────────────────────────────────────────

class BeaconDetector:
    """
    Detects C2 beacon patterns using statistical analysis of connection timing.

    Implements a multi-factor scoring model:
      - Timing regularity (coefficient of variation)
      - Payload size consistency
      - Off-hours activity
      - Suspicious port usage
      - Connection to external IPs without reverse DNS patterns

    Usage:
        detector = BeaconDetector(min_connections=5)
        for packet in decoded_packets:
            detector.process_packet(packet)
        result = detector.analyze()
        for beacon in result.high_confidence_beacons:
            print(beacon.to_dict())
    """

    def __init__(
        self,
        min_connections: int = 5,
        jitter_threshold: float = 0.25,
        min_period_seconds: float = 1.0,
        max_period_seconds: float = 86400.0,  # 24 hours max
        off_hours_start: int = 22,            # 10 PM
        off_hours_end: int = 6,               # 6 AM
    ):
        """
        Args:
            min_connections: Minimum number of connections to analyze for beaconing.
            jitter_threshold: CV threshold below which traffic is considered periodic.
            min_period_seconds: Minimum beacon period (ignore very fast connections).
            max_period_seconds: Maximum beacon period (ignore very infrequent).
            off_hours_start: Hour (24h) when "off hours" begins.
            off_hours_end: Hour (24h) when "off hours" ends.
        """
        self.min_connections = min_connections
        self.jitter_threshold = jitter_threshold
        self.min_period_seconds = min_period_seconds
        self.max_period_seconds = max_period_seconds
        self.off_hours_start = off_hours_start
        self.off_hours_end = off_hours_end

        # State: (src_ip, dst_ip, dst_port) -> list of {timestamp, payload_size}
        self._connection_stream: Dict[Tuple, List[dict]] = defaultdict(list)
        self._total_connections = 0

    def process_packet(self, pkt: DecodedPacket) -> None:
        """
        Feed a decoded packet to the detector.

        Only TCP/UDP connections to external IPs are tracked.
        DNS traffic (port 53) is excluded — tracked by DNSAnalyzer.
        """
        if not pkt.ip or not (pkt.tcp or pkt.udp):
            return

        src_ip = pkt.src_ip or ""
        dst_ip = pkt.dst_ip or ""
        dst_port = pkt.dst_port or 0
        src_port = pkt.src_port or 0

        # Skip loopback
        if dst_ip.startswith("127.") or src_ip.startswith("127."):
            return

        # Skip DNS traffic (handled by DNS analyzer)
        if dst_port == 53 or src_port == 53:
            return

        # Track outbound connections (from private to public, or between hosts)
        # Use SYN packets to count connection initiations (TCP only)
        if pkt.tcp:
            if not pkt.tcp.flag_syn or pkt.tcp.flag_ack:
                return  # Only count SYN (connection initiations), not SYN-ACK

        payload_size = pkt.payload_size

        key = (src_ip, dst_ip, dst_port)
        self._connection_stream[key].append({
            "timestamp": pkt.timestamp,
            "payload_size": payload_size,
            "flags": pkt.tcp.flags if pkt.tcp else 0,
        })
        self._total_connections += 1

    def analyze(self) -> BeaconAnalysisResult:
        """
        Analyze all tracked connections for beacon patterns.

        Returns a BeaconAnalysisResult with sorted beacon candidates.
        """
        result = BeaconAnalysisResult(
            total_connections_analyzed=self._total_connections,
            unique_hosts_analyzed=len(self._connection_stream),
        )

        candidates = []
        for key, events in self._connection_stream.items():
            if len(events) < self.min_connections:
                continue

            candidate = self._evaluate_connection(key, events)
            if candidate and candidate.beacon_score >= 30:
                candidates.append(candidate)

        # Sort by score descending
        result.beacon_candidates = sorted(
            candidates, key=lambda x: x.beacon_score, reverse=True
        )
        return result

    def _evaluate_connection(
        self, key: Tuple, events: List[dict]
    ) -> Optional[BeaconCandidate]:
        """Evaluate a connection stream for beacon characteristics."""
        src_ip, dst_ip, dst_port = key
        events_sorted = sorted(events, key=lambda e: e["timestamp"])

        timestamps = [e["timestamp"] for e in events_sorted]
        payload_sizes = [e["payload_size"] for e in events_sorted]

        # Calculate inter-arrival intervals
        intervals = [
            timestamps[i+1] - timestamps[i]
            for i in range(len(timestamps) - 1)
        ]

        if not intervals:
            return None

        # Filter out extremely short or long intervals
        valid_intervals = [
            iv for iv in intervals
            if self.min_period_seconds <= iv <= self.max_period_seconds
        ]
        if len(valid_intervals) < 2:
            return None

        # ── Timing score ──────────────────────────────────────────────────────
        avg_interval = mean(valid_intervals)
        std_interval = std_dev(valid_intervals)
        cv = coefficient_of_variation(valid_intervals)
        timing_score = 0.0
        timing_evidence = []

        if cv < 0.05:
            timing_score = 45.0
            timing_evidence.append(
                f"Near-perfect periodicity: CV={cv:.4f} (< 0.05 = highly automated)"
            )
        elif cv < 0.10:
            timing_score = 40.0
            timing_evidence.append(
                f"Very regular timing: CV={cv:.4f} (< 0.10 = likely automated)"
            )
        elif cv < 0.25:
            timing_score = 25.0
            timing_evidence.append(
                f"Regular timing: CV={cv:.4f} (below jitter threshold {self.jitter_threshold})"
            )
        elif cv < self.jitter_threshold:
            timing_score = 15.0
            timing_evidence.append(
                f"Slightly regular timing: CV={cv:.4f}"
            )

        if avg_interval > 0:
            timing_evidence.append(
                f"Beacon period: {format_duration(avg_interval)} "
                f"(±{format_duration(std_interval)})"
            )

        # ── Payload size score ────────────────────────────────────────────────
        payload_cv = coefficient_of_variation(
            [float(s) for s in payload_sizes if s > 0]
        ) if any(s > 0 for s in payload_sizes) else float("inf")

        avg_payload = mean([float(s) for s in payload_sizes])
        size_score = 0.0
        size_evidence = []

        if payload_cv < 0.05:
            size_score = 20.0
            size_evidence.append(
                f"Identical payload sizes: CV={payload_cv:.4f} "
                f"(average: {avg_payload:.0f} bytes)"
            )
        elif payload_cv < 0.20:
            size_score = 12.0
            size_evidence.append(
                f"Very consistent payload size: CV={payload_cv:.4f} "
                f"(average: {avg_payload:.0f} bytes)"
            )
        elif payload_cv < 0.50:
            size_score = 5.0

        unique_sizes = len(set(payload_sizes))
        if unique_sizes == 1 and len(payload_sizes) > 3:
            size_evidence.append(
                f"All {len(payload_sizes)} connections have identical payload size "
                f"({payload_sizes[0]} bytes)"
            )
            size_score = max(size_score, 18.0)

        # ── Behavioral indicators ─────────────────────────────────────────────
        behavioral_score = 0.0
        behavioral_evidence = []

        # Suspicious port
        if dst_port in SUSPICIOUS_C2_PORTS:
            behavioral_score += 20.0
            behavioral_evidence.append(
                f"Suspicious destination port: {dst_port} "
                f"({get_service_name(dst_port)} - known C2/backdoor port)"
            )

        # Non-standard service port (e.g., HTTP on port 443 = encrypted covert)
        if dst_port == 443:
            behavioral_score += 5.0
            behavioral_evidence.append(
                "HTTPS port: traffic may be TLS-wrapped C2 (common Cobalt Strike pattern)"
            )
        elif dst_port == 80:
            behavioral_score += 3.0

        # Off-hours connections
        from datetime import datetime, timezone
        off_hours_count = 0
        for ts in timestamps:
            try:
                hour = datetime.utcfromtimestamp(ts).hour
                if hour >= self.off_hours_start or hour < self.off_hours_end:
                    off_hours_count += 1
            except (OSError, ValueError, OverflowError):
                pass

        off_hours_ratio = off_hours_count / len(timestamps) if timestamps else 0.0
        if off_hours_ratio > 0.8:
            behavioral_score += 15.0
            behavioral_evidence.append(
                f"Predominantly off-hours activity: {off_hours_ratio:.0%} of connections "
                f"between {self.off_hours_start:02d}:00 and {self.off_hours_end:02d}:00"
            )
        elif off_hours_ratio > 0.5:
            behavioral_score += 8.0

        # External destination IP
        if not is_private_ip(dst_ip):
            behavioral_score += 5.0
            behavioral_evidence.append(
                f"External destination IP: {dst_ip} ({classify_ip(dst_ip)})"
            )

        # High connection count to same destination
        conn_count = len(events)
        if conn_count >= 100:
            behavioral_score += 10.0
            behavioral_evidence.append(
                f"Very high connection frequency: {conn_count} connections to same host:port"
            )
        elif conn_count >= 30:
            behavioral_score += 5.0

        # Long duration spanning
        duration = timestamps[-1] - timestamps[0] if len(timestamps) >= 2 else 0
        if duration > 3600:
            behavioral_evidence.append(
                f"Long-running campaign: observed over {format_duration(duration)}"
            )
            behavioral_score += 5.0

        # ── Composite score ───────────────────────────────────────────────────
        beacon_score = timing_score + size_score + behavioral_score
        beacon_score = min(100.0, beacon_score)

        # Collect all evidence
        all_evidence = timing_evidence + size_evidence + behavioral_evidence
        all_evidence.append(
            f"Connection count: {conn_count} connections over {format_duration(duration)}"
        )

        return BeaconCandidate(
            src_ip=src_ip,
            dst_ip=dst_ip,
            dst_port=dst_port,
            connection_count=conn_count,
            mean_interval=avg_interval,
            std_interval=std_interval,
            cv_interval=cv,
            min_interval=min(valid_intervals),
            max_interval=max(valid_intervals),
            mean_payload_size=avg_payload,
            payload_size_cv=payload_cv if not math.isinf(payload_cv) else 999.0,
            unique_payload_sizes=unique_sizes,
            off_hours_ratio=off_hours_ratio,
            beacon_score=beacon_score,
            timing_score=timing_score,
            size_score=size_score,
            behavioral_score=behavioral_score,
            severity=score_to_severity(beacon_score),
            evidence=all_evidence,
            first_seen=timestamps[0],
            last_seen=timestamps[-1],
            total_bytes=sum(payload_sizes),
        )
