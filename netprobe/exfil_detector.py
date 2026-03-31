"""
exfil_detector.py - Data Exfiltration Detection

Data exfiltration is the unauthorized transfer of data from a compromised system.
Common indicators:
  - Large outbound data volumes to single external IP
  - High upload-to-download ratio (usually downloads > uploads)
  - Transfers to non-standard ports (covert channels)
  - Data staging: gradual increase in transfer sizes over time
  - Transfers to IPs in unusual geographic regions
  - Encrypted tunnels to non-standard ports

Detection methods:
  1. Volume-based: Track per-destination outbound bytes
  2. Ratio analysis: Compute upload/download ratio per connection
  3. Port analysis: Flag data transfers on unusual ports
  4. Pattern analysis: Detect staging and graduated exfiltration
  5. Geographic analysis: IP range heuristics for unusual destinations
"""

import math
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from .packet_decoder import DecodedPacket
from .utils import (
    is_private_ip, classify_ip, get_service_name, format_bytes,
    score_to_severity, ip_geolocation_heuristic, WELL_KNOWN_PORTS
)


# ─── Data structures ──────────────────────────────────────────────────────────

@dataclass
class ExfilFinding:
    """A detected data exfiltration event."""
    src_ip: str
    dst_ip: str
    dst_port: int
    finding_type: str          # "large_transfer", "high_upload_ratio", "covert_channel", "staging"
    severity: str
    score: float
    evidence: List[str] = field(default_factory=list)
    bytes_out: int = 0
    bytes_in: int = 0
    packet_count: int = 0
    connection_count: int = 0

    @property
    def total_bytes(self) -> int:
        return self.bytes_out + self.bytes_in

    @property
    def upload_ratio(self) -> float:
        if self.total_bytes == 0:
            return 0.0
        return self.bytes_out / self.total_bytes

    def to_dict(self) -> dict:
        return {
            "type": self.finding_type,
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "dst_port": self.dst_port,
            "service": get_service_name(self.dst_port),
            "severity": self.severity,
            "score": round(self.score, 1),
            "bytes_out": format_bytes(self.bytes_out),
            "bytes_in": format_bytes(self.bytes_in),
            "total_bytes": format_bytes(self.total_bytes),
            "upload_ratio": f"{self.upload_ratio:.1%}",
            "packet_count": self.packet_count,
            "evidence": self.evidence,
        }


@dataclass
class ConnectionStats:
    """Tracks statistics for a single connection direction."""
    bytes_out: int = 0       # Bytes from internal src to external dst
    bytes_in: int = 0        # Bytes from external back to internal src
    pkts_out: int = 0
    pkts_in: int = 0
    connections: int = 0     # Number of distinct connection initiations
    timestamps: List[float] = field(default_factory=list)
    hourly_bytes: Dict[int, int] = field(default_factory=lambda: defaultdict(int))

    @property
    def upload_ratio(self) -> float:
        total = self.bytes_out + self.bytes_in
        return self.bytes_out / total if total > 0 else 0.0


@dataclass
class ExfilAnalysisResult:
    """Complete exfiltration analysis output."""
    total_bytes_out: int = 0
    total_bytes_in: int = 0
    findings: List[ExfilFinding] = field(default_factory=list)
    top_talkers_out: List[Tuple[str, int]] = field(default_factory=list)
    top_external_destinations: List[Tuple[str, int]] = field(default_factory=list)

    @property
    def has_threats(self) -> bool:
        return bool(self.findings)

    @property
    def max_score(self) -> float:
        return max((f.score for f in self.findings), default=0.0)

    def to_dict(self) -> dict:
        return {
            "summary": {
                "total_bytes_out": format_bytes(self.total_bytes_out),
                "total_bytes_in": format_bytes(self.total_bytes_in),
                "findings_count": len(self.findings),
            },
            "findings": [f.to_dict() for f in sorted(
                self.findings, key=lambda x: x.score, reverse=True
            )],
            "top_sources": [(ip, format_bytes(b)) for ip, b in self.top_talkers_out[:10]],
            "top_destinations": [
                (ip, format_bytes(b)) for ip, b in self.top_external_destinations[:10]
            ],
        }


# ─── Exfil Detector ───────────────────────────────────────────────────────────

class ExfilDetector:
    """
    Detects data exfiltration by analyzing outbound data transfer patterns.

    Usage:
        detector = ExfilDetector(large_transfer_threshold_mb=10)
        for packet in decoded_packets:
            detector.process_packet(packet)
        result = detector.analyze()
    """

    # Default thresholds
    LARGE_TRANSFER_THRESHOLD = 10 * 1024 * 1024   # 10 MB outbound to single IP
    HIGH_UPLOAD_RATIO_THRESHOLD = 0.70              # >70% upload vs download
    HIGH_UPLOAD_MIN_BYTES = 512 * 1024              # Only flag if > 512 KB total
    SUSPICIOUS_PORTS_FOR_EXFIL = {
        53, 123, 443, 8080, 8443, 9443,
        2095, 2096, 8088, 9090, 10443
    }

    def __init__(
        self,
        large_transfer_threshold_mb: float = 10.0,
        high_upload_ratio: float = 0.70,
    ):
        self.LARGE_TRANSFER_THRESHOLD = int(large_transfer_threshold_mb * 1024 * 1024)
        self.HIGH_UPLOAD_RATIO_THRESHOLD = high_upload_ratio

        # State: (src_ip, dst_ip, dst_port) -> ConnectionStats
        self._stats: Dict[Tuple, ConnectionStats] = defaultdict(ConnectionStats)

    def process_packet(self, pkt: DecodedPacket) -> None:
        """Feed a decoded packet to the exfiltration detector."""
        if not pkt.ip:
            return

        src_ip = pkt.src_ip or ""
        dst_ip = pkt.dst_ip or ""
        dst_port = pkt.dst_port or 0
        src_port = pkt.src_port or 0
        payload_size = pkt.payload_size

        if payload_size == 0:
            return

        # Count TCP SYN-only packets as connection initiations
        if pkt.tcp and pkt.tcp.flag_syn and not pkt.tcp.flag_ack:
            key = (src_ip, dst_ip, dst_port)
            self._stats[key].connections += 1

        # Determine direction: outbound = internal src -> external dst
        src_internal = is_private_ip(src_ip)
        dst_internal = is_private_ip(dst_ip)

        if src_internal and not dst_internal:
            # Outbound traffic
            key = (src_ip, dst_ip, dst_port)
            stats = self._stats[key]
            stats.bytes_out += payload_size
            stats.pkts_out += 1
            stats.timestamps.append(pkt.timestamp)
            if pkt.timestamp > 0:
                try:
                    from datetime import datetime
                    hour = datetime.utcfromtimestamp(pkt.timestamp).hour
                    stats.hourly_bytes[hour] += payload_size
                except (OSError, ValueError, OverflowError):
                    pass

        elif not src_internal and dst_internal:
            # Inbound traffic — track as bytes_in for the reverse key
            key = (dst_ip, src_ip, src_port)
            stats = self._stats[key]
            stats.bytes_in += payload_size
            stats.pkts_in += 1

    def analyze(self) -> ExfilAnalysisResult:
        """Analyze tracked connections for exfiltration patterns."""
        result = ExfilAnalysisResult()
        findings = []

        # Aggregate bytes by source and destination
        src_bytes: Dict[str, int] = defaultdict(int)
        dst_bytes: Dict[str, int] = defaultdict(int)

        for (src_ip, dst_ip, dst_port), stats in self._stats.items():
            result.total_bytes_out += stats.bytes_out
            result.total_bytes_in += stats.bytes_in
            src_bytes[src_ip] += stats.bytes_out
            dst_bytes[dst_ip] += stats.bytes_out

            # Skip purely inbound (no outbound bytes tracked)
            if stats.bytes_out == 0:
                continue

            # 1. Large transfer detection
            if stats.bytes_out >= self.LARGE_TRANSFER_THRESHOLD:
                score, evidence = self._score_large_transfer(
                    src_ip, dst_ip, dst_port, stats
                )
                if score >= 30:
                    findings.append(ExfilFinding(
                        src_ip=src_ip, dst_ip=dst_ip, dst_port=dst_port,
                        finding_type="large_transfer",
                        severity=score_to_severity(score),
                        score=score, evidence=evidence,
                        bytes_out=stats.bytes_out, bytes_in=stats.bytes_in,
                        packet_count=stats.pkts_out, connection_count=stats.connections,
                    ))

            # 2. High upload ratio detection
            total = stats.bytes_out + stats.bytes_in
            if (total >= self.HIGH_UPLOAD_MIN_BYTES and
                    stats.upload_ratio >= self.HIGH_UPLOAD_RATIO_THRESHOLD):
                score, evidence = self._score_upload_ratio(
                    src_ip, dst_ip, dst_port, stats
                )
                if score >= 25:
                    findings.append(ExfilFinding(
                        src_ip=src_ip, dst_ip=dst_ip, dst_port=dst_port,
                        finding_type="high_upload_ratio",
                        severity=score_to_severity(score),
                        score=score, evidence=evidence,
                        bytes_out=stats.bytes_out, bytes_in=stats.bytes_in,
                        packet_count=stats.pkts_out, connection_count=stats.connections,
                    ))

            # 3. Covert channel detection (data on unusual ports)
            covert = self._detect_covert_channel(src_ip, dst_ip, dst_port, stats)
            if covert:
                score, evidence = covert
                findings.append(ExfilFinding(
                    src_ip=src_ip, dst_ip=dst_ip, dst_port=dst_port,
                    finding_type="covert_channel",
                    severity=score_to_severity(score),
                    score=score, evidence=evidence,
                    bytes_out=stats.bytes_out, bytes_in=stats.bytes_in,
                    packet_count=stats.pkts_out, connection_count=stats.connections,
                ))

        result.findings = findings
        result.top_talkers_out = sorted(src_bytes.items(), key=lambda x: x[1], reverse=True)[:15]
        result.top_external_destinations = sorted(
            dst_bytes.items(), key=lambda x: x[1], reverse=True
        )[:15]

        return result

    def _score_large_transfer(
        self, src_ip: str, dst_ip: str, dst_port: int, stats: ConnectionStats
    ) -> Tuple[float, List[str]]:
        """Score a large transfer event."""
        score = 30.0
        evidence = [
            f"Large outbound transfer: {format_bytes(stats.bytes_out)} sent to "
            f"{dst_ip}:{dst_port} (threshold: {format_bytes(self.LARGE_TRANSFER_THRESHOLD)})"
        ]

        # Higher score for larger transfers
        mb = stats.bytes_out / (1024 * 1024)
        if mb > 100:
            score += 30.0
            evidence.append(f"Very large transfer: {mb:.1f} MB (>100 MB)")
        elif mb > 50:
            score += 20.0
            evidence.append(f"Large transfer: {mb:.1f} MB (>50 MB)")
        elif mb > 20:
            score += 10.0

        # Non-standard port
        if dst_port not in WELL_KNOWN_PORTS or dst_port in self.SUSPICIOUS_PORTS_FOR_EXFIL:
            score += 15.0
            evidence.append(
                f"Non-standard destination port: {dst_port} "
                f"({get_service_name(dst_port)})"
            )

        # External destination
        if not is_private_ip(dst_ip):
            score += 10.0
            geo = ip_geolocation_heuristic(dst_ip)
            evidence.append(f"External destination: {dst_ip} (region: {geo})")

        # Upload ratio
        if stats.upload_ratio > 0.9:
            score += 15.0
            evidence.append(f"Near-total upload: {stats.upload_ratio:.1%} outbound ratio")
        elif stats.upload_ratio > self.HIGH_UPLOAD_RATIO_THRESHOLD:
            score += 8.0
            evidence.append(f"High upload ratio: {stats.upload_ratio:.1%} outbound")

        return min(100.0, score), evidence

    def _score_upload_ratio(
        self, src_ip: str, dst_ip: str, dst_port: int, stats: ConnectionStats
    ) -> Tuple[float, List[str]]:
        """Score an abnormal upload ratio event."""
        score = 25.0
        total = stats.bytes_out + stats.bytes_in
        ratio = stats.upload_ratio

        evidence = [
            f"Abnormal upload ratio: {ratio:.1%} outbound "
            f"({format_bytes(stats.bytes_out)} out / {format_bytes(total)} total)"
        ]

        if ratio > 0.95:
            score += 25.0
            evidence.append("Near-unidirectional upload (>95% outbound)")
        elif ratio > 0.85:
            score += 15.0
        elif ratio > 0.70:
            score += 5.0

        if total > 50 * 1024 * 1024:
            score += 15.0
            evidence.append(f"Large total transfer: {format_bytes(total)}")
        elif total > 5 * 1024 * 1024:
            score += 8.0

        if not is_private_ip(dst_ip):
            score += 10.0
            geo = ip_geolocation_heuristic(dst_ip)
            evidence.append(f"External destination: {dst_ip} ({geo})")

        return min(100.0, score), evidence

    def _detect_covert_channel(
        self, src_ip: str, dst_ip: str, dst_port: int, stats: ConnectionStats
    ) -> Optional[Tuple[float, List[str]]]:
        """Detect potential covert channels (data exfil on unusual ports)."""
        evidence = []
        score = 0.0

        # Non-standard port with significant data
        is_standard = dst_port in WELL_KNOWN_PORTS
        if not is_standard and stats.bytes_out >= 100 * 1024:  # 100 KB minimum
            score += 20.0
            evidence.append(
                f"Data transfer on unregistered port {dst_port}: "
                f"{format_bytes(stats.bytes_out)} sent"
            )

        # HTTP/HTTPS on non-standard ports (tunneling indicator)
        if dst_port in {8080, 8443, 9443, 8888, 8008} and stats.bytes_out > 1024 * 1024:
            score += 15.0
            evidence.append(
                f"Possible HTTP tunnel on port {dst_port}: "
                f"{format_bytes(stats.bytes_out)} transferred"
            )

        # Very small packets (possible C2 polling with small payloads)
        if stats.pkts_out > 50 and stats.bytes_out > 0:
            avg_size = stats.bytes_out / stats.pkts_out
            if avg_size < 100:  # Very small average payload
                score += 10.0
                evidence.append(
                    f"Small average packet size: {avg_size:.0f} bytes "
                    f"({stats.pkts_out} packets) — possible C2 polling"
                )

        if score < 20 or not evidence:
            return None

        if not is_private_ip(dst_ip):
            score += 10.0

        return min(100.0, score), evidence
