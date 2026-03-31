"""
protocol_analyzer.py - Protocol Distribution and Anomaly Detection

Analyzes network traffic at the protocol level to detect:
  - Unusual protocol distributions
  - Non-standard protocol port usage (protocol abuse)
  - Protocol tunneling (e.g., SSH over port 443)
  - ICMP abuse (large payloads, tunneling)
  - DNS over TCP (unusual unless zone transfer)
  - Encrypted traffic statistics

Normal network baselines (approximate):
  - HTTP/HTTPS: 60-80% of traffic
  - DNS: 5-15% of packets (but small bytes)
  - SMTP/IMAP/POP3: 5-10%
  - SSH/RDP: 2-5%
  - ICMP: < 1-2%
"""

from collections import defaultdict, Counter
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from .packet_decoder import DecodedPacket, IPPROTO_TCP, IPPROTO_UDP, IPPROTO_ICMP
from .utils import (
    get_service_name, format_bytes, score_to_severity,
    is_private_ip, WELL_KNOWN_PORTS, top_n
)


# Port-to-expected-protocol mapping for anomaly detection
EXPECTED_PROTOCOLS: Dict[int, str] = {
    22: "SSH", 25: "SMTP", 53: "DNS", 80: "HTTP",
    110: "POP3", 143: "IMAP", 443: "HTTPS", 465: "SMTPS",
    587: "SMTP-SUBMISSION", 993: "IMAPS", 995: "POP3S",
    3389: "RDP", 5900: "VNC", 8080: "HTTP",
}

# Ports that should use TCP
TCP_ONLY_PORTS = {22, 23, 25, 80, 110, 143, 443, 465, 587, 993, 995, 3389, 5900}

# Ports that should use UDP
UDP_ONLY_PORTS = {53, 67, 68, 69, 123, 161, 162, 500, 514}

# Ports where encrypted traffic is expected
ENCRYPTED_PORTS = {443, 465, 993, 995, 8443, 1194, 500, 4500}


@dataclass
class ProtocolAnomalyFinding:
    """A protocol-level anomaly finding."""
    anomaly_type: str
    description: str
    severity: str
    score: float
    src_ip: str = ""
    dst_ip: str = ""
    affected_port: int = 0
    packet_count: int = 0
    evidence: List[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "type": self.anomaly_type,
            "description": self.description,
            "severity": self.severity,
            "score": round(self.score, 1),
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "port": self.affected_port,
            "packet_count": self.packet_count,
            "evidence": self.evidence,
        }


@dataclass
class ProtocolStats:
    """Statistics for a single protocol."""
    packet_count: int = 0
    byte_count: int = 0
    unique_src_ips: set = field(default_factory=set)
    unique_dst_ips: set = field(default_factory=set)
    port_distribution: Dict[int, int] = field(default_factory=lambda: defaultdict(int))

    @property
    def avg_packet_size(self) -> float:
        if self.packet_count == 0:
            return 0.0
        return self.byte_count / self.packet_count


@dataclass
class ProtocolAnalysisResult:
    """Complete protocol analysis output."""
    total_packets: int = 0
    total_bytes: int = 0

    # Protocol-level statistics
    tcp_stats: ProtocolStats = field(default_factory=ProtocolStats)
    udp_stats: ProtocolStats = field(default_factory=ProtocolStats)
    icmp_stats: ProtocolStats = field(default_factory=ProtocolStats)
    other_stats: ProtocolStats = field(default_factory=ProtocolStats)

    # Port distribution
    top_dst_ports: List[Tuple[int, int]] = field(default_factory=list)
    top_src_ports: List[Tuple[int, int]] = field(default_factory=list)

    # Anomaly findings
    anomalies: List[ProtocolAnomalyFinding] = field(default_factory=list)

    # Traffic composition
    encrypted_bytes: int = 0
    unencrypted_bytes: int = 0
    icmp_large_payload_count: int = 0
    dns_over_tcp_count: int = 0

    @property
    def tcp_percentage(self) -> float:
        if not self.total_packets:
            return 0.0
        return self.tcp_stats.packet_count / self.total_packets * 100

    @property
    def udp_percentage(self) -> float:
        if not self.total_packets:
            return 0.0
        return self.udp_stats.packet_count / self.total_packets * 100

    @property
    def icmp_percentage(self) -> float:
        if not self.total_packets:
            return 0.0
        return self.icmp_stats.packet_count / self.total_packets * 100

    @property
    def encrypted_percentage(self) -> float:
        if not self.total_bytes:
            return 0.0
        return self.encrypted_bytes / self.total_bytes * 100

    @property
    def has_anomalies(self) -> bool:
        return bool(self.anomalies)

    @property
    def max_score(self) -> float:
        return max((a.score for a in self.anomalies), default=0.0)

    def to_dict(self) -> dict:
        return {
            "summary": {
                "total_packets": self.total_packets,
                "total_bytes": format_bytes(self.total_bytes),
                "tcp_percentage": f"{self.tcp_percentage:.1f}%",
                "udp_percentage": f"{self.udp_percentage:.1f}%",
                "icmp_percentage": f"{self.icmp_percentage:.1f}%",
                "encrypted_percentage": f"{self.encrypted_percentage:.1f}%",
                "dns_over_tcp_count": self.dns_over_tcp_count,
                "icmp_large_payload_count": self.icmp_large_payload_count,
            },
            "protocol_breakdown": {
                "tcp": {
                    "packets": self.tcp_stats.packet_count,
                    "bytes": format_bytes(self.tcp_stats.byte_count),
                    "avg_size": f"{self.tcp_stats.avg_packet_size:.0f} bytes",
                },
                "udp": {
                    "packets": self.udp_stats.packet_count,
                    "bytes": format_bytes(self.udp_stats.byte_count),
                    "avg_size": f"{self.udp_stats.avg_packet_size:.0f} bytes",
                },
                "icmp": {
                    "packets": self.icmp_stats.packet_count,
                    "bytes": format_bytes(self.icmp_stats.byte_count),
                },
            },
            "top_dst_ports": [
                {"port": p, "count": c, "service": get_service_name(p)}
                for p, c in self.top_dst_ports[:15]
            ],
            "anomalies": [a.to_dict() for a in sorted(
                self.anomalies, key=lambda x: x.score, reverse=True
            )],
        }


class ProtocolAnalyzer:
    """
    Analyzes protocol distribution and detects protocol-level anomalies.

    Usage:
        analyzer = ProtocolAnalyzer()
        for packet in decoded_packets:
            analyzer.process_packet(packet)
        result = analyzer.analyze()
    """

    ICMP_LARGE_PAYLOAD_THRESHOLD = 100  # bytes; normal ping is 32-64 bytes
    DNS_TCP_NORMAL_USES = {"zone_transfer", "truncated_response"}

    def __init__(self):
        self._tcp_stats = ProtocolStats()
        self._udp_stats = ProtocolStats()
        self._icmp_stats = ProtocolStats()
        self._other_stats = ProtocolStats()

        self._dst_port_counts: Dict[int, int] = defaultdict(int)
        self._src_port_counts: Dict[int, int] = defaultdict(int)
        self._total_packets = 0
        self._total_bytes = 0
        self._encrypted_bytes = 0
        self._unencrypted_bytes = 0
        self._icmp_large = 0
        self._dns_tcp = 0

        # For anomaly detection
        self._nonstandard_port_usage: Dict[Tuple[int, str], int] = defaultdict(int)
        self._ssh_on_nonstandard: List[dict] = []
        self._http_on_nonstandard: List[dict] = []
        self._icmp_tunneling_candidates: List[dict] = []

    def process_packet(self, pkt: DecodedPacket) -> None:
        """Feed a decoded packet to the protocol analyzer."""
        if not pkt.ip:
            return

        self._total_packets += 1
        pkt_size = len(pkt.raw)
        self._total_bytes += pkt_size

        src_ip = pkt.src_ip or ""
        dst_ip = pkt.dst_ip or ""

        if pkt.tcp:
            stats = self._tcp_stats
            stats.packet_count += 1
            stats.byte_count += pkt_size
            stats.unique_src_ips.add(src_ip)
            stats.unique_dst_ips.add(dst_ip)

            dst_port = pkt.tcp.dst_port
            src_port = pkt.tcp.src_port
            self._dst_port_counts[dst_port] += 1
            self._src_port_counts[src_port] += 1

            # Encrypted traffic detection
            if dst_port in ENCRYPTED_PORTS:
                self._encrypted_bytes += pkt_size
            else:
                self._unencrypted_bytes += pkt_size

            # DNS over TCP
            if (dst_port == 53 or src_port == 53) and pkt.dns:
                self._dns_tcp += 1

            # Protocol on non-standard port detection
            # (Only track application data packets, not SYN/ACK)
            if pkt.tcp.payload and len(pkt.tcp.payload) > 20:
                self._check_protocol_anomaly(pkt, src_ip, dst_ip, dst_port)

        elif pkt.udp:
            stats = self._udp_stats
            stats.packet_count += 1
            stats.byte_count += pkt_size
            stats.unique_src_ips.add(src_ip)
            stats.unique_dst_ips.add(dst_ip)

            dst_port = pkt.udp.dst_port
            self._dst_port_counts[dst_port] += 1

            if dst_port in ENCRYPTED_PORTS:
                self._encrypted_bytes += pkt_size
            else:
                self._unencrypted_bytes += pkt_size

        elif pkt.icmp:
            stats = self._icmp_stats
            stats.packet_count += 1
            stats.byte_count += pkt_size
            stats.unique_src_ips.add(src_ip)
            stats.unique_dst_ips.add(dst_ip)

            # Large ICMP payload detection (possible ICMP tunneling)
            if pkt.icmp.payload and len(pkt.icmp.payload) > self.ICMP_LARGE_PAYLOAD_THRESHOLD:
                self._icmp_large += 1
                self._icmp_tunneling_candidates.append({
                    "src_ip": src_ip,
                    "dst_ip": dst_ip,
                    "payload_size": len(pkt.icmp.payload),
                    "type": pkt.icmp.icmp_type,
                })
        else:
            self._other_stats.packet_count += 1
            self._other_stats.byte_count += pkt_size

    def _check_protocol_anomaly(
        self, pkt: DecodedPacket, src_ip: str, dst_ip: str, dst_port: int
    ) -> None:
        """Check for protocol running on non-standard port."""
        payload = pkt.tcp.payload
        if not payload:
            return

        # HTTP on non-standard port
        if (dst_port not in {80, 8080, 8000, 8008, 3000} and
                payload[:4] in (b"GET ", b"POST", b"HTTP", b"HEAD", b"PUT ")):
            self._http_on_nonstandard.append({
                "src_ip": src_ip, "dst_ip": dst_ip,
                "port": dst_port, "method": payload[:4].decode("ascii", errors="replace"),
            })

        # SSH banner on non-standard port
        if dst_port != 22 and payload[:4] == b"SSH-":
            self._ssh_on_nonstandard.append({
                "src_ip": src_ip, "dst_ip": dst_ip, "port": dst_port,
            })

    def analyze(self) -> ProtocolAnalysisResult:
        """Run all protocol analysis and return results."""
        result = ProtocolAnalysisResult(
            total_packets=self._total_packets,
            total_bytes=self._total_bytes,
            tcp_stats=self._tcp_stats,
            udp_stats=self._udp_stats,
            icmp_stats=self._icmp_stats,
            other_stats=self._other_stats,
            top_dst_ports=top_n(self._dst_port_counts, 20),
            top_src_ports=top_n(self._src_port_counts, 10),
            encrypted_bytes=self._encrypted_bytes,
            unencrypted_bytes=self._unencrypted_bytes,
            icmp_large_payload_count=self._icmp_large,
            dns_over_tcp_count=self._dns_tcp,
        )

        anomalies = []

        # ICMP tunneling candidates
        if self._icmp_large >= 5:
            score = min(80.0, 30.0 + self._icmp_large * 3)
            # Group by src_ip
            src_counts: Dict[str, int] = defaultdict(int)
            max_size = 0
            for c in self._icmp_tunneling_candidates:
                src_counts[c["src_ip"]] += 1
                max_size = max(max_size, c["payload_size"])

            top_src = max(src_counts, key=src_counts.get)
            anomalies.append(ProtocolAnomalyFinding(
                anomaly_type="icmp_tunneling",
                description="ICMP packets with unusually large payloads detected",
                severity=score_to_severity(score),
                score=score,
                src_ip=top_src,
                packet_count=self._icmp_large,
                evidence=[
                    f"Found {self._icmp_large} ICMP packets with payload > "
                    f"{self.ICMP_LARGE_PAYLOAD_THRESHOLD} bytes (max: {max_size} bytes)",
                    "Normal ICMP echo requests contain 32-64 bytes of payload",
                    "Large ICMP payloads may indicate ICMP tunneling (e.g., ptunnel)",
                    f"Top source: {top_src} ({src_counts[top_src]} packets)",
                ],
            ))

        # DNS over TCP (unusual unless zone transfer)
        if self._dns_tcp >= 10:
            score = min(60.0, 20.0 + self._dns_tcp)
            anomalies.append(ProtocolAnomalyFinding(
                anomaly_type="dns_over_tcp",
                description=f"DNS over TCP: {self._dns_tcp} TCP/53 connections",
                severity=score_to_severity(score),
                score=score,
                packet_count=self._dns_tcp,
                evidence=[
                    f"Found {self._dns_tcp} DNS messages over TCP (normal for zone transfers)",
                    "Excessive DNS-TCP may indicate DNS tunneling tools (iodine, dns2tcp)",
                ],
            ))

        # HTTP on non-standard ports
        if self._http_on_nonstandard:
            unique_ports = set(e["port"] for e in self._http_on_nonstandard)
            count = len(self._http_on_nonstandard)
            score = min(50.0, 20.0 + count * 2)
            anomalies.append(ProtocolAnomalyFinding(
                anomaly_type="protocol_on_nonstandard_port",
                description=f"HTTP traffic on non-standard ports: {sorted(unique_ports)}",
                severity=score_to_severity(score),
                score=score,
                packet_count=count,
                evidence=[
                    f"HTTP traffic detected on {len(unique_ports)} non-standard ports",
                    f"Ports: {sorted(unique_ports)}",
                    "This may indicate HTTP C2 traffic evading port-based filtering",
                ],
            ))

        # SSH on non-standard ports
        if self._ssh_on_nonstandard:
            unique_ports = set(e["port"] for e in self._ssh_on_nonstandard)
            score = min(55.0, 25.0 + len(self._ssh_on_nonstandard) * 3)
            anomalies.append(ProtocolAnomalyFinding(
                anomaly_type="ssh_on_nonstandard_port",
                description=f"SSH detected on non-standard ports: {sorted(unique_ports)}",
                severity=score_to_severity(score),
                score=score,
                packet_count=len(self._ssh_on_nonstandard),
                evidence=[
                    f"SSH banner detected on ports: {sorted(unique_ports)}",
                    "SSH on non-standard ports may be used to evade port-based filtering",
                    "Also common in port-forwarding tunnels and C2 frameworks",
                ],
            ))

        # Unusually high ICMP percentage
        if self._total_packets > 100 and result.icmp_percentage > 15:
            score = min(70.0, result.icmp_percentage * 2)
            anomalies.append(ProtocolAnomalyFinding(
                anomaly_type="high_icmp_ratio",
                description=f"Abnormally high ICMP traffic: {result.icmp_percentage:.1f}%",
                severity=score_to_severity(score),
                score=score,
                packet_count=self._icmp_stats.packet_count,
                evidence=[
                    f"ICMP represents {result.icmp_percentage:.1f}% of traffic "
                    f"(normal: < 2%)",
                    "High ICMP may indicate network sweep, DDoS, or ICMP tunneling",
                ],
            ))

        result.anomalies = anomalies
        return result
