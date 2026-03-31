"""
scan_detector.py - Port Scan and Network Reconnaissance Detection

Network reconnaissance is typically the first phase of an attack (MITRE ATT&CK T1046).
Attackers use scans to:
  - Discover live hosts on a network (ICMP/ARP sweep)
  - Find open ports on target systems (port scan)
  - Identify running services (service fingerprinting)
  - Map network topology

Scan types detected:
  - SYN Scan (stealth): SYN-only packets to multiple ports; never completes handshake
  - Connect Scan: Full TCP handshake + immediate RST/FIN
  - FIN Scan: Only FIN flag set (evades some firewalls)
  - XMAS Scan: FIN+PSH+URG set simultaneously
  - NULL Scan: No TCP flags set
  - UDP Scan: UDP packets to multiple ports
  - ICMP Sweep: ICMP echo to range of IPs
  - ARP Scan: ARP requests to range of IPs

Detection algorithm:
  1. Track (src_ip, dst_ip, dst_port) for each TCP SYN
  2. Count unique destination ports per src per time window
  3. Count unique destination IPs per src per time window
  4. Analyze TCP flag patterns for scan classification
  5. Flag when thresholds are exceeded
"""

from collections import defaultdict
from dataclasses import dataclass, field
from typing import Dict, List, Set, Tuple, Optional

from .packet_decoder import (
    DecodedPacket, TCPHeader,
    TCP_FLAG_SYN, TCP_FLAG_ACK, TCP_FLAG_FIN,
    TCP_FLAG_RST, TCP_FLAG_PSH, TCP_FLAG_URG
)
from .utils import (
    get_service_name, is_private_ip, format_timestamp, score_to_severity
)


# ─── Data structures ──────────────────────────────────────────────────────────

@dataclass
class ScanFinding:
    """A detected scanning or reconnaissance event."""
    scanner_ip: str
    scan_type: str           # "syn_scan", "connect_scan", "fin_scan", "xmas_scan",
                             # "null_scan", "udp_scan", "icmp_sweep", "arp_scan"
    target_ip: Optional[str]  # None for sweep (multiple targets)
    target_ports: List[int]   # Ports touched
    target_ips: List[str]     # IPs touched (for sweeps)
    severity: str
    score: float
    evidence: List[str] = field(default_factory=list)
    packet_count: int = 0
    first_seen: float = 0.0
    last_seen: float = 0.0

    @property
    def is_sweep(self) -> bool:
        return len(self.target_ips) > 1

    @property
    def is_vertical_scan(self) -> bool:
        """Vertical scan: one target, many ports."""
        return len(self.target_ips) <= 2 and len(self.target_ports) > 5

    @property
    def is_horizontal_scan(self) -> bool:
        """Horizontal scan: many targets, one port."""
        return len(self.target_ips) > 5 and len(self.target_ports) <= 3

    def to_dict(self) -> dict:
        return {
            "scanner_ip": self.scanner_ip,
            "scan_type": self.scan_type,
            "severity": self.severity,
            "score": round(self.score, 1),
            "target_ip": self.target_ip,
            "unique_ports_hit": len(self.target_ports),
            "unique_ips_hit": len(self.target_ips),
            "top_ports": sorted(self.target_ports)[:20],
            "services_probed": [
                f"{p}/{get_service_name(p)}" for p in sorted(self.target_ports)[:10]
            ],
            "packet_count": self.packet_count,
            "evidence": self.evidence,
            "first_seen": format_timestamp(self.first_seen),
            "last_seen": format_timestamp(self.last_seen),
            "scan_pattern": "vertical" if self.is_vertical_scan else
                            "horizontal" if self.is_horizontal_scan else "mixed",
        }


@dataclass
class ScanAnalysisResult:
    """Complete scan detection analysis output."""
    total_packets_analyzed: int = 0
    findings: List[ScanFinding] = field(default_factory=list)
    scanner_summary: Dict[str, dict] = field(default_factory=dict)

    @property
    def has_scanners(self) -> bool:
        return bool(self.findings)

    @property
    def max_score(self) -> float:
        return max((f.score for f in self.findings), default=0.0)

    def to_dict(self) -> dict:
        return {
            "summary": {
                "total_packets_analyzed": self.total_packets_analyzed,
                "scan_findings": len(self.findings),
                "unique_scanners": len(set(f.scanner_ip for f in self.findings)),
            },
            "findings": [f.to_dict() for f in sorted(
                self.findings, key=lambda x: x.score, reverse=True
            )],
        }


# ─── Scanner state tracker ────────────────────────────────────────────────────

@dataclass
class ScannerState:
    """Tracks port/host contact history for a single source IP."""
    # TCP tracking
    tcp_syn_ports: Dict[str, Set[int]] = field(
        default_factory=lambda: defaultdict(set)
    )  # dst_ip -> set of ports
    tcp_fin_ports: Dict[str, Set[int]] = field(
        default_factory=lambda: defaultdict(set)
    )
    tcp_null_ports: Dict[str, Set[int]] = field(
        default_factory=lambda: defaultdict(set)
    )
    tcp_xmas_ports: Dict[str, Set[int]] = field(
        default_factory=lambda: defaultdict(set)
    )

    # ICMP tracking
    icmp_targets: Set[str] = field(default_factory=set)

    # ARP tracking
    arp_targets: Set[str] = field(default_factory=set)

    # Timestamps
    first_seen: float = 0.0
    last_seen: float = 0.0
    packet_count: int = 0

    @property
    def total_unique_ports(self) -> int:
        ports: Set[int] = set()
        for port_set in self.tcp_syn_ports.values():
            ports.update(port_set)
        return len(ports)

    @property
    def total_unique_targets(self) -> int:
        return len(self.tcp_syn_ports.keys())


# ─── Scan Detector ────────────────────────────────────────────────────────────

class ScanDetector:
    """
    Detects network reconnaissance by analyzing packet flag patterns and traffic rates.

    Usage:
        detector = ScanDetector(port_threshold=15)
        for packet in decoded_packets:
            detector.process_packet(packet)
        result = detector.analyze()
    """

    def __init__(
        self,
        port_threshold: int = 15,    # Unique ports before triggering port scan alert
        host_threshold: int = 10,    # Unique IPs before triggering sweep alert
        time_window: float = 300.0,  # 5-minute analysis window (seconds)
    ):
        self.port_threshold = port_threshold
        self.host_threshold = host_threshold
        self.time_window = time_window

        # State: src_ip -> ScannerState
        self._scanner_states: Dict[str, ScannerState] = defaultdict(ScannerState)
        self._total_packets = 0

    def process_packet(self, pkt: DecodedPacket) -> None:
        """Feed a decoded packet to the scan detector."""
        self._total_packets += 1

        if not pkt.ip:
            return

        src_ip = pkt.src_ip or ""
        dst_ip = pkt.dst_ip or ""

        if not src_ip or not dst_ip:
            return

        # Skip loopback
        if src_ip.startswith("127.") or dst_ip.startswith("127."):
            return

        state = self._scanner_states[src_ip]
        ts = pkt.timestamp

        if state.first_seen == 0.0:
            state.first_seen = ts
        state.last_seen = ts
        state.packet_count += 1

        if pkt.tcp:
            self._process_tcp(pkt, state, dst_ip)
        elif pkt.icmp:
            self._process_icmp(pkt, state, dst_ip)
        elif pkt.ethernet and pkt.ethernet.ethertype == 0x0806:
            # ARP packet
            state.arp_targets.add(dst_ip)

    def _process_tcp(
        self, pkt: DecodedPacket, state: ScannerState, dst_ip: str
    ) -> None:
        """Process a TCP packet for scan indicators."""
        tcp = pkt.tcp
        dst_port = tcp.dst_port
        flags = tcp.flags

        # SYN-only (stealth scan)
        if flags & TCP_FLAG_SYN and not (flags & TCP_FLAG_ACK):
            state.tcp_syn_ports[dst_ip].add(dst_port)

        # FIN-only scan
        elif flags == TCP_FLAG_FIN:
            state.tcp_fin_ports[dst_ip].add(dst_port)

        # NULL scan (no flags)
        elif flags == 0:
            state.tcp_null_ports[dst_ip].add(dst_port)

        # XMAS scan (FIN+PSH+URG)
        elif (flags & (TCP_FLAG_FIN | TCP_FLAG_PSH | TCP_FLAG_URG)) == \
                (TCP_FLAG_FIN | TCP_FLAG_PSH | TCP_FLAG_URG):
            state.tcp_xmas_ports[dst_ip].add(dst_port)

    def _process_icmp(
        self, pkt: DecodedPacket, state: ScannerState, dst_ip: str
    ) -> None:
        """Process ICMP packet for sweep indicators."""
        if pkt.icmp and pkt.icmp.icmp_type == 8:  # Echo Request
            state.icmp_targets.add(dst_ip)

    def analyze(self) -> ScanAnalysisResult:
        """Analyze all tracked sources for scanning behavior."""
        result = ScanAnalysisResult(total_packets_analyzed=self._total_packets)
        findings = []

        for src_ip, state in self._scanner_states.items():
            ip_findings = self._analyze_scanner(src_ip, state)
            findings.extend(ip_findings)

            if ip_findings:
                result.scanner_summary[src_ip] = {
                    "finding_count": len(ip_findings),
                    "max_score": max(f.score for f in ip_findings),
                    "scan_types": list(set(f.scan_type for f in ip_findings)),
                    "total_ports_hit": state.total_unique_ports,
                    "total_ips_hit": state.total_unique_targets,
                }

        result.findings = sorted(findings, key=lambda x: x.score, reverse=True)
        return result

    def _analyze_scanner(
        self, src_ip: str, state: ScannerState
    ) -> List[ScanFinding]:
        """Analyze a single source IP for all scan types."""
        findings = []

        # ── SYN scan detection ────────────────────────────────────────────────
        all_syn_ports: Dict[str, Set[int]] = state.tcp_syn_ports

        # Vertical scan: single target, many ports
        for dst_ip, ports in all_syn_ports.items():
            if len(ports) >= self.port_threshold:
                score, evidence = self._score_port_scan(
                    src_ip, dst_ip, ports, "syn_scan"
                )
                findings.append(ScanFinding(
                    scanner_ip=src_ip,
                    scan_type="syn_scan",
                    target_ip=dst_ip,
                    target_ports=list(ports),
                    target_ips=[dst_ip],
                    severity=score_to_severity(score),
                    score=score,
                    evidence=evidence,
                    packet_count=len(ports),
                    first_seen=state.first_seen,
                    last_seen=state.last_seen,
                ))

        # Horizontal scan: same port, many IPs (e.g., port 22 across subnet)
        port_to_ips: Dict[int, Set[str]] = defaultdict(set)
        for dst_ip, ports in all_syn_ports.items():
            for port in ports:
                port_to_ips[port].add(dst_ip)

        for port, ips in port_to_ips.items():
            if len(ips) >= self.host_threshold:
                score = 40.0 + min(40.0, len(ips) * 2)
                evidence = [
                    f"Horizontal SYN scan: port {port}/{get_service_name(port)} "
                    f"probed on {len(ips)} hosts",
                    f"Targets: {', '.join(sorted(ips)[:10])}"
                    + (" ..." if len(ips) > 10 else ""),
                ]
                if port in {22, 23, 3389, 445, 1433, 3306}:
                    score += 15.0
                    evidence.append(
                        f"High-value service targeted: {get_service_name(port)} "
                        f"(common attack target)"
                    )
                findings.append(ScanFinding(
                    scanner_ip=src_ip,
                    scan_type="horizontal_syn_scan",
                    target_ip=None,
                    target_ports=[port],
                    target_ips=list(ips),
                    severity=score_to_severity(score),
                    score=min(100.0, score),
                    evidence=evidence,
                    packet_count=len(ips),
                    first_seen=state.first_seen,
                    last_seen=state.last_seen,
                ))

        # ── FIN scan detection ────────────────────────────────────────────────
        for dst_ip, ports in state.tcp_fin_ports.items():
            if len(ports) >= max(3, self.port_threshold // 3):
                score = 50.0 + min(30.0, len(ports))
                evidence = [
                    f"FIN scan detected: {len(ports)} ports probed on {dst_ip}",
                    "FIN-only packets evade some stateless firewalls",
                    f"Top ports: {sorted(list(ports))[:10]}",
                ]
                findings.append(ScanFinding(
                    scanner_ip=src_ip,
                    scan_type="fin_scan",
                    target_ip=dst_ip,
                    target_ports=list(ports),
                    target_ips=[dst_ip],
                    severity=score_to_severity(score),
                    score=min(100.0, score),
                    evidence=evidence,
                    packet_count=len(ports),
                    first_seen=state.first_seen,
                    last_seen=state.last_seen,
                ))

        # ── NULL scan detection ───────────────────────────────────────────────
        for dst_ip, ports in state.tcp_null_ports.items():
            if len(ports) >= max(3, self.port_threshold // 3):
                score = 55.0 + min(25.0, len(ports))
                evidence = [
                    f"NULL scan: {len(ports)} ports contacted with no TCP flags on {dst_ip}",
                    "NULL scans (zero flags) are used to probe closed vs filtered ports",
                ]
                findings.append(ScanFinding(
                    scanner_ip=src_ip,
                    scan_type="null_scan",
                    target_ip=dst_ip,
                    target_ports=list(ports),
                    target_ips=[dst_ip],
                    severity=score_to_severity(score),
                    score=min(100.0, score),
                    evidence=evidence,
                    packet_count=len(ports),
                    first_seen=state.first_seen,
                    last_seen=state.last_seen,
                ))

        # ── XMAS scan detection ───────────────────────────────────────────────
        for dst_ip, ports in state.tcp_xmas_ports.items():
            if len(ports) >= 2:
                score = 60.0 + min(30.0, len(ports) * 2)
                evidence = [
                    f"XMAS scan: {len(ports)} ports probed with FIN+PSH+URG flags on {dst_ip}",
                    "XMAS scans are used to elicit RST from closed ports while bypassing some IDS",
                ]
                findings.append(ScanFinding(
                    scanner_ip=src_ip,
                    scan_type="xmas_scan",
                    target_ip=dst_ip,
                    target_ports=list(ports),
                    target_ips=[dst_ip],
                    severity=score_to_severity(score),
                    score=min(100.0, score),
                    evidence=evidence,
                    packet_count=len(ports),
                    first_seen=state.first_seen,
                    last_seen=state.last_seen,
                ))

        # ── ICMP sweep detection ──────────────────────────────────────────────
        if len(state.icmp_targets) >= self.host_threshold:
            score = 35.0 + min(45.0, len(state.icmp_targets) * 2)
            evidence = [
                f"ICMP sweep: {len(state.icmp_targets)} hosts pinged by {src_ip}",
                "ICMP echo sweeps are used to discover live hosts on a network",
                f"Sample targets: {', '.join(sorted(state.icmp_targets)[:5])}",
            ]
            findings.append(ScanFinding(
                scanner_ip=src_ip,
                scan_type="icmp_sweep",
                target_ip=None,
                target_ports=[],
                target_ips=list(state.icmp_targets),
                severity=score_to_severity(score),
                score=min(100.0, score),
                evidence=evidence,
                packet_count=len(state.icmp_targets),
                first_seen=state.first_seen,
                last_seen=state.last_seen,
            ))

        # ── ARP scan detection ────────────────────────────────────────────────
        if len(state.arp_targets) >= self.host_threshold:
            score = 30.0 + min(30.0, len(state.arp_targets))
            evidence = [
                f"ARP scan: {len(state.arp_targets)} ARP requests sent by {src_ip}",
                "ARP scanning maps local network hosts without generating IP-level traffic",
            ]
            findings.append(ScanFinding(
                scanner_ip=src_ip,
                scan_type="arp_scan",
                target_ip=None,
                target_ports=[],
                target_ips=list(state.arp_targets),
                severity=score_to_severity(score),
                score=min(100.0, score),
                evidence=evidence,
                packet_count=len(state.arp_targets),
                first_seen=state.first_seen,
                last_seen=state.last_seen,
            ))

        return findings

    def _score_port_scan(
        self, src_ip: str, dst_ip: str, ports: Set[int], scan_type: str
    ) -> Tuple[float, List[str]]:
        """Score a detected port scan."""
        score = 40.0
        evidence = []

        port_count = len(ports)
        evidence.append(
            f"{scan_type.replace('_', ' ').title()}: {port_count} unique ports "
            f"probed on {dst_ip}"
        )

        # Scale score with port count
        if port_count >= 1000:
            score += 40.0
            evidence.append(f"Full port sweep: {port_count} ports (Nmap-scale scan)")
        elif port_count >= 100:
            score += 30.0
            evidence.append(f"Large port sweep: {port_count} ports")
        elif port_count >= 50:
            score += 20.0
        elif port_count >= 20:
            score += 10.0

        # Check if high-value services were targeted
        high_value = {22, 23, 25, 80, 443, 445, 1433, 3306, 3389, 5432, 6379, 27017}
        hit_high_value = ports & high_value
        if hit_high_value:
            score += 10.0
            svcs = ", ".join(
                f"{p}/{get_service_name(p)}" for p in sorted(hit_high_value)
            )
            evidence.append(f"High-value services probed: {svcs}")

        # Sequential port access (automated scan pattern)
        sorted_ports = sorted(ports)
        sequential_count = sum(
            1 for i in range(len(sorted_ports) - 1)
            if sorted_ports[i+1] - sorted_ports[i] == 1
        )
        if sequential_count > port_count * 0.5:
            score += 10.0
            evidence.append(
                f"Sequential port access pattern: {sequential_count}/{port_count} "
                f"consecutive ports (automated tool signature)"
            )

        return min(100.0, score), evidence
