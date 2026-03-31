"""
threat_scorer.py - Unified Threat Scoring Engine

Aggregates findings from all detection modules into a consolidated
threat score per IP address and connection pair.

Threat categories:
  - C2 (Command & Control): Beacon patterns, periodic connections
  - Exfiltration: Large outbound transfers, high upload ratios
  - Reconnaissance: Port scans, network sweeps
  - Tunneling: DNS tunneling, ICMP tunneling, protocol abuse
  - Anomaly: Protocol anomalies, DGA domains, unusual patterns

Scoring methodology:
  - Each finding contributes a weighted score
  - Findings from multiple independent detectors are combined
  - Final score is 0-100 (higher = more suspicious)
  - Score decay applies when the same IP appears in fewer categories
  - Multiple high-confidence findings raise the overall score
"""

from collections import defaultdict
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple

from .dns_analyzer import DNSAnalysisResult, DNSFinding
from .beacon_detector import BeaconAnalysisResult, BeaconCandidate
from .exfil_detector import ExfilAnalysisResult, ExfilFinding
from .scan_detector import ScanAnalysisResult, ScanFinding
from .protocol_analyzer import ProtocolAnalysisResult, ProtocolAnomalyFinding
from .connection_tracker import ConnectionAnalysisResult
from .utils import (
    score_to_severity, format_bytes, format_timestamp,
    get_service_name, SEVERITY_COLORS
)


# Threat category constants
CAT_C2          = "C2"
CAT_EXFIL       = "Exfiltration"
CAT_RECON       = "Reconnaissance"
CAT_TUNNELING   = "Tunneling"
CAT_ANOMALY     = "Anomaly"
CAT_DGA         = "DGA"


@dataclass
class ThreatEntry:
    """
    A consolidated threat assessment for a single IP address or connection pair.
    """
    ip_or_key: str           # IP address or "src_ip:port -> dst_ip:port"
    threat_score: float      # 0-100 aggregate score
    severity: str            # CRITICAL, HIGH, MEDIUM, LOW, INFO
    categories: Set[str]     # Which threat categories this IP is involved in
    evidence_summary: List[str]  # Human-readable evidence list
    contributing_findings: List[dict] = field(default_factory=list)

    @property
    def is_high_priority(self) -> bool:
        return self.threat_score >= 60

    def to_dict(self) -> dict:
        return {
            "ip": self.ip_or_key,
            "threat_score": round(self.threat_score, 1),
            "severity": self.severity,
            "categories": sorted(self.categories),
            "evidence": self.evidence_summary,
            "findings": self.contributing_findings,
        }


@dataclass
class ThreatReport:
    """
    The complete unified threat analysis report.
    """
    total_packets: int = 0
    capture_duration: float = 0.0
    analysis_timestamp: str = ""

    # Threat entries sorted by score
    threat_entries: List[ThreatEntry] = field(default_factory=list)

    # Summary counts
    critical_count: int = 0
    high_count: int = 0
    medium_count: int = 0
    low_count: int = 0

    # Top findings by category
    top_c2_beacons: List[dict] = field(default_factory=list)
    top_exfil_events: List[dict] = field(default_factory=list)
    top_scan_events: List[dict] = field(default_factory=list)
    top_dns_findings: List[dict] = field(default_factory=list)
    protocol_anomalies: List[dict] = field(default_factory=list)

    # Raw module results for report generation
    dns_result: Optional[DNSAnalysisResult] = None
    beacon_result: Optional[BeaconAnalysisResult] = None
    exfil_result: Optional[ExfilAnalysisResult] = None
    scan_result: Optional[ScanAnalysisResult] = None
    protocol_result: Optional[ProtocolAnalysisResult] = None
    connection_result: Optional[ConnectionAnalysisResult] = None

    @property
    def total_threats(self) -> int:
        return self.critical_count + self.high_count + self.medium_count

    @property
    def overall_risk(self) -> str:
        if self.critical_count > 0:
            return "CRITICAL"
        elif self.high_count > 0:
            return "HIGH"
        elif self.medium_count > 0:
            return "MEDIUM"
        elif self.low_count > 0:
            return "LOW"
        return "CLEAN"

    @property
    def max_score(self) -> float:
        return max((e.threat_score for e in self.threat_entries), default=0.0)

    def to_dict(self) -> dict:
        return {
            "report_metadata": {
                "total_packets": self.total_packets,
                "capture_duration": self.capture_duration,
                "analysis_timestamp": self.analysis_timestamp,
                "overall_risk": self.overall_risk,
                "max_threat_score": round(self.max_score, 1),
            },
            "threat_summary": {
                "critical": self.critical_count,
                "high": self.high_count,
                "medium": self.medium_count,
                "low": self.low_count,
                "total_threats": self.total_threats,
            },
            "threat_entries": [e.to_dict() for e in self.threat_entries[:50]],
            "top_c2_beacons": self.top_c2_beacons[:5],
            "top_exfil_events": self.top_exfil_events[:5],
            "top_scan_events": self.top_scan_events[:5],
            "top_dns_findings": self.top_dns_findings[:5],
            "protocol_anomalies": self.protocol_anomalies[:10],
            "dns_analysis": self.dns_result.to_dict() if self.dns_result else {},
            "beacon_analysis": self.beacon_result.to_dict() if self.beacon_result else {},
            "exfil_analysis": self.exfil_result.to_dict() if self.exfil_result else {},
            "scan_analysis": self.scan_result.to_dict() if self.scan_result else {},
            "protocol_analysis": self.protocol_result.to_dict() if self.protocol_result else {},
            "connection_analysis": self.connection_result.to_dict() if self.connection_result else {},
        }


class ThreatScorer:
    """
    Combines findings from all detection modules into unified threat scores.

    Usage:
        scorer = ThreatScorer()
        report = scorer.score(
            dns_result=dns_result,
            beacon_result=beacon_result,
            exfil_result=exfil_result,
            scan_result=scan_result,
            protocol_result=protocol_result,
            connection_result=connection_result,
            total_packets=packet_count,
        )
    """

    # Weight multipliers for each threat category
    CATEGORY_WEIGHTS = {
        CAT_C2:        1.2,   # C2 is highest severity
        CAT_EXFIL:     1.1,
        CAT_TUNNELING: 1.0,
        CAT_RECON:     0.8,   # Reconnaissance is concerning but less immediate
        CAT_DGA:       0.9,
        CAT_ANOMALY:   0.7,
    }

    def score(
        self,
        dns_result: Optional[DNSAnalysisResult] = None,
        beacon_result: Optional[BeaconAnalysisResult] = None,
        exfil_result: Optional[ExfilAnalysisResult] = None,
        scan_result: Optional[ScanAnalysisResult] = None,
        protocol_result: Optional[ProtocolAnalysisResult] = None,
        connection_result: Optional[ConnectionAnalysisResult] = None,
        total_packets: int = 0,
        capture_duration: float = 0.0,
    ) -> ThreatReport:
        """
        Build the unified threat report from all module outputs.

        Args:
            dns_result: Output from DNSAnalyzer.analyze()
            beacon_result: Output from BeaconDetector.analyze()
            exfil_result: Output from ExfilDetector.analyze()
            scan_result: Output from ScanDetector.analyze()
            protocol_result: Output from ProtocolAnalyzer.analyze()
            connection_result: Output from ConnectionTracker.analyze()
            total_packets: Total packets analyzed.
            capture_duration: Duration of the capture in seconds.

        Returns:
            ThreatReport with all findings consolidated.
        """
        from datetime import datetime
        report = ThreatReport(
            total_packets=total_packets,
            capture_duration=capture_duration,
            analysis_timestamp=datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
            dns_result=dns_result,
            beacon_result=beacon_result,
            exfil_result=exfil_result,
            scan_result=scan_result,
            protocol_result=protocol_result,
            connection_result=connection_result,
        )

        # Per-IP scoring accumulator
        ip_scores: Dict[str, List[Tuple[float, str, str, dict]]] = defaultdict(list)
        # Format: (raw_score, category, description, finding_dict)

        # ── Aggregate findings per IP ────────────────────────────────────────

        # Beacon findings (C2)
        if beacon_result:
            for beacon in beacon_result.beacon_candidates:
                finding_dict = beacon.to_dict()
                desc = (f"C2 Beacon: {beacon.connection_count} connections to "
                        f"{beacon.dst_ip}:{beacon.dst_port} "
                        f"every {format_timestamp(beacon.mean_interval) if False else ''}"
                        f"~{beacon.mean_interval:.0f}s (CV={beacon.cv_interval:.3f})")
                ip_scores[beacon.src_ip].append(
                    (beacon.beacon_score * self.CATEGORY_WEIGHTS[CAT_C2],
                     CAT_C2, desc, finding_dict)
                )
                report.top_c2_beacons.append(finding_dict)

        # DNS findings (Tunneling/DGA)
        if dns_result:
            for finding in dns_result.findings:
                category = {
                    "tunneling": CAT_TUNNELING,
                    "dga": CAT_DGA,
                    "exfiltration": CAT_EXFIL,
                }.get(finding.finding_type, CAT_ANOMALY)

                if finding.src_ip:
                    ip_scores[finding.src_ip].append((
                        finding.score * self.CATEGORY_WEIGHTS[category],
                        category,
                        f"DNS {finding.finding_type}: {finding.domain}",
                        finding.to_dict(),
                    ))
                report.top_dns_findings.append(finding.to_dict())

        # Exfiltration findings
        if exfil_result:
            for finding in exfil_result.findings:
                finding_dict = finding.to_dict()
                ip_scores[finding.src_ip].append((
                    finding.score * self.CATEGORY_WEIGHTS[CAT_EXFIL],
                    CAT_EXFIL,
                    f"Exfil: {format_bytes(finding.bytes_out)} sent to "
                    f"{finding.dst_ip}:{finding.dst_port}",
                    finding_dict,
                ))
                report.top_exfil_events.append(finding_dict)

        # Scan findings (Reconnaissance)
        if scan_result:
            for finding in scan_result.findings:
                finding_dict = finding.to_dict()
                ip_scores[finding.scanner_ip].append((
                    finding.score * self.CATEGORY_WEIGHTS[CAT_RECON],
                    CAT_RECON,
                    f"Recon: {finding.scan_type} ({len(finding.target_ports)} ports, "
                    f"{len(finding.target_ips)} IPs)",
                    finding_dict,
                ))
                report.top_scan_events.append(finding_dict)

        # Protocol anomalies
        if protocol_result:
            for anomaly in protocol_result.anomalies:
                anomaly_dict = anomaly.to_dict()
                report.protocol_anomalies.append(anomaly_dict)
                if anomaly.src_ip:
                    ip_scores[anomaly.src_ip].append((
                        anomaly.score * self.CATEGORY_WEIGHTS[CAT_ANOMALY],
                        CAT_ANOMALY,
                        f"Protocol anomaly: {anomaly.anomaly_type}",
                        anomaly_dict,
                    ))

        # ── Build ThreatEntry per IP ─────────────────────────────────────────

        threat_entries = []
        for ip, score_list in ip_scores.items():
            if not score_list:
                continue

            # Combine scores: sum but with diminishing returns
            raw_scores = sorted([s[0] for s in score_list], reverse=True)
            combined_score = self._combine_scores(raw_scores)

            categories = set(s[1] for s in score_list)
            evidence = [s[2] for s in score_list[:10]]
            findings = [s[3] for s in score_list[:10]]

            # Multi-category bonus: seeing multiple types of suspicious behavior
            # from the same IP is a strong indicator
            if len(categories) >= 3:
                combined_score = min(100.0, combined_score * 1.15)
                evidence.insert(0,
                    f"Multi-category threat: {', '.join(sorted(categories))}"
                )
            elif len(categories) >= 2:
                combined_score = min(100.0, combined_score * 1.05)

            final_score = min(100.0, combined_score)
            entry = ThreatEntry(
                ip_or_key=ip,
                threat_score=final_score,
                severity=score_to_severity(final_score),
                categories=categories,
                evidence_summary=evidence,
                contributing_findings=findings,
            )
            threat_entries.append(entry)

        # Sort by score descending
        threat_entries.sort(key=lambda e: e.threat_score, reverse=True)
        report.threat_entries = threat_entries

        # Count severity levels
        for entry in threat_entries:
            sev = entry.severity
            if sev == "CRITICAL":
                report.critical_count += 1
            elif sev == "HIGH":
                report.high_count += 1
            elif sev == "MEDIUM":
                report.medium_count += 1
            elif sev == "LOW":
                report.low_count += 1

        return report

    @staticmethod
    def _combine_scores(scores: List[float]) -> float:
        """
        Combine multiple scores with diminishing returns.

        Formula: S = S1 + S2*(1 - S1/100) + S3*(1 - S2_combined/100) + ...
        This prevents artificially high scores from many weak findings,
        while ensuring genuinely high-severity findings dominate.
        """
        if not scores:
            return 0.0
        combined = scores[0]
        for s in scores[1:]:
            combined = combined + s * (1.0 - combined / 100.0)
        return combined
