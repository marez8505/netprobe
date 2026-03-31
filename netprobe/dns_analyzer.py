"""
dns_analyzer.py - DNS Tunneling, DGA, and Exfiltration Detection

DNS is a commonly abused protocol for covert communications because:
  - DNS traffic is rarely blocked by firewalls
  - DNS queries can carry arbitrary data in subdomain labels
  - Recursive DNS resolvers make attribution difficult

Detection methods implemented:
  1. DNS Tunneling: Unusually long/high-entropy subdomains, excessive TXT queries,
     high query volume to single domain
  2. DGA Detection: Entropy analysis, consonant/vowel ratios, n-gram scoring
  3. DNS Exfiltration: Base32/Base64 subdomains, data transfer estimation,
     steady stream detection
"""

import re
import json
import os
from collections import defaultdict, Counter
from dataclasses import dataclass, field
from typing import List, Dict, Optional, Tuple, Set
from pathlib import Path

from .packet_decoder import DecodedPacket, DNSMessage, DNS_TYPE_TXT, DNS_TYPE_A, DNS_TYPE_AAAA
from .utils import (
    shannon_entropy, extract_domain_parts, is_likely_dga,
    is_base32_encoded, is_base64_encoded, estimate_encoded_bytes,
    score_to_severity, TRUSTED_DOMAINS, SUSPICIOUS_TLDS, format_bytes
)


# ─── Finding data classes ─────────────────────────────────────────────────────

@dataclass
class DNSFinding:
    """A single suspicious DNS activity finding."""
    finding_type: str        # "tunneling", "dga", "exfiltration", "anomaly"
    domain: str
    severity: str            # CRITICAL, HIGH, MEDIUM, LOW, INFO
    score: float             # 0-100 threat score contribution
    evidence: List[str]      # Human-readable evidence strings
    src_ip: str = ""
    dst_ip: str = ""
    packet_count: int = 0
    estimated_bytes: int = 0

    def to_dict(self) -> dict:
        return {
            "type": self.finding_type,
            "domain": self.domain,
            "severity": self.severity,
            "score": self.score,
            "evidence": self.evidence,
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "packet_count": self.packet_count,
            "estimated_bytes": format_bytes(self.estimated_bytes),
        }


@dataclass
class DNSAnalysisResult:
    """Complete DNS analysis output."""
    total_dns_packets: int = 0
    unique_domains: int = 0
    unique_resolvers: int = 0
    findings: List[DNSFinding] = field(default_factory=list)
    domain_stats: Dict[str, dict] = field(default_factory=dict)
    top_queried_domains: List[Tuple[str, int]] = field(default_factory=list)
    dga_candidates: List[Tuple[str, float]] = field(default_factory=list)
    tunneling_domains: List[str] = field(default_factory=list)
    exfil_domains: List[str] = field(default_factory=list)
    total_estimated_exfil_bytes: int = 0

    @property
    def has_threats(self) -> bool:
        return bool(self.findings)

    @property
    def max_score(self) -> float:
        return max((f.score for f in self.findings), default=0.0)

    def to_dict(self) -> dict:
        return {
            "summary": {
                "total_dns_packets": self.total_dns_packets,
                "unique_domains": self.unique_domains,
                "unique_resolvers": self.unique_resolvers,
                "total_estimated_exfil_bytes": self.total_estimated_exfil_bytes,
                "findings_count": len(self.findings),
            },
            "findings": [f.to_dict() for f in sorted(
                self.findings, key=lambda x: x.score, reverse=True
            )],
            "top_queried_domains": self.top_queried_domains[:10],
            "dga_candidates": [(d, round(s, 3)) for d, s in self.dga_candidates[:10]],
        }


# ─── DNS Analyzer ─────────────────────────────────────────────────────────────

class DNSAnalyzer:
    """
    Analyzes DNS traffic for signs of tunneling, DGA, and exfiltration.

    Usage:
        analyzer = DNSAnalyzer()
        for packet in decoded_packets:
            analyzer.process_packet(packet)
        result = analyzer.analyze()
    """

    # Thresholds (can be overridden)
    TUNNELING_SUBDOMAIN_LENGTH = 30      # chars; labels longer than this are suspicious
    TUNNELING_ENTROPY_THRESHOLD = 3.8    # bits; subdomains with higher entropy are suspicious
    TUNNELING_QUERY_VOLUME_THRESHOLD = 50  # queries to same domain = suspicious
    TUNNELING_TXT_THRESHOLD = 10          # TXT queries to same domain
    DGA_ENTROPY_THRESHOLD = 3.5           # domain name entropy for DGA
    DGA_MIN_LABEL_LENGTH = 8              # minimum domain length to check for DGA
    EXFIL_STREAM_THRESHOLD = 30           # steady stream: 30+ queries to same domain

    def __init__(
        self,
        entropy_threshold: float = 3.5,
        volume_threshold: int = 50,
        signatures_path: Optional[str] = None,
    ):
        self.entropy_threshold = entropy_threshold
        self.TUNNELING_ENTROPY_THRESHOLD = entropy_threshold
        self.DGA_ENTROPY_THRESHOLD = entropy_threshold
        self.TUNNELING_QUERY_VOLUME_THRESHOLD = volume_threshold

        # Per-domain tracking state
        self._domain_queries: Dict[str, List[dict]] = defaultdict(list)
        self._domain_txt_count: Dict[str, int] = defaultdict(int)
        self._src_to_domains: Dict[str, Set[str]] = defaultdict(set)
        self._resolver_ips: Set[str] = set()

        # Load suspicious domain signatures
        self._suspicious_patterns: List[str] = []
        self._load_signatures(signatures_path)

    def _load_signatures(self, path: Optional[str]) -> None:
        """Load suspicious domain signature patterns from JSON file."""
        if path and os.path.exists(path):
            try:
                with open(path) as f:
                    data = json.load(f)
                self._suspicious_patterns = data.get("dga_patterns", [])
                return
            except Exception:
                pass

        # Default signature path
        default_path = Path(__file__).parent.parent / "signatures" / "suspicious_domains.json"
        if default_path.exists():
            try:
                with open(default_path) as f:
                    data = json.load(f)
                self._suspicious_patterns = data.get("dga_patterns", [])
            except Exception:
                pass

    def process_packet(self, pkt: DecodedPacket) -> None:
        """
        Feed a decoded packet to the analyzer.
        Only DNS packets are processed; others are silently ignored.
        """
        if not pkt.dns or not pkt.ip:
            return

        dns = pkt.dns
        src_ip = pkt.src_ip or ""
        dst_ip = pkt.dst_ip or ""

        # Track resolver IPs (destination of queries = DNS server)
        if not dns.is_response and pkt.udp:
            self._resolver_ips.add(dst_ip)

        # Process each question
        for question in dns.questions:
            name = question.name.lower().rstrip(".")
            if not name:
                continue

            registered, tld, subdomains = extract_domain_parts(name)

            # Track per-domain query data
            entry = {
                "timestamp": pkt.timestamp,
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "name": name,
                "qtype": question.qtype,
                "subdomains": subdomains,
                "full_name": name,
                "packet_number": pkt.packet_number,
            }
            self._domain_queries[registered].append(entry)
            self._src_to_domains[src_ip].add(registered)

            # Track TXT queries separately
            if question.qtype == DNS_TYPE_TXT:
                self._domain_txt_count[registered] += 1

    def analyze(self) -> DNSAnalysisResult:
        """
        Run all DNS analysis routines and return a consolidated result.
        """
        result = DNSAnalysisResult()

        # Calculate aggregate stats
        all_query_counts: Dict[str, int] = {
            d: len(q) for d, q in self._domain_queries.items()
        }
        total_packets = sum(all_query_counts.values())

        result.total_dns_packets = total_packets
        result.unique_domains = len(all_query_counts)
        result.unique_resolvers = len(self._resolver_ips)
        result.top_queried_domains = sorted(
            all_query_counts.items(), key=lambda x: x[1], reverse=True
        )[:20]

        # Run detection routines
        tunneling_findings = self._detect_tunneling()
        dga_findings = self._detect_dga()
        exfil_findings = self._detect_exfiltration()

        result.findings = tunneling_findings + dga_findings + exfil_findings

        # Populate summary lists
        result.tunneling_domains = [f.domain for f in tunneling_findings]
        result.dga_candidates = [
            (f.domain, f.score) for f in dga_findings
        ]
        result.exfil_domains = [f.domain for f in exfil_findings]
        result.total_estimated_exfil_bytes = sum(
            f.estimated_bytes for f in exfil_findings
        )

        # Domain statistics
        for domain, queries in self._domain_queries.items():
            if queries:
                sizes = [
                    len(".".join(q["subdomains"])) for q in queries if q["subdomains"]
                ]
                entropies = [
                    shannon_entropy(".".join(q["subdomains"]))
                    for q in queries if q["subdomains"]
                ]
                result.domain_stats[domain] = {
                    "count": len(queries),
                    "unique_src": len(set(q["src_ip"] for q in queries)),
                    "avg_subdomain_len": sum(sizes) / len(sizes) if sizes else 0,
                    "max_entropy": max(entropies) if entropies else 0.0,
                    "txt_queries": self._domain_txt_count.get(domain, 0),
                }

        return result

    def _detect_tunneling(self) -> List[DNSFinding]:
        """Detect DNS tunneling indicators."""
        findings = []

        for domain, queries in self._domain_queries.items():
            if domain.rstrip(".") in TRUSTED_DOMAINS:
                continue

            evidence = []
            score = 0.0

            # Check subdomain length and entropy
            long_subdomains = 0
            high_entropy_subdomains = 0
            max_subdomain_len = 0
            max_entropy = 0.0

            for q in queries:
                for sub in q["subdomains"]:
                    if not sub:
                        continue
                    sub_len = len(sub)
                    sub_ent = shannon_entropy(sub)

                    max_subdomain_len = max(max_subdomain_len, sub_len)
                    max_entropy = max(max_entropy, sub_ent)

                    if sub_len > self.TUNNELING_SUBDOMAIN_LENGTH:
                        long_subdomains += 1
                    if sub_ent > self.TUNNELING_ENTROPY_THRESHOLD:
                        high_entropy_subdomains += 1

            if long_subdomains > 0:
                evidence.append(
                    f"Long subdomain labels: {long_subdomains} labels > "
                    f"{self.TUNNELING_SUBDOMAIN_LENGTH} chars (max: {max_subdomain_len})"
                )
                score += min(40.0, long_subdomains * 5)

            if high_entropy_subdomains > 0:
                evidence.append(
                    f"High-entropy subdomains: {high_entropy_subdomains} labels with "
                    f"entropy > {self.TUNNELING_ENTROPY_THRESHOLD:.1f} (max: {max_entropy:.2f})"
                )
                score += min(35.0, high_entropy_subdomains * 4)

            # Check TXT query volume
            txt_count = self._domain_txt_count.get(domain, 0)
            if txt_count >= self.TUNNELING_TXT_THRESHOLD:
                evidence.append(
                    f"Excessive TXT queries: {txt_count} TXT queries to same domain "
                    f"(threshold: {self.TUNNELING_TXT_THRESHOLD})"
                )
                score += min(25.0, txt_count * 2)

            # Check total query volume
            query_count = len(queries)
            if query_count >= self.TUNNELING_QUERY_VOLUME_THRESHOLD:
                evidence.append(
                    f"High query volume: {query_count} queries to {domain} "
                    f"(threshold: {self.TUNNELING_QUERY_VOLUME_THRESHOLD})"
                )
                score += min(20.0, query_count * 0.3)

            # Check for Base32/Base64 encoded subdomains
            encoded_count = 0
            estimated_bytes = 0
            for q in queries:
                for sub in q["subdomains"]:
                    if is_base32_encoded(sub) or is_base64_encoded(sub):
                        encoded_count += 1
                        estimated_bytes += estimate_encoded_bytes(sub)

            if encoded_count > 0:
                evidence.append(
                    f"Encoded subdomains: {encoded_count} Base32/Base64 encoded labels "
                    f"(estimated {format_bytes(estimated_bytes)} of data)"
                )
                score += min(40.0, encoded_count * 8)

            if score >= 20.0 and evidence:
                src_ips = list(set(q["src_ip"] for q in queries))
                findings.append(DNSFinding(
                    finding_type="tunneling",
                    domain=domain,
                    severity=score_to_severity(score),
                    score=min(100.0, score),
                    evidence=evidence,
                    src_ip=src_ips[0] if src_ips else "",
                    packet_count=query_count,
                    estimated_bytes=estimated_bytes,
                ))

        return findings

    def _detect_dga(self) -> List[DNSFinding]:
        """Detect Domain Generation Algorithm (DGA) domain usage."""
        findings = []
        seen_domains: Set[str] = set()

        for domain in self._domain_queries:
            if domain in seen_domains:
                continue
            if domain.rstrip(".") in TRUSTED_DOMAINS:
                continue

            registered, tld, _ = extract_domain_parts(domain)
            label = registered.split(".")[0]

            is_dga, confidence, reason = is_likely_dga(domain, self.DGA_ENTROPY_THRESHOLD)

            if not is_dga:
                continue

            seen_domains.add(domain)
            score = confidence * 70  # max DGA score is 70

            evidence = [
                f"DGA indicator: {reason}",
                f"Domain: {domain}",
                f"Confidence: {confidence:.1%}",
            ]

            # Check for suspicious TLD
            if any(domain.endswith(tld_) for tld_ in SUSPICIOUS_TLDS):
                evidence.append(f"Suspicious TLD: {tld}")
                score += 15

            # Check query count (DGA domains are usually queried once)
            qcount = len(self._domain_queries[domain])
            if qcount == 1:
                evidence.append("Queried exactly once (typical of DGA rotation)")
                score += 5

            queries = self._domain_queries[domain]
            src_ips = list(set(q["src_ip"] for q in queries))

            findings.append(DNSFinding(
                finding_type="dga",
                domain=domain,
                severity=score_to_severity(score),
                score=min(100.0, score),
                evidence=evidence,
                src_ip=src_ips[0] if src_ips else "",
                packet_count=qcount,
            ))

        return findings

    def _detect_exfiltration(self) -> List[DNSFinding]:
        """Detect DNS-based data exfiltration patterns."""
        findings = []

        for domain, queries in self._domain_queries.items():
            if domain.rstrip(".") in TRUSTED_DOMAINS:
                continue
            if len(queries) < self.EXFIL_STREAM_THRESHOLD:
                continue

            evidence = []
            score = 0.0
            total_bytes = 0

            # Estimate total data encoded in subdomains
            for q in queries:
                for sub in q["subdomains"]:
                    total_bytes += estimate_encoded_bytes(sub)

            if total_bytes > 1024:  # More than 1KB encoded
                evidence.append(
                    f"Estimated {format_bytes(total_bytes)} encoded in DNS subdomains"
                )
                score += min(40.0, math.log2(total_bytes / 1024) * 10)

            # Detect steady stream (uniform inter-query timing)
            if len(queries) >= 10:
                timestamps = sorted(q["timestamp"] for q in queries)
                intervals = [
                    timestamps[i+1] - timestamps[i]
                    for i in range(len(timestamps) - 1)
                ]
                if intervals:
                    avg_interval = sum(intervals) / len(intervals)
                    if avg_interval < 5.0:  # Less than 5 seconds between queries
                        evidence.append(
                            f"High-frequency stream: {len(queries)} queries "
                            f"averaging {avg_interval:.1f}s apart"
                        )
                        score += 30.0

            # Many unique subdomains (each carries different encoded data)
            all_subdomains = [
                sub for q in queries for sub in q["subdomains"]
            ]
            unique_subs = len(set(all_subdomains))
            if unique_subs > 20:
                evidence.append(
                    f"High subdomain uniqueness: {unique_subs} unique labels "
                    f"({unique_subs / len(queries):.0%} of queries have unique subs)"
                )
                score += min(20.0, unique_subs * 0.5)

            if score >= 25.0 and evidence:
                src_ips = list(set(q["src_ip"] for q in queries))
                findings.append(DNSFinding(
                    finding_type="exfiltration",
                    domain=domain,
                    severity=score_to_severity(score),
                    score=min(100.0, score),
                    evidence=evidence,
                    src_ip=src_ips[0] if src_ips else "",
                    packet_count=len(queries),
                    estimated_bytes=total_bytes,
                ))

        return findings


# Allow math import at module level
import math
