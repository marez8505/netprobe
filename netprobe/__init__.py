"""
NetProbe — Network Traffic Analysis & Malicious Pattern Detection
=================================================================

A pure-Python network forensics toolkit for detecting:
  - C2 beaconing patterns (statistical timing analysis)
  - DNS tunneling and data exfiltration via DNS
  - Domain Generation Algorithm (DGA) domain usage
  - Data exfiltration over HTTP/HTTPS/non-standard channels
  - Port scanning and network reconnaissance
  - Protocol anomalies and suspicious traffic patterns

All packet parsing is performed using Python's built-in struct module —
no external networking libraries (scapy, dpkt, pyshark) are required.

Author: marez8505
License: MIT

Quick Start:
    # Programmatic API
    from netprobe.pcap_parser import PCAPParser
    from netprobe.packet_decoder import decode_packet
    from netprobe.dns_analyzer import DNSAnalyzer
    from netprobe.beacon_detector import BeaconDetector
    from netprobe.threat_scorer import ThreatScorer

    dns = DNSAnalyzer()
    beacon = BeaconDetector()

    parser = PCAPParser("capture.pcap")
    for raw_pkt in parser:
        pkt = decode_packet(raw_pkt.data, raw_pkt.timestamp,
                            raw_pkt.packet_number, raw_pkt.link_type)
        dns.process_packet(pkt)
        beacon.process_packet(pkt)

    dns_result = dns.analyze()
    beacon_result = beacon.analyze()

    scorer = ThreatScorer()
    report = scorer.score(dns_result=dns_result, beacon_result=beacon_result)
    print(f"Overall Risk: {report.overall_risk}")

    # CLI
    #   python -m netprobe analyze --pcap capture.pcap --output ./reports/
    #   python -m netprobe demo
"""

__version__ = "1.0.0"
__author__ = "marez8505"
__license__ = "MIT"
__email__ = ""
__url__ = "https://github.com/marez8505/NetProbe"
__description__ = "Network Traffic Analysis & Malicious Pattern Detection"

# Public API exports
from .pcap_parser import PCAPParser, PCAPPacket, PCAPGlobalHeader, write_pcap
from .packet_decoder import (
    decode_packet, DecodedPacket,
    EthernetFrame, IPv4Header, TCPHeader, UDPHeader, ICMPHeader,
    DNSMessage, DNSQuestion, DNSRecord,
)
from .dns_analyzer import DNSAnalyzer, DNSAnalysisResult, DNSFinding
from .beacon_detector import BeaconDetector, BeaconAnalysisResult, BeaconCandidate
from .exfil_detector import ExfilDetector, ExfilAnalysisResult, ExfilFinding
from .scan_detector import ScanDetector, ScanAnalysisResult, ScanFinding
from .protocol_analyzer import ProtocolAnalyzer, ProtocolAnalysisResult
from .connection_tracker import ConnectionTracker, ConnectionAnalysisResult
from .threat_scorer import ThreatScorer, ThreatReport, ThreatEntry
from .report_generator import ReportGenerator, generate_report

__all__ = [
    # Parser
    "PCAPParser", "PCAPPacket", "PCAPGlobalHeader", "write_pcap",
    # Decoder
    "decode_packet", "DecodedPacket",
    "EthernetFrame", "IPv4Header", "TCPHeader", "UDPHeader", "ICMPHeader",
    "DNSMessage", "DNSQuestion", "DNSRecord",
    # Analyzers
    "DNSAnalyzer", "DNSAnalysisResult", "DNSFinding",
    "BeaconDetector", "BeaconAnalysisResult", "BeaconCandidate",
    "ExfilDetector", "ExfilAnalysisResult", "ExfilFinding",
    "ScanDetector", "ScanAnalysisResult", "ScanFinding",
    "ProtocolAnalyzer", "ProtocolAnalysisResult",
    "ConnectionTracker", "ConnectionAnalysisResult",
    # Scoring & Reporting
    "ThreatScorer", "ThreatReport", "ThreatEntry",
    "ReportGenerator", "generate_report",
]
