"""
main.py - NetProbe CLI Entry Point

Command-line interface for the NetProbe network traffic analysis toolkit.

Usage:
    python -m netprobe <command> [options]

Commands:
    analyze  - Full analysis: runs all detection modules
    dns      - DNS-specific analysis (tunneling, DGA, exfiltration)
    beacon   - C2 beacon detection
    scan     - Port scan and reconnaissance detection
    exfil    - Data exfiltration detection
    report   - Generate HTML/JSON report
    summary  - Quick summary of a PCAP file
    demo     - Generate sample PCAP and run full analysis on it

Examples:
    python -m netprobe analyze --pcap capture.pcap --output ./reports/
    python -m netprobe dns --pcap capture.pcap --entropy-threshold 3.5
    python -m netprobe beacon --pcap capture.pcap --min-connections 10
    python -m netprobe scan --pcap capture.pcap --port-threshold 20
    python -m netprobe report --pcap capture.pcap --format html
    python -m netprobe summary --pcap capture.pcap
    python -m netprobe demo
"""

import argparse
import json
import os
import sys
import time
from pathlib import Path
from typing import Optional

from .utils import sanitize_terminal

# ─── ANSI color codes ─────────────────────────────────────────────────────────
_HAS_COLOR = sys.platform != "win32" or os.environ.get("FORCE_COLOR")

def _c(text: str, code: str) -> str:
    if _HAS_COLOR:
        return f"\033[{code}m{text}\033[0m"
    return text

def RED(t): return _c(t, "31")
def YELLOW(t): return _c(t, "33")
def CYAN(t): return _c(t, "36")
def GREEN(t): return _c(t, "32")
def BOLD(t): return _c(t, "1")
def DIM(t): return _c(t, "2")
def MAGENTA(t): return _c(t, "35")


BANNER = f"""
{BOLD(CYAN('███╗   ██╗███████╗████████╗██████╗ ██████╗  ██████╗ ██████╗ ███████╗'))}
{BOLD(CYAN('████╗  ██║██╔════╝╚══██╔══╝██╔══██╗██╔══██╗██╔═══██╗██╔══██╗██╔════╝'))}
{BOLD(CYAN('██╔██╗ ██║█████╗     ██║   ██████╔╝██████╔╝██║   ██║██████╔╝█████╗  '))}
{BOLD(CYAN('██║╚██╗██║██╔══╝     ██║   ██╔═══╝ ██╔══██╗██║   ██║██╔══██╗██╔══╝  '))}
{BOLD(CYAN('██║ ╚████║███████╗   ██║   ██║     ██║  ██║╚██████╔╝██████╔╝███████╗'))}
{BOLD(CYAN('╚═╝  ╚═══╝╚══════╝   ╚═╝   ╚═╝     ╚═╝  ╚═╝ ╚═════╝ ╚═════╝ ╚══════╝'))}
  {DIM('Network Traffic Analysis & Malicious Pattern Detection')}  v1.0
  {DIM('github.com/marez8505/NetProbe')}
"""


def print_banner():
    print(BANNER)


def print_section(title: str):
    print(f"\n{BOLD('─' * 60)}")
    print(f"{BOLD(CYAN(f'  {title}'))}")
    print(f"{BOLD('─' * 60)}")


def print_finding(severity: str, text: str):
    colors = {
        "CRITICAL": RED,
        "HIGH": YELLOW,
        "MEDIUM": MAGENTA,
        "LOW": CYAN,
        "INFO": DIM,
    }
    color_fn = colors.get(severity, DIM)
    prefix = {
        "CRITICAL": "[CRITICAL]",
        "HIGH":     "[HIGH]    ",
        "MEDIUM":   "[MEDIUM]  ",
        "LOW":      "[LOW]     ",
        "INFO":     "[INFO]    ",
    }.get(severity, "[INFO]")
    print(f"  {color_fn(prefix)} {sanitize_terminal(text)}")


def analyze_pcap(pcap_path: str, args) -> Optional[object]:
    """
    Core analysis function. Parses PCAP and runs all detection modules.

    Returns a ThreatReport or None on failure.
    """
    from .pcap_parser import PCAPParser, PCAPParseError
    from .packet_decoder import decode_packet
    from .dns_analyzer import DNSAnalyzer
    from .beacon_detector import BeaconDetector
    from .exfil_detector import ExfilDetector
    from .scan_detector import ScanDetector
    from .protocol_analyzer import ProtocolAnalyzer
    from .connection_tracker import ConnectionTracker
    from .threat_scorer import ThreatScorer

    # Validate file
    if not os.path.exists(pcap_path):
        print(RED(f"Error: File not found: {pcap_path}"))
        sys.exit(1)

    if not PCAPParser.is_pcap_file(pcap_path):
        print(RED(f"Error: Not a valid PCAP file: {pcap_path}"))
        sys.exit(1)

    file_size = os.path.getsize(pcap_path)
    from .utils import format_bytes
    print(f"  {DIM('File:')} {pcap_path} ({format_bytes(file_size)})")

    # Initialize all analysis modules
    dns_analyzer = DNSAnalyzer(
        entropy_threshold=getattr(args, "entropy_threshold", 3.5),
        volume_threshold=getattr(args, "volume_threshold", 50),
    )
    beacon_detector = BeaconDetector(
        min_connections=getattr(args, "min_connections", 5),
        jitter_threshold=getattr(args, "jitter_threshold", 0.25),
    )
    exfil_detector = ExfilDetector(
        large_transfer_threshold_mb=getattr(args, "exfil_threshold_mb", 10.0),
    )
    scan_detector = ScanDetector(
        port_threshold=getattr(args, "port_threshold", 15),
        host_threshold=getattr(args, "host_threshold", 10),
    )
    protocol_analyzer = ProtocolAnalyzer()
    connection_tracker = ConnectionTracker()

    # Parse and process packets
    print(f"  {DIM('Parsing packets...')}", end="", flush=True)
    start_time = time.time()
    packet_count = 0
    first_ts = None
    last_ts = None

    try:
        parser = PCAPParser(pcap_path)
        for raw_pkt in parser:
            # Decode through all protocol layers
            pkt = decode_packet(
                raw_pkt.data,
                timestamp=raw_pkt.timestamp,
                packet_number=raw_pkt.packet_number,
                link_type=raw_pkt.link_type,
            )

            # Track timestamps for duration
            if first_ts is None:
                first_ts = raw_pkt.timestamp
            last_ts = raw_pkt.timestamp

            # Feed to all analysis modules
            dns_analyzer.process_packet(pkt)
            beacon_detector.process_packet(pkt)
            exfil_detector.process_packet(pkt)
            scan_detector.process_packet(pkt)
            protocol_analyzer.process_packet(pkt)
            connection_tracker.process_packet(pkt)

            packet_count += 1

            # Progress indicator for large files
            if packet_count % 10000 == 0:
                print(f"\r  {DIM('Parsing packets...')} {packet_count:,}", end="", flush=True)

    except PCAPParseError as e:
        print(RED(f"\nError parsing PCAP: {e}"))
        sys.exit(1)
    except KeyboardInterrupt:
        print(YELLOW("\nAnalysis interrupted by user."))

    elapsed = time.time() - start_time
    capture_duration = (last_ts - first_ts) if first_ts and last_ts else 0.0

    print(f"\r  {GREEN('✓')} Parsed {packet_count:,} packets in {elapsed:.2f}s")

    # Run analysis on all modules
    print(f"  {DIM('Running analysis modules...')}", end="", flush=True)
    dns_result = dns_analyzer.analyze()
    beacon_result = beacon_detector.analyze()
    exfil_result = exfil_detector.analyze()
    scan_result = scan_detector.analyze()
    protocol_result = protocol_analyzer.analyze()
    connection_result = connection_tracker.analyze()
    print(f"\r  {GREEN('✓')} Analysis complete                          ")

    # Score and consolidate
    scorer = ThreatScorer()
    report = scorer.score(
        dns_result=dns_result,
        beacon_result=beacon_result,
        exfil_result=exfil_result,
        scan_result=scan_result,
        protocol_result=protocol_result,
        connection_result=connection_result,
        total_packets=packet_count,
        capture_duration=capture_duration,
    )

    return report


def cmd_analyze(args):
    """Full analysis command."""
    print_banner()
    print_section("Full Analysis Mode")

    report = analyze_pcap(args.pcap, args)

    # Print threat summary
    print_section("Threat Summary")
    risk_color = {
        "CRITICAL": RED, "HIGH": YELLOW, "MEDIUM": MAGENTA,
        "LOW": CYAN, "CLEAN": GREEN
    }.get(report.overall_risk, DIM)

    print(f"  {BOLD('Overall Risk:')} {risk_color(BOLD(report.overall_risk))}")
    print(f"  {BOLD('Max Score:  ')} {report.max_score:.1f}/100")
    print(f"  Critical: {RED(str(report.critical_count))}  "
          f"High: {YELLOW(str(report.high_count))}  "
          f"Medium: {MAGENTA(str(report.medium_count))}  "
          f"Low: {CYAN(str(report.low_count))}")

    # Print top threats
    if report.threat_entries:
        print_section("Top Threat Actors")
        for entry in report.threat_entries[:10]:
            cats = ", ".join(sorted(entry.categories))
            print_finding(
                entry.severity,
                f"{BOLD(entry.ip_or_key):<20} Score: {entry.threat_score:5.1f}  "
                f"[{cats}]"
            )
            for ev in entry.evidence_summary[:2]:
                print(f"             {DIM('→')} {DIM(ev)}")

    # Print module-specific summaries
    if report.top_c2_beacons:
        print_section("C2 Beacon Findings")
        for b in report.top_c2_beacons[:5]:
            print_finding(
                b["severity"],
                f"{b['src_ip']} → {b['dst_ip']}:{b['dst_port']} "
                f"[{b['timing']['formatted_period']} period, "
                f"CV={b['timing']['cv_interval']:.3f}, "
                f"{b['connection_count']} connections]"
            )

    if report.top_dns_findings:
        print_section("DNS Threat Findings")
        for f in report.top_dns_findings[:5]:
            print_finding(f["severity"], f"{f['type'].upper()}: {sanitize_terminal(f['domain'])}")
            for ev in f["evidence"][:1]:
                print(f"             {DIM('→')} {DIM(sanitize_terminal(ev))}")

    if report.top_scan_events:
        print_section("Reconnaissance Findings")
        for s in report.top_scan_events[:5]:
            print_finding(
                s["severity"],
                f"{s['scanner_ip']} — {s['scan_type']} "
                f"({s['unique_ports_hit']} ports, {s['unique_ips_hit']} hosts)"
            )

    if report.top_exfil_events:
        print_section("Exfiltration Findings")
        for e in report.top_exfil_events[:5]:
            print_finding(
                e["severity"],
                f"{e['src_ip']} → {e['dst_ip']}:{e['dst_port']} "
                f"[{e['bytes_out']} outbound, {e['upload_ratio']} upload ratio]"
            )

    # Generate output reports
    if args.output:
        from .report_generator import generate_report
        fmts = getattr(args, "format", "html,json").split(",")
        paths = generate_report(
            report,
            output_dir=args.output,
            formats=fmts,
            pcap_file=args.pcap,
        )
        print_section("Output Files")
        for fmt, path in paths.items():
            print(f"  {GREEN('✓')} {fmt.upper()}: {path}")

    print()


def cmd_dns(args):
    """DNS-only analysis command."""
    print_banner()
    print_section("DNS Analysis Mode")

    from .pcap_parser import PCAPParser
    from .packet_decoder import decode_packet
    from .dns_analyzer import DNSAnalyzer

    if not os.path.exists(args.pcap):
        print(RED(f"Error: File not found: {args.pcap}"))
        sys.exit(1)

    analyzer = DNSAnalyzer(
        entropy_threshold=args.entropy_threshold,
        volume_threshold=args.volume_threshold,
    )

    count = 0
    parser = PCAPParser(args.pcap)
    for raw_pkt in parser:
        pkt = decode_packet(raw_pkt.data, timestamp=raw_pkt.timestamp,
                            packet_number=raw_pkt.packet_number,
                            link_type=raw_pkt.link_type)
        analyzer.process_packet(pkt)
        count += 1

    result = analyzer.analyze()

    print(f"  Analyzed {count:,} packets")
    print(f"  DNS Packets: {result.total_dns_packets:,}")
    print(f"  Unique Domains: {result.unique_domains}")
    print(f"  Findings: {len(result.findings)}")

    if result.findings:
        print_section("DNS Threat Findings")
        for finding in sorted(result.findings, key=lambda x: x.score, reverse=True):
            print_finding(finding.severity, f"{finding.finding_type.upper()}: {sanitize_terminal(finding.domain)}")
            for ev in finding.evidence[:3]:
                print(f"             {DIM('→')} {DIM(sanitize_terminal(ev))}")

    print_section("Top Queried Domains")
    for domain, count_ in result.top_queried_domains[:15]:
        print(f"  {count_:>5}  {sanitize_terminal(domain)}")

    if result.dga_candidates:
        print_section("DGA Candidates")
        for domain, score_ in result.dga_candidates[:10]:
            print_finding("HIGH", f"{sanitize_terminal(domain)} (score: {score_:.1f})")

    print()


def cmd_beacon(args):
    """Beacon detection command."""
    print_banner()
    print_section("C2 Beacon Detection Mode")

    from .pcap_parser import PCAPParser
    from .packet_decoder import decode_packet
    from .beacon_detector import BeaconDetector

    if not os.path.exists(args.pcap):
        print(RED(f"Error: File not found: {args.pcap}"))
        sys.exit(1)

    detector = BeaconDetector(
        min_connections=args.min_connections,
        jitter_threshold=args.jitter_threshold,
    )

    count = 0
    parser = PCAPParser(args.pcap)
    for raw_pkt in parser:
        pkt = decode_packet(raw_pkt.data, timestamp=raw_pkt.timestamp,
                            packet_number=raw_pkt.packet_number,
                            link_type=raw_pkt.link_type)
        detector.process_packet(pkt)
        count += 1

    result = detector.analyze()

    print(f"  Analyzed {count:,} packets, {result.unique_hosts_analyzed} unique connections")
    print(f"  Beacon candidates: {len(result.beacon_candidates)}")
    print(f"  High-confidence beacons: {len(result.high_confidence_beacons)}")

    if result.beacon_candidates:
        print_section("Beacon Candidates (sorted by score)")
        for beacon in result.beacon_candidates[:10]:
            print_finding(
                beacon.severity,
                f"{beacon.src_ip} → {beacon.dst_ip}:{beacon.dst_port}"
            )
            print(f"             {DIM('Period:')} {beacon.mean_interval:.1f}s  "
                  f"{DIM('Jitter (CV):')} {beacon.cv_interval:.4f}  "
                  f"{DIM('Score:')} {beacon.beacon_score:.1f}")
            for ev in beacon.evidence[:2]:
                print(f"             {DIM('→')} {DIM(ev)}")
    else:
        print(f"\n  {GREEN('No beacon patterns detected.')}")

    print()


def cmd_scan(args):
    """Port scan detection command."""
    print_banner()
    print_section("Reconnaissance Detection Mode")

    from .pcap_parser import PCAPParser
    from .packet_decoder import decode_packet
    from .scan_detector import ScanDetector

    if not os.path.exists(args.pcap):
        print(RED(f"Error: File not found: {args.pcap}"))
        sys.exit(1)

    detector = ScanDetector(
        port_threshold=args.port_threshold,
        host_threshold=args.host_threshold,
    )

    count = 0
    parser = PCAPParser(args.pcap)
    for raw_pkt in parser:
        pkt = decode_packet(raw_pkt.data, timestamp=raw_pkt.timestamp,
                            packet_number=raw_pkt.packet_number,
                            link_type=raw_pkt.link_type)
        detector.process_packet(pkt)
        count += 1

    result = detector.analyze()

    print(f"  Analyzed {count:,} packets")
    print(f"  Scan findings: {len(result.findings)}")
    print(f"  Unique scanners: {len(set(f.scanner_ip for f in result.findings))}")

    if result.findings:
        print_section("Scan Findings")
        for finding in result.findings[:10]:
            print_finding(
                finding.severity,
                f"{finding.scanner_ip} — {finding.scan_type.upper()}"
            )
            print(f"             {DIM('Ports:')} {len(finding.target_ports)}  "
                  f"{DIM('Hosts:')} {len(finding.target_ips)}  "
                  f"{DIM('Score:')} {finding.score:.1f}")
            for ev in finding.evidence[:2]:
                print(f"             {DIM('→')} {DIM(ev)}")
    else:
        print(f"\n  {GREEN('No reconnaissance activity detected.')}")

    print()


def cmd_report(args):
    """Report generation command."""
    print_banner()
    print_section("Report Generation Mode")

    report = analyze_pcap(args.pcap, args)

    from .report_generator import generate_report
    formats = args.format.split(",") if args.format else ["html", "json"]
    output_dir = args.output or "."

    paths = generate_report(
        report,
        output_dir=output_dir,
        formats=formats,
        pcap_file=args.pcap,
    )

    print_section("Generated Reports")
    for fmt, path in paths.items():
        print(f"  {GREEN('✓')} {BOLD(fmt.upper())} report: {path}")

    # Print summary
    print_section("Analysis Summary")
    print(f"  Risk Level: {report.overall_risk}")
    print(f"  Total Threats: {report.total_threats}")
    print(f"    Critical: {report.critical_count}")
    print(f"    High:     {report.high_count}")
    print(f"    Medium:   {report.medium_count}")

    print()


def cmd_summary(args):
    """Quick summary command."""
    print_banner()
    print_section("PCAP Summary")

    from .pcap_parser import PCAPParser, PCAPParseError
    from .packet_decoder import decode_packet
    from .utils import format_bytes, format_timestamp
    from collections import defaultdict

    if not os.path.exists(args.pcap):
        print(RED(f"Error: File not found: {args.pcap}"))
        sys.exit(1)

    file_size = os.path.getsize(args.pcap)
    print(f"  File: {args.pcap} ({format_bytes(file_size)})")

    proto_counts = defaultdict(int)
    src_ips = set()
    dst_ips = set()
    dst_ports = defaultdict(int)
    total_bytes = 0
    first_ts = last_ts = None
    count = 0

    try:
        parser = PCAPParser(args.pcap)
        header = None
        for raw_pkt in parser:
            if header is None:
                header = parser.header
            pkt = decode_packet(raw_pkt.data, timestamp=raw_pkt.timestamp,
                                packet_number=raw_pkt.packet_number,
                                link_type=raw_pkt.link_type)
            count += 1
            total_bytes += len(raw_pkt.data)
            if first_ts is None:
                first_ts = raw_pkt.timestamp
            last_ts = raw_pkt.timestamp

            proto = pkt.protocol or "Other"
            proto_counts[proto] += 1

            if pkt.src_ip:
                src_ips.add(pkt.src_ip)
            if pkt.dst_ip:
                dst_ips.add(pkt.dst_ip)
            if pkt.dst_port:
                dst_ports[pkt.dst_port] += 1

    except PCAPParseError as e:
        print(RED(f"Error: {e}"))
        sys.exit(1)

    duration = (last_ts - first_ts) if first_ts and last_ts else 0.0
    from .utils import format_duration

    print(f"\n  {BOLD('Capture Statistics:')}")
    print(f"    Packets:          {count:,}")
    print(f"    Total bytes:      {format_bytes(total_bytes)}")
    print(f"    Duration:         {format_duration(duration)}")
    if first_ts:
        print(f"    Start time:       {format_timestamp(first_ts)}")
    if header:
        print(f"    Link type:        {header.link_type_name}")
        print(f"    PCAP version:     {header.version}")

    print(f"\n  {BOLD('Protocol Distribution:')}")
    total_p = sum(proto_counts.values())
    for proto, cnt in sorted(proto_counts.items(), key=lambda x: x[1], reverse=True):
        pct = cnt / total_p * 100 if total_p else 0
        bar = "█" * int(pct / 2)
        print(f"    {proto:<8} {cnt:>6,}  {pct:5.1f}%  {bar}")

    print(f"\n  {BOLD('Network Topology:')}")
    print(f"    Unique source IPs:      {len(src_ips)}")
    print(f"    Unique destination IPs: {len(dst_ips)}")
    print(f"    Unique dest ports:      {len(dst_ports)}")

    print(f"\n  {BOLD('Top Destination Ports:')}")
    for port, cnt in sorted(dst_ports.items(), key=lambda x: x[1], reverse=True)[:10]:
        from .utils import get_service_name
        svc = get_service_name(port)
        print(f"    {port:<6} {cnt:>6,}  {svc}")

    print()


def cmd_demo(args):
    """Demo mode: generate sample PCAP and run full analysis."""
    print_banner()
    print_section("Demo Mode")

    print(f"  {DIM('Generating synthetic capture with malicious patterns...')}")

    # Find or generate the sample PCAP
    sample_dir = Path(__file__).parent.parent / "sample_captures"
    sample_pcap = sample_dir / "demo_capture.pcap"

    if not sample_pcap.exists():
        gen_script = sample_dir / "generate_samples.py"
        if gen_script.exists():
            import subprocess
            result = subprocess.run(
                [sys.executable, str(gen_script)],
                capture_output=True, text=True
            )
            if result.returncode != 0:
                print(RED(f"Failed to generate sample: {result.stderr}"))
                sys.exit(1)
        else:
            # Generate inline using the module
            from .pcap_parser import write_pcap
            _generate_demo_pcap(str(sample_pcap))

    print(f"  {GREEN('✓')} Sample PCAP: {sample_pcap}")
    print(f"  {DIM('Running full analysis...')}\n")

    # Run full analysis
    class DemoArgs:
        pcap = str(sample_pcap)
        output = str(sample_dir / "demo_report")
        format = "html,json"
        entropy_threshold = 3.5
        volume_threshold = 30
        min_connections = 5
        jitter_threshold = 0.25
        exfil_threshold_mb = 1.0
        port_threshold = 10
        host_threshold = 5

    cmd_analyze(DemoArgs())


def _generate_demo_pcap(output_path: str):
    """Inline demo PCAP generation (fallback when generate_samples.py not found)."""
    import struct
    import math
    from .pcap_parser import write_pcap

    packets = []
    base_ts = 1700000000.0  # Nov 2023
    ts = base_ts

    def make_eth_ip_tcp(src_ip, dst_ip, src_port, dst_port, flags, payload=b""):
        """Build a minimal Ethernet+IP+TCP packet."""
        def ip2b(ip):
            return bytes(int(x) for x in ip.split("."))

        tcp_hdr = struct.pack(">HHIIBBHHH",
            src_port, dst_port, 1000, 0, 0x50, flags, 65535, 0, 0)
        ip_payload = tcp_hdr + payload
        ip_hdr = struct.pack(">BBHHHBBH4s4s",
            0x45, 0, 20 + len(ip_payload), 0x1234, 0, 64, 6, 0,
            ip2b(src_ip), ip2b(dst_ip))
        eth_hdr = b"\xff\xff\xff\xff\xff\xff" + b"\xaa\xbb\xcc\xdd\xee\xff" + b"\x08\x00"
        return eth_hdr + ip_hdr + ip_payload

    # Normal web traffic
    for i in range(50):
        pkt = make_eth_ip_tcp("192.168.1.100", "8.8.8.8", 54321, 80, 0x02, b"GET / HTTP/1.1\r\n")
        packets.append((ts + i * 30, pkt))

    # C2 beacon — very periodic, every 60 seconds
    for i in range(30):
        pkt = make_eth_ip_tcp("192.168.1.50", "10.13.37.1", 49152, 4444, 0x02, b"A" * 64)
        packets.append((ts + i * 60.0 + 0.001, pkt))

    # Port scan from attacker
    scanner_ip = "192.168.1.200"
    target_ip = "192.168.1.1"
    for port in range(1, 200):
        pkt = make_eth_ip_tcp(scanner_ip, target_ip, 55000, port, 0x02)  # SYN
        packets.append((ts + port * 0.02, pkt))

    # DNS tunneling (simulated — UDP port 53 with long subdomains)
    def make_dns_query(src_ip, domain_name):
        def ip2b(ip): return bytes(int(x) for x in ip.split("."))
        # Build DNS question
        name_encoded = b""
        for label in domain_name.split("."):
            name_encoded += bytes([len(label)]) + label.encode()
        name_encoded += b"\x00"
        dns_data = struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + name_encoded + struct.pack(">HH", 1, 1)
        udp = struct.pack(">HHHH", 54321, 53, 8 + len(dns_data), 0) + dns_data
        ip_payload = udp
        ip_hdr = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(ip_payload), 0x1235, 0, 64, 17, 0,
                             ip2b(src_ip), ip2b("8.8.8.8"))
        eth_hdr = b"\xff\xff\xff\xff\xff\xff" + b"\xaa\xbb\xcc\xdd\xee\xff" + b"\x08\x00"
        return eth_hdr + ip_hdr + ip_payload

    for i in range(80):
        subdomain = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567" * 2  # Base32-like
        subdomain = subdomain[:32]
        query_name = f"{subdomain}{i:04d}.tunnel.evil.com"
        pkt = make_dns_query("192.168.1.75", query_name)
        packets.append((ts + 100 + i * 0.5, pkt))

    # Large outbound transfer
    for i in range(200):
        pkt = make_eth_ip_tcp("192.168.1.100", "203.0.113.50", 54321, 443, 0x18, b"X" * 1400)
        packets.append((ts + 200 + i * 0.1, pkt))

    # Sort by timestamp and write
    packets.sort(key=lambda x: x[0])
    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    write_pcap(packets, output_path)


def build_parser() -> argparse.ArgumentParser:
    """Build the argument parser for all subcommands."""
    parser = argparse.ArgumentParser(
        prog="netprobe",
        description="NetProbe — Network Traffic Analysis & Malicious Pattern Detection",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python -m netprobe analyze --pcap capture.pcap --output ./reports/
  python -m netprobe dns --pcap capture.pcap --entropy-threshold 3.5
  python -m netprobe beacon --pcap capture.pcap --min-connections 10
  python -m netprobe scan --pcap capture.pcap --port-threshold 20
  python -m netprobe report --pcap capture.pcap --format html
  python -m netprobe summary --pcap capture.pcap
  python -m netprobe demo
        """,
    )
    subparsers = parser.add_subparsers(dest="command", metavar="command")
    subparsers.required = True

    # ── analyze ──────────────────────────────────────────────────────────────
    p_analyze = subparsers.add_parser("analyze", help="Run full analysis on a PCAP file")
    p_analyze.add_argument("--pcap", required=True, metavar="FILE", help="Input PCAP file")
    p_analyze.add_argument("--output", metavar="DIR", help="Output directory for reports")
    p_analyze.add_argument("--format", default="html,json",
                           help="Report format(s): html,json (default: both)")
    _add_common_thresholds(p_analyze)
    p_analyze.set_defaults(func=cmd_analyze)

    # ── dns ──────────────────────────────────────────────────────────────────
    p_dns = subparsers.add_parser("dns", help="DNS tunneling and DGA analysis")
    p_dns.add_argument("--pcap", required=True, metavar="FILE")
    p_dns.add_argument("--entropy-threshold", type=float, default=3.5,
                       help="Shannon entropy threshold for tunneling detection (default: 3.5)")
    p_dns.add_argument("--volume-threshold", type=int, default=50,
                       help="Query volume threshold per domain (default: 50)")
    p_dns.set_defaults(func=cmd_dns)

    # ── beacon ───────────────────────────────────────────────────────────────
    p_beacon = subparsers.add_parser("beacon", help="C2 beacon detection")
    p_beacon.add_argument("--pcap", required=True, metavar="FILE")
    p_beacon.add_argument("--min-connections", type=int, default=5,
                          help="Minimum connections to analyze (default: 5)")
    p_beacon.add_argument("--jitter-threshold", type=float, default=0.25,
                          help="CV threshold for periodicity (default: 0.25)")
    p_beacon.set_defaults(func=cmd_beacon)

    # ── scan ─────────────────────────────────────────────────────────────────
    p_scan = subparsers.add_parser("scan", help="Port scan and recon detection")
    p_scan.add_argument("--pcap", required=True, metavar="FILE")
    p_scan.add_argument("--port-threshold", type=int, default=15,
                        help="Unique ports before flagging scan (default: 15)")
    p_scan.add_argument("--host-threshold", type=int, default=10,
                        help="Unique hosts before flagging sweep (default: 10)")
    p_scan.set_defaults(func=cmd_scan)

    # ── report ───────────────────────────────────────────────────────────────
    p_report = subparsers.add_parser("report", help="Generate analysis report")
    p_report.add_argument("--pcap", required=True, metavar="FILE")
    p_report.add_argument("--output", default=".", metavar="DIR", help="Output directory")
    p_report.add_argument("--format", default="html,json",
                          help="Output format: html, json, or html,json")
    _add_common_thresholds(p_report)
    p_report.set_defaults(func=cmd_report)

    # ── summary ──────────────────────────────────────────────────────────────
    p_summary = subparsers.add_parser("summary", help="Quick PCAP statistics summary")
    p_summary.add_argument("--pcap", required=True, metavar="FILE")
    p_summary.set_defaults(func=cmd_summary)

    # ── demo ─────────────────────────────────────────────────────────────────
    p_demo = subparsers.add_parser("demo", help="Run demo analysis on generated sample PCAP")
    p_demo.set_defaults(func=cmd_demo)

    return parser


def _add_common_thresholds(p):
    """Add shared threshold arguments to a subparser."""
    p.add_argument("--entropy-threshold", type=float, default=3.5)
    p.add_argument("--volume-threshold", type=int, default=50)
    p.add_argument("--min-connections", type=int, default=5)
    p.add_argument("--jitter-threshold", type=float, default=0.25)
    p.add_argument("--exfil-threshold-mb", type=float, default=10.0)
    p.add_argument("--port-threshold", type=int, default=15)
    p.add_argument("--host-threshold", type=int, default=10)


def main():
    """Main entry point."""
    parser = build_parser()
    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
