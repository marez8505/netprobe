# NetProbe

[![Python](https://img.shields.io/badge/Python-3.8%2B-3776AB?logo=python&logoColor=white)](https://python.org)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Pure Python](https://img.shields.io/badge/Dependencies-Pure_Python-green)](requirements.txt)
[![Platform](https://img.shields.io/badge/Platform-Linux%20%7C%20macOS%20%7C%20Windows-lightgrey)](https://github.com/marez8505/NetProbe)

> **Network Traffic Analysis & Malicious Pattern Detection**

NetProbe is a command-line network forensics toolkit that inspects PCAP captures and detects malicious network patterns entirely in pure Python — no scapy, dpkt, or pyshark required. Every packet is decoded from raw bytes using Python's `struct` module, demonstrating deep understanding of TCP/IP protocol structures at the binary level.

Built for network DFIR (Digital Forensics and Incident Response), NetProbe analyzes captures for **C2 beaconing**, **DNS tunneling**, **data exfiltration**, **port scanning**, and **protocol anomalies** — then generates professional HTML and JSON forensic reports.

---

## Architecture

```
┌─────────────────────────────────────────────────────────────────────┐
│                          NetProbe Pipeline                          │
├─────────────────────────────────────────────────────────────────────┤
│                                                                     │
│  PCAP File / Live Capture                                           │
│       │                                                             │
│       ▼                                                             │
│  ┌─────────────┐   Pure Python binary parsing (struct module)      │
│  │ pcap_parser │   Handles LE/BE, nanosecond resolution            │
│  └──────┬──────┘                                                   │
│         │  PCAPPacket (timestamp, raw bytes)                       │
│         ▼                                                           │
│  ┌──────────────────┐   Ethernet → IPv4 → TCP/UDP/ICMP → DNS      │
│  │ packet_decoder   │   Full protocol stack from raw bytes         │
│  └────────┬─────────┘                                              │
│           │  DecodedPacket (all layers, typed fields)              │
│           │                                                         │
│    ┌──────┴──────────────────────────────────────────┐            │
│    │          Analysis Modules (run in parallel)      │            │
│    ├──────────────┬───────────┬────────────┬─────────┤            │
│    │ dns_analyzer │  beacon_  │  exfil_    │  scan_  │            │
│    │ (tunneling,  │ detector  │  detector  │ detector│            │
│    │  DGA, exfil) │ (C2/timer)│ (volume/   │ (SYN,  │            │
│    │              │           │  ratio)    │  XMAS,  │            │
│    │              │           │            │  NULL)  │            │
│    ├──────────────┴───────────┴────────────┴─────────┤            │
│    │    protocol_analyzer    │    connection_tracker  │            │
│    │    (distribution,       │    (TCP sessions,      │            │
│    │     anomalies)          │     half-open, stats)  │            │
│    └──────────────────┬──────┴────────────────────────┘            │
│                       │  Module Results                             │
│                       ▼                                             │
│              ┌────────────────┐                                    │
│              │  threat_scorer │  Aggregates findings, scores IPs   │
│              └───────┬────────┘  Diminishing returns combination   │
│                      │  ThreatReport                               │
│                      ▼                                             │
│           ┌──────────────────┐                                    │
│           │ report_generator │  HTML (dark theme) + JSON          │
│           └──────────────────┘                                    │
│                                                                     │
└─────────────────────────────────────────────────────────────────────┘
```

---

## Features

### Detection Capabilities

| Category | Detection Method | Key Indicator |
|---|---|---|
| **C2 Beaconing** | Statistical timing analysis (CV < 0.10) | Periodic connections, uniform payloads |
| **DNS Tunneling** | Entropy analysis, label length, Base32 detection | Labels > 30 chars, entropy > 3.8 bits |
| **DGA Domains** | N-gram scoring, consonant/vowel ratio, entropy | High entropy, low English bigram frequency |
| **DNS Exfiltration** | Stream analysis, encoded byte estimation | High-frequency queries with unique subdomains |
| **Data Exfiltration** | Volume tracking, upload ratio analysis | > 10 MB to single IP, > 70% upload ratio |
| **SYN Scan** | Port contact counting per time window | > 15 ports contacted via SYN-only |
| **FIN Scan** | TCP flag pattern analysis | FIN-only packets to multiple ports |
| **XMAS Scan** | TCP flag bitmask (FIN+PSH+URG) | All three flags set simultaneously |
| **NULL Scan** | Zero-flags detection | No TCP flags set |
| **ICMP Sweep** | Unique destination IP counting | ICMP Echo to > 10 unique hosts |
| **Protocol Abuse** | Port-protocol mismatch detection | SSH on 443, HTTP on non-standard ports |
| **ICMP Tunneling** | Payload size analysis | ICMP payload > 200 bytes |

---

## Installation

```bash
# Clone the repository
git clone https://github.com/marez8505/NetProbe.git
cd NetProbe

# Create virtual environment (recommended)
python -m venv venv
source venv/bin/activate  # Linux/macOS
# venv\Scripts\activate   # Windows

# Install dependencies
pip install -r requirements.txt

# Run the demo to verify installation
python -m netprobe demo
```

**Requirements:** Python 3.8+ · Jinja2 (for HTML reports only)

---

## Usage

### Quick Start — Demo Mode

```bash
python -m netprobe demo
```

This generates a synthetic PCAP with embedded malicious patterns and runs the full analysis pipeline on it. Expected output:

```
███╗   ██╗███████╗████████╗██████╗ ██████╗  ██████╗ ██████╗ ███████╗
████╗  ██║██╔════╝╚══██╔══╝██╔══██╗██╔══██╗██╔═══██╗██╔══██╗██╔════╝
...

──────────────────────────────────────────────────────────────────────
  Full Analysis Mode
──────────────────────────────────────────────────────────────────────
  File: sample_captures/demo_capture.pcap (4.2 MB)
  ✓ Parsed 1,143 packets in 0.34s
  ✓ Analysis complete

──────────────────────────────────────────────────────────────────────
  Threat Summary
──────────────────────────────────────────────────────────────────────
  Overall Risk: CRITICAL
  Max Score:   94.5/100
  Critical: 3  High: 4  Medium: 2  Low: 1

──────────────────────────────────────────────────────────────────────
  Top Threat Actors
──────────────────────────────────────────────────────────────────────
  [CRITICAL] 192.168.1.50         Score:  94.5  [C2, Tunneling, DGA]
             → C2 Beacon: 35 connections to 10.13.37.1:4444 ~60s
             → DNS tunneling: ABCDEFGHIJKLMNOPQRS....tunnel.evil-c2.net
  [HIGH]     192.168.1.200        Score:  78.2  [Reconnaissance]
             → syn_scan: 512 unique ports probed on 192.168.1.1
  [HIGH]     192.168.1.100        Score:  71.8  [Exfiltration]
             → Exfil: 3.0 MB sent to 203.0.113.50:443

──────────────────────────────────────────────────────────────────────
  C2 Beacon Findings
──────────────────────────────────────────────────────────────────────
  [CRITICAL] 192.168.1.50 → 10.13.37.1:4444
             Period: 1.0m  Jitter (CV): 0.0049  Score: 87.0

──────────────────────────────────────────────────────────────────────
  Output Files
──────────────────────────────────────────────────────────────────────
  ✓ HTML: sample_captures/demo_report/netprobe_report.html
  ✓ JSON: sample_captures/demo_report/netprobe_report.json
```

### Full Analysis

```bash
python -m netprobe analyze --pcap capture.pcap --output ./reports/
```

### DNS Analysis

```bash
# Standard analysis with default entropy threshold
python -m netprobe dns --pcap capture.pcap

# More sensitive (flags more domains)
python -m netprobe dns --pcap capture.pcap --entropy-threshold 3.0

# Less sensitive (fewer false positives)
python -m netprobe dns --pcap capture.pcap --entropy-threshold 4.0
```

### C2 Beacon Detection

```bash
# Default: require 5+ connections, CV threshold 0.25
python -m netprobe beacon --pcap capture.pcap

# Stricter: require 10 connections, lower jitter tolerance
python -m netprobe beacon --pcap capture.pcap --min-connections 10 --jitter-threshold 0.15
```

### Port Scan Detection

```bash
python -m netprobe scan --pcap capture.pcap --port-threshold 20
```

### Report Generation

```bash
# HTML only
python -m netprobe report --pcap capture.pcap --format html --output ./reports/

# JSON only (for SIEM ingestion)
python -m netprobe report --pcap capture.pcap --format json --output ./reports/

# Both formats
python -m netprobe report --pcap capture.pcap --output ./reports/
```

### Quick Summary

```bash
python -m netprobe summary --pcap capture.pcap

# Output:
#   Capture Statistics:
#     Packets:          45,821
#     Total bytes:      52.3 MB
#     Duration:         1.2h
#     Start time:       2023-11-14 22:00:00 UTC
#     Link type:        Ethernet
#
#   Protocol Distribution:
#     TCP      38234   83.4%  ████████████████████████████████████████
#     UDP       6891   15.0%  ███████
#     ICMP       696    1.5%  █
```

---

## Detection Methodologies

### C2 Beacon Detection — Statistical Timing Analysis

C2 malware "phones home" at regular intervals. NetProbe detects this using the **coefficient of variation** (CV = σ/μ) of inter-connection intervals:

```
CV = std_dev(intervals) / mean(intervals)

CV < 0.05  → Near-perfect periodicity (score: 45/45)  ← Typical malware
CV < 0.10  → Very regular (score: 40/45)
CV < 0.25  → Regular (score: 25/45)
CV > 0.50  → Irregular (score: 0) ← Human browsing
```

The composite beacon score combines:
- **Timing regularity** (0-45 points): CV-based periodicity
- **Payload consistency** (0-20 points): Uniform packet sizes
- **Behavioral indicators** (0-35 points): Suspicious ports, off-hours, external IP

Example: Cobalt Strike Beacon with 60s sleep:
```
Timing CV: 0.0031 → timing_score: 45
Payload CV: 0.0000 → size_score: 20
Port 443 + external IP → behavioral_score: 15
Total beacon_score: 80/100 → HIGH
```

### DNS Tunneling Detection

DNS tunneling encodes arbitrary data in DNS query subdomains. Tools like `iodine` and `dnscat2` work by:
1. Breaking data into chunks
2. Base32/Base64 encoding each chunk
3. Prepending as subdomain labels: `MFQWK3TUMFXG64DFNRSQ====.tunnel.evil.com`

NetProbe flags:
- **Label length > 30 chars** (normal DNS labels are 3-15 chars)
- **Shannon entropy > 3.8 bits** (encoded data is more random than English)
- **Excessive TXT queries** (TXT records carry more data than A records)
- **Base32 pattern matching** (uppercase A-Z + digits 2-7)

### Domain Generation Algorithm (DGA) Detection

DGA malware generates hundreds of pseudo-random domain names daily, using one as the active C2. Detection relies on:

1. **Entropy**: `H(X) = -Σ p(x) log₂ p(x)` — DGA domains score 3.5-5.0 bits vs English 3.0-3.5
2. **Consonant/vowel ratio**: English averages ~0.60; DGA domains often exceed 0.75
3. **Bigram scoring**: Measures how "English-like" a string is based on common letter pairs (th, he, in, er, ...)
4. **Suspicious TLDs**: `.xyz`, `.top`, `.tk`, `.ml`, `.ga` are frequently used due to free registration

### Statistical Port Scan Classification

| Scan Type | TCP Flags | Purpose | CV Risk |
|---|---|---|---|
| SYN Scan | `SYN` | Stealth — never completes handshake | HIGH |
| Connect Scan | `SYN` + `SYN-ACK` + `ACK` | Full handshake | MEDIUM |
| FIN Scan | `FIN` | Evades stateless firewalls | HIGH |
| XMAS Scan | `FIN+PSH+URG` | Probe for RFC 793 behavior | HIGH |
| NULL Scan | *(none)* | Elicits RST from closed ports | HIGH |

---

## Network Forensics Concepts

### PCAP Format (Packet Capture)

PCAP is the standard binary format for capturing raw network traffic. It is the format used by Wireshark, tcpdump, tshark, and Zeek.

```
PCAP File Structure (binary, little-endian by default):
┌──────────────────────────────────────┐
│ Global Header (24 bytes)             │
│   magic_number : 0xa1b2c3d4          │ ← Identifies file as PCAP + endianness
│   version_major: 2                   │
│   version_minor: 4                   │
│   thiszone     : 0 (UTC)             │
│   sigfigs      : 0                   │
│   snaplen      : 65535               │ ← Max bytes captured per packet
│   network      : 1 (Ethernet)        │ ← Link layer type
├──────────────────────────────────────┤
│ Packet Record #1                     │
│   ts_sec   : 4 bytes                 │ ← Unix timestamp (seconds)
│   ts_usec  : 4 bytes                 │ ← Microseconds
│   incl_len : 4 bytes                 │ ← Bytes in this record
│   orig_len : 4 bytes                 │ ← Original packet length
│   data     : incl_len bytes          │ ← Raw packet bytes
├──────────────────────────────────────┤
│ Packet Record #2                     │
│ ...                                  │
└──────────────────────────────────────┘
```

### TCP/IP Protocol Stack

```
Layer 2 — Ethernet (14 bytes):
  ┌─────────────────────────┬──────┐
  │ Dst MAC (6) │ Src MAC (6) │ Type │
  └─────────────────────────┴──────┘
            ↓
Layer 3 — IPv4 (20 bytes minimum):
  ┌────┬────┬──────┬──────┬──────┬──────┬──────┐
  │Ver │IHL │ TOS  │TotLen│ ID   │Flags │ TTL  │
  ├────┴────┴──────┴──────┴──────┴──────┴──────┤
  │Protocol│Checksum│  Src IP   │  Dst IP       │
  └────────┴────────┴───────────┴───────────────┘
            ↓
Layer 4 — TCP (20 bytes minimum):
  ┌──────────┬──────────┬──────────────────────┐
  │ Src Port │ Dst Port │   Sequence Number     │
  ├──────────┴──────────┴──────────────────────┤
  │        Acknowledgment Number               │
  ├──────────┬──────────┬──────────────────────┤
  │DataOffset│  Flags   │     Window Size       │
  │ (4 bits) │SYN/ACK/  │                       │
  │          │FIN/RST/  │                       │
  │          │PSH/URG   │                       │
  └──────────┴──────────┴──────────────────────┘
```

### What C2 Beaconing Looks Like

A compromised host running a Cobalt Strike or Metasploit beacon generates traffic like this:

```
22:00:00.001  192.168.1.50 → 10.0.0.1:443  SYN (64 bytes)
22:01:00.003  192.168.1.50 → 10.0.0.1:443  SYN (64 bytes)   ← +60.002s
22:02:00.002  192.168.1.50 → 10.0.0.1:443  SYN (64 bytes)   ← +59.999s
22:03:00.004  192.168.1.50 → 10.0.0.1:443  SYN (64 bytes)   ← +60.002s

Intervals: [60.002, 59.999, 60.002]
Mean:    60.001s
Std Dev:  0.002s
CV:       0.00003   ← Near-perfect periodicity
                      Human browsing has CV > 1.0
```

The `NetProbe` beacon detector would give this traffic:
- `timing_score = 45` (CV < 0.05)
- `size_score = 20` (identical payloads)
- `behavioral_score = 15` (port 443, external IP)
- `beacon_score = 80` → **HIGH severity**

---

## How Detection Works

### Shannon Entropy

```python
H(X) = -Σ p(x) * log₂(p(x))

Examples:
  "aaaaaaaaa"     → H = 0.0 bits  (no randomness)
  "ababababab"    → H = 1.0 bits  (two equal symbols)
  "hello world"   → H = 3.2 bits  (English text)
  "google.com"    → H = 3.1 bits  (recognizable domain)
  "MFQWCYLBMFQW"  → H = 4.1 bits  (Base32 encoded)  ← suspicious
  "xkjqvpzmwrbn"  → H = 3.9 bits  (random-ish DGA)   ← suspicious
```

### Diminishing-Returns Score Combination

When multiple findings point to the same IP, NetProbe uses a diminishing-returns formula to prevent score inflation from many weak signals:

```
combined = S1 + S2*(1 - S1/100) + S3*(1 - S2_combined/100) + ...

Example: Three findings with scores 60, 40, 30:
  combined = 60 + 40*(1-0.60) + 30*(1-0.76) = 60 + 16 + 7.2 = 83.2
  
  vs naive sum: 60 + 40 + 30 = 130 (out of 100 — nonsensical)
```

This ensures that a single high-confidence finding (score 90) is weighted more than three medium-confidence findings (30+30+30).

---

## Project Structure

```
NetProbe/
├── netprobe/
│   ├── __init__.py          # Public API, version info
│   ├── __main__.py          # python -m netprobe entry point
│   ├── main.py              # CLI commands (argparse)
│   ├── pcap_parser.py       # Pure Python PCAP binary parser (struct)
│   ├── packet_decoder.py    # Ethernet/IP/TCP/UDP/DNS decoder (struct)
│   ├── dns_analyzer.py      # DNS tunneling, DGA, exfiltration detection
│   ├── beacon_detector.py   # C2 beacon detection (CV-based timing analysis)
│   ├── exfil_detector.py    # Data exfiltration detection
│   ├── scan_detector.py     # Port scan & recon detection
│   ├── protocol_analyzer.py # Protocol distribution & anomaly detection
│   ├── connection_tracker.py# TCP session state machine
│   ├── threat_scorer.py     # Unified threat scoring engine
│   ├── report_generator.py  # HTML (Jinja2) + JSON reports
│   └── utils.py             # Entropy, IP utils, statistics, formatting
├── sample_captures/
│   ├── generate_samples.py  # Synthetic malicious PCAP generator
│   └── README.md
├── signatures/
│   ├── suspicious_ports.json
│   ├── suspicious_domains.json
│   └── protocol_baselines.json
├── tests/
│   ├── test_packet_decoder.py
│   ├── test_dns_analyzer.py
│   ├── test_beacon_detector.py
│   └── test_scan_detector.py
├── requirements.txt         # jinja2 only
├── setup.py
├── LICENSE
└── README.md
```

---

## Running Tests

```bash
# Run all tests
python -m pytest tests/ -v

# Run specific test module
python -m pytest tests/test_packet_decoder.py -v
python -m pytest tests/test_beacon_detector.py -v
python -m pytest tests/test_dns_analyzer.py -v
python -m pytest tests/test_scan_detector.py -v

# Run with coverage report
pip install pytest-cov
python -m pytest tests/ --cov=netprobe --cov-report=html
```

---

## Programmatic API

```python
from netprobe import (
    PCAPParser, decode_packet,
    DNSAnalyzer, BeaconDetector, ExfilDetector,
    ScanDetector, ProtocolAnalyzer, ConnectionTracker,
    ThreatScorer, generate_report,
)

# Initialize analyzers
dns = DNSAnalyzer(entropy_threshold=3.5)
beacon = BeaconDetector(min_connections=5, jitter_threshold=0.25)
exfil = ExfilDetector(large_transfer_threshold_mb=10.0)
scan = ScanDetector(port_threshold=15)
proto = ProtocolAnalyzer()
conns = ConnectionTracker()

# Parse and process packets
parser = PCAPParser("capture.pcap")
for raw_pkt in parser:
    pkt = decode_packet(
        raw_pkt.data,
        timestamp=raw_pkt.timestamp,
        packet_number=raw_pkt.packet_number,
        link_type=raw_pkt.link_type,
    )
    dns.process_packet(pkt)
    beacon.process_packet(pkt)
    exfil.process_packet(pkt)
    scan.process_packet(pkt)
    proto.process_packet(pkt)
    conns.process_packet(pkt)

# Analyze
scorer = ThreatScorer()
report = scorer.score(
    dns_result=dns.analyze(),
    beacon_result=beacon.analyze(),
    exfil_result=exfil.analyze(),
    scan_result=scan.analyze(),
    protocol_result=proto.analyze(),
    connection_result=conns.analyze(),
    total_packets=1000,
)

print(f"Risk Level: {report.overall_risk}")
print(f"Threats: {report.total_threats}")

for entry in report.threat_entries[:5]:
    print(f"  {entry.ip_or_key}: {entry.threat_score:.1f} ({entry.severity})")
    for cat in entry.categories:
        print(f"    [{cat}]")

# Generate reports
outputs = generate_report(report, output_dir="./reports/", formats=["html", "json"])
print(f"HTML report: {outputs['html']}")
```

---

## Extending NetProbe

### Adding a Custom Detection Module

1. Create a new file `netprobe/my_detector.py`
2. Implement `process_packet(pkt: DecodedPacket)` and `analyze() -> MyResult`
3. Feed results to `ThreatScorer.score()`

### Loading Custom Signatures

```python
analyzer = DNSAnalyzer(signatures_path="./my_signatures/domains.json")
```

Signature JSON format (see `signatures/suspicious_domains.json`):
```json
{
    "dga_patterns": [".*\\.evil\\..*", ".*xyz{3,}.*"],
    "known_malicious_domains": ["malware-c2.com"]
}
```

---

## Related Tools

NetProbe is inspired by and complementary to:
- **Wireshark** — GUI packet analysis
- **Zeek (Bro)** — Network security monitoring framework
- **Suricata** — Network IDS/IPS
- **tshark** — CLI Wireshark
- **NetworkMiner** — Network forensic analysis tool

---

## Contributing

Contributions welcome! Areas for improvement:
- IPv6 support
- Live capture via `socket` module
- Additional C2 framework signature detection
- Machine learning-based DGA classification
- PCAP-ng format support

```bash
git clone https://github.com/marez8505/NetProbe.git
cd NetProbe
python -m pytest tests/ -v    # Verify tests pass
# Make changes, add tests, submit PR
```

---

## License

MIT License — see [LICENSE](LICENSE) for full text.

Copyright (c) 2024 marez8505
