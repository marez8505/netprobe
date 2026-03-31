# Sample Captures

This directory contains scripts and files for generating synthetic PCAP captures
used to demonstrate NetProbe's detection capabilities.

## Files

| File | Description |
|------|-------------|
| `generate_samples.py` | Script to generate the demo PCAP file |
| `demo_capture.pcap` | Generated demo capture (created by running the script) |
| `demo_report/` | Analysis reports generated from the demo capture |

## Generating the Demo Capture

```bash
# From the project root directory:
python sample_captures/generate_samples.py

# Or with custom output path:
python sample_captures/generate_samples.py --output /tmp/my_capture.pcap

# Quiet mode (no progress output):
python sample_captures/generate_samples.py --quiet
```

## Embedded Malicious Patterns

The generated `demo_capture.pcap` contains **mixed traffic**: normal browsing
intermixed with realistic malicious patterns.

### C2 Beacon (192.168.1.50 → 10.13.37.1:4444)
- 35 TCP SYN connections, exactly 60 seconds apart (±0.3s jitter)
- Fixed 64-byte check-in payload
- Coefficient of variation (CV) ≈ 0.005 (near-perfect periodicity)
- Destination port 4444 = Metasploit default

### DNS Tunneling (192.168.1.75 → tunnel.evil-c2.net)
- 90 DNS queries with Base32-encoded subdomains (32-55 characters each)
- Labels have Shannon entropy > 4.0 bits
- Mix of A and TXT record queries (TXT = common tunneling channel)
- Simulates `iodine` or `dns2tcp` tunneling tools

### Port Scan — SYN Scan (192.168.1.200 → 192.168.1.1)
- 512 SYN packets to ports 1-512, sequential
- Never completes handshake (SYN-only = stealth scan)
- Sequential port pattern = Nmap signature

### XMAS Scan (192.168.1.200 → 192.168.1.5)
- FIN+PSH+URG flags set simultaneously
- Used to probe for open ports while evading stateless firewalls

### ICMP Host Sweep (192.168.1.200 → 192.168.1.1-25)
- ICMP Echo Request to 25 hosts
- Used to discover live hosts before port scanning

### Data Exfiltration (192.168.1.100 → 203.0.113.50:443)
- 3 MB of data sent in near-MTU packets (1400 bytes each)
- HTTPS port used for stealth
- Near-total upload ratio (>99% outbound)

### DGA Domain Queries (192.168.1.50)
- 30 queries to high-entropy domain names
- Domains have suspicious TLDs (.xyz, .top, .tk, .ml)
- High consonant-to-vowel ratio (DGA indicator)

### ICMP Tunneling (192.168.1.90 → 198.51.100.10)
- 15 ICMP Echo packets with 300-1200 byte payloads
- Normal ping payload is 32-64 bytes
- Simulates ptunnel / icmptunnel tools

## Running the Full Analysis

```bash
# Full analysis with HTML report
python -m netprobe analyze --pcap sample_captures/demo_capture.pcap \
    --output sample_captures/demo_report/

# Quick summary
python -m netprobe summary --pcap sample_captures/demo_capture.pcap

# DNS-specific analysis
python -m netprobe dns --pcap sample_captures/demo_capture.pcap \
    --entropy-threshold 3.5

# Beacon detection
python -m netprobe beacon --pcap sample_captures/demo_capture.pcap \
    --min-connections 5 --jitter-threshold 0.25

# Or use demo mode (auto-generates and analyzes):
python -m netprobe demo
```

## About the PCAP Format

PCAP (Packet Capture) is the standard format used by Wireshark, tcpdump, and most
network analysis tools. Each file consists of:

1. **Global Header** (24 bytes): Magic number, version, link layer type
2. **Packet Records**: Each containing a 16-byte header + raw packet bytes

The demo capture uses `LINKTYPE_ETHERNET` (link type 1), meaning each packet
starts with an Ethernet II frame header.

You can open `demo_capture.pcap` in **Wireshark** and follow the embedded patterns.
