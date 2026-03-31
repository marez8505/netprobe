"""
generate_samples.py - Synthetic PCAP Generator

Generates a realistic PCAP file containing a mix of normal and malicious
network traffic for demonstrating NetProbe's detection capabilities.

Generated traffic patterns:
  1. Normal web browsing (HTTP GET requests to common sites)
  2. Normal DNS queries to legitimate domains
  3. C2 beacon pattern (periodic SYN connections every 60s to suspicious IP)
  4. DNS tunneling (long base32-encoded subdomains to single resolver)
  5. Port scan (SYN scan of ports 1-512 against target)
  6. Data exfiltration (large TCP payload bursts to external IP)
  7. XMAS scan (FIN+PSH+URG flags)
  8. ICMP sweep (ping to multiple hosts)

The generated PCAP uses valid binary format and can be opened in Wireshark.
All packets are 100% synthetic — no real network data is used.

Usage:
    python generate_samples.py                     # writes demo_capture.pcap
    python generate_samples.py --output my.pcap    # custom output path
    python generate_samples.py --count 2000        # more packets
"""

import struct
import os
import sys
import argparse
import random
import math
import base64
from pathlib import Path
from typing import List, Tuple

# Add parent directory to path for imports
sys.path.insert(0, str(Path(__file__).parent.parent))


# ─── PCAP writing primitives ─────────────────────────────────────────────────

PCAP_MAGIC = 0xA1B2C3D4
LINKTYPE_ETHERNET = 1


def write_pcap_file(output_path: str, packets: List[Tuple[float, bytes]]) -> None:
    """Write list of (timestamp, raw_bytes) to a PCAP file."""
    with open(output_path, "wb") as f:
        # Global header
        f.write(struct.pack("<IHHiIII",
            PCAP_MAGIC, 2, 4, 0, 0, 65535, LINKTYPE_ETHERNET
        ))
        for ts, data in sorted(packets, key=lambda x: x[0]):
            ts_sec = int(ts)
            ts_usec = int((ts - ts_sec) * 1_000_000)
            incl_len = len(data)
            f.write(struct.pack("<IIII", ts_sec, ts_usec, incl_len, incl_len))
            f.write(data)


# ─── Packet building utilities ────────────────────────────────────────────────

def ip_bytes(ip: str) -> bytes:
    """Convert dotted-decimal IP to 4 bytes."""
    return bytes(int(x) for x in ip.split("."))


def build_ethernet(src_mac: bytes, dst_mac: bytes, payload: bytes,
                   ethertype: int = 0x0800) -> bytes:
    """Build Ethernet II frame."""
    return dst_mac + src_mac + struct.pack(">H", ethertype) + payload


def build_ipv4(src_ip: str, dst_ip: str, protocol: int,
               payload: bytes, ttl: int = 64, ip_id: int = None) -> bytes:
    """Build IPv4 header + payload."""
    if ip_id is None:
        ip_id = random.randint(1, 65535)
    total_len = 20 + len(payload)
    header = struct.pack(">BBHHHBBH4s4s",
        0x45,           # version=4, IHL=5 (20 bytes)
        0,              # DSCP/ECN
        total_len,
        ip_id,
        0,              # flags=0, fragment offset=0
        ttl,
        protocol,
        0,              # checksum (0 = not computed)
        ip_bytes(src_ip),
        ip_bytes(dst_ip),
    )
    return header + payload


def build_tcp(src_port: int, dst_port: int, flags: int,
              seq: int = None, ack: int = 0,
              window: int = 65535, payload: bytes = b"") -> bytes:
    """Build TCP segment."""
    if seq is None:
        seq = random.randint(1000000, 4000000000)
    # data offset = 5 (20 bytes header, no options)
    data_offset_flags = (5 << 12) | (flags & 0x1FF)
    header = struct.pack(">HHIIHHH",
        src_port, dst_port,
        seq, ack,
        data_offset_flags,
        window,
        0,              # checksum
    ) + struct.pack(">H", 0)  # urgent pointer
    return header + payload


def build_udp(src_port: int, dst_port: int, payload: bytes) -> bytes:
    """Build UDP datagram."""
    length = 8 + len(payload)
    return struct.pack(">HHHH", src_port, dst_port, length, 0) + payload


def build_icmp(icmp_type: int, code: int = 0,
               ident: int = 1, seq: int = 1, payload: bytes = b"") -> bytes:
    """Build ICMP packet."""
    rest = struct.pack(">HH", ident, seq)
    return struct.pack(">BBH", icmp_type, code, 0) + rest + payload


def build_dns_query(txid: int, domain: str, qtype: int = 1) -> bytes:
    """Build a DNS query message."""
    # Header: TXID, flags=0x0100 (RD=1), QDCOUNT=1
    header = struct.pack(">HHHHHH", txid, 0x0100, 1, 0, 0, 0)

    # Encode question name
    name = b""
    for label in domain.rstrip(".").split("."):
        encoded = label.encode("ascii", errors="replace")[:63]
        name += bytes([len(encoded)]) + encoded
    name += b"\x00"

    # QTYPE=A, QCLASS=IN
    question = name + struct.pack(">HH", qtype, 1)
    return header + question


# ─── Traffic generators ───────────────────────────────────────────────────────

# Consistent MAC addresses for the simulation
SRC_MAC  = bytes.fromhex("aabbccddeeff")
DST_MAC  = bytes.fromhex("001122334455")  # Gateway
BCAST_MAC = bytes.fromhex("ffffffffffff")

# Internal hosts
VICTIM_IP    = "192.168.1.100"
BEACON_HOST  = "192.168.1.50"
SCANNER_IP   = "192.168.1.200"
TUNNEL_HOST  = "192.168.1.75"
EXFIL_HOST   = "192.168.1.100"

# External IPs
C2_SERVER_IP    = "10.13.37.1"     # Simulated C2 (non-routable but "external" for demo)
SCAN_TARGET_IP  = "192.168.1.1"
EXFIL_SERVER    = "203.0.113.50"   # TEST-NET-3 (documentation range, safe)
WEB_SERVER_IP   = "93.184.216.34"  # example.com
DNS_SERVER_IP   = "8.8.8.8"

# Simulated time base
BASE_TS = 1700000000.0  # 2023-11-14 22:13:20 UTC


def gen_normal_web_traffic(count: int = 60) -> List[Tuple[float, bytes]]:
    """Generate normal HTTP web browsing traffic."""
    packets = []
    domains = [
        "www.example.com", "www.google.com", "www.wikipedia.org",
        "www.github.com", "fonts.googleapis.com",
    ]
    for i in range(count):
        ts = BASE_TS + i * 25 + random.uniform(0, 3)
        src_port = random.randint(49152, 65535)
        dst_port = 80

        # SYN
        tcp = build_tcp(src_port, dst_port, 0x02)  # SYN
        ip = build_ipv4(VICTIM_IP, WEB_SERVER_IP, 6, tcp)
        eth = build_ethernet(SRC_MAC, DST_MAC, ip)
        packets.append((ts, eth))

        # HTTP GET
        domain = random.choice(domains)
        path = random.choice(["/", "/index.html", "/favicon.ico", "/style.css"])
        http_get = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {domain}\r\n"
            f"User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64)\r\n"
            f"Accept: text/html,application/xhtml+xml\r\n"
            f"Connection: keep-alive\r\n\r\n"
        ).encode()
        tcp = build_tcp(src_port, dst_port, 0x18, payload=http_get)  # PSH+ACK
        ip = build_ipv4(VICTIM_IP, WEB_SERVER_IP, 6, tcp)
        eth = build_ethernet(SRC_MAC, DST_MAC, ip)
        packets.append((ts + 0.01, eth))

        # HTTP Response (SYN-ACK from server)
        resp_payload = (
            b"HTTP/1.1 200 OK\r\n"
            b"Content-Type: text/html\r\n"
            b"Content-Length: 1256\r\n\r\n"
            b"<html><body>Hello World</body></html>"
        )
        tcp = build_tcp(dst_port, src_port, 0x18, payload=resp_payload)
        ip = build_ipv4(WEB_SERVER_IP, VICTIM_IP, 6, tcp)
        eth = build_ethernet(DST_MAC, SRC_MAC, ip)
        packets.append((ts + 0.05, eth))

    return packets


def gen_normal_dns(count: int = 80) -> List[Tuple[float, bytes]]:
    """Generate normal DNS query traffic."""
    packets = []
    domains = [
        "www.google.com", "www.microsoft.com", "www.apple.com",
        "fonts.googleapis.com", "api.github.com", "www.youtube.com",
        "windowsupdate.com", "www.cloudflare.com", "ajax.googleapis.com",
        "smtp.gmail.com", "mail.google.com", "calendar.google.com",
    ]
    for i in range(count):
        ts = BASE_TS + 10 + i * 8 + random.uniform(0, 2)
        domain = random.choice(domains)
        txid = random.randint(1, 65535)
        dns_payload = build_dns_query(txid, domain, qtype=1)
        udp = build_udp(random.randint(49152, 65535), 53, dns_payload)
        ip = build_ipv4(VICTIM_IP, DNS_SERVER_IP, 17, udp)
        eth = build_ethernet(SRC_MAC, DST_MAC, ip)
        packets.append((ts, eth))
    return packets


def gen_c2_beacon(count: int = 35, period: float = 60.0) -> List[Tuple[float, bytes]]:
    """
    Generate C2 beacon traffic.

    Characteristics:
      - Highly periodic (every `period` seconds)
      - Small fixed-size payloads (check-in data)
      - All to same destination IP:port
    """
    packets = []
    # Small random jitter (< 1% of period) to simulate real C2 jitter handling
    src_port = 49152
    dst_port = 4444  # Classic Metasploit default port

    print(f"  [beacon] Generating {count} beacon connections "
          f"(period={period}s, dst={C2_SERVER_IP}:{dst_port})")

    for i in range(count):
        # Very small jitter: ±0.3s out of 60s = 0.5% CV
        jitter = random.uniform(-0.3, 0.3)
        ts = BASE_TS + 5 + i * period + jitter

        # SYN (connection initiation)
        tcp_syn = build_tcp(src_port, dst_port, 0x02)
        ip = build_ipv4(BEACON_HOST, C2_SERVER_IP, 6, tcp_syn)
        eth = build_ethernet(SRC_MAC, DST_MAC, ip)
        packets.append((ts, eth))

        # Check-in payload (fixed 64-byte payload = consistent size)
        checkin = b"\x4e\x45\x54\x50\x52\x4f\x42\x45" + b"\x00" * 56  # "NETPROBE" + padding
        tcp_data = build_tcp(src_port, dst_port, 0x18, payload=checkin)
        ip = build_ipv4(BEACON_HOST, C2_SERVER_IP, 6, tcp_data)
        eth = build_ethernet(SRC_MAC, DST_MAC, ip)
        packets.append((ts + 0.002, eth))

    return packets


def gen_dns_tunnel(count: int = 90) -> List[Tuple[float, bytes]]:
    """
    Generate DNS tunneling traffic.

    Simulates iodine/dns2tcp-style tunneling:
      - Long base32-encoded subdomains carrying encoded data
      - High query volume to single domain
      - TXT record queries
    """
    packets = []
    tunnel_domain = "tunnel.evil-c2.net"
    src_port_base = 53200

    print(f"  [dns-tunnel] Generating {count} DNS tunnel queries -> {tunnel_domain}")

    # Alphabet for base32 (uppercase A-Z, 2-7)
    b32_chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"

    for i in range(count):
        ts = BASE_TS + 50 + i * 0.8 + random.uniform(0, 0.1)
        src_port = src_port_base + (i % 100)

        # Generate base32-like subdomain carrying "encoded data"
        # Typical iodine label is 32-63 chars of base32
        label_len = random.randint(32, 55)
        label = "".join(random.choice(b32_chars) for _ in range(label_len))

        # Add sequence number suffix
        full_domain = f"{label}.{tunnel_domain}"

        # Alternate between A queries (data) and TXT queries (control)
        qtype = 16 if i % 7 == 0 else 1  # TXT every 7th query

        txid = random.randint(1, 65535)
        dns_payload = build_dns_query(txid, full_domain, qtype=qtype)
        udp = build_udp(src_port, 53, dns_payload)
        ip = build_ipv4(TUNNEL_HOST, DNS_SERVER_IP, 17, udp)
        eth = build_ethernet(SRC_MAC, DST_MAC, ip)
        packets.append((ts, eth))

    return packets


def gen_port_scan_syn(start_port: int = 1, end_port: int = 512) -> List[Tuple[float, bytes]]:
    """
    Generate Nmap-style SYN scan traffic.

    Sends SYN packets to ports start_port..end_port sequentially,
    which is the characteristic signature of automated port scanning.
    """
    packets = []
    count = end_port - start_port + 1
    print(f"  [scan] Generating SYN scan: {SCANNER_IP} -> {SCAN_TARGET_IP} "
          f"ports {start_port}-{end_port} ({count} packets)")

    for i, port in enumerate(range(start_port, end_port + 1)):
        ts = BASE_TS + 20 + i * 0.015 + random.uniform(0, 0.002)
        src_port = random.randint(40000, 65535)
        tcp = build_tcp(src_port, port, 0x02)  # SYN only
        ip = build_ipv4(SCANNER_IP, SCAN_TARGET_IP, 6, tcp, ttl=42)
        eth = build_ethernet(SRC_MAC, DST_MAC, ip)
        packets.append((ts, eth))

    return packets


def gen_xmas_scan(target_ip: str = "192.168.1.5", count: int = 50) -> List[Tuple[float, bytes]]:
    """Generate XMAS scan packets (FIN+PSH+URG)."""
    packets = []
    print(f"  [xmas-scan] Generating XMAS scan: {SCANNER_IP} -> {target_ip}")

    for i in range(count):
        port = random.randint(1, 1024)
        ts = BASE_TS + 120 + i * 0.02
        src_port = random.randint(40000, 65535)
        # XMAS flags: FIN(1) + PSH(8) + URG(32) = 0x29
        tcp = build_tcp(src_port, port, 0x29)
        ip = build_ipv4(SCANNER_IP, target_ip, 6, tcp, ttl=42)
        eth = build_ethernet(SRC_MAC, DST_MAC, ip)
        packets.append((ts, eth))
    return packets


def gen_icmp_sweep(target_range: str = "192.168.1", count: int = 25) -> List[Tuple[float, bytes]]:
    """Generate ICMP echo sweep across a /24 subnet range."""
    packets = []
    print(f"  [icmp-sweep] Generating ICMP sweep: {SCANNER_IP} -> {target_range}.0/24")

    icmp_payload = b"Hello from NetProbe ICMP sweep" + b"\x00" * 2

    for i in range(count):
        host = i + 1
        target = f"{target_range}.{host}"
        ts = BASE_TS + 150 + i * 0.05
        icmp = build_icmp(8, 0, ident=0x1337, seq=i, payload=icmp_payload)
        ip = build_ipv4(SCANNER_IP, target, 1, icmp)
        eth = build_ethernet(SRC_MAC, DST_MAC, ip)
        packets.append((ts, eth))
    return packets


def gen_data_exfiltration(total_mb: float = 5.0) -> List[Tuple[float, bytes]]:
    """
    Generate data exfiltration traffic.

    Sends a large amount of data from internal host to external IP,
    simulating staged data exfiltration.
    """
    packets = []
    payload_size = 1400   # Near-MTU payloads
    total_bytes = int(total_mb * 1024 * 1024)
    num_packets = total_bytes // payload_size
    src_port = 54321
    dst_port = 443  # Using HTTPS port for stealth

    print(f"  [exfil] Generating {total_mb:.1f}MB exfiltration: "
          f"{EXFIL_HOST} -> {EXFIL_SERVER}:{dst_port} ({num_packets} packets)")

    seq = 1000000
    for i in range(num_packets):
        ts = BASE_TS + 300 + i * 0.08
        payload = os.urandom(payload_size)
        tcp = build_tcp(src_port, dst_port, 0x18, seq=seq, payload=payload)
        ip = build_ipv4(EXFIL_HOST, EXFIL_SERVER, 6, tcp)
        eth = build_ethernet(SRC_MAC, DST_MAC, ip)
        packets.append((ts, eth))
        seq = (seq + payload_size) % 0xFFFFFFFF

    return packets


def gen_dga_domains(count: int = 30) -> List[Tuple[float, bytes]]:
    """
    Generate DNS queries for DGA-like domain names.

    DGA domains have:
      - High entropy (random-looking character sequences)
      - High consonant-to-vowel ratios
      - Unusual TLDs
    """
    packets = []
    # Generate high-entropy domain names
    consonants = "bcdfghjklmnpqrstvwxyz"
    rand_chars = "abcdefghijklmnopqrstuvwxyz0123456789"
    suspicious_tlds = [".top", ".xyz", ".tk", ".ml", ".ga"]

    print(f"  [dga] Generating {count} DGA domain queries")

    for i in range(count):
        ts = BASE_TS + 400 + i * 3.0 + random.uniform(0, 1)
        # Generate high-entropy domain: mostly consonants, some digits
        length = random.randint(12, 22)
        domain_label = "".join(random.choice(rand_chars) for _ in range(length))
        # Ensure high consonant ratio (DGA characteristic)
        domain_label = domain_label.replace("a", "x").replace("e", "k").replace("i", "p")
        tld = random.choice(suspicious_tlds)
        domain = domain_label + tld

        txid = random.randint(1, 65535)
        dns_payload = build_dns_query(txid, domain, qtype=1)
        udp = build_udp(random.randint(49152, 65535), 53, dns_payload)
        ip = build_ipv4(BEACON_HOST, DNS_SERVER_IP, 17, udp)
        eth = build_ethernet(SRC_MAC, DST_MAC, ip)
        packets.append((ts, eth))

    return packets


def gen_large_icmp_payloads(count: int = 15) -> List[Tuple[float, bytes]]:
    """Generate ICMP packets with large payloads (potential ICMP tunneling)."""
    packets = []
    print(f"  [icmp-tunnel] Generating {count} large-payload ICMP packets")

    for i in range(count):
        ts = BASE_TS + 500 + i * 2.0
        # Large payload (normal ping is 32-64 bytes; tunneling = hundreds/thousands)
        payload_size = random.randint(300, 1200)
        tunnel_data = b"ICMPDATA" + os.urandom(payload_size - 8)
        icmp = build_icmp(8, 0, ident=0xBEEF, seq=i, payload=tunnel_data)
        ip = build_ipv4("192.168.1.90", "198.51.100.10", 1, icmp)
        eth = build_ethernet(SRC_MAC, DST_MAC, ip)
        packets.append((ts, eth))

    return packets


# ─── Main generator ───────────────────────────────────────────────────────────

def generate_demo_capture(output_path: str, verbose: bool = True) -> int:
    """
    Generate the complete demo PCAP file with mixed traffic.

    Returns the total number of packets written.
    """
    if verbose:
        print("\n╔══════════════════════════════════════════════════╗")
        print("║   NetProbe Sample PCAP Generator                 ║")
        print("╚══════════════════════════════════════════════════╝\n")
        print("Generating traffic patterns:")

    all_packets: List[Tuple[float, bytes]] = []

    generators = [
        ("Normal web traffic",   lambda: gen_normal_web_traffic(60)),
        ("Normal DNS queries",   lambda: gen_normal_dns(80)),
        ("C2 beacon pattern",    lambda: gen_c2_beacon(35, 60.0)),
        ("DNS tunnel queries",   lambda: gen_dns_tunnel(90)),
        ("SYN port scan",        lambda: gen_port_scan_syn(1, 512)),
        ("XMAS scan",            lambda: gen_xmas_scan()),
        ("ICMP host sweep",      lambda: gen_icmp_sweep()),
        ("Data exfiltration",    lambda: gen_data_exfiltration(3.0)),
        ("DGA domain queries",   lambda: gen_dga_domains(30)),
        ("ICMP large payloads",  lambda: gen_large_icmp_payloads(15)),
    ]

    for name, gen_func in generators:
        pkts = gen_func()
        all_packets.extend(pkts)
        if verbose:
            print(f"  → {name}: {len(pkts)} packets")

    # Sort chronologically
    all_packets.sort(key=lambda x: x[0])

    # Write to file
    os.makedirs(os.path.dirname(os.path.abspath(output_path)), exist_ok=True)
    write_pcap_file(output_path, all_packets)

    total = len(all_packets)
    if verbose:
        from pathlib import Path
        file_size = Path(output_path).stat().st_size
        print(f"\n✓ Generated {total} packets ({file_size / 1024:.1f} KB)")
        print(f"✓ Output: {output_path}")
        print(f"\nEmbedded malicious patterns:")
        print(f"  • C2 Beacon:       192.168.1.50 → 10.13.37.1:4444 (60s period)")
        print(f"  • DNS Tunneling:   192.168.1.75 → tunnel.evil-c2.net")
        print(f"  • Port Scan (SYN): 192.168.1.200 → 192.168.1.1 (512 ports)")
        print(f"  • XMAS Scan:       192.168.1.200 → 192.168.1.5")
        print(f"  • ICMP Sweep:      192.168.1.200 → 192.168.1.0/24")
        print(f"  • Data Exfil:      192.168.1.100 → 203.0.113.50:443 (3 MB)")
        print(f"  • DGA Domains:     30 high-entropy domain queries")
        print(f"  • ICMP Tunneling:  Large ICMP payloads (300-1200 bytes)")
        print(f"\nRun analysis:")
        print(f"  python -m netprobe analyze --pcap {output_path} --output ./demo_report/")
        print(f"  python -m netprobe demo")

    return total


def main():
    parser = argparse.ArgumentParser(
        description="NetProbe Sample PCAP Generator",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--output", "-o",
        default=str(Path(__file__).parent / "demo_capture.pcap"),
        help="Output PCAP file path (default: sample_captures/demo_capture.pcap)"
    )
    parser.add_argument("--quiet", "-q", action="store_true",
                        help="Suppress progress output")
    args = parser.parse_args()

    count = generate_demo_capture(args.output, verbose=not args.quiet)
    if args.quiet:
        print(f"Generated {count} packets → {args.output}")


if __name__ == "__main__":
    main()
