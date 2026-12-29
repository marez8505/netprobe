"""
utils.py - Shared utilities for NetProbe

Provides:
  - Shannon entropy calculation
  - IP address classification and geolocation heuristics
  - Port/service name lookups
  - Base32/Base64 detection
  - N-gram frequency analysis
  - Timing and formatting helpers
  - Common well-known port definitions
"""

import math
import re
import unicodedata
import base64
import binascii
import string
from collections import Counter, defaultdict
from typing import Optional, List, Dict, Tuple, Iterable
from datetime import datetime


# ─── Well-known port definitions ──────────────────────────────────────────────

WELL_KNOWN_PORTS: Dict[int, str] = {
    20: "FTP-DATA", 21: "FTP", 22: "SSH", 23: "TELNET", 25: "SMTP",
    53: "DNS", 67: "DHCP-SERVER", 68: "DHCP-CLIENT", 69: "TFTP",
    80: "HTTP", 110: "POP3", 119: "NNTP", 123: "NTP", 135: "MSRPC",
    137: "NETBIOS-NS", 138: "NETBIOS-DGM", 139: "NETBIOS-SSN",
    143: "IMAP", 161: "SNMP", 162: "SNMP-TRAP", 179: "BGP",
    389: "LDAP", 443: "HTTPS", 445: "SMB", 465: "SMTPS",
    500: "IKE", 514: "SYSLOG", 515: "LPD", 587: "SUBMISSION",
    636: "LDAPS", 993: "IMAPS", 995: "POP3S",
    1080: "SOCKS", 1194: "OPENVPN", 1433: "MSSQL", 1521: "ORACLE",
    1723: "PPTP", 2049: "NFS", 3306: "MYSQL", 3389: "RDP",
    4444: "METASPLOIT", 4899: "RADMIN", 5432: "POSTGRESQL",
    5900: "VNC", 6379: "REDIS", 6666: "IRC", 6667: "IRC",
    6881: "BITTORRENT", 8080: "HTTP-ALT", 8443: "HTTPS-ALT",
    8888: "HTTP-ALT2", 9090: "HTTP-PROXY", 9200: "ELASTICSEARCH",
    27017: "MONGODB",
}

# Ports commonly used by malware for C2
SUSPICIOUS_C2_PORTS = {
    4444, 1337, 31337, 6666, 6667, 6668, 6669, 7777, 8888,
    9999, 12345, 54321, 2222, 3333, 5555, 7878, 9898, 11111,
    22222, 33333, 44444, 55555,
}

# Ports commonly used for exfiltration (non-standard)
EXFIL_SUSPICIOUS_PORTS = {
    53, 80, 443, 8080, 8443,  # Common covert channel ports
}

# Known benign high-frequency destinations
TRUSTED_DOMAINS = {
    "google.com", "googleapis.com", "gstatic.com",
    "microsoft.com", "windows.com", "windowsupdate.com",
    "apple.com", "icloud.com",
    "cloudflare.com", "fastly.com", "akamai.com", "amazonaws.com",
    "facebook.com", "twitter.com", "instagram.com",
    "youtube.com", "netflix.com", "spotify.com",
    "github.com", "githubusercontent.com",
    "ubuntu.com", "debian.org", "centos.org",
    "ocsp.pki.goog", "ocsp.digicert.com",
}

# DGA-suspected TLD patterns
SUSPICIOUS_TLDS = {".top", ".xyz", ".tk", ".ml", ".ga", ".cf", ".gq", ".pw"}

# Known C2 framework indicator ports/patterns
C2_FRAMEWORK_INDICATORS = {
    "metasploit": [4444, 4445, 4446],
    "cobalt_strike": [50050, 50051, 50052],
    "empire": [1234, 4444, 8080],
    "covenant": [7443, 8443],
}

# English letter frequency baseline for n-gram analysis
ENGLISH_BIGRAM_FREQ: Dict[str, float] = {
    "th": 0.0356, "he": 0.0307, "in": 0.0243, "er": 0.0205, "an": 0.0199,
    "re": 0.0185, "on": 0.0176, "at": 0.0149, "en": 0.0145, "nd": 0.0135,
    "ti": 0.0134, "es": 0.0134, "or": 0.0128, "te": 0.0120, "of": 0.0117,
    "ed": 0.0117, "is": 0.0113, "it": 0.0112, "al": 0.0109, "ar": 0.0107,
    "st": 0.0105, "to": 0.0104, "nt": 0.0104, "ng": 0.0095, "se": 0.0093,
    "ha": 0.0093, "as": 0.0087, "ou": 0.0087, "io": 0.0083, "le": 0.0083,
}


# ─── Entropy calculation ──────────────────────────────────────────────────────

def shannon_entropy(data: str) -> float:
    """
    Calculate the Shannon entropy of a string.

    Entropy in bits per character. Higher values indicate more randomness.
    - English text: ~3.5-4.0 bits
    - Base32/Base64 encoded data: ~4.5-5.0 bits
    - Random hex strings: ~4.0 bits
    - Truly random data (full byte range): ~8.0 bits

    Args:
        data: Input string to analyze.

    Returns:
        Entropy value in bits per character (0.0 if empty).
    """
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    entropy = 0.0
    for count in counts.values():
        p = count / length
        if p > 0:
            entropy -= p * math.log2(p)
    return round(entropy, 4)


def byte_entropy(data: bytes) -> float:
    """Calculate Shannon entropy of raw bytes."""
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    entropy = 0.0
    for count in counts.values():
        p = count / length
        if p > 0:
            entropy -= p * math.log2(p)
    return round(entropy, 4)


# ─── Domain analysis ──────────────────────────────────────────────────────────

def extract_domain_parts(fqdn: str) -> Tuple[str, str, List[str]]:
    """
    Split a FQDN into (registered_domain, tld, subdomains).

    Example:
        "evil.abc123def.com" -> ("abc123def.com", "com", ["evil"])
        "a.b.c.tunnel.com"   -> ("tunnel.com", "com", ["a","b","c"])
    """
    fqdn = fqdn.rstrip(".").lower()
    parts = fqdn.split(".")
    if len(parts) < 2:
        return fqdn, "", []
    tld = parts[-1]
    domain = parts[-2]
    subdomains = parts[:-2]
    registered = f"{domain}.{tld}"
    return registered, tld, subdomains


def is_likely_dga(domain: str, entropy_threshold: float = 3.5,
                  min_length: int = 8) -> Tuple[bool, float, str]:
    """
    Heuristic check if a domain name looks like it was generated by a DGA.

    Returns:
        (is_dga, confidence_score, reason)
    """
    registered, tld, subdomains = extract_domain_parts(domain)
    label = registered.split(".")[0]  # second-level domain

    if len(label) < min_length:
        return False, 0.0, "too_short"

    # Entropy check
    ent = shannon_entropy(label)
    if ent >= entropy_threshold:
        return True, min(1.0, ent / 5.0), f"high_entropy:{ent:.2f}"

    # Consonant/vowel ratio (DGA domains tend to have high consonant ratio)
    # Threshold is 0.80 to avoid flagging legitimate domains like "microsoft"
    vowels = set("aeiou")
    v_count = sum(1 for c in label if c in vowels)
    c_count = sum(1 for c in label if c.isalpha() and c not in vowels)
    if (c_count + v_count) > 0:
        cv_ratio = c_count / (c_count + v_count)
        if cv_ratio > 0.80 and len(label) >= 10:  # Require longer label for this heuristic
            return True, cv_ratio, f"high_consonant_ratio:{cv_ratio:.2f}"

    # N-gram analysis against English baseline.
    # The bigram table only covers the top 30 English bigrams, so many
    # legitimate brand names score 0.  We only flag a domain if it scores
    # exactly 0 *and* has a high consonant ratio (>= 0.72), which filters
    # out brands like "netflix" or "facebook" that happen to lack common
    # English bigrams but still have reasonable vowel distribution.
    ngram_score = _ngram_score(label)
    if ngram_score == 0.0:
        # Re-check consonant ratio with a lower bar as secondary confirmer
        if (c_count + v_count) > 0 and cv_ratio > 0.72 and len(label) >= 10:
            return True, 0.7, f"zero_ngram_high_consonant:{cv_ratio:.2f}"

    # Mixed digits and letters in unusual patterns
    digit_ratio = sum(1 for c in label if c.isdigit()) / len(label)
    if digit_ratio > 0.4:
        return True, digit_ratio, f"high_digit_ratio:{digit_ratio:.2f}"

    return False, 0.0, "ok"


def _ngram_score(text: str) -> float:
    """Calculate how English-like a string is based on bigram frequency."""
    text = text.lower()
    if len(text) < 2:
        return 0.0
    score = 0.0
    count = 0
    for i in range(len(text) - 1):
        bigram = text[i:i+2]
        if bigram.isalpha():
            score += ENGLISH_BIGRAM_FREQ.get(bigram, 0.0)
            count += 1
    return score / count if count > 0 else 0.0


def is_base32_encoded(s: str) -> bool:
    """Check if a string looks like Base32 encoded data."""
    if len(s) < 8:
        return False
    # Base32 alphabet: A-Z, 2-7, optional padding with =
    b32_pattern = re.compile(r'^[A-Z2-7]+=*$', re.IGNORECASE)
    return bool(b32_pattern.match(s)) and len(s) % 8 == 0 or \
           (b32_pattern.match(s) and shannon_entropy(s.upper()) > 3.8)


def is_base64_encoded(s: str) -> bool:
    """Check if a string looks like Base64 encoded data."""
    if len(s) < 8:
        return False
    b64_pattern = re.compile(r'^[A-Za-z0-9+/\-_]+=*$')
    if not b64_pattern.match(s):
        return False
    try:
        # Attempt decode
        decoded = base64.b64decode(s + "==")
        return len(decoded) > 4
    except Exception:
        return False


def estimate_encoded_bytes(subdomain: str) -> int:
    """Estimate how many bytes might be encoded in a DNS subdomain."""
    # Base32: each character encodes 5 bits
    clean = subdomain.replace("-", "").replace(".", "")
    if is_base32_encoded(clean):
        return len(clean) * 5 // 8
    # Base64: each character encodes 6 bits
    if is_base64_encoded(clean):
        return len(clean) * 6 // 8
    # Hex: each character encodes 4 bits
    if re.match(r'^[0-9a-fA-F]+$', clean):
        return len(clean) // 2
    # Assume raw label data
    return len(clean)


# ─── IP address utilities ─────────────────────────────────────────────────────

def ip_to_int(ip: str) -> int:
    """Convert dotted decimal IP to integer."""
    try:
        parts = [int(x) for x in ip.split(".")]
        if len(parts) != 4:
            return 0
        return (parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]
    except (ValueError, AttributeError):
        return 0


def int_to_ip(n: int) -> str:
    """Convert integer to dotted decimal IP."""
    return f"{(n >> 24) & 0xFF}.{(n >> 16) & 0xFF}.{(n >> 8) & 0xFF}.{n & 0xFF}"


def is_private_ip(ip: str) -> bool:
    """
    Check if an IP address is in private/reserved ranges.

    RFC 1918 private ranges:
      10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16
    Also: loopback (127.0.0.0/8), link-local (169.254.0.0/16),
          IANA reserved (100.64.0.0/10), multicast (224.0.0.0/4)
    """
    try:
        n = ip_to_int(ip)
        ranges = [
            (ip_to_int("10.0.0.0"), ip_to_int("10.255.255.255")),
            (ip_to_int("172.16.0.0"), ip_to_int("172.31.255.255")),
            (ip_to_int("192.168.0.0"), ip_to_int("192.168.255.255")),
            (ip_to_int("127.0.0.0"), ip_to_int("127.255.255.255")),
            (ip_to_int("169.254.0.0"), ip_to_int("169.254.255.255")),
            (ip_to_int("100.64.0.0"), ip_to_int("100.127.255.255")),
            (ip_to_int("224.0.0.0"), ip_to_int("239.255.255.255")),
            (ip_to_int("240.0.0.0"), ip_to_int("255.255.255.255")),
        ]
        return any(lo <= n <= hi for lo, hi in ranges)
    except Exception:
        return False


def is_loopback(ip: str) -> bool:
    """Check if IP is loopback."""
    return ip.startswith("127.")


def is_multicast(ip: str) -> bool:
    """Check if IP is multicast (224.0.0.0/4)."""
    try:
        first_octet = int(ip.split(".")[0])
        return 224 <= first_octet <= 239
    except (ValueError, AttributeError, IndexError):
        return False


def classify_ip(ip: str) -> str:
    """Classify an IP address as private, public, loopback, or multicast."""
    if is_loopback(ip):
        return "loopback"
    if is_multicast(ip):
        return "multicast"
    if ip in ("255.255.255.255", "0.0.0.0"):
        return "special"
    if is_private_ip(ip):
        return "private"
    return "public"


def ip_geolocation_heuristic(ip: str) -> str:
    """
    Rough geographic classification based on IP ranges.
    This uses known IANA allocation heuristics, not a real geo database.
    Returns a general description, not an accurate location.
    """
    if is_private_ip(ip):
        return "Private/Internal"
    first = int(ip.split(".")[0])
    # Very rough heuristics based on historically allocated blocks
    if 1 <= first <= 9:
        return "ARIN/APNIC"
    elif 14 <= first <= 15:
        return "ARIN"
    elif 27 <= first <= 36:
        return "APNIC (Asia-Pacific)"
    elif 43 <= first <= 49:
        return "APNIC/ARIN"
    elif 58 <= first <= 61:
        return "APNIC (Asia-Pacific)"
    elif 77 <= first <= 95:
        return "RIPE (Europe/Middle East)"
    elif 176 <= first <= 185:
        return "RIPE (Europe)"
    elif 196 <= first <= 197:
        return "AFRINIC (Africa)"
    elif 200 <= first <= 201:
        return "LACNIC (Latin America)"
    elif 202 <= first <= 203:
        return "APNIC (Asia-Pacific)"
    return "Unknown/Mixed"


# ─── Port utilities ───────────────────────────────────────────────────────────

def get_service_name(port: int, protocol: str = "tcp") -> str:
    """Get well-known service name for a port, or 'unknown'."""
    name = WELL_KNOWN_PORTS.get(port)
    if name:
        return name
    if port < 1024:
        return f"reserved/{port}"
    if port < 49152:
        return f"registered/{port}"
    return f"ephemeral/{port}"


def is_suspicious_port(port: int) -> bool:
    """Check if a port is commonly associated with C2/backdoor activity."""
    return port in SUSPICIOUS_C2_PORTS


def is_ephemeral_port(port: int) -> bool:
    """Check if port is in ephemeral range (49152-65535)."""
    return 49152 <= port <= 65535


def is_well_known_port(port: int) -> bool:
    """Check if port is well-known (0-1023)."""
    return 0 <= port <= 1023


# ─── Statistical utilities ────────────────────────────────────────────────────

def coefficient_of_variation(values: List[float]) -> float:
    """
    Calculate the coefficient of variation (std_dev / mean).

    Used in beacon detection: low CV indicates periodic automated traffic.
    CV < 0.10 suggests highly regular timing (likely automated/C2).
    """
    if len(values) < 2:
        return float("inf")
    mean = sum(values) / len(values)
    if mean == 0:
        return float("inf")
    variance = sum((x - mean) ** 2 for x in values) / len(values)
    std_dev = math.sqrt(variance)
    return std_dev / mean


def mean(values: List[float]) -> float:
    """Calculate arithmetic mean."""
    if not values:
        return 0.0
    return sum(values) / len(values)


def std_dev(values: List[float]) -> float:
    """Calculate standard deviation."""
    if len(values) < 2:
        return 0.0
    m = mean(values)
    return math.sqrt(sum((x - m) ** 2 for x in values) / len(values))


def median(values: List[float]) -> float:
    """Calculate median value."""
    if not values:
        return 0.0
    sorted_vals = sorted(values)
    n = len(sorted_vals)
    mid = n // 2
    if n % 2 == 0:
        return (sorted_vals[mid - 1] + sorted_vals[mid]) / 2.0
    return sorted_vals[mid]


def detect_periodicity(intervals: List[float]) -> Tuple[bool, float, float]:
    """
    Detect if a list of time intervals is periodic (beacon-like).

    Uses coefficient of variation: low CV = high periodicity.

    Returns:
        (is_periodic, period_seconds, confidence_score)
        confidence_score is 0.0-1.0 where 1.0 = perfect periodicity
    """
    if len(intervals) < 3:
        return False, 0.0, 0.0

    avg = mean(intervals)
    cv = coefficient_of_variation(intervals)

    # CV thresholds: < 0.10 = very periodic, > 0.50 = not periodic
    if cv < 0.10:
        confidence = 1.0
    elif cv < 0.25:
        confidence = 1.0 - (cv - 0.10) / 0.15  # linear decay
    else:
        confidence = max(0.0, 0.5 - cv)

    is_periodic = cv < 0.25
    return is_periodic, avg, confidence


# ─── Formatting utilities ─────────────────────────────────────────────────────

def format_bytes(num_bytes: int) -> str:
    """Format a byte count into a human-readable string."""
    if num_bytes < 1024:
        return f"{num_bytes} B"
    elif num_bytes < 1024 ** 2:
        return f"{num_bytes / 1024:.1f} KB"
    elif num_bytes < 1024 ** 3:
        return f"{num_bytes / 1024 ** 2:.1f} MB"
    else:
        return f"{num_bytes / 1024 ** 3:.1f} GB"


def format_timestamp(ts: float) -> str:
    """Format a Unix timestamp as a human-readable datetime string."""
    try:
        return datetime.utcfromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S UTC")
    except (OSError, ValueError, OverflowError):
        return f"ts:{ts:.3f}"


def format_duration(seconds: float) -> str:
    """Format a duration in seconds into a human-readable string."""
    if seconds < 1:
        return f"{seconds * 1000:.1f}ms"
    elif seconds < 60:
        return f"{seconds:.1f}s"
    elif seconds < 3600:
        return f"{seconds / 60:.1f}m"
    else:
        return f"{seconds / 3600:.1f}h"


def format_mac(mac: str) -> str:
    """Format a MAC address in standard uppercase colon-separated notation."""
    return mac.upper().replace("-", ":") if mac else "00:00:00:00:00:00"


# ─── Severity helpers ─────────────────────────────────────────────────────────

SEVERITY_COLORS = {
    "CRITICAL": "#FF3B3B",
    "HIGH":     "#FF8C00",
    "MEDIUM":   "#FFD700",
    "LOW":      "#00C0FF",
    "INFO":     "#888888",
}


def score_to_severity(score: float) -> str:
    """Convert a threat score (0-100) to severity label."""
    if score >= 80:
        return "CRITICAL"
    elif score >= 60:
        return "HIGH"
    elif score >= 40:
        return "MEDIUM"
    elif score >= 20:
        return "LOW"
    else:
        return "INFO"


def severity_to_score(severity: str) -> float:
    """Convert severity label to numeric score midpoint."""
    mapping = {"CRITICAL": 90, "HIGH": 70, "MEDIUM": 50, "LOW": 30, "INFO": 10}
    return float(mapping.get(severity.upper(), 10))


# ─── Data structure helpers ───────────────────────────────────────────────────

def top_n(counter: Dict, n: int = 10) -> List[Tuple]:
    """Return the top N items from a counter dict as (key, value) tuples."""
    return sorted(counter.items(), key=lambda x: x[1], reverse=True)[:n]


def group_by(items: Iterable, key_func) -> Dict:
    """Group items by a key function, returning dict of lists."""
    groups: Dict = defaultdict(list)
    for item in items:
        groups[key_func(item)].append(item)
    return dict(groups)


def sliding_window(lst: List, size: int, step: int = 1) -> List[List]:
    """Generate sliding windows over a list."""
    return [lst[i:i+size] for i in range(0, len(lst) - size + 1, step)]


_ANSI_ESCAPE_RE = re.compile(
    r"\x1B(?:"
    r"\[[0-?]*[ -/]*[@-~]|"                    # CSI sequences
    r"\][^\x07\x1B]*(?:\x07|\x1B\\)|"         # OSC strings
    r"[PX^_].*?(?:\x1B\\|\x07)|"              # DCS/PM/APC strings
    r"[@-_Z\\-_]"                             # two-character escapes
    r")",
    re.DOTALL,
)


def sanitize_terminal(value):
    """Strip ANSI/OSC escape sequences and terminal control/format characters.

    Attacker-controlled strings from PCAP metadata (DNS names, payloads,
    evidence text) can contain ANSI/OSC sequences that spoof terminal output.
    This removes those sequences and remaining C0/C1 controls (except tab,
    newline, carriage return) and Unicode format characters, preserving
    printable text.
    """
    if not isinstance(value, str):
        return value
    text = _ANSI_ESCAPE_RE.sub("", value)
    return "".join(
        ch for ch in text
        if ch in "\t\n\r" or unicodedata.category(ch) not in ("Cc", "Cf", "Cs")
    )
