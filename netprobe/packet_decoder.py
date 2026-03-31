"""
packet_decoder.py - Binary packet structure decoder

Decodes raw packet bytes into structured Python objects representing
Ethernet frames, IPv4 headers, TCP/UDP headers, and DNS messages.

All decoding uses Python's struct module exclusively. No external dependencies.
Handles malformed/truncated packets gracefully without raising exceptions.

Protocol Stack Reference:
  [Ethernet (14 bytes)] -> [IPv4 (20+ bytes)] -> [TCP (20+ bytes) / UDP (8 bytes)]
                                                -> [DNS payload]
"""

import struct
import socket
from dataclasses import dataclass, field
from typing import Optional, List, Tuple, Dict, Any


# ─── EtherType constants ──────────────────────────────────────────────────────
ETHERTYPE_IPV4 = 0x0800
ETHERTYPE_ARP  = 0x0806
ETHERTYPE_IPV6 = 0x86DD
ETHERTYPE_VLAN = 0x8100

# ─── IP Protocol constants ────────────────────────────────────────────────────
IPPROTO_ICMP = 1
IPPROTO_TCP  = 6
IPPROTO_UDP  = 17

PROTO_NAMES = {
    1: "ICMP", 2: "IGMP", 6: "TCP", 17: "UDP",
    41: "IPv6", 47: "GRE", 50: "ESP", 51: "AH",
    58: "ICMPv6", 89: "OSPF", 132: "SCTP",
}

# ─── DNS Record type constants ────────────────────────────────────────────────
DNS_TYPE_A     = 1
DNS_TYPE_NS    = 2
DNS_TYPE_CNAME = 5
DNS_TYPE_SOA   = 6
DNS_TYPE_PTR   = 12
DNS_TYPE_MX    = 15
DNS_TYPE_TXT   = 16
DNS_TYPE_AAAA  = 28
DNS_TYPE_ANY   = 255

DNS_TYPE_NAMES = {
    1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR",
    15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV", 255: "ANY",
}

DNS_CLASS_IN = 1

# ─── TCP Flag bitmasks ────────────────────────────────────────────────────────
TCP_FLAG_FIN = 0x01
TCP_FLAG_SYN = 0x02
TCP_FLAG_RST = 0x04
TCP_FLAG_PSH = 0x08
TCP_FLAG_ACK = 0x10
TCP_FLAG_URG = 0x20
TCP_FLAG_ECE = 0x40
TCP_FLAG_CWR = 0x80


# ─── Data classes ─────────────────────────────────────────────────────────────

@dataclass
class EthernetFrame:
    """Decoded Ethernet II frame header."""
    dst_mac: str          # Destination MAC as "xx:xx:xx:xx:xx:xx"
    src_mac: str          # Source MAC as "xx:xx:xx:xx:xx:xx"
    ethertype: int        # EtherType value
    payload: bytes        # Frame payload (after header)
    vlan_id: Optional[int] = None  # 802.1Q VLAN tag if present

    @property
    def ethertype_name(self) -> str:
        names = {0x0800: "IPv4", 0x0806: "ARP", 0x86DD: "IPv6", 0x8100: "VLAN"}
        return names.get(self.ethertype, f"0x{self.ethertype:04x}")

    @property
    def is_broadcast(self) -> bool:
        return self.dst_mac == "ff:ff:ff:ff:ff:ff"


@dataclass
class IPv4Header:
    """Decoded IPv4 header."""
    version: int
    ihl: int              # Internet Header Length in 32-bit words
    dscp: int             # Differentiated Services Code Point
    ecn: int              # Explicit Congestion Notification
    total_length: int     # Total packet length including header
    identification: int
    flags: int            # 3-bit flags field
    fragment_offset: int  # Fragment offset in 8-byte units
    ttl: int              # Time to Live
    protocol: int         # Transport protocol number
    checksum: int
    src_ip: str           # Source IP as dotted decimal
    dst_ip: str           # Destination IP as dotted decimal
    payload: bytes        # IP payload (transport layer data)

    @property
    def header_length(self) -> int:
        """IP header length in bytes."""
        return self.ihl * 4

    @property
    def protocol_name(self) -> str:
        return PROTO_NAMES.get(self.protocol, f"proto/{self.protocol}")

    @property
    def dont_fragment(self) -> bool:
        return bool(self.flags & 0x02)

    @property
    def more_fragments(self) -> bool:
        return bool(self.flags & 0x01)

    @property
    def is_fragment(self) -> bool:
        return self.more_fragments or self.fragment_offset > 0


@dataclass
class TCPHeader:
    """Decoded TCP segment header."""
    src_port: int
    dst_port: int
    seq_num: int
    ack_num: int
    data_offset: int      # Header length in 32-bit words
    flags: int            # Combined flag byte
    window_size: int
    checksum: int
    urgent_pointer: int
    payload: bytes        # TCP payload data

    @property
    def header_length(self) -> int:
        return self.data_offset * 4

    @property
    def flag_syn(self) -> bool: return bool(self.flags & TCP_FLAG_SYN)
    @property
    def flag_ack(self) -> bool: return bool(self.flags & TCP_FLAG_ACK)
    @property
    def flag_fin(self) -> bool: return bool(self.flags & TCP_FLAG_FIN)
    @property
    def flag_rst(self) -> bool: return bool(self.flags & TCP_FLAG_RST)
    @property
    def flag_psh(self) -> bool: return bool(self.flags & TCP_FLAG_PSH)
    @property
    def flag_urg(self) -> bool: return bool(self.flags & TCP_FLAG_URG)

    @property
    def flag_string(self) -> str:
        """Human-readable flag summary like 'SYN', 'SYN-ACK', 'FIN-ACK'."""
        parts = []
        if self.flag_syn: parts.append("SYN")
        if self.flag_ack: parts.append("ACK")
        if self.flag_fin: parts.append("FIN")
        if self.flag_rst: parts.append("RST")
        if self.flag_psh: parts.append("PSH")
        if self.flag_urg: parts.append("URG")
        return "-".join(parts) if parts else "NONE"

    @property
    def is_syn_only(self) -> bool:
        """True for SYN scans (SYN set, ACK not set)."""
        return self.flag_syn and not self.flag_ack

    @property
    def is_null_scan(self) -> bool:
        """True for NULL scans (no flags set)."""
        return self.flags == 0

    @property
    def is_xmas_scan(self) -> bool:
        """True for XMAS scans (FIN, PSH, URG all set)."""
        xmas_mask = TCP_FLAG_FIN | TCP_FLAG_PSH | TCP_FLAG_URG
        return (self.flags & xmas_mask) == xmas_mask

    @property
    def is_fin_scan(self) -> bool:
        """True for FIN scans (only FIN set)."""
        return self.flags == TCP_FLAG_FIN


@dataclass
class UDPHeader:
    """Decoded UDP datagram header."""
    src_port: int
    dst_port: int
    length: int           # UDP length including header (min 8)
    checksum: int
    payload: bytes        # UDP payload data


@dataclass
class ICMPHeader:
    """Decoded ICMP message."""
    icmp_type: int
    code: int
    checksum: int
    rest_of_header: int   # Type-specific 4 bytes
    payload: bytes

    @property
    def type_name(self) -> str:
        names = {
            0: "Echo Reply", 3: "Dest Unreachable", 5: "Redirect",
            8: "Echo Request", 11: "Time Exceeded", 12: "Parameter Problem",
        }
        return names.get(self.icmp_type, f"Type {self.icmp_type}")


@dataclass
class DNSQuestion:
    """A single DNS question section entry."""
    name: str
    qtype: int
    qclass: int

    @property
    def type_name(self) -> str:
        return DNS_TYPE_NAMES.get(self.qtype, f"TYPE{self.qtype}")


@dataclass
class DNSRecord:
    """A single DNS resource record (answer/authority/additional)."""
    name: str
    rtype: int
    rclass: int
    ttl: int
    rdlength: int
    rdata: bytes
    rdata_parsed: Any = None   # Parsed rdata (IP string, name, etc.)

    @property
    def type_name(self) -> str:
        return DNS_TYPE_NAMES.get(self.rtype, f"TYPE{self.rtype}")


@dataclass
class DNSMessage:
    """Fully decoded DNS message."""
    transaction_id: int
    flags: int
    is_response: bool
    opcode: int
    is_authoritative: bool
    is_truncated: bool
    recursion_desired: bool
    recursion_available: bool
    rcode: int
    questions: List[DNSQuestion] = field(default_factory=list)
    answers: List[DNSRecord] = field(default_factory=list)
    authority: List[DNSRecord] = field(default_factory=list)
    additional: List[DNSRecord] = field(default_factory=list)

    @property
    def rcode_name(self) -> str:
        names = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL",
                 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}
        return names.get(self.rcode, f"RCODE{self.rcode}")

    @property
    def question_name(self) -> str:
        """First question name, or empty string."""
        return self.questions[0].name if self.questions else ""


@dataclass
class DecodedPacket:
    """
    Fully decoded packet with all protocol layers.

    Fields are None if that layer is not present or could not be decoded.
    """
    raw: bytes
    packet_number: int
    timestamp: float
    ethernet: Optional[EthernetFrame] = None
    ip: Optional[IPv4Header] = None
    tcp: Optional[TCPHeader] = None
    udp: Optional[UDPHeader] = None
    icmp: Optional[ICMPHeader] = None
    dns: Optional[DNSMessage] = None
    decode_errors: List[str] = field(default_factory=list)

    @property
    def src_ip(self) -> Optional[str]:
        return self.ip.src_ip if self.ip else None

    @property
    def dst_ip(self) -> Optional[str]:
        return self.ip.dst_ip if self.ip else None

    @property
    def src_port(self) -> Optional[int]:
        if self.tcp: return self.tcp.src_port
        if self.udp: return self.udp.src_port
        return None

    @property
    def dst_port(self) -> Optional[int]:
        if self.tcp: return self.tcp.dst_port
        if self.udp: return self.udp.dst_port
        return None

    @property
    def protocol(self) -> Optional[str]:
        if self.tcp: return "TCP"
        if self.udp: return "UDP"
        if self.icmp: return "ICMP"
        if self.ip: return self.ip.protocol_name
        return None

    @property
    def is_dns(self) -> bool:
        return self.dns is not None

    @property
    def payload_size(self) -> int:
        """Application layer payload size."""
        if self.tcp: return len(self.tcp.payload)
        if self.udp: return len(self.udp.payload)
        return len(self.raw)

    def connection_key(self, normalized: bool = True) -> Optional[Tuple]:
        """
        Returns a tuple key identifying this connection.
        If normalized=True, lower IP/port is always first (bidirectional key).
        """
        if not self.ip:
            return None
        src = (self.src_ip, self.src_port or 0)
        dst = (self.dst_ip, self.dst_port or 0)
        proto = self.ip.protocol
        if normalized and src > dst:
            src, dst = dst, src
        return (src[0], src[1], dst[0], dst[1], proto)


# ─── Decoder functions ────────────────────────────────────────────────────────

def _mac_to_str(raw: bytes) -> str:
    """Convert 6 raw bytes to MAC address string."""
    return ":".join(f"{b:02x}" for b in raw)


def decode_ethernet(data: bytes) -> Optional[EthernetFrame]:
    """
    Decode an Ethernet II frame from raw bytes.

    Args:
        data: Raw frame bytes starting from Ethernet header.

    Returns:
        EthernetFrame or None if data is too short.
    """
    if len(data) < 14:
        return None

    dst_mac = _mac_to_str(data[0:6])
    src_mac = _mac_to_str(data[6:12])
    ethertype = struct.unpack_from(">H", data, 12)[0]
    vlan_id = None
    offset = 14

    # Handle 802.1Q VLAN tagging
    if ethertype == ETHERTYPE_VLAN and len(data) >= 18:
        tci = struct.unpack_from(">H", data, 14)[0]
        vlan_id = tci & 0x0FFF
        ethertype = struct.unpack_from(">H", data, 16)[0]
        offset = 18

    payload = data[offset:]
    return EthernetFrame(
        dst_mac=dst_mac,
        src_mac=src_mac,
        ethertype=ethertype,
        payload=payload,
        vlan_id=vlan_id,
    )


def decode_ipv4(data: bytes) -> Optional[IPv4Header]:
    """
    Decode an IPv4 header from raw bytes.

    Args:
        data: Raw bytes starting from the IP header.

    Returns:
        IPv4Header or None if data is too short or malformed.
    """
    if len(data) < 20:
        return None

    ver_ihl = data[0]
    version = (ver_ihl >> 4) & 0xF
    ihl = ver_ihl & 0xF

    if version != 4 or ihl < 5:
        return None  # Not IPv4 or invalid header

    header_len = ihl * 4
    if len(data) < header_len:
        return None

    tos = data[1]
    total_length = struct.unpack_from(">H", data, 2)[0]
    identification = struct.unpack_from(">H", data, 4)[0]
    flags_fragment = struct.unpack_from(">H", data, 6)[0]
    ttl = data[8]
    protocol = data[9]
    checksum = struct.unpack_from(">H", data, 10)[0]

    # Unpack flags and fragment offset from combined field
    flags = (flags_fragment >> 13) & 0x7
    fragment_offset = flags_fragment & 0x1FFF

    src_ip = socket.inet_ntoa(data[12:16])
    dst_ip = socket.inet_ntoa(data[16:20])

    # Compute actual payload end using total_length
    payload_end = min(total_length, len(data)) if total_length > header_len else len(data)
    payload = data[header_len:payload_end]

    dscp = (tos >> 2) & 0x3F
    ecn = tos & 0x03

    return IPv4Header(
        version=version,
        ihl=ihl,
        dscp=dscp,
        ecn=ecn,
        total_length=total_length,
        identification=identification,
        flags=flags,
        fragment_offset=fragment_offset,
        ttl=ttl,
        protocol=protocol,
        checksum=checksum,
        src_ip=src_ip,
        dst_ip=dst_ip,
        payload=payload,
    )


def decode_tcp(data: bytes) -> Optional[TCPHeader]:
    """
    Decode a TCP segment from raw bytes.

    Args:
        data: Raw bytes starting from the TCP header.

    Returns:
        TCPHeader or None if data is too short.
    """
    if len(data) < 20:
        return None

    src_port, dst_port, seq_num, ack_num = struct.unpack_from(">HHII", data, 0)
    data_offset_flags = struct.unpack_from(">H", data, 12)[0]
    data_offset = (data_offset_flags >> 12) & 0xF
    flags = data_offset_flags & 0x1FF  # 9 flag bits

    if data_offset < 5:
        return None  # Malformed TCP header

    window_size, checksum, urgent_pointer = struct.unpack_from(">HHH", data, 14)

    header_len = data_offset * 4
    if len(data) < header_len:
        header_len = len(data)

    payload = data[header_len:]

    return TCPHeader(
        src_port=src_port,
        dst_port=dst_port,
        seq_num=seq_num,
        ack_num=ack_num,
        data_offset=data_offset,
        flags=flags & 0xFF,  # lower 8 standard flags
        window_size=window_size,
        checksum=checksum,
        urgent_pointer=urgent_pointer,
        payload=payload,
    )


def decode_udp(data: bytes) -> Optional[UDPHeader]:
    """
    Decode a UDP datagram from raw bytes.

    Args:
        data: Raw bytes starting from the UDP header.

    Returns:
        UDPHeader or None if data is too short.
    """
    if len(data) < 8:
        return None

    src_port, dst_port, length, checksum = struct.unpack_from(">HHHH", data, 0)
    payload = data[8:length] if length >= 8 else data[8:]

    return UDPHeader(
        src_port=src_port,
        dst_port=dst_port,
        length=length,
        checksum=checksum,
        payload=payload,
    )


def decode_icmp(data: bytes) -> Optional[ICMPHeader]:
    """Decode an ICMP message from raw bytes."""
    if len(data) < 8:
        return None

    icmp_type, code, checksum = struct.unpack_from(">BBH", data, 0)
    rest = struct.unpack_from(">I", data, 4)[0]
    payload = data[8:]

    return ICMPHeader(
        icmp_type=icmp_type,
        code=code,
        checksum=checksum,
        rest_of_header=rest,
        payload=payload,
    )


def _decode_dns_name(data: bytes, offset: int, depth: int = 0) -> Tuple[str, int]:
    """
    Decode a DNS name from data at the given offset.
    Handles DNS name compression pointers (RFC 1035).

    Returns:
        (name_string, new_offset) where new_offset is bytes consumed
        from the original starting position (not following pointers).
    """
    if depth > 10:
        return "<max-depth>", offset

    labels = []
    start_offset = offset
    jumped = False
    jump_return = -1

    while offset < len(data):
        length = data[offset]

        if length == 0:
            # End of name
            if not jumped:
                offset += 1
            break
        elif (length & 0xC0) == 0xC0:
            # Compression pointer
            if offset + 1 >= len(data):
                break
            if not jumped:
                jump_return = offset + 2
            pointer = ((length & 0x3F) << 8) | data[offset + 1]
            offset = pointer
            jumped = True
        elif (length & 0xC0) == 0:
            # Regular label
            offset += 1
            if offset + length > len(data):
                break
            label = data[offset:offset + length]
            try:
                labels.append(label.decode("ascii", errors="replace"))
            except Exception:
                labels.append(label.hex())
            offset += length
        else:
            # Unknown label type
            break

    name = ".".join(labels) if labels else "."
    if jumped:
        return name, jump_return
    return name, offset


def decode_dns(data: bytes) -> Optional[DNSMessage]:
    """
    Decode a DNS message from raw bytes.

    Parses header, questions, and resource records.
    Returns None if data is too short or malformed.
    """
    if len(data) < 12:
        return None

    try:
        txid, flags, qdcount, ancount, nscount, arcount = \
            struct.unpack_from(">HHHHHH", data, 0)
    except struct.error:
        return None

    is_response = bool(flags & 0x8000)
    opcode = (flags >> 11) & 0xF
    is_aa = bool(flags & 0x0400)
    is_tc = bool(flags & 0x0200)
    rd = bool(flags & 0x0100)
    ra = bool(flags & 0x0080)
    rcode = flags & 0x000F

    offset = 12
    questions = []
    answers = []
    authority = []
    additional = []

    # Parse questions
    for _ in range(qdcount):
        if offset >= len(data):
            break
        name, offset = _decode_dns_name(data, offset)
        if offset + 4 > len(data):
            break
        qtype, qclass = struct.unpack_from(">HH", data, offset)
        offset += 4
        questions.append(DNSQuestion(name=name, qtype=qtype, qclass=qclass))

    def parse_records(count: int) -> List[DNSRecord]:
        nonlocal offset
        records = []
        for _ in range(count):
            if offset >= len(data):
                break
            name, offset = _decode_dns_name(data, offset)
            if offset + 10 > len(data):
                break
            rtype, rclass, ttl, rdlength = struct.unpack_from(">HHIH", data, offset)
            offset += 10
            rdata = data[offset:offset + rdlength]
            offset += rdlength

            # Parse rdata based on type
            rdata_parsed = _parse_rdata(rtype, rdata, data)

            records.append(DNSRecord(
                name=name, rtype=rtype, rclass=rclass,
                ttl=ttl, rdlength=rdlength, rdata=rdata,
                rdata_parsed=rdata_parsed,
            ))
        return records

    answers = parse_records(ancount)
    authority = parse_records(nscount)
    additional = parse_records(arcount)

    return DNSMessage(
        transaction_id=txid,
        flags=flags,
        is_response=is_response,
        opcode=opcode,
        is_authoritative=is_aa,
        is_truncated=is_tc,
        recursion_desired=rd,
        recursion_available=ra,
        rcode=rcode,
        questions=questions,
        answers=answers,
        authority=authority,
        additional=additional,
    )


def _parse_rdata(rtype: int, rdata: bytes, full_message: bytes) -> Any:
    """Parse DNS RDATA field based on record type."""
    try:
        if rtype == DNS_TYPE_A and len(rdata) == 4:
            return socket.inet_ntoa(rdata)
        elif rtype == DNS_TYPE_AAAA and len(rdata) == 16:
            return socket.inet_ntop(socket.AF_INET6, rdata)
        elif rtype in (DNS_TYPE_NS, DNS_TYPE_CNAME, DNS_TYPE_PTR):
            name, _ = _decode_dns_name(full_message, len(full_message) - len(rdata))
            # Fallback: decode directly from rdata
            name2, _ = _decode_dns_name(rdata, 0)
            return name2
        elif rtype == DNS_TYPE_MX and len(rdata) >= 2:
            preference = struct.unpack_from(">H", rdata, 0)[0]
            exchange, _ = _decode_dns_name(rdata, 2)
            return f"{preference} {exchange}"
        elif rtype == DNS_TYPE_TXT:
            texts = []
            i = 0
            while i < len(rdata):
                length = rdata[i]
                i += 1
                texts.append(rdata[i:i + length].decode("utf-8", errors="replace"))
                i += length
            return " ".join(texts)
    except Exception:
        pass
    return rdata.hex()


def decode_packet(raw: bytes, timestamp: float = 0.0,
                  packet_number: int = 0, link_type: int = 1) -> DecodedPacket:
    """
    Fully decode a raw packet through all applicable protocol layers.

    Args:
        raw: Raw packet bytes.
        timestamp: Packet capture timestamp.
        packet_number: Sequential packet number.
        link_type: PCAP link layer type (1=Ethernet, 101=Raw IP, 113=Linux SLL).

    Returns:
        DecodedPacket with all available layers populated.
    """
    pkt = DecodedPacket(raw=raw, timestamp=timestamp, packet_number=packet_number)
    errors = []

    # Determine starting offset based on link type
    ip_data = None

    if link_type == 1:  # Ethernet
        eth = decode_ethernet(raw)
        if eth:
            pkt.ethernet = eth
            if eth.ethertype == ETHERTYPE_IPV4:
                ip_data = eth.payload
            elif eth.ethertype == ETHERTYPE_VLAN:
                # Already handled in decode_ethernet
                ip_data = eth.payload
        else:
            errors.append("Failed to decode Ethernet frame")

    elif link_type == 101:  # Raw IP
        ip_data = raw

    elif link_type == 113:  # Linux Cooked (SLL)
        # SLL header is 16 bytes
        if len(raw) >= 16:
            proto = struct.unpack_from(">H", raw, 14)[0]
            if proto == ETHERTYPE_IPV4:
                ip_data = raw[16:]

    # Decode IP layer
    if ip_data:
        ip = decode_ipv4(ip_data)
        if ip:
            pkt.ip = ip

            # Decode transport layer
            if ip.protocol == IPPROTO_TCP:
                tcp = decode_tcp(ip.payload)
                if tcp:
                    pkt.tcp = tcp
                    # Check for DNS over TCP (port 53)
                    if (tcp.src_port == 53 or tcp.dst_port == 53) and len(tcp.payload) >= 2:
                        # DNS over TCP has a 2-byte length prefix
                        dns_data = tcp.payload[2:] if len(tcp.payload) > 2 else b""
                        if dns_data:
                            dns = decode_dns(dns_data)
                            if dns:
                                pkt.dns = dns
                else:
                    errors.append("Failed to decode TCP header")

            elif ip.protocol == IPPROTO_UDP:
                udp = decode_udp(ip.payload)
                if udp:
                    pkt.udp = udp
                    # Decode DNS from UDP port 53
                    if (udp.src_port == 53 or udp.dst_port == 53) and udp.payload:
                        dns = decode_dns(udp.payload)
                        if dns:
                            pkt.dns = dns
                else:
                    errors.append("Failed to decode UDP header")

            elif ip.protocol == IPPROTO_ICMP:
                icmp = decode_icmp(ip.payload)
                if icmp:
                    pkt.icmp = icmp

        else:
            if ip_data:
                errors.append(f"Failed to decode IPv4 header (first byte: 0x{ip_data[0]:02x})")

    pkt.decode_errors = errors
    return pkt
