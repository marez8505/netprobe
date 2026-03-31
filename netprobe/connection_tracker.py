"""
connection_tracker.py - TCP/UDP Session Tracking

Reassembles and tracks network sessions across individual packets.
Maintains state for TCP handshakes and connection lifecycles.

TCP State Machine:
  LISTEN -> SYN_RECEIVED -> ESTABLISHED -> FIN_WAIT -> CLOSED
  SYN_SENT -> ESTABLISHED -> ...

Tracked metrics per session:
  - Start/end timestamps
  - Total bytes exchanged (each direction)
  - TCP state (SYN_SENT, ESTABLISHED, etc.)
  - Connection duration
  - Handshake completion status
  - Data transfer patterns
"""

from collections import defaultdict
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple, Set
from enum import Enum

from .packet_decoder import DecodedPacket, TCP_FLAG_SYN, TCP_FLAG_ACK, TCP_FLAG_FIN, TCP_FLAG_RST
from .utils import (
    format_duration, format_bytes, format_timestamp,
    get_service_name, is_private_ip, top_n, score_to_severity
)


class TCPState(Enum):
    """TCP connection state machine states."""
    SYN_SENT     = "SYN_SENT"
    SYN_RECEIVED = "SYN_RECEIVED"
    ESTABLISHED  = "ESTABLISHED"
    FIN_WAIT     = "FIN_WAIT"
    CLOSE_WAIT   = "CLOSE_WAIT"
    CLOSED       = "CLOSED"
    RESET        = "RESET"
    HALF_OPEN    = "HALF_OPEN"   # SYN sent, no response (common in scans)


@dataclass
class TCPSession:
    """
    Represents a single TCP session between two endpoints.

    Key = (src_ip, src_port, dst_ip, dst_port) always with lower tuple first.
    """
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int

    state: TCPState = TCPState.SYN_SENT
    start_time: float = 0.0
    end_time: float = 0.0
    last_activity: float = 0.0

    # Byte counts per direction
    bytes_fwd: int = 0    # src -> dst
    bytes_rev: int = 0    # dst -> src
    pkts_fwd: int = 0
    pkts_rev: int = 0

    # TCP handshake tracking
    syn_seen: bool = False
    syn_ack_seen: bool = False
    ack_seen: bool = False
    fin_seen: bool = False
    rst_seen: bool = False

    # Payload tracking for behavior analysis
    payload_sizes: List[int] = field(default_factory=list)

    @property
    def duration(self) -> float:
        """Session duration in seconds."""
        if self.start_time == 0:
            return 0.0
        end = self.end_time if self.end_time > 0 else self.last_activity
        return max(0.0, end - self.start_time)

    @property
    def total_bytes(self) -> int:
        return self.bytes_fwd + self.bytes_rev

    @property
    def is_complete(self) -> bool:
        """True if full three-way handshake was observed."""
        return self.syn_seen and self.syn_ack_seen and self.ack_seen

    @property
    def is_long_lived(self) -> bool:
        """True if session lasted longer than 10 minutes."""
        return self.duration > 600

    @property
    def service(self) -> str:
        return get_service_name(self.dst_port)

    def connection_key(self) -> Tuple:
        return (self.src_ip, self.src_port, self.dst_ip, self.dst_port)

    def to_dict(self) -> dict:
        return {
            "src": f"{self.src_ip}:{self.src_port}",
            "dst": f"{self.dst_ip}:{self.dst_port}",
            "service": self.service,
            "state": self.state.value,
            "duration": format_duration(self.duration),
            "bytes_fwd": format_bytes(self.bytes_fwd),
            "bytes_rev": format_bytes(self.bytes_rev),
            "total_bytes": format_bytes(self.total_bytes),
            "complete_handshake": self.is_complete,
            "start_time": format_timestamp(self.start_time),
        }


@dataclass
class UDPFlow:
    """Represents a UDP bidirectional flow."""
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int

    first_seen: float = 0.0
    last_seen: float = 0.0
    bytes_fwd: int = 0
    bytes_rev: int = 0
    pkts_fwd: int = 0
    pkts_rev: int = 0

    @property
    def duration(self) -> float:
        return max(0.0, self.last_seen - self.first_seen)

    @property
    def total_bytes(self) -> int:
        return self.bytes_fwd + self.bytes_rev


@dataclass
class ConnectionAnalysisResult:
    """Complete connection tracking analysis output."""
    total_sessions: int = 0
    complete_sessions: int = 0
    half_open_sessions: int = 0
    reset_sessions: int = 0
    long_lived_sessions: int = 0

    sessions: List[TCPSession] = field(default_factory=list)
    udp_flows: List[UDPFlow] = field(default_factory=list)

    # Top talkers
    top_src_ips_by_sessions: List[Tuple[str, int]] = field(default_factory=list)
    top_dst_ips_by_sessions: List[Tuple[str, int]] = field(default_factory=list)
    top_dst_ports_by_sessions: List[Tuple[int, int]] = field(default_factory=list)

    # Interesting sessions
    long_lived: List[TCPSession] = field(default_factory=list)
    large_transfers: List[TCPSession] = field(default_factory=list)
    many_half_open: Dict[str, int] = field(default_factory=dict)

    @property
    def max_duration(self) -> float:
        return max((s.duration for s in self.sessions), default=0.0)

    @property
    def avg_session_duration(self) -> float:
        durations = [s.duration for s in self.sessions if s.duration > 0]
        return sum(durations) / len(durations) if durations else 0.0

    def to_dict(self) -> dict:
        return {
            "summary": {
                "total_tcp_sessions": self.total_sessions,
                "complete_sessions": self.complete_sessions,
                "half_open_sessions": self.half_open_sessions,
                "reset_sessions": self.reset_sessions,
                "long_lived_sessions": self.long_lived_sessions,
                "avg_session_duration": format_duration(self.avg_session_duration),
                "udp_flows": len(self.udp_flows),
            },
            "top_sources": self.top_src_ips_by_sessions[:10],
            "top_destinations": self.top_dst_ips_by_sessions[:10],
            "top_ports": [
                {"port": p, "sessions": c, "service": get_service_name(p)}
                for p, c in self.top_dst_ports_by_sessions[:10]
            ],
            "long_lived_sessions": [s.to_dict() for s in self.long_lived[:10]],
            "large_transfers": [s.to_dict() for s in self.large_transfers[:10]],
            "half_open_scanners": [
                {"ip": ip, "half_open_count": count}
                for ip, count in sorted(
                    self.many_half_open.items(), key=lambda x: x[1], reverse=True
                )[:10]
            ],
        }


class ConnectionTracker:
    """
    Tracks TCP sessions and UDP flows across packet streams.

    Maintains a state machine for TCP connections and identifies:
      - Complete vs. half-open connections
      - Long-lived sessions
      - Large data transfers
      - Fan-out patterns (one source connecting to many destinations)

    Usage:
        tracker = ConnectionTracker()
        for packet in decoded_packets:
            tracker.process_packet(packet)
        result = tracker.analyze()
    """

    SESSION_TIMEOUT = 300.0    # 5 minutes: close idle TCP sessions

    def __init__(self):
        # TCP session state: connection_key -> TCPSession
        self._tcp_sessions: Dict[Tuple, TCPSession] = {}

        # UDP flows: connection_key -> UDPFlow
        self._udp_flows: Dict[Tuple, UDPFlow] = {}

        # Half-open counter per source IP
        self._half_open_counts: Dict[str, int] = defaultdict(int)

    def _make_session_key(
        self, src_ip: str, src_port: int, dst_ip: str, dst_port: int
    ) -> Tuple:
        """Create a canonical bidirectional session key."""
        pair_a = (src_ip, src_port)
        pair_b = (dst_ip, dst_port)
        if pair_a <= pair_b:
            return (src_ip, src_port, dst_ip, dst_port)
        return (dst_ip, dst_port, src_ip, src_port)

    def process_packet(self, pkt: DecodedPacket) -> None:
        """Feed a decoded packet to the connection tracker."""
        if not pkt.ip:
            return

        src_ip = pkt.src_ip or ""
        dst_ip = pkt.dst_ip or ""

        if not src_ip or not dst_ip:
            return

        if pkt.tcp:
            self._process_tcp(pkt, src_ip, dst_ip)
        elif pkt.udp:
            self._process_udp(pkt, src_ip, dst_ip)

    def _process_tcp(
        self, pkt: DecodedPacket, src_ip: str, dst_ip: str
    ) -> None:
        """Update TCP session state based on packet flags."""
        tcp = pkt.tcp
        src_port = tcp.src_port
        dst_port = tcp.dst_port
        flags = tcp.flags
        ts = pkt.timestamp

        key = self._make_session_key(src_ip, src_port, dst_ip, dst_port)
        payload_size = len(tcp.payload) if tcp.payload else 0

        if key not in self._tcp_sessions:
            # New session
            session = TCPSession(
                src_ip=src_ip, src_port=src_port,
                dst_ip=dst_ip, dst_port=dst_port,
                start_time=ts, last_activity=ts,
            )
            self._tcp_sessions[key] = session
        else:
            session = self._tcp_sessions[key]

        session.last_activity = ts

        # Determine direction (fwd = original src -> dst)
        is_fwd = (src_ip == session.src_ip and src_port == session.src_port)

        if is_fwd:
            session.bytes_fwd += payload_size
            session.pkts_fwd += 1
        else:
            session.bytes_rev += payload_size
            session.pkts_rev += 1

        if payload_size > 0:
            session.payload_sizes.append(payload_size)

        # Update TCP state machine
        if flags & TCP_FLAG_SYN and not (flags & TCP_FLAG_ACK):
            session.syn_seen = True
            session.state = TCPState.SYN_SENT
            self._half_open_counts[src_ip] += 1

        elif flags & TCP_FLAG_SYN and flags & TCP_FLAG_ACK:
            session.syn_ack_seen = True
            session.state = TCPState.SYN_RECEIVED

        elif flags & TCP_FLAG_ACK and not flags & TCP_FLAG_SYN:
            if session.syn_ack_seen and not session.ack_seen:
                session.ack_seen = True
                session.state = TCPState.ESTABLISHED
                # Decrement half-open count
                initiator = session.src_ip
                if self._half_open_counts.get(initiator, 0) > 0:
                    self._half_open_counts[initiator] -= 1

        if flags & TCP_FLAG_FIN:
            session.fin_seen = True
            if session.state == TCPState.ESTABLISHED:
                session.state = TCPState.FIN_WAIT
            else:
                session.state = TCPState.CLOSE_WAIT

        if flags & TCP_FLAG_RST:
            session.rst_seen = True
            session.state = TCPState.RESET
            session.end_time = ts

        # Mark closed sessions
        if session.fin_seen and session.state in (
            TCPState.FIN_WAIT, TCPState.CLOSE_WAIT
        ):
            session.state = TCPState.CLOSED
            session.end_time = ts

    def _process_udp(
        self, pkt: DecodedPacket, src_ip: str, dst_ip: str
    ) -> None:
        """Track UDP flow statistics."""
        udp = pkt.udp
        src_port = udp.src_port
        dst_port = udp.dst_port
        ts = pkt.timestamp
        payload_size = len(udp.payload) if udp.payload else 0

        # Use lower pair as canonical key
        pair_a = (src_ip, src_port)
        pair_b = (dst_ip, dst_port)
        if pair_a <= pair_b:
            key = (src_ip, src_port, dst_ip, dst_port)
        else:
            key = (dst_ip, dst_port, src_ip, src_port)

        if key not in self._udp_flows:
            flow = UDPFlow(
                src_ip=key[0], src_port=key[1],
                dst_ip=key[2], dst_port=key[3],
                first_seen=ts, last_seen=ts,
            )
            self._udp_flows[key] = flow
        else:
            flow = self._udp_flows[key]

        flow.last_seen = ts

        # Determine direction
        if src_ip == flow.src_ip:
            flow.bytes_fwd += payload_size
            flow.pkts_fwd += 1
        else:
            flow.bytes_rev += payload_size
            flow.pkts_rev += 1

    def analyze(self) -> ConnectionAnalysisResult:
        """Compute connection statistics and identify notable sessions."""
        result = ConnectionAnalysisResult()

        sessions = list(self._tcp_sessions.values())
        result.sessions = sessions
        result.udp_flows = list(self._udp_flows.values())
        result.total_sessions = len(sessions)

        # Count session states
        src_session_counts: Dict[str, int] = defaultdict(int)
        dst_session_counts: Dict[str, int] = defaultdict(int)
        dst_port_counts: Dict[int, int] = defaultdict(int)
        large_transfers = []
        long_lived = []

        for session in sessions:
            if session.is_complete:
                result.complete_sessions += 1
            if session.state == TCPState.RESET:
                result.reset_sessions += 1
            if session.is_long_lived:
                result.long_lived_sessions += 1
                long_lived.append(session)

            src_session_counts[session.src_ip] += 1
            dst_session_counts[session.dst_ip] += 1
            dst_port_counts[session.dst_port] += 1

            if session.total_bytes > 5 * 1024 * 1024:  # >5 MB
                large_transfers.append(session)

        # Count half-open (SYN sent but no SYN-ACK received)
        result.half_open_sessions = sum(
            1 for s in sessions
            if s.syn_seen and not s.syn_ack_seen and s.state == TCPState.SYN_SENT
        )

        # Identify sources with many half-opens (port scanners)
        result.many_half_open = {
            ip: count
            for ip, count in self._half_open_counts.items()
            if count >= 10
        }

        result.top_src_ips_by_sessions = top_n(src_session_counts, 15)
        result.top_dst_ips_by_sessions = top_n(dst_session_counts, 15)
        result.top_dst_ports_by_sessions = top_n(dst_port_counts, 15)

        result.long_lived = sorted(long_lived, key=lambda s: s.duration, reverse=True)
        result.large_transfers = sorted(
            large_transfers, key=lambda s: s.total_bytes, reverse=True
        )

        return result
