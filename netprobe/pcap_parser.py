"""
pcap_parser.py - Pure Python PCAP file parser

Parses PCAP files at the binary level using Python's struct module.
Supports both little-endian (standard) and big-endian PCAP formats.
Implements memory-efficient streaming via Python generators.

PCAP File Format Reference:
  Global Header (24 bytes):
    magic_number   : 4 bytes (0xa1b2c3d4 LE or 0xd4c3b2a1 BE)
    version_major  : 2 bytes
    version_minor  : 2 bytes
    thiszone       : 4 bytes (timezone offset, usually 0)
    sigfigs        : 4 bytes (timestamp accuracy, usually 0)
    snaplen        : 4 bytes (max bytes per packet)
    network        : 4 bytes (link layer type)

  Packet Record (16 bytes header + data):
    ts_sec         : 4 bytes (timestamp seconds)
    ts_usec        : 4 bytes (timestamp microseconds)
    incl_len       : 4 bytes (captured bytes)
    orig_len       : 4 bytes (original packet length)
    data           : incl_len bytes
"""

import struct
import io
import os
from dataclasses import dataclass, field
from typing import Iterator, Optional, Union, BinaryIO


# PCAP magic numbers
PCAP_MAGIC_LE = 0xA1B2C3D4  # little-endian (standard)
PCAP_MAGIC_BE = 0xD4C3B2A1  # big-endian (byte-swapped)
PCAP_MAGIC_NS_LE = 0xA1B23C4D  # nanosecond resolution, little-endian
PCAP_MAGIC_NS_BE = 0x4D3CB2A1  # nanosecond resolution, big-endian

# Link layer types
LINKTYPE_ETHERNET = 1
LINKTYPE_RAW_IP = 101
LINKTYPE_LINUX_SLL = 113

LINK_TYPE_NAMES = {
    1: "Ethernet",
    6: "Token Ring",
    10: "FDDI",
    101: "Raw IPv4",
    113: "Linux cooked capture (SLL)",
    127: "IEEE 802.11",
    228: "Raw IPv6",
}


@dataclass
class PCAPGlobalHeader:
    """PCAP file global header parsed from the first 24 bytes."""
    magic_number: int
    version_major: int
    version_minor: int
    thiszone: int
    sigfigs: int
    snaplen: int
    network: int
    is_big_endian: bool = False
    nanosecond_resolution: bool = False

    @property
    def link_type_name(self) -> str:
        return LINK_TYPE_NAMES.get(self.network, f"Unknown ({self.network})")

    @property
    def version(self) -> str:
        return f"{self.version_major}.{self.version_minor}"


@dataclass
class PCAPPacket:
    """Represents a single captured packet record."""
    timestamp: float          # Unix timestamp with microsecond precision
    ts_sec: int               # Raw seconds component
    ts_usec: int              # Raw microseconds/nanoseconds component
    captured_length: int      # Bytes actually stored in file
    original_length: int      # Original packet length on wire
    data: bytes               # Raw packet bytes
    packet_number: int = 0    # Sequential packet index (1-based)
    link_type: int = LINKTYPE_ETHERNET

    @property
    def is_truncated(self) -> bool:
        """Returns True if the packet was captured with truncation."""
        return self.captured_length < self.original_length

    @property
    def truncated_bytes(self) -> int:
        """Number of bytes truncated from the original packet."""
        return max(0, self.original_length - self.captured_length)


class PCAPParseError(Exception):
    """Raised when a PCAP file cannot be parsed correctly."""
    pass


class PCAPParser:
    """
    Pure Python PCAP file parser using only the struct module.

    Implements iterator protocol for memory-efficient streaming of large captures.
    Handles both standard and byte-swapped PCAP formats automatically.

    Usage:
        parser = PCAPParser("capture.pcap")
        for packet in parser:
            print(f"Packet {packet.packet_number}: {len(packet.data)} bytes")

        # Or with context manager:
        with PCAPParser("capture.pcap") as parser:
            print(f"Link type: {parser.header.link_type_name}")
            for packet in parser:
                process(packet)
    """

    GLOBAL_HEADER_SIZE = 24
    PACKET_HEADER_SIZE = 16

    def __init__(self, source: Union[str, bytes, BinaryIO], max_packets: Optional[int] = None):
        """
        Initialize the parser with a file path, bytes, or file-like object.

        Args:
            source: Path to PCAP file, raw bytes, or file-like binary object.
            max_packets: Maximum number of packets to yield (None = all).
        """
        self._source = source
        self._max_packets = max_packets
        self._file: Optional[BinaryIO] = None
        self._header: Optional[PCAPGlobalHeader] = None
        self._endian_char: str = "<"  # default little-endian
        self._packet_count: int = 0
        self._nanosecond: bool = False

    @property
    def header(self) -> Optional[PCAPGlobalHeader]:
        """The parsed global header. Available after reading begins."""
        return self._header

    def _open(self) -> BinaryIO:
        """Open the source and return a binary file object."""
        if isinstance(self._source, str):
            if not os.path.exists(self._source):
                raise FileNotFoundError(f"PCAP file not found: {self._source}")
            return open(self._source, "rb")
        elif isinstance(self._source, bytes):
            return io.BytesIO(self._source)
        elif hasattr(self._source, "read"):
            return self._source
        else:
            raise PCAPParseError(f"Unsupported source type: {type(self._source)}")

    def _parse_global_header(self, f: BinaryIO) -> PCAPGlobalHeader:
        """Parse the 24-byte PCAP global header."""
        raw = f.read(self.GLOBAL_HEADER_SIZE)
        if len(raw) < self.GLOBAL_HEADER_SIZE:
            raise PCAPParseError(
                f"File too short for PCAP header: {len(raw)} bytes (need 24)"
            )

        # Detect endianness from magic number
        magic_le = struct.unpack_from("<I", raw, 0)[0]
        magic_be = struct.unpack_from(">I", raw, 0)[0]

        if magic_le in (PCAP_MAGIC_LE, PCAP_MAGIC_NS_LE):
            endian = "<"
            big_endian = False
            nano = (magic_le == PCAP_MAGIC_NS_LE)
        elif magic_be in (PCAP_MAGIC_BE, PCAP_MAGIC_NS_BE):
            endian = ">"
            big_endian = True
            nano = (magic_be == PCAP_MAGIC_NS_BE)
        else:
            raise PCAPParseError(
                f"Invalid PCAP magic number: 0x{magic_le:08x} "
                f"(expected 0xa1b2c3d4 or 0xd4c3b2a1)"
            )

        self._endian_char = endian
        self._nanosecond = nano

        magic, ver_maj, ver_min, thiszone, sigfigs, snaplen, network = \
            struct.unpack_from(f"{endian}IHHiIII", raw, 0)

        return PCAPGlobalHeader(
            magic_number=magic,
            version_major=ver_maj,
            version_minor=ver_min,
            thiszone=thiszone,
            sigfigs=sigfigs,
            snaplen=snaplen,
            network=network,
            is_big_endian=big_endian,
            nanosecond_resolution=nano,
        )

    def _parse_packet_header(self, f: BinaryIO, packet_num: int) -> Optional[PCAPPacket]:
        """
        Parse a single packet record header + data.

        Returns None on clean EOF, raises PCAPParseError on malformed data.
        """
        raw_header = f.read(self.PACKET_HEADER_SIZE)
        if len(raw_header) == 0:
            return None  # Clean EOF
        if len(raw_header) < self.PACKET_HEADER_SIZE:
            raise PCAPParseError(
                f"Truncated packet header at packet {packet_num}: "
                f"got {len(raw_header)} bytes, expected {self.PACKET_HEADER_SIZE}"
            )

        ts_sec, ts_usec, incl_len, orig_len = struct.unpack(
            f"{self._endian_char}IIII", raw_header
        )

        # Sanity check on packet length
        if incl_len > 65535 + 100:  # snaplen max + some slack
            raise PCAPParseError(
                f"Unreasonable captured length at packet {packet_num}: {incl_len} bytes"
            )

        # Read packet data
        data = f.read(incl_len)
        if len(data) < incl_len:
            # Partial packet at end of file — yield what we have
            incl_len = len(data)

        # Compute float timestamp
        if self._nanosecond:
            timestamp = ts_sec + ts_usec / 1_000_000_000.0
        else:
            timestamp = ts_sec + ts_usec / 1_000_000.0

        return PCAPPacket(
            timestamp=timestamp,
            ts_sec=ts_sec,
            ts_usec=ts_usec,
            captured_length=incl_len,
            original_length=orig_len,
            data=data,
            packet_number=packet_num,
            link_type=self._header.network if self._header else LINKTYPE_ETHERNET,
        )

    def __iter__(self) -> Iterator[PCAPPacket]:
        """Iterate over all packets in the PCAP file."""
        return self.parse()

    def parse(self) -> Iterator[PCAPPacket]:
        """
        Generator that yields PCAPPacket objects one at a time.

        Memory efficient: only one packet is held in memory at a time.
        Suitable for analyzing large capture files.
        """
        should_close = False
        try:
            f = self._open()
            should_close = isinstance(self._source, (str, bytes))

            self._header = self._parse_global_header(f)
            self._packet_count = 0

            while True:
                if self._max_packets and self._packet_count >= self._max_packets:
                    break

                try:
                    pkt = self._parse_packet_header(f, self._packet_count + 1)
                except PCAPParseError:
                    # On parse error mid-stream, stop gracefully
                    break

                if pkt is None:
                    break  # EOF

                self._packet_count += 1
                yield pkt

        finally:
            if should_close and self._file:
                self._file.close()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        if self._file and not self._file.closed:
            self._file.close()
        return False

    @staticmethod
    def is_pcap_file(path: str) -> bool:
        """Quick check if a file appears to be a valid PCAP file."""
        try:
            with open(path, "rb") as f:
                magic_bytes = f.read(4)
            if len(magic_bytes) < 4:
                return False
            magic = struct.unpack_from("<I", magic_bytes)[0]
            return magic in (PCAP_MAGIC_LE, PCAP_MAGIC_BE, PCAP_MAGIC_NS_LE, PCAP_MAGIC_NS_BE)
        except (IOError, OSError):
            return False

    @staticmethod
    def get_packet_count(path: str) -> int:
        """Count packets in a PCAP without fully decoding them."""
        count = 0
        for _ in PCAPParser(path):
            count += 1
        return count


def write_pcap(packets: list, output_path: str, link_type: int = LINKTYPE_ETHERNET) -> None:
    """
    Write a list of (timestamp, data) tuples to a PCAP file.

    Args:
        packets: List of (timestamp_float, bytes) tuples.
        output_path: Path to write the PCAP file.
        link_type: Link layer type constant (default: Ethernet).
    """
    with open(output_path, "wb") as f:
        # Global header: magic, version 2.4, UTC, 0 sigfigs, 65535 snaplen, link type
        global_header = struct.pack(
            "<IHHiIII",
            PCAP_MAGIC_LE,   # magic number
            2,               # version major
            4,               # version minor
            0,               # thiszone (UTC)
            0,               # sigfigs
            65535,           # snaplen
            link_type,       # network (link type)
        )
        f.write(global_header)

        for ts, data in packets:
            ts_sec = int(ts)
            ts_usec = int((ts - ts_sec) * 1_000_000)
            incl_len = len(data)
            orig_len = len(data)
            pkt_header = struct.pack("<IIII", ts_sec, ts_usec, incl_len, orig_len)
            f.write(pkt_header)
            f.write(data)
