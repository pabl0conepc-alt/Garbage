"""Offline PCAP/PCAPNG reader and TCP/UDP flow summaries.

This module never opens a socket, captures traffic or transmits anything: it
parses an in-memory byte string supplied by the analyst. ``iter_packets``
yields ``(timestamp_seconds, linktype, ip_packet)`` tuples, where ``ip_packet``
starts at the IPv4/IPv6 header and excludes link-layer padding. The flow
helpers consume those tuples; they never look at a live interface.
"""

from __future__ import annotations

import ipaddress
import math
import struct
from collections import defaultdict
from collections.abc import Iterable, Iterator

from .errors import ValidationError

MAX_CAPTURE_BYTES = 256 * 1024 * 1024
MAX_PACKETS = 1_000_000
MAX_PACKET_BYTES = 1 * 1024 * 1024
MAX_SNAPLEN = 262144
MAX_WINDOW_SECONDS = 86400.0

# LINKTYPE_/DLT values whose link-layer header this reader understands.
SUPPORTED_LINKTYPES = {
    0: "NULL",
    1: "ETHERNET",
    101: "RAW",
    108: "LOOP",
    113: "LINUX_SLL",
    276: "LINUX_SLL2",
}

_PCAP_MAGICS = {
    b"\xd4\xc3\xb2\xa1": ("<", False),
    b"\xa1\xb2\xc3\xd4": (">", False),
    b"\x4d\x3c\xb2\xa1": ("<", True),
    b"\xa1\xb2\x3c\x4d": (">", True),
}
_PCAPNG_SHB = 0x0A0D0D0A
_PCAPNG_IDB = 0x00000001
_PCAPNG_EPB = 0x00000006
_PCAPNG_BOM_LE = b"\x4d\x3c\x2b\x1a"
_PCAPNG_BOM_BE = b"\x1a\x2b\x3c\x4d"
_VLAN_ETHERTYPES = {0x8100, 0x88A8, 0x9100}
_IP_ETHERTYPES = {0x0800: 4, 0x86DD: 6}
_IPV6_EXTENSION_HEADERS = {0, 43, 60}
_MAX_OPTIONS = 1024
_MAX_EXTENSION_HEADERS = 8


def _as_bytes(data: object) -> bytes:
    if isinstance(data, bytes):
        value = data
    elif isinstance(data, (bytearray, memoryview)):
        value = bytes(data)
    else:
        raise ValidationError("capture must be bytes")
    if len(value) < 4 or len(value) > MAX_CAPTURE_BYTES:
        raise ValidationError(
            f"capture size must be between 4 and {MAX_CAPTURE_BYTES} bytes"
        )
    return value


def _require(data: bytes, offset: int, size: int, what: str) -> None:
    if size < 0 or offset < 0 or offset + size > len(data):
        raise ValidationError(f"truncated {what} at offset {offset}")


def _validate_linktype(linktype: int, what: str) -> None:
    if linktype not in SUPPORTED_LINKTYPES:
        supported = ", ".join(
            f"{value} ({name})" for value, name in sorted(SUPPORTED_LINKTYPES.items())
        )
        raise ValidationError(f"unsupported {what}: {linktype}; supported: {supported}")


def _parse_options(
    data: bytes, start: int, end: int, endian: str, what: str
) -> dict[int, bytes]:
    """Read pcapng option TLVs, checking every declared length."""
    options: dict[int, bytes] = {}
    offset = start
    seen = 0
    while offset < end:
        seen += 1
        if seen > _MAX_OPTIONS:
            raise ValidationError(f"too many options in {what}")
        _require(data, offset, 4, f"{what} option header")
        code, length = struct.unpack_from(endian + "HH", data, offset)
        offset += 4
        if offset + length > end:
            raise ValidationError(f"truncated option {code} in {what}")
        if code != 0:
            options[code] = data[offset : offset + length]
        offset += (length + 3) & ~3
        if offset > end:
            raise ValidationError(f"option {code} overruns {what}")
        if code == 0:  # opt_endofopt
            break
    return options


def _timestamp_resolution(options: dict[int, bytes], what: str) -> float:
    raw = options.get(9)
    if raw is None:
        return 1_000_000.0
    if len(raw) != 1:
        raise ValidationError(f"invalid if_tsresol length in {what}")
    base10 = not bool(raw[0] & 0x80)
    exponent = raw[0] & 0x7F
    if (base10 and exponent > 9) or (not base10 and exponent > 32):
        raise ValidationError(f"unsupported if_tsresol in {what}")
    return float(10**exponent if base10 else 2**exponent)


def _classic_endian(data: bytes) -> tuple[str, bool]:
    magic = data[:4]
    if magic not in _PCAP_MAGICS:
        raise ValidationError(f"unknown pcap magic: {magic.hex()}")
    return _PCAP_MAGICS[magic]


def _scan_classic(data: bytes, endian: str, nanoseconds: bool) -> Iterator[tuple]:
    """Yield ('packet', timestamp, linktype, frame) after checking every record."""
    major, minor, _zone, _sigfigs, snaplen, linktype = struct.unpack_from(
        endian + "HHiIII", data, 4
    )
    if (major, minor) != (2, 4):
        raise ValidationError(f"unsupported pcap version: {major}.{minor}")
    if not 0 < snaplen <= MAX_SNAPLEN:
        raise ValidationError(f"invalid pcap snaplen: {snaplen}")
    _validate_linktype(linktype, "pcap LinkType")
    divisor = 1_000_000_000.0 if nanoseconds else 1_000_000.0
    offset = 24
    count = 0
    while offset < len(data):
        _require(data, offset, 16, "pcap packet header")
        seconds, fraction, captured, original = struct.unpack_from(
            endian + "IIII", data, offset
        )
        if fraction >= divisor:
            raise ValidationError(f"invalid pcap timestamp fraction at offset {offset}")
        if not 0 < captured <= MAX_PACKET_BYTES or captured > snaplen:
            raise ValidationError(f"invalid captured length {captured} at offset {offset}")
        if captured > original:
            raise ValidationError(f"captured length exceeds original length at {offset}")
        offset += 16
        _require(data, offset, captured, "pcap packet data")
        yield "packet", seconds + fraction / divisor, linktype, data[offset : offset + captured]
        offset += captured
        count += 1
        if count > MAX_PACKETS:
            raise ValidationError(f"capture exceeds {MAX_PACKETS} packets")


def _pcapng_endian(data: bytes) -> str:
    if data[:4] != struct.pack(">I", _PCAPNG_SHB):
        raise ValidationError("pcapng capture must start with a Section Header Block")
    _require(data, 0, 28, "Section Header Block")
    bom = data[8:12]
    if bom == _PCAPNG_BOM_LE:
        return "<"
    if bom == _PCAPNG_BOM_BE:
        return ">"
    raise ValidationError(f"invalid pcapng byte-order magic: {bom.hex()}")


def _scan_pcapng(data: bytes, endian: str) -> Iterator[tuple]:
    """Yield section/interface/packet events, checking each pcapng block."""
    offset = 0
    interfaces: list[dict] = []
    count = 0
    while offset < len(data):
        _require(data, offset, 12, "pcapng block header")
        # Every section declares its own byte order: a later SHB is allowed to
        # switch endianness, and its block length must be read with the new
        # order.  The SHB magic itself is byte-order independent.
        if data[offset : offset + 4] == struct.pack(">I", _PCAPNG_SHB):
            bom = data[offset + 8 : offset + 12]
            if bom == _PCAPNG_BOM_LE:
                endian = "<"
            elif bom == _PCAPNG_BOM_BE:
                endian = ">"
            else:
                raise ValidationError(
                    f"invalid pcapng byte-order magic at offset {offset}: {bom.hex()}"
                )
        block_type = struct.unpack_from(endian + "I", data, offset)[0]
        declared = struct.unpack_from(endian + "I", data, offset + 4)[0]
        if declared < 12 or declared % 4 or declared > len(data) - offset:
            raise ValidationError(f"invalid pcapng block length {declared} at {offset}")
        _require(data, offset + declared - 4, 4, "pcapng block trailer")
        trailer = struct.unpack_from(endian + "I", data, offset + declared - 4)[0]
        if trailer != declared:
            raise ValidationError(f"pcapng block length mismatch at offset {offset}")
        body_end = offset + declared - 4

        if block_type == _PCAPNG_SHB:
            if declared < 28:
                raise ValidationError(f"short Section Header Block at offset {offset}")
            expected_bom = _PCAPNG_BOM_LE if endian == "<" else _PCAPNG_BOM_BE
            if data[offset + 8 : offset + 12] != expected_bom:
                raise ValidationError(f"byte-order magic mismatch at offset {offset}")
            major, minor = struct.unpack_from(endian + "HH", data, offset + 12)
            if (major, minor) != (1, 0):
                raise ValidationError(f"unsupported pcapng version: {major}.{minor}")
            section_length = struct.unpack_from(endian + "q", data, offset + 16)[0]
            if section_length != -1 and not (
                declared <= section_length <= len(data) - offset
            ):
                raise ValidationError(f"invalid pcapng section length at offset {offset}")
            _parse_options(data, offset + 24, body_end, endian, "Section Header Block")
            interfaces = []
            yield "section", [major, minor]
        elif block_type == _PCAPNG_IDB:
            if declared < 20:
                raise ValidationError(f"short Interface Description Block at {offset}")
            linktype, _reserved, snaplen = struct.unpack_from(
                endian + "HHI", data, offset + 8
            )
            _validate_linktype(linktype, "pcapng LinkType")
            if snaplen > MAX_SNAPLEN:
                raise ValidationError(f"invalid pcapng snaplen: {snaplen}")
            options = _parse_options(
                data, offset + 16, body_end, endian, "Interface Description Block"
            )
            interface = {
                "id": len(interfaces),
                "linktype": linktype,
                "snaplen": snaplen,
                "timestamp_resolution": _timestamp_resolution(
                    options, "Interface Description Block"
                ),
            }
            interfaces.append(interface)
            yield "interface", interface
        elif block_type == _PCAPNG_EPB:
            if declared < 32:
                raise ValidationError(f"short Enhanced Packet Block at offset {offset}")
            interface_id, high, low, captured, original = struct.unpack_from(
                endian + "IIIII", data, offset + 8
            )
            if interface_id >= len(interfaces):
                raise ValidationError(
                    f"packet references undefined interface {interface_id} at {offset}"
                )
            interface = interfaces[interface_id]
            padded = (captured + 3) & ~3
            if declared != 32 + padded:
                raise ValidationError(
                    f"Enhanced Packet Block length mismatch at offset {offset}"
                )
            if not 0 < captured <= MAX_PACKET_BYTES or (
                interface["snaplen"] and captured > interface["snaplen"]
            ):
                raise ValidationError(f"invalid captured length {captured} at {offset}")
            if captured > original:
                raise ValidationError(f"captured length exceeds original length at {offset}")
            ticks = (high << 32) | low
            timestamp = ticks / interface["timestamp_resolution"]
            yield (
                "packet",
                timestamp,
                interface["linktype"],
                data[offset + 28 : offset + 28 + captured],
            )
            count += 1
            if count > MAX_PACKETS:
                raise ValidationError(f"capture exceeds {MAX_PACKETS} packets")
        # Other validly sized blocks (name resolution, section statistics,
        # simple packets, ...) are skipped: only EPBs produce packets here.
        offset += declared


def _validate_classic(raw: bytes) -> dict:
    endian, nanoseconds = _classic_endian(raw)
    _require(raw, 0, 24, "pcap global header")
    major, minor, _zone, _sigfigs, snaplen, linktype = struct.unpack_from(
        endian + "HHiIII", raw, 4
    )
    if (major, minor) != (2, 4):
        raise ValidationError(f"unsupported pcap version: {major}.{minor}")
    if not 0 < snaplen <= MAX_SNAPLEN:
        raise ValidationError(f"invalid pcap snaplen: {snaplen}")
    _validate_linktype(linktype, "pcap LinkType")
    packets = 0
    for _event in _scan_classic(raw, endian, nanoseconds):
        packets += 1
    return {
        "format": "pcap",
        "endianness": endian,
        "version": [2, 4],
        "nanoseconds": nanoseconds,
        "sections": 1,
        "interfaces": [
            {
                "id": 0,
                "linktype": linktype,
                "snaplen": snaplen,
                "timestamp_resolution": 1_000_000_000.0
                if nanoseconds
                else 1_000_000.0,
            }
        ],
        "linktypes": [linktype],
        "packets": packets,
        "bytes": len(raw),
    }


def _validate_pcapng(raw: bytes) -> dict:
    endian = _pcapng_endian(raw)
    sections = 0
    interfaces: list[dict] = []
    packets = 0
    version: list[int] = []
    for event in _scan_pcapng(raw, endian):
        if event[0] == "section":
            sections += 1
            version = event[1]
        elif event[0] == "interface":
            interfaces.append(event[1])
        else:
            packets += 1
    return {
        "format": "pcapng",
        "endianness": endian,
        "version": version,
        "nanoseconds": False,
        "sections": sections,
        "interfaces": interfaces,
        "linktypes": sorted({item["linktype"] for item in interfaces}),
        "packets": packets,
        "bytes": len(raw),
    }


def validate_pcap(data: bytes) -> dict:
    """Validate a classic pcap or pcapng capture and return a metadata report.

    Raises ``ValidationError`` for a bad magic, version, LinkType, block
    length, section length, trailer or truncated packet. An empty but
    structurally complete capture is valid.
    """
    raw = _as_bytes(data)
    if raw[:4] == struct.pack(">I", _PCAPNG_SHB):
        return _validate_pcapng(raw)
    if raw[:4] not in _PCAP_MAGICS:
        raise ValidationError(
            f"capture is neither pcap nor pcapng: magic {raw[:4].hex()}"
        )
    return _validate_classic(raw)


def _ip_packet(
    frame: bytes, linktype: int, *, keep_fragments: bool = False
) -> bytes | None:
    """Return the IP packet inside a supported link-layer frame, or None."""
    if linktype == 101:  # RAW: the IP packet is the whole frame
        packet = frame
    elif linktype == 1:  # Ethernet, with optional VLAN tags
        if len(frame) < 14:
            return None
        ethertype, offset = struct.unpack_from(">H", frame, 12)[0], 14
        while ethertype in _VLAN_ETHERTYPES and offset + 4 <= len(frame):
            ethertype = struct.unpack_from(">H", frame, offset + 2)[0]
            offset += 4
        if ethertype not in _IP_ETHERTYPES:
            return None
        packet = frame[offset:]
    elif linktype in (0, 108):  # NULL / LOOP: four-byte address family
        if len(frame) < 4:
            return None
        packet = frame[4:]
    elif linktype == 113:  # LINUX_SLL: 16-byte header, protocol at 14
        if len(frame) < 16:
            return None
        if struct.unpack_from(">H", frame, 14)[0] not in _IP_ETHERTYPES:
            return None
        packet = frame[16:]
    elif linktype == 276:  # LINUX_SLL2: protocol at 0, header is 20 bytes
        if len(frame) < 20:
            return None
        if struct.unpack_from(">H", frame, 0)[0] not in _IP_ETHERTYPES:
            return None
        packet = frame[20:]
    else:
        return None

    if not packet:
        return None
    version = packet[0] >> 4
    if version == 4:
        header_length = (packet[0] & 0x0F) * 4
        if header_length < 20 or len(packet) < header_length:
            return None
        if struct.unpack_from(">H", packet, 6)[0] & 0x1FFF and not keep_fragments:
            return None  # non-first fragment has no transport header
        total_length = struct.unpack_from(">H", packet, 2)[0]
        if total_length < header_length or total_length > len(packet):
            return None
        return packet[:total_length]  # strip Ethernet padding
    if version == 6:
        if len(packet) < 40:
            return None
        payload_length = struct.unpack_from(">H", packet, 4)[0]
        if 40 + payload_length > len(packet):
            return None
        return packet[: 40 + payload_length]
    return None


def iter_frames(data: bytes) -> Iterator[tuple[float, int, bytes]]:
    """Yield ``(timestamp_seconds, linktype, frame)`` for every captured frame.

    Unlike :func:`iter_packets`, non-IP frames are included. The input is
    fully validated before the first frame is yielded.
    """
    raw = _as_bytes(data)
    report = validate_pcap(raw)
    if report["format"] == "pcap":
        endian, nanoseconds = _classic_endian(raw)
        events = _scan_classic(raw, endian, nanoseconds)
    else:
        events = _scan_pcapng(raw, _pcapng_endian(raw))
    for event in events:
        if event[0] == "packet":
            _, timestamp, linktype, frame = event
            yield timestamp, linktype, frame


def ip_packet(
    frame: bytes, linktype: int, *, keep_fragments: bool = False
) -> bytes | None:
    """Return the IP datagram inside one captured frame, or None."""
    return _ip_packet(frame, linktype, keep_fragments=keep_fragments)


def iter_packets(
    data: bytes, *, include_fragments: bool = False
) -> Iterator[tuple[float, int, bytes]]:
    """Yield ``(timestamp_seconds, linktype, ip_packet)`` for every IP frame.

    Non-IP frames are skipped, and so are non-first IP fragments unless
    ``include_fragments`` is set: the flow helpers cannot read a transport
    header from them, while triage still counts and reports the fragments it
    skipped. The input is fully validated before the first packet is yielded.
    """
    for timestamp, linktype, frame in iter_frames(data):
        packet = _ip_packet(frame, linktype, keep_fragments=include_fragments)
        if packet is not None:
            yield timestamp, linktype, packet


def _layer4(packet: bytes) -> tuple[int, bytes, bytes, bytes] | None:
    """Return (protocol, layer-4 bytes, source IP, destination IP) or None."""
    if not packet:
        return None
    version = packet[0] >> 4
    if version == 4:
        if len(packet) < 20:
            return None
        header_length = (packet[0] & 0x0F) * 4
        if header_length < 20 or header_length > len(packet):
            return None
        if struct.unpack_from(">H", packet, 6)[0] & 0x1FFF:
            return None  # non-first fragment has no transport header
        source, destination = packet[12:16], packet[16:20]
        return packet[9], packet[header_length:], source, destination
    if version == 6:
        if len(packet) < 40:
            return None
        next_header, offset = packet[6], 40
        for _ in range(_MAX_EXTENSION_HEADERS):
            if next_header in _IPV6_EXTENSION_HEADERS:
                if offset + 8 > len(packet):
                    return None
                next_header = packet[offset]
                offset += (packet[offset + 1] + 1) * 8
            elif next_header == 44:  # Fragment
                if offset + 8 > len(packet):
                    return None
                if struct.unpack_from(">H", packet, offset + 2)[0] & 0xFFF8:
                    return None
                next_header = packet[offset]
                offset += 8
            else:
                break
        else:
            return None
        if offset > len(packet):
            return None
        source, destination = packet[8:24], packet[24:40]
        return next_header, packet[offset:], source, destination
    return None


def _address(raw: bytes, version: int) -> str:
    return str(ipaddress.IPv4Address(raw) if version == 4 else ipaddress.IPv6Address(raw))


def _flow_key(
    source: str, sport: int, destination: str, dport: int
) -> tuple[str, str, str]:
    """Canonical bidirectional key: both directions map to the same flow."""
    first, second = sorted(((source, sport), (destination, dport)))
    key = f"{first[0]}:{first[1]} <-> {second[0]}:{second[1]}"
    return (
        key,
        f"{first[0]}:{first[1]}",
        f"{second[0]}:{second[1]}",
    )


def _checked_packets(packets: object) -> Iterator[tuple[float, int, bytes]]:
    if isinstance(packets, (str, bytes, bytearray, memoryview)) or not isinstance(
        packets, Iterable
    ):
        raise ValidationError("packets must be an iterable of tuples")
    count = 0
    for index, item in enumerate(packets):
        if not isinstance(item, (tuple, list)) or len(item) != 3:
            raise ValidationError(f"packet {index} must be (timestamp, linktype, payload)")
        timestamp, linktype, payload = item
        if isinstance(timestamp, bool) or not isinstance(timestamp, (int, float)):
            raise ValidationError(f"packet {index} has an invalid timestamp")
        timestamp = float(timestamp)
        if not math.isfinite(timestamp) or timestamp < 0:
            raise ValidationError(f"packet {index} has an invalid timestamp")
        if isinstance(linktype, bool):
            raise ValidationError(f"packet {index} has an invalid linktype")
        _validate_linktype(linktype, f"packet {index} linktype")
        if not isinstance(payload, (bytes, bytearray, memoryview)):
            raise ValidationError(f"packet {index} payload must be bytes")
        count += 1
        if count > MAX_PACKETS:
            raise ValidationError(f"packets exceed {MAX_PACKETS} entries")
        yield timestamp, linktype, bytes(payload)


def tcp_flow_summary(packets: Iterable[tuple]) -> dict[str, dict]:
    """Summarise TCP flows from ``iter_packets`` output.

    Flows are keyed by the canonical (sorted) IP:port pair, so both
    directions are merged. ``bytes`` counts TCP payload bytes;
    ``total_bytes`` counts whole IP packets. SYN/FIN/RST are flag counts.
    Malformed, fragmented and non-TCP packets are skipped.
    """
    flows: dict[str, dict] = {}
    for timestamp, _linktype, packet in _checked_packets(packets):
        parsed = _layer4(packet)
        if parsed is None or parsed[0] != 6:
            continue
        _, segment, source_raw, destination_raw = parsed
        if len(segment) < 20:
            continue
        sport, dport = struct.unpack_from(">HH", segment, 0)
        header_length = (segment[12] >> 4) * 4
        if header_length < 20 or header_length > len(segment):
            continue
        flags = segment[13]
        key, endpoint_a, endpoint_b = _flow_key(
            _address(source_raw, packet[0] >> 4),
            sport,
            _address(destination_raw, packet[0] >> 4),
            dport,
        )
        flow = flows.get(key)
        if flow is None:
            flow = flows[key] = {
                "endpoint_a": endpoint_a,
                "endpoint_b": endpoint_b,
                "packets": 0,
                "bytes": 0,
                "total_bytes": 0,
                "syn": 0,
                "fin": 0,
                "rst": 0,
                "first_seen": timestamp,
                "last_seen": timestamp,
            }
        flow["packets"] += 1
        flow["bytes"] += len(segment) - header_length
        flow["total_bytes"] += len(packet)
        flow["syn"] += 1 if flags & 0x02 else 0
        flow["fin"] += 1 if flags & 0x01 else 0
        flow["rst"] += 1 if flags & 0x04 else 0
        flow["first_seen"] = min(flow["first_seen"], timestamp)
        flow["last_seen"] = max(flow["last_seen"], timestamp)
    return {key: flows[key] for key in sorted(flows)}


def udp_sessions(packets: Iterable[tuple], window_seconds: float) -> list[dict]:
    """Split UDP flows into sessions using an inactivity window.

    A session continues while the gap to the next packet is at most
    ``window_seconds``. ``bytes`` counts UDP payload bytes (the eight-byte
    UDP header is excluded). Results are sorted by start time and flow key.
    """
    if isinstance(window_seconds, bool) or not isinstance(
        window_seconds, (int, float)
    ):
        raise ValidationError("window_seconds must be a positive number")
    window = float(window_seconds)
    if not math.isfinite(window) or not 0 < window <= MAX_WINDOW_SECONDS:
        raise ValidationError(
            f"window_seconds must be between 0 and {MAX_WINDOW_SECONDS:g}"
        )

    groups: dict[str, list[tuple]] = defaultdict(list)
    endpoints: dict[str, tuple[str, str]] = {}
    for timestamp, _linktype, packet in _checked_packets(packets):
        parsed = _layer4(packet)
        if parsed is None or parsed[0] != 17:
            continue
        _, datagram, source_raw, destination_raw = parsed
        if len(datagram) < 8:
            continue
        sport, dport, length = struct.unpack_from(">HHH", datagram, 0)
        if length < 8 or length > len(datagram):
            continue
        version = packet[0] >> 4
        key, endpoint_a, endpoint_b = _flow_key(
            _address(source_raw, version),
            sport,
            _address(destination_raw, version),
            dport,
        )
        endpoints[key] = (endpoint_a, endpoint_b)
        groups[key].append((timestamp, len(packet), length - 8))

    sessions: list[dict] = []
    for key, entries in groups.items():
        entries.sort(key=lambda entry: entry[0])
        session: dict | None = None
        for timestamp, total, payload_bytes in entries:
            if session is not None and timestamp - session["end"] <= window:
                session["end"] = timestamp
                session["duration"] = timestamp - session["start"]
                session["packets"] += 1
                session["bytes"] += payload_bytes
                session["total_bytes"] += total
            else:
                if session is not None:
                    sessions.append(session)
                session = {
                    "flow": key,
                    "endpoint_a": endpoints[key][0],
                    "endpoint_b": endpoints[key][1],
                    "start": timestamp,
                    "end": timestamp,
                    "duration": 0.0,
                    "packets": 1,
                    "bytes": payload_bytes,
                    "total_bytes": total,
                }
        if session is not None:
            sessions.append(session)
    sessions.sort(key=lambda item: (item["start"], item["flow"]))
    return sessions


def explain_capture(
    data: bytes, *, max_flows: int = 10, udp_window: float = 60.0
) -> dict:
    """Explain a pcap/pcapng capture as deterministic facts and lines.

    The capture is parsed in several streaming passes (metadata, frames,
    packets) and no packet list is buffered: memory stays bounded by the
    existing ``MAX_*`` limits. Nothing opens a socket or executes payload.
    ``max_flows`` caps the TCP/UDP summaries and ``udp_window`` is the
    inactivity window used by :func:`udp_sessions`. Invalid input raises
    ``ValidationError``.
    """
    if (
        isinstance(max_flows, bool)
        or not isinstance(max_flows, int)
        or not 0 < max_flows <= MAX_PACKETS
    ):
        raise ValidationError(f"max_flows must be an integer between 1 and {MAX_PACKETS}")
    if isinstance(udp_window, bool) or not isinstance(udp_window, (int, float)):
        raise ValidationError("udp_window must be a positive number")
    window = float(udp_window)
    if not math.isfinite(window) or not 0 < window <= MAX_WINDOW_SECONDS:
        raise ValidationError(f"udp_window must be between 0 and {MAX_WINDOW_SECONDS:g}")

    raw = _as_bytes(data)
    report = validate_pcap(raw)

    frames = 0
    first: float | None = None
    last: float | None = None
    linktypes: set[int] = set()
    non_ip = 0
    ip_versions = {4: 0, 6: 0}
    transport = {"tcp": 0, "udp": 0, "other": 0}
    for timestamp, linktype, frame in iter_frames(raw):
        frames += 1
        first = timestamp if first is None else min(first, timestamp)
        last = timestamp if last is None else max(last, timestamp)
        linktypes.add(linktype)
        packet = _ip_packet(frame, linktype)
        if packet is None:
            non_ip += 1
            continue
        ip_versions[packet[0] >> 4] += 1
        parsed = _layer4(packet)
        protocol = parsed[0] if parsed is not None else None
        if protocol == 6:
            transport["tcp"] += 1
        elif protocol == 17:
            transport["udp"] += 1
        else:
            transport["other"] += 1

    tcp_flows = tcp_flow_summary(iter_packets(raw))
    ranked_flows = sorted(
        tcp_flows.items(),
        key=lambda item: (-item[1]["packets"], -item[1]["total_bytes"], item[0]),
    )
    top_tcp_flows = [
        {
            "flow": key,
            "packets": flow["packets"],
            "bytes": flow["bytes"],
            "total_bytes": flow["total_bytes"],
        }
        for key, flow in ranked_flows[:max_flows]
    ]

    sessions = udp_sessions(iter_packets(raw), window)
    ranked_sessions = sorted(
        sessions, key=lambda item: (-item["bytes"], item["flow"], item["start"])
    )
    top_udp_sessions = [dict(session) for session in ranked_sessions[:max_flows]]

    ip_packets = ip_versions[4] + ip_versions[6]
    duration = last - first if first is not None and last is not None else None

    reason_codes = set()
    if frames == 0:
        reason_codes.add("empty_capture")
    if ip_packets == 0:
        reason_codes.add("no_ip_packets")
    if ip_versions[4]:
        reason_codes.add("ipv4_present")
    if ip_versions[6]:
        reason_codes.add("ipv6_present")
    if transport["tcp"]:
        reason_codes.add("tcp_present")
    if transport["udp"]:
        reason_codes.add("udp_present")
    if transport["other"]:
        reason_codes.add("other_transport_present")
    if len(linktypes) > 1:
        reason_codes.add("multiple_linktypes")

    summary = (
        f"{report['format']} capture: {frames} frame(s), {ip_packets} IP packet(s), "
        f"{transport['tcp']} TCP, {transport['udp']} UDP."
    )
    if duration is not None:
        summary += f" Duration: {duration:.3f}s."

    linktype_text = ", ".join(
        f"{item} ({SUPPORTED_LINKTYPES.get(item, 'unknown')})" for item in sorted(linktypes)
    ) or "none"
    lines = [
        f"format: {report['format']}; bytes={report['bytes']}; "
        f"sections={report['sections']}; interfaces={len(report['interfaces'])}",
        f"frames: {frames}; ip={ip_packets}; non-ip={non_ip}",
        (
            f"time: first={first}; last={last}; duration={duration}"
            if duration is not None
            else "time: empty capture"
        ),
        f"linktypes: {linktype_text}",
        f"ip versions: IPv4={ip_versions[4]}, IPv6={ip_versions[6]}",
        f"transport: TCP={transport['tcp']}, UDP={transport['udp']}, other={transport['other']}",
    ]
    lines.extend(
        f"top TCP flow {item['flow']}: packets={item['packets']}, "
        f"bytes={item['bytes']}, total_bytes={item['total_bytes']}"
        for item in top_tcp_flows
    )
    lines.extend(
        f"top UDP session {item['flow']}: packets={item['packets']}, "
        f"bytes={item['bytes']}, total_bytes={item['total_bytes']}"
        for item in top_udp_sessions
    )

    return {
        "summary": summary,
        "lines": lines,
        "facts": {
            "format": report["format"],
            "bytes": report["bytes"],
            "sections": report["sections"],
            "interfaces": len(report["interfaces"]),
            "linktypes": sorted(linktypes),
            "frames": frames,
            "ip_packets": ip_packets,
            "non_ip_frames": non_ip,
            "first_timestamp": first,
            "last_timestamp": last,
            "duration_seconds": duration,
            "ip_versions": {"4": ip_versions[4], "6": ip_versions[6]},
            "transport": transport,
            "tcp_flows": len(tcp_flows),
            "udp_sessions": len(sessions),
        },
        "top_tcp_flows": top_tcp_flows,
        "top_udp_sessions": top_udp_sessions,
        "reason_codes": sorted(reason_codes),
    }
