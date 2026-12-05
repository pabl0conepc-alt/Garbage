"""Passive, offline inspection of TCP/IP, DNS and TLS inside saved captures.

This module complements :mod:`garbage_intel.pcap_offline`: where that reader
validates captures and summarises flows, this one answers transport/protocol
questions about packets the analyst already has on disk. Every entry point
works on an iterable of ``(timestamp_seconds, linktype, ip_packet)`` tuples --
normally the output of :func:`iter_packets` or :func:`iter_ip_packets`.

Nothing here opens a socket, captures traffic, resolves a name or transmits a
byte. There is no ``socket`` import and no external dependency: the only inputs
are bytes supplied by the caller. DNS names and TLS SNI values are reported as
technical fields; the module draws no conclusions about people.
"""

from __future__ import annotations

import hashlib
import ipaddress
import math
import struct
from collections import defaultdict
from collections.abc import Iterable, Iterator
from datetime import datetime
from typing import NamedTuple

from . import pcap_offline as _pcap
from .errors import ValidationError

# Bounds for the protocol parsers. They keep malformed or hostile captures
# from producing unbounded buffers or CPU work.
MAX_REASSEMBLED_BYTES = 16 * 1024 * 1024
MAX_FRAGMENTS_PER_GROUP = 8192
MAX_TCP_OPTIONS = 64
MAX_COVERAGE_RANGES = 4096
MAX_STREAM_CHUNKS = 16384
MAX_TLS_STREAM_BYTES = 1024 * 1024
MAX_HANDSHAKE_BYTES = 1024 * 1024
MAX_EXTENSIONS = 128
MAX_DNS_RECORDS = 256
MAX_DNS_NAME_BYTES = 255
MAX_DNS_NAME_POINTERS = 64
MAX_DNS_RDATA_BYTES = 4096
MAX_CERTIFICATE_BYTES = 64 * 1024
MAX_CERTIFICATES = 32

_TCP_OPTION_NAMES = {
    0: "EOL",
    1: "NOP",
    2: "MSS",
    3: "WindowScale",
    4: "SACKPermitted",
    5: "SACK",
    8: "Timestamp",
    10: "FastOpen",
    19: "MD5",
    21: "FastOpenCookie",
    28: "UTO",
    30: "MPTCP",
}

_TLS_EXTENSION_NAMES = {
    0: "server_name",
    1: "max_fragment_length",
    2: "client_certificate_url",
    3: "trusted_ca_keys",
    5: "status_request",
    10: "supported_groups",
    11: "ec_point_formats",
    13: "signature_algorithms",
    16: "encrypt_then_mac",
    21: "padding",
    22: "extended_master_secret",
    23: "session_ticket",
    27: "compress_certificate",
    28: "record_size_limit",
    35: "session_ticket",
    43: "supported_versions",
    44: "psk_key_exchange_modes",
    45: "certificate_authorities",
    46: "post_handshake_auth",
    47: "signature_algorithms_cert",
    48: "key_share",
    51: "pre_shared_key",
}

_DNS_TYPE_NAMES = {
    1: "A",
    2: "NS",
    5: "CNAME",
    12: "PTR",
    15: "MX",
    16: "TXT",
    28: "AAAA",
    33: "SRV",
    41: "OPT",
    65: "HTTPS",
}

_FIN = 0x01
_SYN = 0x02
_RST = 0x04
_ACK = 0x10


class _Segment(NamedTuple):
    """One parsed TCP segment, with direction relative to the flow's lower endpoint."""

    timestamp: float
    flow: str
    endpoint_a: str
    endpoint_b: str
    direction: int
    flags: int
    seq: int
    ack: int
    window: int
    options: list[dict]
    payload_len: int
    payload: bytes
    sport: int
    dport: int
    version: int


def _checked(packets: object) -> Iterator[tuple[float, int, bytes]]:
    """Validate the common ``(timestamp, linktype, packet)`` input shape."""
    yield from _pcap._checked_packets(packets)


def _ip_from_frame(frame: bytes, linktype: int) -> bytes | None:
    """Extract a complete IPv4/IPv6 packet, *including* non-first fragments."""
    if linktype == 101:  # RAW
        packet = frame
    elif linktype == 1:  # Ethernet, with optional VLAN tags
        if len(frame) < 14:
            return None
        ethertype, offset = struct.unpack_from(">H", frame, 12)[0], 14
        while ethertype in _pcap._VLAN_ETHERTYPES and offset + 4 <= len(frame):
            ethertype = struct.unpack_from(">H", frame, offset + 2)[0]
            offset += 4
        if ethertype not in _pcap._IP_ETHERTYPES:
            return None
        packet = frame[offset:]
    elif linktype in (0, 108):  # NULL / LOOP
        if len(frame) < 4:
            return None
        packet = frame[4:]
    elif linktype == 113:  # LINUX_SLL
        if len(frame) < 16:
            return None
        if struct.unpack_from(">H", frame, 14)[0] not in _pcap._IP_ETHERTYPES:
            return None
        packet = frame[16:]
    elif linktype == 276:  # LINUX_SLL2
        if len(frame) < 20:
            return None
        if struct.unpack_from(">H", frame, 0)[0] not in _pcap._IP_ETHERTYPES:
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
        total_length = struct.unpack_from(">H", packet, 2)[0]
        if total_length < header_length or total_length > len(packet):
            return None
        return packet[:total_length]  # drop link-layer padding
    if version == 6:
        if len(packet) < 40:
            return None
        payload_length = struct.unpack_from(">H", packet, 4)[0]
        if 40 + payload_length > len(packet):
            return None
        return packet[: 40 + payload_length]
    return None


def iter_ip_packets(data: bytes) -> Iterator[tuple[float, int, bytes]]:
    """Yield *all* IP packets from a classic pcap/pcapng, fragments included.

    The capture is validated with :func:`garbage_intel.pcap_offline.validate_pcap`
    before the first packet is produced. Unlike
    :func:`garbage_intel.pcap_offline.iter_packets`, non-first IP fragments are
    kept so they can be counted and reassembled here.
    """
    raw = _pcap._as_bytes(data)
    report = _pcap.validate_pcap(raw)
    if report["format"] == "pcap":
        events = _pcap._scan_classic(raw, *_pcap._classic_endian(raw))
    else:
        events = _pcap._scan_pcapng(raw, _pcap._pcapng_endian(raw))
    for event in events:
        if event[0] != "packet":
            continue
        _, timestamp, linktype, frame = event
        packet = _ip_from_frame(frame, linktype)
        if packet is not None:
            yield timestamp, linktype, packet


def _transport(packet: bytes) -> tuple[int, bytes, bytes, bytes, int] | None:
    parsed = _pcap._layer4(packet)
    if parsed is None:
        return None
    protocol, segment, source, destination = parsed
    return protocol, segment, source, destination, packet[0] >> 4


def _identify(
    source: bytes, sport: int, destination: bytes, dport: int, version: int
) -> tuple[str, str, str, int]:
    source_text = _pcap._address(source, version)
    destination_text = _pcap._address(destination, version)
    key, endpoint_a, endpoint_b = _pcap._flow_key(
        source_text, sport, destination_text, dport
    )
    direction = 0 if f"{source_text}:{sport}" == endpoint_a else 1
    return key, endpoint_a, endpoint_b, direction


def _seq_delta(sequence: int, base: int) -> int:
    """Signed 32-bit distance from ``base`` to ``sequence``."""
    delta = (sequence - base) & 0xFFFFFFFF
    return delta - 0x100000000 if delta >= 0x80000000 else delta


class _Coverage:
    """Merged sequence ranges observed in one direction of a TCP flow."""

    __slots__ = ("base", "ranges")

    def __init__(self) -> None:
        self.base: int | None = None
        self.ranges: list[tuple[int, int]] = []

    def relative(self, sequence: int) -> int:
        if self.base is None:
            self.base = sequence
        return _seq_delta(sequence, self.base)

    def add(self, start: int, end: int) -> tuple[bool, bool]:
        """Add ``[start, end)``; return (fully_covered_before, partial_overlap)."""
        if end <= start:
            return False, False
        fully = any(a <= start and end <= b for a, b in self.ranges)
        partial = any(start < b and a < end for a, b in self.ranges)
        low, high = start, end
        merged: list[tuple[int, int]] = []
        for a, b in self.ranges:
            if b < low or a > high:
                merged.append((a, b))
            else:
                low, high = min(low, a), max(high, b)
        merged.append((low, high))
        merged.sort()
        if len(merged) > MAX_COVERAGE_RANGES:
            merged = [(merged[0][0], merged[-1][1])]
        self.ranges = merged
        return fully, partial


def _tcp_segments(packets: object) -> Iterator[_Segment]:
    """Yield structurally valid TCP segments from the common packet input."""
    for timestamp, _linktype, packet in _checked(packets):
        parsed = _transport(packet)
        if parsed is None or parsed[0] != 6:
            continue
        segment, source, destination, version = parsed[1], parsed[2], parsed[3], parsed[4]
        if len(segment) < 20:
            continue
        sport, dport = struct.unpack_from(">HH", segment, 0)
        header_length = (segment[12] >> 4) * 4
        if header_length < 20 or header_length > len(segment):
            continue
        seq, ack = struct.unpack_from(">II", segment, 4)
        window = struct.unpack_from(">H", segment, 14)[0]
        key, endpoint_a, endpoint_b, direction = _identify(
            source, sport, destination, dport, version
        )
        yield _Segment(
            timestamp,
            key,
            endpoint_a,
            endpoint_b,
            direction,
            segment[13],
            seq,
            ack,
            window,
            _parse_tcp_options(segment, header_length),
            len(segment) - header_length,
            segment[header_length:],
            sport,
            dport,
            version,
        )


def _parse_tcp_options(segment: bytes, header_length: int) -> list[dict]:
    options: list[dict] = []
    offset = 20
    while offset < header_length and len(options) < MAX_TCP_OPTIONS:
        kind = segment[offset]
        if kind == 0:  # EOL
            break
        if kind == 1:  # NOP
            options.append({"kind": 1, "name": "NOP", "length": 1})
            offset += 1
            continue
        if offset + 1 >= header_length:
            break
        length = segment[offset + 1]
        if length < 2 or offset + length > header_length:
            break
        value = segment[offset + 2 : offset + length]
        item: dict = {
            "kind": kind,
            "name": _TCP_OPTION_NAMES.get(kind, f"option-{kind}"),
            "length": length,
            "value": value.hex(),
        }
        if kind == 2 and len(value) >= 2:
            item["mss"] = int.from_bytes(value[:2], "big")
        elif kind == 3 and value:
            item["shift"] = value[0]
        options.append(item)
        offset += length
    return options


# G-0504 ------------------------------------------------------------------


def tcp_retransmissions(packets: Iterable[tuple]) -> dict[str, dict]:
    """Estimate retransmissions per TCP flow from observed sequence coverage.

    A segment is counted as a retransmission when its whole sequence interval
    (payload plus SYN/FIN) was already covered in the same direction. Partial
    overlaps are reported separately. Pure ACKs carry no sequence bytes and
    are ignored. Sequence arithmetic wraps modulo 2**32.
    """
    flows: dict[str, dict] = {}
    for segment in _tcp_segments(packets):
        flow = flows.get(segment.flow)
        if flow is None:
            flow = flows[segment.flow] = {
                "endpoint_a": segment.endpoint_a,
                "endpoint_b": segment.endpoint_b,
                "packets": 0,
                "retransmissions": 0,
                "partial_overlaps": 0,
                "first_seen": segment.timestamp,
                "last_seen": segment.timestamp,
                "coverage": {0: _Coverage(), 1: _Coverage()},
            }
        flow["packets"] += 1
        flow["first_seen"] = min(flow["first_seen"], segment.timestamp)
        flow["last_seen"] = max(flow["last_seen"], segment.timestamp)
        length = segment.payload_len + bool(segment.flags & (_SYN | _FIN))
        if not length:
            continue
        coverage = flow["coverage"][segment.direction]
        start = coverage.relative(segment.seq)
        fully, partial = coverage.add(start, start + length)
        if fully:
            flow["retransmissions"] += 1
        elif partial:
            flow["partial_overlaps"] += 1

    result: dict[str, dict] = {}
    for key, flow in flows.items():
        result[key] = {
            "endpoint_a": flow["endpoint_a"],
            "endpoint_b": flow["endpoint_b"],
            "packets": flow["packets"],
            "retransmissions": flow["retransmissions"],
            "rate": (
                flow["retransmissions"] / flow["packets"] if flow["packets"] else 0.0
            ),
            "partial_overlaps": flow["partial_overlaps"],
            "first_seen": flow["first_seen"],
            "last_seen": flow["last_seen"],
        }
    return {key: result[key] for key in sorted(result)}


# G-0505 ------------------------------------------------------------------


def tcp_handshake_timing(packets: Iterable[tuple]) -> list[dict]:
    """Pair SYN / SYN-ACK / ACK and report handshake timing when observed."""
    flows: dict[str, dict] = {}
    for segment in _tcp_segments(packets):
        flow = flows.get(segment.flow)
        if flow is None:
            flow = flows[segment.flow] = {
                "flow": segment.flow,
                "initiator": segment.endpoint_a,
                "responder": segment.endpoint_b,
                "syn": None,
                "synack": None,
                "ack": None,
            }
        flags = segment.flags
        if (flags & _SYN) and not (flags & _ACK):
            if flow["syn"] is None:
                flow["syn"] = segment
                flow["initiator"] = (
                    segment.endpoint_a if segment.direction == 0 else segment.endpoint_b
                )
                flow["responder"] = (
                    segment.endpoint_b if segment.direction == 0 else segment.endpoint_a
                )
        elif (flags & _SYN) and (flags & _ACK):
            syn = flow["syn"]
            if (
                flow["synack"] is None
                and syn is not None
                and segment.direction != syn.direction
                and segment.timestamp >= syn.timestamp
                and _seq_delta(segment.ack, syn.seq) == 1 + syn.payload_len
            ):
                flow["synack"] = segment
        elif (flags & _ACK) and not (flags & (_SYN | _RST | _FIN)):
            synack = flow["synack"]
            syn = flow["syn"]
            if (
                flow["ack"] is None
                and synack is not None
                and syn is not None
                and segment.direction == syn.direction
                and segment.timestamp >= synack.timestamp
                and _seq_delta(segment.ack, synack.seq) == 1 + synack.payload_len
            ):
                flow["ack"] = segment

    results: list[dict] = []
    for flow in flows.values():
        syn, synack, ack = flow["syn"], flow["synack"], flow["ack"]
        if syn is None:
            state = "no_syn"
        elif synack is None:
            state = "no_synack"
        elif ack is None:
            state = "no_ack"
        else:
            state = "complete"
        results.append(
            {
                "flow": flow["flow"],
                "initiator": flow["initiator"],
                "responder": flow["responder"],
                "state": state,
                "syn_time": syn.timestamp if syn else None,
                "synack_time": synack.timestamp if synack else None,
                "ack_time": ack.timestamp if ack else None,
                "synack_rtt_seconds": (
                    synack.timestamp - syn.timestamp if syn and synack else None
                ),
                "handshake_seconds": (
                    ack.timestamp - syn.timestamp if syn and ack else None
                ),
            }
        )
    results.sort(key=lambda item: item["flow"])
    return results


# G-0506 ------------------------------------------------------------------


def tcp_closures(packets: Iterable[tuple]) -> dict[str, dict]:
    """Distinguish observed TCP resets from orderly FIN-based closes."""
    flows: dict[str, dict] = {}
    for segment in _tcp_segments(packets):
        flow = flows.get(segment.flow)
        if flow is None:
            flow = flows[segment.flow] = {
                "endpoint_a": segment.endpoint_a,
                "endpoint_b": segment.endpoint_b,
                "rst_count": 0,
                "fin_count": 0,
                "first_rst": None,
                "first_fin": None,
                "rst_by": None,
                "fin_by": None,
            }
        endpoint = (
            segment.endpoint_a if segment.direction == 0 else segment.endpoint_b
        )
        if segment.flags & _RST:
            flow["rst_count"] += 1
            if flow["first_rst"] is None:
                flow["first_rst"] = segment.timestamp
                flow["rst_by"] = endpoint
        if segment.flags & _FIN:
            flow["fin_count"] += 1
            if flow["first_fin"] is None:
                flow["first_fin"] = segment.timestamp
                flow["fin_by"] = endpoint

    result: dict[str, dict] = {}
    for key, flow in flows.items():
        resets, fins = flow["rst_count"], flow["fin_count"]
        if resets and fins:
            close_type = "reset_and_fin"
        elif resets:
            close_type = "reset"
        elif fins:
            close_type = "fin"
        else:
            close_type = "none"
        result[key] = {
            "endpoint_a": flow["endpoint_a"],
            "endpoint_b": flow["endpoint_b"],
            "rst_count": resets,
            "fin_count": fins,
            "reset_observed": bool(resets),
            "normal_close_observed": bool(fins),
            "close_type": close_type,
            "first_rst": flow["first_rst"],
            "first_fin": flow["first_fin"],
            "rst_by": flow["rst_by"],
            "fin_by": flow["fin_by"],
        }
    return {key: result[key] for key in sorted(result)}


# G-0507 ------------------------------------------------------------------


def tcp_options(packets: Iterable[tuple]) -> dict[str, dict]:
    """Report TCP window, MSS and options negotiated in SYN segments."""
    flows: dict[str, dict] = {}
    for segment in _tcp_segments(packets):
        if not (segment.flags & _SYN):
            continue
        flow = flows.get(segment.flow)
        if flow is None:
            flow = flows[segment.flow] = {
                "endpoint_a": segment.endpoint_a,
                "endpoint_b": segment.endpoint_b,
                "client": None,
                "server": None,
                "windows": {},
                "mss": {},
                "window_scale": {},
                "sack_permitted": {},
                "timestamps": {},
                "option_names": [],
            }
        side = "server" if segment.flags & _ACK else "client"
        if flow[side] is not None:
            continue
        flow[side] = {
            "timestamp": segment.timestamp,
            "direction": segment.direction,
            "options": segment.options,
        }
        flow["windows"][side] = segment.window
        for option in segment.options:
            if option["name"] not in flow["option_names"]:
                flow["option_names"].append(option["name"])
            if option["kind"] == 2 and "mss" in option:
                flow["mss"][side] = option["mss"]
            elif option["kind"] == 3 and "shift" in option:
                flow["window_scale"][side] = option["shift"]
            elif option["kind"] == 4:
                flow["sack_permitted"][side] = True
            elif option["kind"] == 8:
                flow["timestamps"][side] = True

    result: dict[str, dict] = {}
    for key, flow in flows.items():
        client = flow["client"]
        server = flow["server"]
        result[key] = {
            "endpoint_a": flow["endpoint_a"],
            "endpoint_b": flow["endpoint_b"],
            "client_syn": client,
            "server_synack": server,
            "initial_window": flow["windows"],
            "mss": flow["mss"],
            "window_scale": flow["window_scale"],
            "sack_permitted": flow["sack_permitted"],
            "timestamps": flow["timestamps"],
            "option_names": flow["option_names"],
            "negotiated": bool(client and server),
        }
    return {key: result[key] for key in sorted(result)}


# G-0508 / G-0509 ---------------------------------------------------------


def _fragment_info(packet: bytes) -> dict | None:
    """Return fragment metadata for an IP packet, or None if unfragmented."""
    version = packet[0] >> 4
    if version == 4:
        header_length = (packet[0] & 0x0F) * 4
        if header_length < 20 or len(packet) < header_length:
            return None
        field = struct.unpack_from(">H", packet, 6)[0]
        offset = (field & 0x1FFF) * 8
        more = bool(field & 0x2000)
        identification = struct.unpack_from(">H", packet, 4)[0]
        protocol = packet[9]
        source, destination = packet[12:16], packet[16:20]
        payload = packet[header_length:]
    elif version == 6:
        if len(packet) < 40:
            return None
        next_header, offset_cursor = packet[6], 40
        field = 0
        more = False
        identification = 0
        found = False
        for _ in range(_pcap._MAX_EXTENSION_HEADERS):
            if next_header in _pcap._IPV6_EXTENSION_HEADERS:
                if offset_cursor + 8 > len(packet):
                    return None
                next_header = packet[offset_cursor]
                offset_cursor += (packet[offset_cursor + 1] + 1) * 8
                if offset_cursor > len(packet):
                    return None
            elif next_header == 44:  # IPv6 Fragment header
                if offset_cursor + 8 > len(packet):
                    return None
                next_header = packet[offset_cursor]
                field = struct.unpack_from(">H", packet, offset_cursor + 2)[0]
                offset = (field >> 3) * 8
                more = bool(field & 1)
                identification = struct.unpack_from(">I", packet, offset_cursor + 4)[0]
                found = True
                payload = packet[offset_cursor + 8 :]
                break
            else:
                return None
        if not found:
            return None
        protocol = next_header
        source, destination = packet[8:24], packet[24:40]
    else:
        return None

    source_text = _pcap._address(source, version)
    destination_text = _pcap._address(destination, version)
    key = f"v{version} {source_text}->{destination_text} id={identification} proto={protocol}"
    return {
        "key": key,
        "version": version,
        "source": source_text,
        "destination": destination_text,
        "identification": identification,
        "protocol": protocol,
        "offset": offset,
        "more": more,
        "payload": payload,
    }


def _fragment_groups(packets: object) -> dict[str, dict]:
    groups: dict[str, dict] = {}
    for timestamp, _linktype, packet in _checked(packets):
        info = _fragment_info(packet)
        if info is None:
            continue
        group = groups.get(info["key"])
        if group is None:
            group = groups[info["key"]] = {
                "version": info["version"],
                "source": info["source"],
                "destination": info["destination"],
                "identification": info["identification"],
                "protocol": info["protocol"],
                "fragments": [],
            }
        group["fragments"].append(
            {
                "timestamp": timestamp,
                "offset": info["offset"],
                "more": info["more"],
                "payload": info["payload"],
            }
        )
        if len(group["fragments"]) > MAX_FRAGMENTS_PER_GROUP:
            raise ValidationError(
                f"fragment group {info['key']} exceeds {MAX_FRAGMENTS_PER_GROUP} fragments"
            )
    return groups


def _merge_ranges(ranges: list[tuple[int, int]]) -> list[tuple[int, int]]:
    merged: list[tuple[int, int]] = []
    for start, end in sorted(ranges):
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))
    return merged


def ip_fragmentation(packets: Iterable[tuple]) -> dict[str, dict]:
    """List IPv4/IPv6 fragment groups, gaps, overlaps and missing pieces."""
    result: dict[str, dict] = {}
    for key, group in _fragment_groups(packets).items():
        fragments = group["fragments"]
        raw_ranges = sorted(
            (item["offset"], item["offset"] + len(item["payload"]))
            for item in fragments
            if item["payload"]
        )
        ranges = _merge_ranges(raw_ranges)
        gaps: list[list[int]] = []
        cursor = 0
        for start, end in ranges:
            if start > cursor:
                gaps.append([cursor, start])
            cursor = max(cursor, end)
        # Compare the raw ranges: the merged ones no longer carry overlaps.
        overlaps: list[list[int]] = []
        for previous, current in zip(raw_ranges, raw_ranges[1:]):
            end = min(previous[1], current[1])
            if current[0] < end:
                overlaps.append([current[0], end])
        first = any(item["offset"] == 0 for item in fragments)
        last = any(not item["more"] for item in fragments)
        result[key] = {
            "version": group["version"],
            "source": group["source"],
            "destination": group["destination"],
            "identification": group["identification"],
            "protocol": group["protocol"],
            "fragments": len(fragments),
            "offsets": [item["offset"] for item in fragments],
            "first_fragment_seen": first,
            "last_fragment_seen": last,
            "gaps": gaps,
            "overlaps": overlaps,
            "missing_bytes": sum(end - start for start, end in gaps),
            "complete": bool(first and last and not gaps),
        }
    return {key: result[key] for key in sorted(result)}


def reassemble_ip(packets: Iterable[tuple]) -> list[dict]:
    """Rebuild fragmented IP datagrams only when every byte is available.

    Groups with a missing first/last fragment, interior gaps or conflicting
    overlapping bytes are skipped; :func:`ip_fragmentation` explains why.
    """
    results: list[dict] = []
    for key, group in _fragment_groups(packets).items():
        fragments = group["fragments"]
        if not any(item["offset"] == 0 for item in fragments):
            continue
        if not any(not item["more"] for item in fragments):
            continue
        ordered = sorted(fragments, key=lambda item: (item["offset"], item["timestamp"]))
        total = max(item["offset"] + len(item["payload"]) for item in ordered)
        if total > MAX_REASSEMBLED_BYTES:
            continue
        cursor = 0
        conflict = False
        for item in ordered:
            if item["offset"] > cursor:
                conflict = True
                break
            cursor = max(cursor, item["offset"] + len(item["payload"]))
        if conflict:
            continue
        data = bytearray(total)
        written = bytearray(total)
        for item in ordered:
            start = item["offset"]
            chunk = item["payload"]
            for index, byte in enumerate(chunk):
                position = start + index
                if written[position] and data[position] != byte:
                    conflict = True
                    break
                data[position] = byte
                written[position] = 1
            if conflict:
                break
        if conflict:
            continue
        payload = bytes(data)
        results.append(
            {
                "key": key,
                "version": group["version"],
                "source": group["source"],
                "destination": group["destination"],
                "identification": group["identification"],
                "protocol": group["protocol"],
                "fragments": len(fragments),
                "timestamp": min(item["timestamp"] for item in fragments),
                "length": len(payload),
                "sha256": hashlib.sha256(payload).hexdigest(),
                "payload": payload,
            }
        )
    results.sort(key=lambda item: (item["timestamp"], item["key"]))
    return results


# Shared TCP byte-stream reassembly (TLS and DNS over TCP) ------------------


def _tcp_streams(packets: object) -> Iterator[dict]:
    """Yield contiguous TCP payload runs per flow direction.

    Chunks are ordered by relative sequence number; a gap starts a new run
    instead of inventing bytes. SYN/FIN segments and pure ACKs carry no stream
    data.
    """
    groups: dict[tuple[str, int], dict] = {}
    for segment in _tcp_segments(packets):
        if segment.flags & (_SYN | _FIN | _RST) or not segment.payload_len:
            continue
        key = (segment.flow, segment.direction)
        group = groups.get(key)
        if group is None:
            group = groups[key] = {
                "flow": segment.flow,
                "direction": segment.direction,
                "endpoint_a": segment.endpoint_a,
                "endpoint_b": segment.endpoint_b,
                "source": segment.endpoint_a
                if segment.direction == 0
                else segment.endpoint_b,
                "destination": segment.endpoint_b
                if segment.direction == 0
                else segment.endpoint_a,
                "sport": segment.sport,
                "dport": segment.dport,
                "base": segment.seq,
                "chunks": [],
            }
        group["chunks"].append(
            (
                _seq_delta(segment.seq, group["base"]),
                segment.timestamp,
                segment.payload,
            )
        )
        if len(group["chunks"]) > MAX_STREAM_CHUNKS:
            raise ValidationError(f"TCP stream {segment.flow} has too many chunks")

    for group in groups.values():
        chunks = sorted(group["chunks"], key=lambda item: (item[0], item[1]))
        current = bytearray()
        expected = 0
        first_timestamp = 0.0

        def flush() -> dict | None:
            if not current:
                return None
            return {
                "flow": group["flow"],
                "direction": group["direction"],
                "endpoint_a": group["endpoint_a"],
                "endpoint_b": group["endpoint_b"],
                "source": group["source"],
                "destination": group["destination"],
                "sport": group["sport"],
                "dport": group["dport"],
                "timestamp": first_timestamp,
                "data": bytes(current),
            }

        for relative, timestamp, payload in chunks:
            if not current:
                current.extend(payload[:MAX_TLS_STREAM_BYTES])
                expected = relative + len(payload[:MAX_TLS_STREAM_BYTES])
                first_timestamp = timestamp
                continue
            if relative > expected:  # gap: do not bridge it with fake bytes
                stream = flush()
                if stream is not None:
                    yield stream
                current.clear()
                current.extend(payload[:MAX_TLS_STREAM_BYTES])
                expected = relative + len(payload[:MAX_TLS_STREAM_BYTES])
                first_timestamp = timestamp
                continue
            skip = expected - relative
            if skip >= len(payload):
                continue
            remaining = MAX_TLS_STREAM_BYTES - len(current)
            if remaining <= 0:
                stream = flush()
                if stream is not None:
                    yield stream
                current.clear()
                remaining = MAX_TLS_STREAM_BYTES
            piece = payload[skip : skip + remaining]
            current.extend(piece)
            expected += len(piece)
        stream = flush()
        if stream is not None:
            yield stream


# DNS (G-0510 - G-0513) ----------------------------------------------------


def _dns_name(message: bytes, offset: int) -> tuple[str, int] | None:
    labels: list[str] = []
    cursor = offset
    next_offset: int | None = None
    jumps = 0
    used = 0
    while True:
        if cursor >= len(message):
            return None
        length = message[cursor]
        if length & 0xC0 == 0xC0:
            if cursor + 1 >= len(message):
                return None
            pointer = ((length & 0x3F) << 8) | message[cursor + 1]
            if pointer >= len(message):
                return None
            jumps += 1
            if jumps > MAX_DNS_NAME_POINTERS:
                return None
            if next_offset is None:
                next_offset = cursor + 2
            cursor = pointer
            continue
        if length & 0xC0:
            return None
        cursor += 1
        if length == 0:
            if next_offset is None:
                next_offset = cursor
            break
        if cursor + length > len(message) or used + length + 1 > MAX_DNS_NAME_BYTES:
            return None
        labels.append(message[cursor : cursor + length].decode("ascii", "replace"))
        cursor += length
        used += length + 1
    return ".".join(labels) or ".", next_offset


def _parse_dns(payload: bytes) -> dict | None:
    if len(payload) < 12:
        return None
    ident, flags, qdcount, ancount, nscount, arcount = struct.unpack_from(
        ">HHHHHH", payload, 0
    )
    if max(qdcount, ancount, nscount, arcount) > MAX_DNS_RECORDS:
        return None
    offset = 12
    questions: list[dict] = []
    for _ in range(qdcount):
        parsed = _dns_name(payload, offset)
        if parsed is None:
            return None
        name, offset = parsed
        if offset + 4 > len(payload):
            return None
        qtype, qclass = struct.unpack_from(">HH", payload, offset)
        offset += 4
        questions.append(
            {
                "name": name,
                "type": qtype,
                "type_name": _DNS_TYPE_NAMES.get(qtype, f"TYPE{qtype}"),
                "class": qclass,
            }
        )

    def read_records(count: int, cursor: int) -> tuple[list[dict], int] | None:
        records: list[dict] = []
        for _ in range(count):
            parsed = _dns_name(payload, cursor)
            if parsed is None:
                return None
            name, cursor = parsed
            if cursor + 10 > len(payload):
                return None
            rtype, rclass, ttl, rdlength = struct.unpack_from(">HHIH", payload, cursor)
            cursor += 10
            if rdlength > MAX_DNS_RDATA_BYTES or cursor + rdlength > len(payload):
                return None
            rdata = payload[cursor : cursor + rdlength]
            record: dict = {
                "name": name,
                "type": rtype,
                "type_name": _DNS_TYPE_NAMES.get(rtype, f"TYPE{rtype}"),
                "class": rclass,
                "ttl": ttl,
                "rdlength": rdlength,
            }
            if rtype == 1 and rdlength == 4:
                record["address"] = str(ipaddress.IPv4Address(rdata))
            elif rtype == 28 and rdlength == 16:
                record["address"] = str(ipaddress.IPv6Address(rdata))
            elif rtype in (2, 5, 12) or (rtype == 15 and rdlength >= 2):
                target = _dns_name(payload, cursor + (2 if rtype == 15 else 0))
                if target is not None:
                    record["target"] = target[0]
            if "address" not in record and "target" not in record:
                record["rdata_hex"] = rdata[:64].hex()
            records.append(record)
            cursor += rdlength
        return records, cursor

    answers = read_records(ancount, offset)
    if answers is None:
        return None
    _, offset = answers
    authority = read_records(nscount, offset)
    if authority is None:
        return None
    _, offset = authority
    additional = read_records(arcount, offset)
    if additional is None:
        return None

    return {
        "id": ident,
        "query": not bool(flags & 0x8000),
        "opcode": (flags >> 11) & 0x0F,
        "rcode": flags & 0x0F,
        "flags": {
            "qr": bool(flags & 0x8000),
            "aa": bool(flags & 0x0400),
            "tc": bool(flags & 0x0200),
            "rd": bool(flags & 0x0100),
            "ra": bool(flags & 0x0080),
        },
        "questions": questions,
        "answers": answers[0],
        "authority": authority[0],
        "additional": additional[0],
    }


def _normalise_ports(ports: object) -> frozenset[int]:
    if isinstance(ports, (str, bytes)) or not isinstance(ports, Iterable):
        raise ValidationError("ports must be an iterable of integers")
    result = set()
    for value in ports:
        if isinstance(value, bool) or not isinstance(value, int) or not 0 < value < 65536:
            raise ValidationError("ports must contain integers between 1 and 65535")
        result.add(value)
    if not result:
        raise ValidationError("ports must not be empty")
    return frozenset(result)


def dns_messages(
    packets: Iterable[tuple], *, ports: Iterable[int] = (53,)
) -> list[dict]:
    """Parse DNS queries and answers from UDP and TCP port-53 traffic."""
    selected = _normalise_ports(ports)
    messages: list[dict] = []
    # UDP and TCP DNS are two passes over the same input; a generator (e.g.
    # the output of iter_packets) would be exhausted by the first pass.
    checked = list(_checked(packets))
    for timestamp, _linktype, packet in checked:
        parsed = _transport(packet)
        if parsed is None or parsed[0] != 17:
            continue
        datagram, source, destination, version = parsed[1], parsed[2], parsed[3], parsed[4]
        if len(datagram) < 8:
            continue
        sport, dport = struct.unpack_from(">HH", datagram, 0)
        if sport not in selected and dport not in selected:
            continue
        dns = _parse_dns(datagram[8:])
        if dns is None:
            continue
        flow, _endpoint_a, _endpoint_b, _direction = _identify(
            source, sport, destination, dport, version
        )
        messages.append(
            {
                **dns,
                "timestamp": timestamp,
                "transport": "udp",
                "flow": flow,
                "source": _pcap._address(source, version),
                "destination": _pcap._address(destination, version),
                "source_port": sport,
                "destination_port": dport,
            }
        )

    for stream in _tcp_streams(checked):
        if stream["sport"] not in selected and stream["dport"] not in selected:
            continue
        data = stream["data"]
        offset = 0
        while offset + 2 <= len(data):
            length = struct.unpack_from(">H", data, offset)[0]
            if length < 12 or offset + 2 + length > len(data):
                break
            dns = _parse_dns(data[offset + 2 : offset + 2 + length])
            if dns is not None:
                source_address, source_port = stream["source"].rsplit(":", 1)
                destination_address, destination_port = stream["destination"].rsplit(
                    ":", 1
                )
                messages.append(
                    {
                        **dns,
                        "timestamp": stream["timestamp"],
                        "transport": "tcp",
                        "flow": stream["flow"],
                        "source": source_address,
                        "destination": destination_address,
                        "source_port": int(source_port),
                        "destination_port": int(destination_port),
                    }
                )
            offset += 2 + length
    messages.sort(key=lambda item: (item["timestamp"], item["id"], item["transport"]))
    return messages


def dns_truncation(
    packets: Iterable[tuple], *, window_seconds: float = 60.0
) -> list[dict]:
    """Pair truncated DNS answers with later TCP fallback attempts."""
    if isinstance(window_seconds, bool) or not isinstance(window_seconds, (int, float)):
        raise ValidationError("window_seconds must be a positive number")
    window = float(window_seconds)
    if not math.isfinite(window) or not 0 < window <= _pcap.MAX_WINDOW_SECONDS:
        raise ValidationError("window_seconds is out of range")

    messages = dns_messages(packets)
    results: list[dict] = []
    for message in messages:
        if message["query"] or not message["flags"]["tc"]:
            continue
        tcp_attempts = [
            candidate
            for candidate in messages
            if candidate["transport"] == "tcp"
            and candidate["query"]
            and candidate["id"] == message["id"]
            and candidate["source"] == message["destination"]
            and candidate["destination"] == message["source"]
            and message["timestamp"]
            <= candidate["timestamp"]
            <= message["timestamp"] + window
        ]
        results.append(
            {
                "id": message["id"],
                "client": message["destination"],
                "server": message["source"],
                "truncated_at": message["timestamp"],
                "window_seconds": window,
                "questions": [question["name"] for question in message["questions"]],
                "tcp_attempts": len(tcp_attempts),
                "tcp_fallback": bool(tcp_attempts),
                "tcp_first_seen": min(
                    (item["timestamp"] for item in tcp_attempts), default=None
                ),
            }
        )
    results.sort(key=lambda item: (item["truncated_at"], item["id"]))
    return results


def dns_response_ttls(packets: Iterable[tuple]) -> dict[str, dict]:
    """Compare TTLs reported for the same DNS record across the capture."""
    groups: dict[str, list[dict]] = defaultdict(list)
    for message in dns_messages(packets):
        if message["query"]:
            continue
        for answer in message["answers"]:
            key = f"{answer['name'].lower()}/{answer['type']}"
            groups[key].append(
                {
                    "timestamp": message["timestamp"],
                    "ttl": answer["ttl"],
                    "server": message["source"],
                    "client": message["destination"],
                }
            )
    result: dict[str, dict] = {}
    for key, observations in groups.items():
        observations.sort(key=lambda item: (item["timestamp"], item["server"]))
        ttls = [item["ttl"] for item in observations]
        result[key] = {
            "observations": observations,
            "samples": len(observations),
            "first_ttl": ttls[0],
            "last_ttl": ttls[-1],
            "min_ttl": min(ttls),
            "max_ttl": max(ttls),
            "unique_ttls": sorted(set(ttls)),
            "changes": sum(1 for index in range(1, len(ttls)) if ttls[index] != ttls[index - 1]),
        }
    return {key: result[key] for key in sorted(result)}


def dns_unanswered(
    packets: Iterable[tuple], *, window_seconds: float | None = None
) -> list[dict]:
    """List DNS queries with no matching answer inside the observation window."""
    if window_seconds is not None:
        if isinstance(window_seconds, bool) or not isinstance(
            window_seconds, (int, float)
        ):
            raise ValidationError("window_seconds must be a number or None")
        window = float(window_seconds)
        if not math.isfinite(window) or window < 0 or window > _pcap.MAX_WINDOW_SECONDS:
            raise ValidationError("window_seconds is out of range")
    else:
        window = None

    messages = dns_messages(packets)
    if window is None:
        if not messages:
            return []
        window = max(item["timestamp"] for item in messages) - min(
            item["timestamp"] for item in messages
        )
    unanswered: list[dict] = []
    for message in messages:
        if not message["query"]:
            continue
        answered = any(
            candidate["timestamp"] >= message["timestamp"]
            and candidate["timestamp"] <= message["timestamp"] + window
            and not candidate["query"]
            and candidate["id"] == message["id"]
            and candidate["source"] == message["destination"]
            and candidate["destination"] == message["source"]
            and [
                (item["name"].lower(), item["type"], item["class"])
                for item in candidate["questions"]
            ]
            == [
                (item["name"].lower(), item["type"], item["class"])
                for item in message["questions"]
            ]
            for candidate in messages
        )
        if answered:
            continue
        for question in message["questions"]:
            unanswered.append(
                {
                    "timestamp": message["timestamp"],
                    "id": message["id"],
                    "name": question["name"],
                    "type": question["type"],
                    "type_name": question["type_name"],
                    "client": message["source"],
                    "server": message["destination"],
                    "transport": message["transport"],
                    "flow": message["flow"],
                }
            )
    unanswered.sort(key=lambda item: (item["timestamp"], item["id"], item["name"]))
    return unanswered


def correlate_dns(packets: Any) -> dict:
    """Pair DNS queries with answers, keyed by transaction id + question.

    ``packets`` is the same ``(timestamp, linktype, ip_packet)`` iterable used
    by :func:`dns_messages`, whose parsed messages are correlated here. A
    query and a response match when they share the transaction id and the same
    question name (case-insensitive) and type. Repeated messages with the same
    key are deduplicated, keeping the first observation. Truncated messages
    (``TC=1``) and messages without a parsable question are skipped, never
    raised on, and counted in ``counts``/``problems``.

    Returns ``matched`` pairs (with both timestamps, the response rcode and
    answer count), ``unanswered`` queries, orphan responses, their sorted
    keys and counts. Nothing is resolved or transmitted.
    """
    messages = dns_messages(packets)
    queries: dict[str, dict] = {}
    responses: dict[str, dict] = {}
    skipped = {"truncated": 0, "malformed": 0, "duplicate": 0}

    for message in messages:
        try:
            if message["flags"]["tc"]:
                skipped["truncated"] += 1
                continue
            questions = message["questions"]
            if not isinstance(questions, list) or not questions:
                skipped["malformed"] += 1
                continue
            is_query = bool(message["query"])
            entries: list[tuple[str, dict]] = []
            for question in questions:
                name = str(question["name"]).lower()
                qtype = int(question["type"])
                key = f"{int(message['id'])}:{name}/{qtype}"
                entries.append(
                    (
                        key,
                        {
                            "key": key,
                            "id": int(message["id"]),
                            "name": name,
                            "type": qtype,
                            "type_name": question.get("type_name")
                            or _DNS_TYPE_NAMES.get(qtype, f"TYPE{qtype}"),
                            "timestamp": message["timestamp"],
                            "transport": message["transport"],
                            "source": message["source"],
                            "destination": message["destination"],
                            "rcode": message["rcode"],
                            "answer_count": len(message["answers"]),
                        },
                    )
                )
        except (KeyError, TypeError, ValueError, AttributeError):
            skipped["malformed"] += 1
            continue
        target = queries if is_query else responses
        for key, entry in entries:
            if key in target:
                skipped["duplicate"] += 1
            else:
                target[key] = entry

    matched_keys = sorted(set(queries) & set(responses))
    unanswered_keys = sorted(set(queries) - set(responses))
    orphan_keys = sorted(set(responses) - set(queries))
    matched = [
        {
            "key": key,
            "id": queries[key]["id"],
            "name": queries[key]["name"],
            "type": queries[key]["type"],
            "type_name": queries[key]["type_name"],
            "query_timestamp": queries[key]["timestamp"],
            "response_timestamp": responses[key]["timestamp"],
            "response_rcode": responses[key]["rcode"],
            "answer_count": responses[key]["answer_count"],
        }
        for key in matched_keys
    ]
    problems = []
    for kind, label in (
        ("truncated", "truncated"),
        ("malformed", "malformed"),
        ("duplicate", "duplicate"),
    ):
        if skipped[kind]:
            problems.append(f"{skipped[kind]} {label} DNS message(s) skipped")
    return {
        "matched": matched,
        "unanswered": [queries[key] for key in unanswered_keys],
        "orphans": [responses[key] for key in orphan_keys],
        "keys": {
            "matched": matched_keys,
            "unanswered": unanswered_keys,
            "orphans": orphan_keys,
        },
        "counts": {
            "messages": len(messages),
            "queries": len(queries),
            "responses": len(responses),
            "matched": len(matched_keys),
            "unanswered": len(unanswered_keys),
            "orphans": len(orphan_keys),
            "duplicates": skipped["duplicate"],
            "truncated": skipped["truncated"],
            "malformed": skipped["malformed"],
        },
        "problems": problems,
    }


# TLS (G-0514 - G-0517) ----------------------------------------------------


def _tls_handshakes(packets: object) -> Iterator[dict]:
    for stream in _tcp_streams(packets):
        data = stream["data"]
        offset = 0
        pending = bytearray()
        while offset + 5 <= len(data):
            content_type = data[offset]
            record_version = struct.unpack_from(">H", data, offset + 1)[0]
            length = struct.unpack_from(">H", data, offset + 3)[0]
            if offset + 5 + length > len(data):
                break
            body = data[offset + 5 : offset + 5 + length]
            offset += 5 + length
            if content_type != 22:  # handshake
                continue
            pending.extend(body)
            while len(pending) >= 4:
                handshake_type = pending[0]
                handshake_length = int.from_bytes(pending[1:4], "big")
                if handshake_length > MAX_HANDSHAKE_BYTES:
                    pending.clear()
                    break
                if len(pending) < 4 + handshake_length:
                    break
                yield {
                    "flow": stream["flow"],
                    "direction": stream["direction"],
                    "source": stream["source"],
                    "destination": stream["destination"],
                    "timestamp": stream["timestamp"],
                    "record_version": record_version,
                    "handshake_type": handshake_type,
                    "body": bytes(pending[4 : 4 + handshake_length]),
                }
                del pending[: 4 + handshake_length]


def _version_text(value: int) -> str:
    return f"0x{value:04x}"


def _decode_oid(raw: bytes) -> str:
    if not raw:
        raise ValueError("empty OID")
    first = raw[0]
    arcs = [min(first // 40, 2), first - 40 * min(first // 40, 2)]
    value = 0
    for byte in raw[1:]:
        value = (value << 7) | (byte & 0x7F)
        if not byte & 0x80:
            arcs.append(value)
            value = 0
    if value:
        raise ValueError("truncated OID")
    return ".".join(str(arc) for arc in arcs)


def _parse_extensions(data: bytes) -> list[dict]:
    extensions: list[dict] = []
    offset = 0
    while offset + 4 <= len(data) and len(extensions) < MAX_EXTENSIONS:
        kind, length = struct.unpack_from(">HH", data, offset)
        offset += 4
        if offset + length > len(data):
            break
        value = data[offset : offset + length]
        offset += length
        item: dict = {
            "type": kind,
            "name": _TLS_EXTENSION_NAMES.get(kind, f"extension-{kind}"),
            "length": length,
        }
        if kind == 43 and length >= 3:  # first byte is the list length
            count = value[0]
            item["versions"] = [
                _version_text(struct.unpack_from(">H", value, index)[0])
                for index in range(1, min(1 + count, length - 1), 2)
            ]
        elif kind == 10 and length >= 2:  # first two bytes are the list length
            count = struct.unpack_from(">H", value, 0)[0]
            item["supported_groups"] = [
                struct.unpack_from(">H", value, index)[0]
                for index in range(2, min(2 + count, length - 1), 2)
            ]
        elif kind == 0 and length >= 5:
            list_length = struct.unpack_from(">H", value, 0)[0]
            if 2 + list_length <= len(value):
                name_length = struct.unpack_from(">H", value, 3)[0]
                if 5 + name_length <= len(value):
                    item["server_name"] = value[5 : 5 + name_length].decode(
                        "ascii", "replace"
                    )
        extensions.append(item)
    return extensions


def _parse_client_hello(body: bytes) -> dict | None:
    if len(body) < 38:
        return None
    offset = 0
    version = struct.unpack_from(">H", body, offset)[0]
    offset += 2
    random_bytes = body[offset : offset + 32]
    offset += 32
    session_length = body[offset]
    offset += 1
    if offset + session_length > len(body):
        return None
    session_id = body[offset : offset + session_length]
    offset += session_length
    if offset + 2 > len(body):
        return None
    suites_length = struct.unpack_from(">H", body, offset)[0]
    offset += 2
    if offset + suites_length > len(body) or suites_length % 2:
        return None
    suites = [
        _version_text(struct.unpack_from(">H", body, index)[0])
        for index in range(offset, offset + suites_length, 2)
    ]
    offset += suites_length
    if offset >= len(body):
        return None
    compression_length = body[offset]
    offset += 1
    if offset + compression_length > len(body):
        return None
    compression = list(body[offset : offset + compression_length])
    offset += compression_length
    extensions: list[dict] = []
    if offset + 2 <= len(body):
        extensions_length = struct.unpack_from(">H", body, offset)[0]
        offset += 2
        if offset + extensions_length <= len(body):
            extensions = _parse_extensions(body[offset : offset + extensions_length])
    return {
        "version": _version_text(version),
        "random": random_bytes.hex(),
        "session_id": session_id.hex(),
        "cipher_suites": suites,
        "cipher_suite_count": len(suites),
        "compression_methods": compression,
        "extensions": extensions,
    }


def _parse_server_hello(body: bytes) -> dict | None:
    if len(body) < 38:
        return None
    offset = 0
    version = struct.unpack_from(">H", body, offset)[0]
    offset += 2
    random_bytes = body[offset : offset + 32]
    offset += 32
    session_length = body[offset]
    offset += 1
    if offset + session_length + 3 > len(body):
        return None
    session_id = body[offset : offset + session_length]
    offset += session_length
    cipher = struct.unpack_from(">H", body, offset)[0]
    offset += 2
    compression = body[offset]
    offset += 1
    extensions: list[dict] = []
    if offset + 2 <= len(body):
        extensions_length = struct.unpack_from(">H", body, offset)[0]
        offset += 2
        if offset + extensions_length <= len(body):
            extensions = _parse_extensions(body[offset : offset + extensions_length])
    selected_version = _version_text(version)
    for extension in extensions:
        if extension["type"] == 43 and extension.get("versions"):
            selected_version = extension["versions"][0]
            break
    return {
        "version": _version_text(version),
        "selected_version": selected_version,
        "random": random_bytes.hex(),
        "session_id": session_id.hex(),
        "selected_cipher_suite": _version_text(cipher),
        "compression_method": compression,
        "extensions": extensions,
    }


def tls_hellos(packets: Iterable[tuple]) -> list[dict]:
    """Reconstruct observed TLS ClientHello and ServerHello messages."""
    results: list[dict] = []
    for handshake in _tls_handshakes(packets):
        parsed: dict | None = None
        name = ""
        if handshake["handshake_type"] == 1:
            parsed = _parse_client_hello(handshake["body"])
            name = "ClientHello"
        elif handshake["handshake_type"] == 2:
            parsed = _parse_server_hello(handshake["body"])
            name = "ServerHello"
        if parsed is None:
            continue
        results.append(
            {
                "message": name,
                "flow": handshake["flow"],
                "source": handshake["source"],
                "destination": handshake["destination"],
                "timestamp": handshake["timestamp"],
                "record_version": _version_text(handshake["record_version"]),
                **parsed,
            }
        )
    results.sort(key=lambda item: (item["timestamp"], item["flow"], item["message"]))
    return results


def tls_negotiation(packets: Iterable[tuple]) -> dict[str, dict]:
    """Report versions and cipher suites negotiated per TLS flow."""
    flows: dict[str, dict] = {}
    for hello in tls_hellos(packets):
        flow = flows.get(hello["flow"])
        if flow is None:
            flow = flows[hello["flow"]] = {
                "flow": hello["flow"],
                "client": None,
                "server": None,
            }
        key = "client" if hello["message"] == "ClientHello" else "server"
        if flow[key] is None:
            flow[key] = hello
    result: dict[str, dict] = {}
    for key, flow in flows.items():
        client, server = flow["client"], flow["server"]
        client_versions = []
        if client:
            client_versions.append(client["version"])
            for extension in client["extensions"]:
                if extension["type"] == 43:
                    client_versions.extend(extension.get("versions", []))
        result[key] = {
            "flow": key,
            "client_versions": sorted(set(client_versions)),
            "server_version": server["version"] if server else None,
            "selected_version": server["selected_version"] if server else None,
            "offered_cipher_suites": client["cipher_suites"] if client else [],
            "offered_count": client["cipher_suite_count"] if client else 0,
            "selected_cipher_suite": (
                server["selected_cipher_suite"] if server else None
            ),
            "compression_methods": client["compression_methods"] if client else [],
            "selected_compression": server["compression_method"] if server else None,
            "complete": bool(client and server),
        }
    return {key: result[key] for key in sorted(result)}


def tls_extensions(packets: Iterable[tuple]) -> dict[str, dict]:
    """List TLS extensions announced in each flow, without identity claims."""
    flows: dict[str, dict] = {}
    for hello in tls_hellos(packets):
        flow = flows.get(hello["flow"])
        if flow is None:
            flow = flows[hello["flow"]] = {
                "flow": hello["flow"],
                "client": None,
                "server": None,
                "sni": None,
            }
        side = "client" if hello["message"] == "ClientHello" else "server"
        if flow[side] is not None:
            continue
        flow[side] = hello["extensions"]
        for extension in hello["extensions"]:
            if extension.get("server_name") and flow["sni"] is None:
                flow["sni"] = extension["server_name"]
    result: dict[str, dict] = {}
    for key, flow in flows.items():
        types = sorted(
            {extension["type"] for side in ("client", "server") for extension in flow[side]}
        )
        result[key] = {
            "flow": key,
            "client_extensions": flow["client"],
            "server_extensions": flow["server"],
            "types": types,
            "names": [_TLS_EXTENSION_NAMES.get(kind, f"extension-{kind}") for kind in types],
            "observed_server_name": flow["sni"],
        }
    return {key: result[key] for key in sorted(result)}


# X.509 structural inspection ---------------------------------------------


def _der_tlv(data: bytes, offset: int) -> tuple[int, bytes, int]:
    if offset + 2 > len(data):
        raise ValueError("truncated DER header")
    tag = data[offset]
    length = data[offset + 1]
    offset += 2
    if length & 0x80:
        count = length & 0x7F
        if count == 0 or count > 4 or offset + count > len(data):
            raise ValueError("invalid DER long-form length")
        length = int.from_bytes(data[offset : offset + count], "big")
        offset += count
    if offset + length > len(data):
        raise ValueError("DER value exceeds container")
    return tag, data[offset : offset + length], offset + length


def _asn1_time(tag: int, value: bytes) -> str:
    text = value.decode("ascii")
    if tag == 0x17:
        if len(text) != 13 or not text.endswith("Z"):
            raise ValueError("invalid UTCTime")
        year = int(text[:2])
        text = f"{1900 + year if year >= 50 else 2000 + year}{text[2:]}"
        fmt = "%Y%m%d%H%M%SZ"
    elif tag == 0x18:
        fmt = "%Y%m%d%H%M%SZ"
    else:
        raise ValueError("unexpected validity time tag")
    moment = datetime.strptime(text, fmt)
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def _algorithm_oid(field: tuple[int, bytes]) -> str:
    tag, value = field
    if tag != 0x30:
        raise ValueError("expected AlgorithmIdentifier SEQUENCE")
    inner_tag, oid, _ = _der_tlv(value, 0)
    if inner_tag != 0x06:
        raise ValueError("missing algorithm OID")
    return _decode_oid(oid)


def _parse_x509(der: bytes) -> dict:
    """Validate the DER skeleton of a certificate without decoding names."""
    issues: list[str] = []
    result: dict = {
        "bytes": len(der),
        "fingerprint_sha256": hashlib.sha256(der).hexdigest(),
        "version": None,
        "serial_number": None,
        "signature_algorithm": None,
        "public_key_algorithm": None,
        "not_before": None,
        "not_after": None,
        "subject_fingerprint_sha256": None,
        "issuer_fingerprint_sha256": None,
        "extension_count": 0,
        "structural_valid": False,
        "issues": issues,
    }
    try:
        if len(der) > MAX_CERTIFICATE_BYTES:
            raise ValueError("certificate too large")
        tag, top, end = _der_tlv(der, 0)
        if tag != 0x30 or end != len(der):
            raise ValueError("certificate is not a single DER SEQUENCE")
        tag, tbs, cursor = _der_tlv(top, 0)
        if tag != 0x30:
            raise ValueError("missing tbsCertificate")
        fields: list[tuple[int, bytes]] = []
        position = 0
        while position < len(tbs):
            field_tag, value, position = _der_tlv(tbs, position)
            fields.append((field_tag, value))
        if len(fields) < 6:
            raise ValueError("tbsCertificate has too few fields")

        index = 0
        version = 0
        if fields[index][0] == 0xA0:
            inner_tag, inner, _ = _der_tlv(fields[index][1], 0)
            if inner_tag != 0x02:
                raise ValueError("invalid explicit version")
            version = int.from_bytes(inner, "big")
            index += 1
        result["version"] = f"v{version + 1}"
        if version > 2:
            issues.append("unsupported certificate version")

        serial_tag, serial_value = fields[index]
        if serial_tag != 0x02:
            raise ValueError("serial number is not an INTEGER")
        serial = int.from_bytes(serial_value, "big", signed=True)
        if serial <= 0:
            issues.append("serial number is not positive")
        result["serial_number"] = f"0x{serial:x}"
        index += 1

        tbs_signature = _algorithm_oid(fields[index])
        result["signature_algorithm"] = tbs_signature
        index += 1
        issuer = fields[index][1]
        result["issuer_fingerprint_sha256"] = hashlib.sha256(issuer).hexdigest()
        index += 1

        validity_tag, validity = fields[index]
        if validity_tag != 0x30:
            raise ValueError("invalid validity SEQUENCE")
        time_tag, not_before, time_position = _der_tlv(validity, 0)
        second_tag, not_after, _ = _der_tlv(validity, time_position)
        result["not_before"] = _asn1_time(time_tag, not_before)
        result["not_after"] = _asn1_time(second_tag, not_after)
        if result["not_before"] > result["not_after"]:
            issues.append("validity window is inverted")
        index += 1

        subject = fields[index][1]
        result["subject_fingerprint_sha256"] = hashlib.sha256(subject).hexdigest()
        index += 1

        spki_tag, spki = fields[index]
        if spki_tag != 0x30:
            raise ValueError("invalid subjectPublicKeyInfo")
        inner_tag, algorithm, _ = _der_tlv(spki, 0)
        if inner_tag != 0x30:
            raise ValueError("missing public key AlgorithmIdentifier")
        result["public_key_algorithm"] = _decode_oid(
            _der_tlv(algorithm, 0)[1]
        )
        index += 1

        if index < len(fields) and fields[index][0] in (0x81, 0x82):
            index += 1  # issuerUniqueID / subjectUniqueID
        if index < len(fields) and fields[index][0] == 0xA3:
            extensions = fields[index][1]
            ext_tag, ext_sequence, _ = _der_tlv(extensions, 0)
            if ext_tag != 0x30:
                raise ValueError("invalid extensions SEQUENCE")
            count = 0
            position = 0
            while position < len(ext_sequence) and count < MAX_EXTENSIONS:
                entry_tag, _entry, position = _der_tlv(ext_sequence, position)
                if entry_tag != 0x30:
                    raise ValueError("invalid extension entry")
                count += 1
            result["extension_count"] = count
            if version < 2:
                issues.append("extensions present in a pre-v3 certificate")

        outer_tag, signature_algorithm, trailing = _der_tlv(top, cursor)
        if outer_tag != 0x30:
            raise ValueError("invalid outer signatureAlgorithm")
        outer_signature = _algorithm_oid((outer_tag, signature_algorithm))
        if outer_signature != tbs_signature:
            issues.append("outer and tbs signature algorithms differ")
        result["signature_algorithm"] = outer_signature
        signature_tag, _signature, signature_end = _der_tlv(top, trailing)
        if signature_tag != 0x03 or signature_end != len(top):
            raise ValueError("invalid signatureValue")
    except (ValueError, IndexError, UnicodeDecodeError) as exc:
        issues.append(str(exc) or "invalid DER structure")

    result["structural_valid"] = not issues
    return result


def tls_certificates(packets: Iterable[tuple]) -> list[dict]:
    """Inspect certificates presented in TLS Certificate handshake messages."""
    results: list[dict] = []
    for handshake in _tls_handshakes(packets):
        if handshake["handshake_type"] != 11:
            continue
        body = handshake["body"]
        if len(body) < 4:
            continue
        context = body[0]
        total = int.from_bytes(body[1:4], "big")
        if total > len(body) - 4:
            continue
        offset = 4
        end = 4 + total
        certificates: list[dict] = []
        while offset + 3 <= end and len(certificates) < MAX_CERTIFICATES:
            size = int.from_bytes(body[offset : offset + 3], "big")
            offset += 3
            if size == 0 or size > MAX_CERTIFICATE_BYTES or offset + size > end:
                break
            certificates.append(_parse_x509(body[offset : offset + size]))
            offset += size
        results.append(
            {
                "flow": handshake["flow"],
                "source": handshake["source"],
                "destination": handshake["destination"],
                "timestamp": handshake["timestamp"],
                "context": context,
                "count": len(certificates),
                "certificates": certificates,
            }
        )
    results.sort(key=lambda item: (item["timestamp"], item["flow"]))
    return results
