"""Bounded PCAP/PCAPNG triage for File Intelligence.

Capture framing and validation live in :mod:`garbage_intel.pcap_offline`; this
module only inspects already-validated IP packets for protocol counts and the
bounded DNS, TLS SNI and HTTP Host names useful during triage. The optional C
engine returns the same shape and falls back to this Python path.

Nothing here opens a socket, replays a packet or transmits traffic.
"""

from __future__ import annotations

import ipaddress
import struct
from datetime import datetime, timezone
from typing import Any

from .. import native
from ..pcap_offline import ip_packet, iter_frames, iter_packets, validate_pcap

_MAX_NAMES = 192
_MAX_FLOWS = 256
_PROTOCOL_NAMES = {1: "icmp", 6: "tcp", 17: "udp", 58: "icmpv6"}
_MAX_DNS_QUESTIONS = 16
_MAX_LABELS = 32
_MAX_NAME = 192
_MAX_EXTENSION_HEADERS = 8


def _u16(data: bytes, offset: int, little: bool = True) -> int | None:
    if offset < 0 or offset + 2 > len(data):
        return None
    return struct.unpack_from("<H" if little else ">H", data, offset)[0]


class _Flows:
    """Directional conversations, kept in first-seen order like the C pass."""

    def __init__(self) -> None:
        self.items: dict[tuple[int, int, str, str, int, int], dict[str, int]] = {}
        self.truncated = False

    def add(
        self,
        family: int,
        protocol: int,
        source: str,
        destination: str,
        source_port: int,
        destination_port: int,
        total_bytes: int,
    ) -> None:
        key = (family, protocol, source, destination, source_port, destination_port)
        entry = self.items.get(key)
        if entry is not None:
            entry["packets"] += 1
            entry["bytes"] += total_bytes
            return
        if len(self.items) >= _MAX_FLOWS:
            self.truncated = True
            return
        self.items[key] = {"packets": 1, "bytes": total_bytes}

    def payload(self) -> list[dict[str, Any]]:
        rows = [
            _flow_row(family, protocol, source, destination, source_port,
                      destination_port, counts["packets"], counts["bytes"])
            for (family, protocol, source, destination, source_port,
                 destination_port), counts in self.items.items()
        ]
        return _sort_flows(rows)


def _flow_row(
    family: int,
    protocol: int,
    source: str,
    destination: str,
    source_port: int,
    destination_port: int,
    packets: int,
    total_bytes: int,
) -> dict[str, Any]:
    return {
        "family": family,
        "protocol": _PROTOCOL_NAMES.get(protocol, f"ip-{protocol}"),
        "source": source,
        "destination": destination,
        "source_port": source_port,
        "destination_port": destination_port,
        "packets": packets,
        "bytes": total_bytes,
    }


def _sort_flows(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Heaviest first; the remaining keys make the order deterministic."""
    rows.sort(
        key=lambda item: (
            -item["bytes"],
            -item["packets"],
            item["source"],
            item["source_port"],
            item["destination"],
            item["destination_port"],
            item["protocol"],
        )
    )
    return rows


def _timestamp(value: float) -> str | None:
    if not value:
        return None
    try:
        return datetime.fromtimestamp(value, tz=timezone.utc).isoformat()
    except (OverflowError, OSError, ValueError):
        return None


class _Names:
    def __init__(self) -> None:
        self.items: dict[tuple[int, int, str], str] = {}
        self.truncated = False

    def add(self, kind: int, value: bytes, aux: int = 0) -> None:
        # Same rules as add_name/lower_copy in native/c/pcap.c: a name that
        # does not fit the 192-byte slot is dropped, and the text stops at the
        # first byte outside printable ASCII.
        if not value or len(value) >= _MAX_NAME:
            return
        end = 0
        while end < len(value) and 0x20 <= value[end] <= 0x7E:
            end += 1
        text = value[:end].decode("ascii").lower()
        if not text:
            return
        key = (kind, aux, text)
        if key in self.items:
            return
        if len(self.items) >= _MAX_NAMES:
            self.truncated = True
            return
        self.items[key] = text

    def payload(self) -> list[dict[str, Any]]:
        kind_names = {1: "dns", 2: "tls_sni", 3: "http_host"}
        items = [
            {
                "kind": kind_names.get(kind, "other"),
                "value": value,
                **({"qtype": aux} if kind == 1 else {}),
            }
            for (kind, aux, value) in self.items
        ]
        # Same order as native.pcap_scan, so both engines list names alike.
        items.sort(key=lambda item: (item["kind"], item["value"], item.get("qtype", 0)))
        return items


def _parse_dns(names: _Names, payload: bytes) -> None:
    if len(payload) < 12:
        return
    questions = _u16(payload, 4, False)
    if not questions:
        return
    offset = 12
    for _ in range(min(questions, _MAX_DNS_QUESTIONS)):
        labels: list[bytes] = []
        size = 0
        for _ in range(_MAX_LABELS):
            if offset >= len(payload):
                return
            length = payload[offset]
            offset += 1
            if length == 0:
                break
            if length & 0xC0 or length > 63 or offset + length > len(payload):
                return
            size += length + (1 if labels else 0)
            if size >= _MAX_NAME:
                return  # the C pass stops at a name longer than its slot
            labels.append(payload[offset : offset + length])
            offset += length
        if offset + 2 > len(payload) or not labels:
            return
        qtype = _u16(payload, offset, False) or 0
        names.add(1, b".".join(labels), qtype)
        offset += 4


def _parse_tls(names: _Names, payload: bytes) -> None:
    if len(payload) < 6 or payload[0] != 0x16 or payload[1] != 0x03:
        return
    cursor = 5
    if cursor + 4 > len(payload) or payload[cursor] != 1:
        return
    cursor += 4
    if cursor + 2 + 32 + 1 > len(payload):
        return
    cursor += 2 + 32
    cursor += 1 + payload[cursor]
    if cursor + 2 > len(payload):
        return
    cipher_length = _u16(payload, cursor, False) or 0
    cursor += 2 + cipher_length
    if cursor + 1 > len(payload):
        return
    cursor += 1 + payload[cursor]
    if cursor + 2 > len(payload):
        return
    extensions_length = _u16(payload, cursor, False) or 0
    cursor += 2
    end = min(len(payload), cursor + extensions_length)
    while cursor + 4 <= end:
        kind = _u16(payload, cursor, False) or 0
        size = _u16(payload, cursor + 2, False) or 0
        extension_end = cursor + 4 + size
        cursor += 4
        if extension_end > end:
            break
        if kind == 0 and cursor + 2 <= extension_end:
            list_length = _u16(payload, cursor, False) or 0
            item = cursor + 2
            item_end = min(extension_end, item + list_length)
            while item + 3 <= item_end:
                name_type = payload[item]
                name_length = _u16(payload, item + 1, False) or 0
                item += 3
                if item + name_length > item_end:
                    break
                if name_type == 0 and name_length:
                    names.add(2, payload[item : item + name_length])
                item += name_length
        cursor = extension_end


def _parse_http(names: _Names, payload: bytes) -> None:
    if not payload.startswith(
        (b"GET ", b"POST ", b"HEAD ", b"PUT ", b"OPTIONS ", b"CONNECT ", b"PATCH ", b"DELETE ")
    ):
        return
    limit = payload[:4096]
    start = limit.lower().find(b"\nhost:")
    if start == -1:
        return
    # As parse_http in C: skip blanks after the colon, stop at CR or LF.
    cursor = start + 6
    while cursor < len(limit) and limit[cursor] in b" \t":
        cursor += 1
    end = cursor
    while end < len(limit) and limit[end] not in b"\r\n":
        end += 1
    if end > cursor:
        names.add(3, limit[cursor:end])


def _transport(
    names: _Names,
    flows: _Flows,
    family: int,
    source_address: str,
    destination_address: str,
    protocol: int,
    payload: bytes,
    counts: dict[str, int],
    datagram_bytes: int,
) -> None:
    source = destination = 0
    offset = 0
    if protocol == 6 and len(payload) >= 20:
        source, destination = struct.unpack_from(">HH", payload, 0)
        offset = (payload[12] >> 4) * 4
        if offset < 20 or offset > len(payload):
            offset = 0
    elif protocol == 17 and len(payload) >= 8:
        source, destination = struct.unpack_from(">HH", payload, 0)
        offset = 8
    flows.add(
        family,
        protocol,
        source_address,
        destination_address,
        source,
        destination,
        datagram_bytes,
    )
    if protocol == 6:
        counts["tcp"] += 1
        if not offset:
            return
    elif protocol == 17:
        counts["udp"] += 1
        if not offset:
            return
    elif protocol in {1, 58}:
        counts["icmp"] += 1
        return
    else:
        return
    if offset >= len(payload):
        return
    data = payload[offset:]
    if 53 in {source, destination}:
        _parse_dns(names, data)
    if protocol == 6 and (
        443 in {source, destination}
        or (len(data) > 2 and data[0] == 0x16 and data[1] == 0x03)
    ):
        _parse_tls(names, data)
    if protocol == 6 and {source, destination} & {80, 8080, 8000, 3128}:
        _parse_http(names, data)


def _fragment_counts() -> dict[str, int]:
    """Per-capture fragment tallies, matching the native summary fields."""
    return {"first": 0, "later": 0}


def _ipv6_layer4(packet: bytes) -> tuple[int, int, bool, bool] | None:
    """Walk IPv6 extension headers.

    Returns ``(next_header, offset, later_fragment, more_fragments)`` or None
    when the chain is truncated. ``later_fragment`` marks a packet that starts
    at a non-zero fragment offset, which carries no transport header.
    """
    next_header = packet[6]
    offset = 40
    later_fragment = False
    more_fragments = False
    guard = 0
    while guard < _MAX_EXTENSION_HEADERS and next_header in {0, 43, 44, 60}:
        if offset + 8 > len(packet):
            return None
        if next_header == 44:
            fragment = _u16(packet, offset + 2, False) or 0
            if fragment & 0xFFF8:
                later_fragment = True
            elif fragment & 0x0001:
                more_fragments = True
            length = 8
        else:
            length = (packet[offset + 1] + 1) * 8
        next_header = packet[offset]
        offset += length
        if offset > len(packet):
            return None
        guard += 1
    return next_header, offset, later_fragment, more_fragments


def _ip_payload(
    names: _Names,
    flows: _Flows,
    packet: bytes,
    counts: dict[str, int],
    fragments: dict[str, int],
) -> None:
    if not packet:
        return
    version = packet[0] >> 4
    if version == 4:
        if len(packet) < 20:
            return
        header_length = (packet[0] & 0x0F) * 4
        if header_length < 20 or header_length > len(packet):
            return
        counts["ipv4"] += 1
        flags_fragment = _u16(packet, 6, False) or 0
        if flags_fragment & 0x1FFF:
            # Only the first fragment carries a transport header; inventing
            # ports for the rest would add conversations that never existed.
            fragments["later"] += 1
            return
        if flags_fragment & 0x2000:
            fragments["first"] += 1
        _transport(
            names,
            flows,
            4,
            str(ipaddress.IPv4Address(packet[12:16])),
            str(ipaddress.IPv4Address(packet[16:20])),
            packet[9],
            packet[header_length:],
            counts,
            len(packet),
        )
    elif version == 6:
        if len(packet) < 40:
            return
        counts["ipv6"] += 1
        layer4 = _ipv6_layer4(packet)
        if layer4 is None:
            return
        next_header, offset, later_fragment, more_fragments = layer4
        if later_fragment:
            fragments["later"] += 1
            return
        if more_fragments:
            fragments["first"] += 1
        _transport(
            names,
            flows,
            6,
            str(ipaddress.IPv6Address(packet[8:24])),
            str(ipaddress.IPv6Address(packet[24:40])),
            next_header,
            packet[offset:],
            counts,
            len(packet),
        )


def _python_fallback_flows(data: bytes) -> tuple[list[dict[str, Any]], bool]:
    """Conversations from the reference reader, used when C lacks the symbol."""
    flows = _Flows()
    counts = {"ipv4": 0, "ipv6": 0, "tcp": 0, "udp": 0, "icmp": 0}
    fragments = _fragment_counts()
    for _timestamp, _linktype, packet in iter_packets(data, include_fragments=True):
        _ip_payload(_Names(), flows, packet, counts, fragments)
    return flows.payload(), flows.truncated


def _python_scan(data: bytes) -> dict[str, Any]:
    report = validate_pcap(data)
    counts = {"ipv4": 0, "ipv6": 0, "tcp": 0, "udp": 0, "icmp": 0}
    names = _Names()
    flows = _Flows()
    fragments = _fragment_counts()
    first: float = 0.0
    last: float = 0.0
    seen = False
    # Every frame sets the time span, IP or not, as in the C pass.
    for timestamp, linktype, frame in iter_frames(data):
        if not seen:
            first, seen = timestamp, True
        last = timestamp
        packet = ip_packet(frame, linktype, keep_fragments=True)
        if packet is not None:
            _ip_payload(names, flows, packet, counts, fragments)
    return {
        "engine": "python-fallback",
        "format": report["format"],
        # The first interface's LinkType, like the C pass (not the lowest).
        "link_type": report["interfaces"][0]["linktype"] if report["interfaces"] else 0,
        "packet_count": report["packets"],
        "captured_bytes": len(data),
        "protocols": counts,
        "fragments": fragments,
        "names": names.payload(),
        "first_timestamp": _timestamp(first),
        "last_timestamp": _timestamp(last),
        "truncated": False,
        "names_truncated": names.truncated,
        "flows": flows.payload(),
        "flows_truncated": flows.truncated,
        "flows_engine": "python-fallback",
        "detail": (
            f"{report['format']}, {report['endianness']}-endian, "
            f"{report['sections']} section(s), {len(report['interfaces'])} interface(s)"
        ),
    }


def scan_capture(data: bytes) -> dict[str, Any]:
    """Return bounded capture triage, using C when available.

    The reference reader validates the capture before either backend reports
    facts, so a malformed block is rejected consistently instead of being
    partially accepted by the native fast path.
    """
    native_result = native.pcap_scan(data)
    if native_result is not None:
        validate_pcap(data)
        native_flows = native.pcap_flows(data)
        if native_flows is not None:
            native_result["flows"] = _sort_flows(
                [
                    _flow_row(
                        item["family"],
                        item["protocol"],
                        item["source"],
                        item["destination"],
                        item["source_port"],
                        item["destination_port"],
                        item["packets"],
                        item["bytes"],
                    )
                    for item in native_flows["flows"]
                ]
            )
            native_result["flows_truncated"] = native_flows["truncated"]
            native_result["flows_engine"] = "c-native"
        else:
            rows, truncated = _python_fallback_flows(data)
            native_result["flows"] = rows
            native_result["flows_truncated"] = truncated
            native_result["flows_engine"] = "python-fallback"
        return native_result
    return _python_scan(data)
