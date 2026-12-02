"""Bounded PCAP/PCAPNG triage for File Intelligence.

Capture framing and validation live in :mod:`garbage_intel.pcap_offline`; this
module only inspects already-validated IP packets for protocol counts and the
bounded DNS, TLS SNI and HTTP Host names useful during triage. The optional C
engine returns the same shape and falls back to this Python path.

Nothing here opens a socket, replays a packet or transmits traffic.
"""

from __future__ import annotations

import struct
from datetime import datetime, timezone
from typing import Any

from .. import native
from ..pcap_offline import iter_packets, validate_pcap

_MAX_NAMES = 192
_MAX_DNS_QUESTIONS = 16
_MAX_LABELS = 32
_MAX_NAME = 192


def _u16(data: bytes, offset: int, little: bool = True) -> int | None:
    if offset < 0 or offset + 2 > len(data):
        return None
    return struct.unpack_from("<H" if little else ">H", data, offset)[0]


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
        text = value.decode("ascii", errors="ignore").strip().lower()[: _MAX_NAME - 1]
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
        return [
            {
                "kind": kind_names.get(kind, "other"),
                "value": value,
                **({"qtype": aux} if kind == 1 else {}),
            }
            for (kind, aux, value) in sorted(
                self.items, key=lambda item: (item[0], item[2], item[1])
            )
        ]


def _parse_dns(names: _Names, payload: bytes) -> None:
    if len(payload) < 12:
        return
    questions = _u16(payload, 4, False)
    if not questions:
        return
    offset = 12
    for _ in range(min(questions, _MAX_DNS_QUESTIONS)):
        labels: list[str] = []
        for _ in range(_MAX_LABELS):
            if offset >= len(payload):
                return
            length = payload[offset]
            offset += 1
            if length == 0:
                break
            if length & 0xC0 or length > 63 or offset + length > len(payload):
                return
            labels.append(payload[offset : offset + length].decode("ascii", "ignore"))
            offset += length
        if offset + 2 > len(payload) or not labels:
            return
        qtype = _u16(payload, offset, False) or 0
        names.add(1, ".".join(labels).encode("ascii", "ignore"), qtype)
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
    value = limit[start + 6 :].split(b"\r\n", 1)[0].strip()
    if value:
        names.add(3, value)


def _transport(names: _Names, protocol: int, payload: bytes, counts: dict[str, int]) -> None:
    source = destination = 0
    offset = 0
    if protocol == 6:
        counts["tcp"] += 1
        if len(payload) < 20:
            return
        source, destination = struct.unpack_from(">HH", payload, 0)
        offset = (payload[12] >> 4) * 4
        if offset < 20 or offset > len(payload):
            return
    elif protocol == 17:
        counts["udp"] += 1
        if len(payload) < 8:
            return
        source, destination = struct.unpack_from(">HH", payload, 0)
        offset = 8
    elif protocol in {1, 58}:
        counts["icmp"] += 1
        return
    else:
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


def _ip_payload(names: _Names, packet: bytes, counts: dict[str, int]) -> None:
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
        _transport(names, packet[9], packet[header_length:], counts)
    elif version == 6:
        if len(packet) < 40:
            return
        counts["ipv6"] += 1
        next_header = packet[6]
        offset = 40
        guard = 0
        while guard < 8 and next_header in {0, 43, 44, 60}:
            if offset + 8 > len(packet):
                return
            length = 8 if next_header == 44 else (packet[offset + 1] + 1) * 8
            next_header = packet[offset]
            offset += length
            if offset > len(packet):
                return
            guard += 1
        _transport(names, next_header, packet[offset:], counts)


def _python_scan(data: bytes) -> dict[str, Any]:
    report = validate_pcap(data)
    counts = {"ipv4": 0, "ipv6": 0, "tcp": 0, "udp": 0, "icmp": 0}
    names = _Names()
    first: float = 0.0
    last: float = 0.0
    for timestamp, _linktype, packet in iter_packets(data):
        if not first:
            first = timestamp
        last = timestamp
        _ip_payload(names, packet, counts)
    return {
        "engine": "python-fallback",
        "format": report["format"],
        "link_type": report["linktypes"][0] if report["linktypes"] else 0,
        "packet_count": report["packets"],
        "captured_bytes": len(data),
        "protocols": counts,
        "names": names.payload(),
        "first_timestamp": _timestamp(first),
        "last_timestamp": _timestamp(last),
        "truncated": False,
        "names_truncated": names.truncated,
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
        return native_result
    return _python_scan(data)
