"""Offline, passive protocol metadata extraction from captured packets.

This module implements the G-0518..G-0534 slice of the catalog on top of the
bytes an analyst already has.  It never opens a socket, injects a packet,
resolves a name, decrypts a session or attributes traffic to a person: every
result is derived from observation timestamps, addresses and cleartext
protocol fields carried by the supplied capture.

Capabilities (catalog id in parentheses):

* TLS ClientHello SNI and Encrypted ClientHello detection (G-0519, G-0520);
* certificate validity checked at the observation time (G-0518);
* HTTP/1.1 header decoding, body-size accounting and Content-Length checks
  without retaining bodies (G-0521, G-0524, G-0525);
* HTTP/2 frame and HPACK metadata reconstruction (G-0522);
* QUIC long/short-header metadata without session keys (G-0523);
* flow classification with confidence and grouping (G-0526);
* endpoint pivot tables and conversation matrices (G-0527, G-0528);
* locally rendered zone-to-zone Sankey artifacts (G-0529);
* keepalive and persistent-connection patterns (G-0530);
* DHCP transactions and observed leases (G-0531, G-0532);
* ARP duplicate replies, gratuitous announcements and address conflicts
  (G-0533, G-0534).

Only the Python standard library and sibling offline modules are used.  The
module intentionally avoids live networking: :func:`arp_analysis` is the only
entry point that takes a capture blob directly (ARP frames are link-layer and
are dropped by ``pcap_offline.iter_packets``); all other entry points take the
``(timestamp, linktype, ip_packet)`` tuples produced by that reader.
"""

from __future__ import annotations

import html
import ipaddress
import math
import struct
from collections import defaultdict
from collections.abc import Iterable, Iterator, Mapping, Sequence
from datetime import datetime, timezone
from typing import Any

from .errors import ValidationError
from .modules.x509 import CertificateError, parse_certificate
from .pcap_offline import (
    MAX_WINDOW_SECONDS,
    _address,
    _as_bytes,
    _checked_packets,
    _classic_endian,
    _flow_key,
    _layer4,
    _pcapng_endian,
    _scan_classic,
    _scan_pcapng,
    validate_pcap,
)

__all__ = [
    "arp_analysis",
    "classify_flows",
    "content_length_mismatches",
    "conversation_matrix",
    "dhcp_leases",
    "dhcp_transactions",
    "endpoint_pivot",
    "expired_certificates",
    "http2_metadata",
    "http_header_analysis",
    "persistent_connections",
    "quic_metadata",
    "sankey_zones",
    "tls_certificate_inventory",
    "tls_client_hello_observations",
]

MAX_HEADER_BYTES = 64 * 1024
MAX_HEADER_FIELDS = 128
MAX_HEADER_VALUE_BYTES = 4096
MAX_STREAM_BYTES = 1024 * 1024
MAX_TOTAL_BUFFERED_BYTES = 8 * 1024 * 1024
MAX_SEGMENTS_PER_FLOW = 4096
MAX_TLS_RECORD_BYTES = 256 * 1024
MAX_HANDSHAKE_BYTES = 512 * 1024
MAX_EXTENSIONS = 128
MAX_CIPHER_SUITES = 128
MAX_CERTIFICATES = 32
MAX_HTTP2_HEADERS = 256
MAX_HTTP2_FRAME_BYTES = 256 * 1024
MAX_DHCP_OPTIONS = 128
MAX_DHCP_TRANSACTIONS = 10000
MAX_ARP_RECORDS = 10000
MAX_ZONES = 64
MAX_PIVOT_INTERVALS = 4096
MAX_SANKEY_LINKS = 4096

_UNASSIGNED = "unassigned"
_SENSITIVE_HEADERS = frozenset(
    {
        "authorization",
        "cookie",
        "proxy-authorization",
        "set-cookie",
        "x-api-key",
    }
)
_TLS_CONTENT_TYPES = {20, 21, 22, 23, 24}
_TLS_EXTENSION_NAMES = {
    0: "server_name",
    5: "status_request",
    10: "supported_groups",
    11: "ec_point_formats",
    13: "signature_algorithms",
    16: "application_layer_protocol_negotiation",
    21: "padding",
    23: "extended_master_secret",
    43: "supported_versions",
    44: "psk_key_exchange_modes",
    45: "key_share",
    51: "key_share_legacy",
    0xFE0D: "encrypted_client_hello",
}
_DHCP_TYPES = {
    1: "DISCOVER",
    2: "OFFER",
    3: "REQUEST",
    4: "DECLINE",
    5: "ACK",
    6: "NAK",
    7: "RELEASE",
    8: "INFORM",
}
_REQUEST_METHODS = (
    b"GET",
    b"POST",
    b"PUT",
    b"HEAD",
    b"DELETE",
    b"OPTIONS",
    b"PATCH",
    b"CONNECT",
    b"TRACE",
)
_HTTP2_PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

# RFC 7541, Appendix A: (name, value) indexed by HPACK index 1..61.
_HPACK_STATIC_TABLE: tuple[tuple[str, str], ...] = (
    (":authority", ""),
    (":method", "GET"),
    (":method", "POST"),
    (":path", "/"),
    (":path", "/index.html"),
    (":scheme", "http"),
    (":scheme", "https"),
    (":status", "200"),
    (":status", "204"),
    (":status", "206"),
    (":status", "304"),
    (":status", "400"),
    (":status", "404"),
    (":status", "500"),
    ("accept-charset", ""),
    ("accept-encoding", "gzip, deflate"),
    ("accept-language", ""),
    ("accept-ranges", ""),
    ("accept", ""),
    ("access-control-allow-origin", ""),
    ("age", ""),
    ("allow", ""),
    ("authorization", ""),
    ("cache-control", ""),
    ("content-disposition", ""),
    ("content-encoding", ""),
    ("content-language", ""),
    ("content-length", ""),
    ("content-location", ""),
    ("content-range", ""),
    ("content-type", ""),
    ("cookie", ""),
    ("date", ""),
    ("etag", ""),
    ("expect", ""),
    ("expires", ""),
    ("from", ""),
    ("host", ""),
    ("if-match", ""),
    ("if-modified-since", ""),
    ("if-none-match", ""),
    ("if-range", ""),
    ("if-unmodified-since", ""),
    ("last-modified", ""),
    ("link", ""),
    ("location", ""),
    ("max-forwards", ""),
    ("proxy-authenticate", ""),
    ("proxy-authorization", ""),
    ("range", ""),
    ("referer", ""),
    ("refresh", ""),
    ("retry-after", ""),
    ("server", ""),
    ("set-cookie", ""),
    ("strict-transport-security", ""),
    ("transfer-encoding", ""),
    ("user-agent", ""),
    ("vary", ""),
    ("via", ""),
    ("www-authenticate", ""),
)


# ---------------------------------------------------------------------------
# Generic input helpers
# ---------------------------------------------------------------------------


def _observation_datetime(value: object) -> datetime:
    if value is None:
        raise ValidationError("observation_time is required")
    if isinstance(value, datetime):
        moment = value
    elif isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValidationError("observation_time must be an epoch timestamp or datetime")
    else:
        moment = float(value)
        if not math.isfinite(moment) or moment < 0:
            raise ValidationError("observation_time must be a finite, non-negative timestamp")
        try:
            moment = datetime.fromtimestamp(moment, timezone.utc)
        except (OverflowError, OSError, ValueError) as exc:
            raise ValidationError("observation_time is out of range") from exc
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc)


def _iter_frames(data: object) -> Iterator[tuple[float, int, bytes]]:
    """Yield ``(timestamp, linktype, whole link-layer frame)`` from a capture."""
    raw = _as_bytes(data)
    validate_pcap(raw)
    if raw[:4] == struct.pack(">I", 0x0A0D0D0A):
        events = _scan_pcapng(raw, _pcapng_endian(raw))
    else:
        events = _scan_classic(raw, *_classic_endian(raw))
    for event in events:
        if event[0] == "packet":
            yield event[1], event[2], event[3]


def _transport(packet: bytes) -> tuple[int, bytes, str, str] | None:
    """Return ``(ip_protocol, layer4_bytes, source_ip, destination_ip)``."""
    parsed = _layer4(packet)
    if parsed is None:
        return None
    protocol, payload, source_raw, destination_raw = parsed
    version = packet[0] >> 4
    return (
        protocol,
        payload,
        _address(source_raw, version),
        _address(destination_raw, version),
    )


def _ports(segment: bytes) -> tuple[int, int] | None:
    if len(segment) < 4:
        return None
    return struct.unpack_from(">HH", segment, 0)


def _iso(moment: float) -> str:
    try:
        return datetime.fromtimestamp(moment, timezone.utc).isoformat().replace("+00:00", "Z")
    except (OverflowError, OSError, ValueError):
        return "unknown"


# ---------------------------------------------------------------------------
# TCP reassembly (bounded; no payload is ever returned from here)
# ---------------------------------------------------------------------------


def _reassemble(
    segments: list[tuple[int, float, bytes]], cap: int
) -> tuple[bytes, bool, list[float]]:
    """Keep the first contiguous run of sequence numbers, dropping overlaps."""
    if not segments:
        return b"", False, []
    ordered = sorted(segments, key=lambda item: (item[0], item[1]))
    out = bytearray()
    stamps: list[float] = []
    truncated = False
    next_seq = ordered[0][0]
    for seq, timestamp, payload in ordered:
        if seq < next_seq:  # retransmission / overlap: keep bytes already seen
            payload = payload[next_seq - seq :]
            seq = next_seq
            if not payload:
                continue
        elif seq > next_seq:  # gap: do not fabricate missing bytes
            truncated = True
            break
        if len(out) + len(payload) > cap:
            out.extend(payload[: max(0, cap - len(out))])
            truncated = True
            break
        out.extend(payload)
        stamps.append(timestamp)
        next_seq = seq + len(payload)
    return bytes(out), truncated, stamps


def _tcp_observations(packets: Iterable[tuple]) -> dict[str, dict]:
    """Build bounded, per-direction TCP streams for metadata decoding."""
    streams: dict[str, dict] = {}
    buffered = 0
    for timestamp, _linktype, packet in _checked_packets(packets):
        parsed = _transport(packet)
        if parsed is None or parsed[0] != 6:
            continue
        segment, source, destination = parsed[1], parsed[2], parsed[3]
        ports = _ports(segment)
        if ports is None:
            continue
        header_length = (segment[12] >> 4) * 4
        if header_length < 20 or header_length > len(segment):
            continue
        flags = segment[13]
        seq, ack = struct.unpack_from(">II", segment, 4)
        body = segment[header_length:]
        key, endpoint_a, _endpoint_b = _flow_key(source, ports[0], destination, ports[1])
        direction = "forward" if f"{source}:{ports[0]}" == endpoint_a else "reverse"
        stream = streams.get(key)
        if stream is None:
            stream = streams[key] = {
                "flow": key,
                "endpoint_a": endpoint_a,
                "endpoint_b": _endpoint_b,
                "first_seen": timestamp,
                "last_seen": timestamp,
                "packets": 0,
                "syn": 0,
                "fin": 0,
                "rst": 0,
                "segments": {"forward": [], "reverse": []},
                "acks": {"forward": [], "reverse": []},
                "streams": {},
                "truncated": False,
            }
        stream["packets"] += 1
        stream["first_seen"] = min(stream["first_seen"], timestamp)
        stream["last_seen"] = max(stream["last_seen"], timestamp)
        stream["syn"] += int(bool(flags & 0x02))
        stream["fin"] += int(bool(flags & 0x01))
        stream["rst"] += int(bool(flags & 0x04))
        if body:
            if (
                len(stream["segments"][direction]) < MAX_SEGMENTS_PER_FLOW
                and buffered + len(body) <= MAX_TOTAL_BUFFERED_BYTES
            ):
                stream["segments"][direction].append((seq, timestamp, body))
                buffered += len(body)
            else:
                stream["truncated"] = True
        if not body and flags & 0x10:
            acks = stream["acks"][direction]
            if len(acks) < MAX_SEGMENTS_PER_FLOW:
                acks.append((timestamp, seq, ack))
    for stream in streams.values():
        for direction, segments in stream["segments"].items():
            raw, truncated, stamps = _reassemble(segments, MAX_STREAM_BYTES)
            stream["streams"][direction] = raw
            stream["truncated"] = stream["truncated"] or truncated
            stream.setdefault("observation_times", {})[direction] = stamps
    return {key: streams[key] for key in sorted(streams)}


def _flow_observation_time(stream: dict, direction: str = "forward") -> float:
    stamps = stream.get("observation_times", {}).get(direction) or []
    return stamps[0] if stamps else stream["first_seen"]


# ---------------------------------------------------------------------------
# TLS (G-0518, G-0519, G-0520)
# ---------------------------------------------------------------------------


def _tls_records(payload: bytes) -> list[tuple[int, tuple[int, int], bytes]]:
    records: list[tuple[int, tuple[int, int], bytes]] = []
    offset = 0
    while offset + 5 <= len(payload):
        content_type, major, minor, length = struct.unpack_from(">BBBH", payload, offset)
        offset += 5
        if (
            content_type not in _TLS_CONTENT_TYPES
            or major != 3
            or length > MAX_TLS_RECORD_BYTES
            or offset + length > len(payload)
        ):
            break
        records.append((content_type, (major, minor), payload[offset : offset + length]))
        offset += length
    return records


def _handshake_messages(records: list[tuple]) -> list[tuple[int, bytes]]:
    joined = b"".join(record[2] for record in records if record[0] == 22)
    joined = joined[:MAX_HANDSHAKE_BYTES]
    messages: list[tuple[int, bytes]] = []
    offset = 0
    while offset + 4 <= len(joined):
        kind = joined[offset]
        length = int.from_bytes(joined[offset + 1 : offset + 4], "big")
        offset += 4
        if offset + length > len(joined):
            break
        messages.append((kind, joined[offset : offset + length]))
        offset += length
    return messages


def _take_int(data: bytes, offset: int, size: int) -> tuple[int, int] | None:
    if offset + size > len(data):
        return None
    return int.from_bytes(data[offset : offset + size], "big"), offset + size


def _take_vector(data: bytes, offset: int, size_bytes: int) -> tuple[bytes, int] | None:
    length = _take_int(data, offset, size_bytes)
    if length is None:
        return None
    start = length[1]
    if start + length[0] > len(data):
        return None
    return data[start : start + length[0]], start + length[0]


def _tls_extensions(body: bytes, offset: int) -> dict[int, bytes]:
    parsed = _take_vector(body, offset, 2)
    if parsed is None:
        return {}
    blob, end = parsed
    end = min(end, len(body))
    extensions: dict[int, bytes] = {}
    position = 0
    while position + 4 <= len(blob) and len(extensions) < MAX_EXTENSIONS:
        kind, length = struct.unpack_from(">HH", blob, position)
        position += 4
        if position + length > len(blob):
            break
        extensions[kind] = blob[position : position + length]
        position += length
    return extensions


def _extension_names(extensions: Mapping[int, bytes]) -> list[dict]:
    result = []
    for kind in sorted(extensions):
        result.append(
            {
                "id": kind,
                "name": _TLS_EXTENSION_NAMES.get(kind, "unknown"),
                "length": len(extensions[kind]),
            }
        )
    return result


def _parse_server_name(blob: bytes) -> str | None:
    parsed = _take_vector(blob, 0, 2)
    if parsed is None:
        return None
    entries, _end = parsed
    offset = 0
    while offset + 3 <= len(entries):
        name_type = entries[offset]
        length = int.from_bytes(entries[offset + 1 : offset + 3], "big")
        offset += 3
        if offset + length > len(entries):
            return None
        if name_type == 0:
            try:
                return entries[offset : offset + length].decode("ascii").lower()
            except UnicodeDecodeError:
                return None
        offset += length
    return None


def _parse_supported_versions(blob: bytes) -> list[str]:
    parsed = _take_vector(blob, 0, 1)
    if parsed is None:
        return []
    versions, _end = parsed
    return [
        f"0x{int.from_bytes(versions[i : i + 2], 'big'):04x}"
        for i in range(0, len(versions) - 1, 2)
    ]


def _parse_alpn(blob: bytes) -> list[str]:
    parsed = _take_vector(blob, 0, 2)
    if parsed is None:
        return []
    entries, _end = parsed
    protocols: list[str] = []
    offset = 0
    while offset + 1 <= len(entries) and len(protocols) < 32:
        length = entries[offset]
        offset += 1
        if offset + length > len(entries):
            break
        protocols.append(entries[offset : offset + length].decode("latin-1"))
        offset += length
    return protocols


def _parse_ech(blob: bytes) -> dict | None:
    if not blob:
        return None
    info: dict[str, Any] = {"present": True, "type": blob[0], "outer": blob[0] == 0}
    position = 1
    if blob[0] == 0:  # outer_client_hello: best-effort cleartext fields
        fields = (
            ("cipher_suite", 2),
            ("kem_id", 2),
            ("key_config_id", 2),
        )
        for name, size in fields:
            value = _take_int(blob, position, size)
            if value is None:
                break
            info[name] = f"0x{value[0]:04x}" if size == 2 else value[0]
            position = value[1]
        for name in ("public_key", "enc", "payload"):
            value = _take_vector(blob, position, 2)
            if value is None:
                break
            info[f"{name}_length"] = len(value[0])
            position = value[1]
    return info


def _parse_client_hello(body: bytes) -> dict | None:
    if len(body) < 34:
        return None
    legacy_version = f"0x{int.from_bytes(body[:2], 'big'):04x}"
    position = 2 + 32  # legacy_version + random
    session = _take_vector(body, position, 1)
    if session is None:
        return None
    position = session[1]
    suites_blob = _take_vector(body, position, 2)
    if suites_blob is None:
        return None
    suites, position = suites_blob
    cipher_suites = [
        f"0x{int.from_bytes(suites[i : i + 2], 'big'):04x}"
        for i in range(0, len(suites) - 1, 2)
    ][:MAX_CIPHER_SUITES]
    compression = _take_vector(body, position, 1)
    if compression is None:
        return None
    position = compression[1]
    extensions = _tls_extensions(body, position)
    sni = _parse_server_name(extensions[0]) if 0 in extensions else None
    versions = (
        _parse_supported_versions(extensions[43]) if 43 in extensions else []
    )
    observation: dict[str, Any] = {
        "legacy_version": legacy_version,
        "session_id_length": len(session[0]),
        "cipher_suites": cipher_suites,
        "cipher_suites_total": len(suites) // 2,
        "compression_methods": list(compression[0]),
        "extensions": _extension_names(extensions),
        "sni": sni,
        "alpn": _parse_alpn(extensions[16]) if 16 in extensions else [],
        "supported_versions": versions,
        "tls13_offered": "0x0304" in versions,
        "ech": _parse_ech(extensions[0xFE0D]) if 0xFE0D in extensions else None,
    }
    observation["sni_encrypted"] = bool(observation["ech"]) or sni is None
    return observation


def _certificate_entries(body: bytes) -> list[bytes]:
    parsed = _take_vector(body, 0, 3)
    if parsed is None:
        return []
    blob, _end = parsed
    certificates: list[bytes] = []
    offset = 0
    while offset + 3 <= len(blob) and len(certificates) < MAX_CERTIFICATES:
        length = int.from_bytes(blob[offset : offset + 3], "big")
        offset += 3
        if not length or offset + length > len(blob):
            break
        certificates.append(blob[offset : offset + length])
        offset += length
    return certificates


def _tls_stream_details(packets: Iterable[tuple]) -> list[dict]:
    details = []
    for key, stream in _tcp_observations(packets).items():
        handshakes: list[tuple[int, bytes, float]] = []
        for direction, raw in stream["streams"].items():
            for kind, body in _handshake_messages(_tls_records(raw)):
                handshakes.append((kind, body, _flow_observation_time(stream, direction)))
        if not handshakes:
            continue
        details.append((stream, handshakes))
    return details


def tls_client_hello_observations(packets: Iterable[tuple]) -> list[dict]:
    """Report cleartext ClientHello metadata, SNI and ECH (G-0519/G-0520).

    ``sni`` is the outer name only: when ECH is present the real name is not
    derivable from the capture and ``sni_encrypted`` is True.  Nothing here
    decrypts a session or assigns the name to a user.
    """
    observations: list[dict] = []
    for stream, handshakes in _tls_stream_details(packets):
        for kind, body, moment in handshakes:
            if kind != 1:
                continue
            hello = _parse_client_hello(body)
            if hello is None:
                continue
            observations.append(
                {
                    "flow": stream["flow"],
                    "endpoint_a": stream["endpoint_a"],
                    "endpoint_b": stream["endpoint_b"],
                    "observed_at": _iso(moment),
                    "timestamp": moment,
                    **hello,
                }
            )
    observations.sort(key=lambda item: (item["timestamp"], item["flow"]))
    return observations


def tls_certificate_inventory(
    packets: Iterable[tuple], observation_time: object = None
) -> list[dict]:
    """Inventory certificates presented in TLS handshakes (support for G-0518)."""
    moment = _observation_datetime(observation_time) if observation_time is not None else None
    inventory: list[dict] = []
    for stream, handshakes in _tls_stream_details(packets):
        for kind, body, observed in handshakes:
            if kind != 11:
                continue
            when = moment or _observation_datetime(observed)
            for index, der in enumerate(_certificate_entries(body)):
                try:
                    parsed = parse_certificate(der, now=when)
                except CertificateError as exc:
                    inventory.append(
                        {
                            "flow": stream["flow"],
                            "observed_at": _iso(observed),
                            "index": index,
                            "parse_error": str(exc),
                            "expired": False,
                        }
                    )
                    continue
                inventory.append(
                    {
                        "flow": stream["flow"],
                        "endpoint_a": stream["endpoint_a"],
                        "endpoint_b": stream["endpoint_b"],
                        "observed_at": _iso(observed),
                        "timestamp": observed,
                        "index": index,
                        "subject_cn": parsed["subject_cn"],
                        "issuer_cn": parsed["issuer_cn"],
                        "serial": parsed["serial"],
                        "sha256": parsed["sha256"],
                        "not_before": parsed["not_before"],
                        "not_after": parsed["not_after"],
                        "days_remaining": parsed["days_remaining"],
                        "expired": parsed["expired"],
                        "not_yet_valid": parsed["not_yet_valid"],
                    }
                )
    inventory.sort(key=lambda item: (item.get("timestamp", 0), item["flow"], item["index"]))
    return inventory


def expired_certificates(
    packets: Iterable[tuple], observation_time: object = None
) -> list[dict]:
    """Certificates already expired at the recorded observation time (G-0518).

    With no explicit ``observation_time``, the timestamp of the packet that
    carried the handshake is used.  Certificates that are not yet valid are
    reported by :func:`tls_certificate_inventory`, not as expired.
    """
    return [item for item in tls_certificate_inventory(packets, observation_time) if item["expired"]]


# ---------------------------------------------------------------------------
# HTTP/1.1 (G-0521, G-0524, G-0525)
# ---------------------------------------------------------------------------


def _redact(name: str, value: str) -> str:
    return "<redacted>" if name.lower() in _SENSITIVE_HEADERS else value


def _parse_http_stream(raw: bytes, flow: str, direction: str) -> tuple[list[dict], bool]:
    messages: list[dict] = []
    truncated = False
    offset = 0
    while offset < len(raw):
        window = raw[offset : offset + MAX_HEADER_BYTES]
        end = window.find(b"\r\n\r\n")
        if end < 0:
            truncated = True
            break
        lines = window[:end].split(b"\r\n")
        if not lines or not lines[0]:
            truncated = True
            break
        start_line = lines[0].decode("latin-1", errors="replace")
        fields: dict[str, str] = {}
        field_count = 0
        for line in lines[1:]:
            if b":" not in line:
                continue
            name, value = line.split(b":", 1)
            key = name.decode("latin-1", errors="replace").strip().lower()
            if not key or key in fields:
                continue
            if field_count >= MAX_HEADER_FIELDS:
                truncated = True
                break
            field_count += 1
            text = value.decode("latin-1", errors="replace").strip()
            if len(text) > MAX_HEADER_VALUE_BYTES:
                text = text[:MAX_HEADER_VALUE_BYTES]
                truncated = True
            fields[key] = _redact(key, text)
        body_start = offset + end + 4
        remaining = len(raw) - body_start
        declared: int | None = None
        if "content-length" in fields:
            text = fields["content-length"].strip()
            if text.isdigit():
                declared = int(text)
        first = start_line.split(" ", 1)[0]
        kind = "response" if first.startswith("HTTP/") else "request"
        version = first if kind == "response" else start_line.rsplit(" ", 1)[-1]
        chunked = "chunked" in fields.get("transfer-encoding", "").lower()
        if declared is not None:
            observed = min(remaining, declared)
        elif kind == "request" and not chunked:
            # A request without Content-Length carries no body: the following
            # bytes belong to the next pipelined request, not to this one.
            observed = 0
        else:
            # Responses and chunked bodies are delimited by connection close.
            observed = remaining
        complete = declared is None or observed >= declared
        connection = fields.get("connection", fields.get("proxy-connection", "")).lower()
        persistent = "keep-alive" in connection or (
            version == "HTTP/1.1" and "close" not in connection
        )
        messages.append(
            {
                "flow": flow,
                "direction": direction,
                "kind": kind,
                "start_line": start_line[:MAX_HEADER_VALUE_BYTES],
                "headers": fields,
                "body_bytes_observed": observed,
                "content_length": declared,
                "content_length_delta": None if declared is None else observed - declared,
                "length_mismatch": declared is not None and observed != declared,
                "chunked": chunked,
                "body_complete": complete,
                "connection": connection,
                "persistent": persistent,
            }
        )
        next_offset = body_start + observed
        if next_offset <= offset:
            truncated = True
            break
        offset = next_offset
    return messages, truncated


def http_header_analysis(packets: Iterable[tuple]) -> dict:
    """Decode HTTP/1.1 headers and payload sizes without retaining bodies.

    Request/response bodies are counted and then discarded; credential-like
    header values are redacted.  Per-stream and aggregate buffers are capped,
    and any stream that hits a cap is reported in ``truncated_streams``.
    """
    messages: list[dict] = []
    summaries: dict[str, dict] = {}
    truncated_streams: list[str] = []
    for key, stream in _tcp_observations(packets).items():
        stream_messages: list[dict] = []
        for direction, raw in stream["streams"].items():
            if not raw:
                continue
            parsed, truncated = _parse_http_stream(raw, key, direction)
            if truncated or stream["truncated"]:
                truncated_streams.append(f"{key}/{direction}")
            stream_messages.extend(parsed)
        if not stream_messages:
            continue
        messages.extend(stream_messages)
        requests = [item for item in stream_messages if item["kind"] == "request"]
        responses = [item for item in stream_messages if item["kind"] == "response"]
        summaries[key] = {
            "flow": key,
            "requests": len(requests),
            "responses": len(responses),
            "header_fields": sorted({name for item in stream_messages for name in item["headers"]}),
            "persistent": any(item["persistent"] for item in stream_messages),
            "connection_values": sorted(
                {item["connection"] for item in stream_messages if item["connection"]}
            ),
            "pipelined_requests": max(0, len(requests) - len(responses)),
            "body_bytes_observed": sum(item["body_bytes_observed"] for item in stream_messages),
        }
    messages.sort(key=lambda item: (item["flow"], item["direction"]))
    return {
        "messages": messages,
        "flows": summaries,
        "truncated_streams": sorted(set(truncated_streams)),
    }


def content_length_mismatches(packets: Iterable[tuple]) -> list[dict]:
    """Messages where the announced Content-Length differs from observed bytes."""
    return [
        {
            "flow": item["flow"],
            "direction": item["direction"],
            "start_line": item["start_line"],
            "content_length": item["content_length"],
            "observed": item["body_bytes_observed"],
            "delta": item["content_length_delta"],
            "body_complete": item["body_complete"],
        }
        for item in http_header_analysis(packets)["messages"]
        if item["length_mismatch"]
    ]


# ---------------------------------------------------------------------------
# HTTP/2 (G-0522)
# ---------------------------------------------------------------------------


def _hpack_int(data: bytes, offset: int, prefix: int) -> tuple[int, int] | None:
    if offset >= len(data):
        return None
    mask = (1 << prefix) - 1
    value = data[offset] & mask
    offset += 1
    if value < mask:
        return value, offset
    shift = 0
    while offset < len(data) and shift < 56:
        byte = data[offset]
        offset += 1
        value += (byte & 0x7F) << shift
        shift += 7
        if not byte & 0x80:
            return value, offset
    return None


def _hpack_string(data: bytes, offset: int) -> tuple[bytes | None, int, bool] | None:
    if offset >= len(data):
        return None
    huffman = bool(data[offset] & 0x80)
    parsed = _hpack_int(data, offset, 7)
    if parsed is None:
        return None
    length, offset = parsed
    if offset + length > len(data):
        return None
    return (None if huffman else data[offset : offset + length]), offset + length, huffman


def _hpack_entry(index: int, dynamic: list[tuple[str, str]]) -> tuple[str, str] | None:
    """Resolve an HPACK index against the static/dynamic tables.

    A malformed block/frame may reference a dynamic-table slot that does not
    exist; return ``None`` so the caller counts the block as undecodable instead
    of raising ``IndexError`` (G-0522, W4-05-05).
    """
    table = _HPACK_STATIC_TABLE
    if index <= 0:
        return None
    if index <= len(table):
        return table[index - 1]
    position = index - len(table) - 1
    if position >= len(dynamic):
        return None
    return dynamic[position]


def _hpack_decode_ex(block: bytes) -> tuple[list[dict], bool, bool]:
    """Decode HPACK and report whether an invalid table index was seen.

    Huffman-coded literal strings are reported as ``None`` values with
    ``huffman=True``: the tool deliberately does not ship a large code table,
    and never guesses a decoded value from partial bits.  The third result is
    ``True`` when a malformed index forced the block to be discarded.
    """
    dynamic: list[tuple[str, str]] = []
    headers: list[dict] = []
    offset = 0
    huffman_seen = False
    invalid = False
    while offset < len(block) and len(headers) < MAX_HTTP2_HEADERS:
        byte = block[offset]
        if byte & 0x80:  # indexed header field
            value = _hpack_int(block, offset, 7)
            if value is None:
                break
            index, offset = value
            if index == 0:
                break
            entry = _hpack_entry(index, dynamic)
            if entry is None:
                invalid = True
                break
            headers.append(
                {"name": entry[0], "value": _redact(entry[0], entry[1]), "indexed": True}
            )
        elif byte & 0x40:  # literal with incremental indexing
            value = _hpack_int(block, offset, 6)
            if value is None:
                break
            index, offset = value
            if index:
                entry = _hpack_entry(index, dynamic)
                if entry is None:
                    invalid = True
                    break
                name = entry[0]
            else:
                parsed = _hpack_string(block, offset)
                if parsed is None:
                    break
                literal, offset, huffman = parsed
                huffman_seen = huffman_seen or huffman
                name = "" if literal is None else literal.decode("latin-1", errors="replace")
            parsed = _hpack_string(block, offset)
            if parsed is None:
                break
            literal, offset, huffman = parsed
            huffman_seen = huffman_seen or huffman
            text = "" if literal is None else literal.decode("latin-1", errors="replace")
            safe = _redact(name, text)
            headers.append({"name": name, "value": safe, "indexed": False})
            dynamic.insert(0, (name, safe))
            if len(dynamic) > MAX_HTTP2_HEADERS:
                dynamic.pop()
        else:  # literal without indexing / never indexed / table size update
            if byte & 0x20:  # dynamic table size update: no header follows
                value = _hpack_int(block, offset, 5)
                if value is None:
                    break
                offset = value[1]
                continue
            prefix = 4 if byte & 0x10 else 7
            value = _hpack_int(block, offset, prefix)
            if value is None:
                break
            index, offset = value
            if index:
                entry = _hpack_entry(index, dynamic)
                if entry is None:
                    invalid = True
                    break
                name = entry[0]
            else:
                parsed = _hpack_string(block, offset)
                if parsed is None:
                    break
                literal, offset, huffman = parsed
                huffman_seen = huffman_seen or huffman
                name = "" if literal is None else literal.decode("latin-1", errors="replace")
            parsed = _hpack_string(block, offset)
            if parsed is None:
                break
            literal, offset, huffman = parsed
            huffman_seen = huffman_seen or huffman
            text = "" if literal is None else literal.decode("latin-1", errors="replace")
            headers.append({"name": name, "value": _redact(name, text), "indexed": False})
    return headers, huffman_seen, invalid


def _hpack_decode(block: bytes) -> tuple[list[dict], bool]:
    """Public subset decoder; malformed indexes are dropped, never raised."""
    headers, huffman, _invalid = _hpack_decode_ex(block)
    return headers, huffman


def _http2_stream(raw: bytes) -> dict | None:
    if not raw.startswith(_HTTP2_PREFACE):
        return None
    result: dict[str, Any] = {
        "preface": True,
        "frames": defaultdict(int),
        "data_bytes": 0,
        "headers": [],
        "huffman_fields": 0,
        "undecodable_blocks": 0,
        "truncated": False,
    }
    offset = len(_HTTP2_PREFACE)
    pending: dict[int, bytearray] = defaultdict(bytearray)
    while offset + 9 <= len(raw):
        length = int.from_bytes(raw[offset : offset + 3], "big")
        kind = raw[offset + 3]
        flags = raw[offset + 4]
        stream_id = struct.unpack_from(">I", raw, offset + 5)[0] & 0x7FFFFFFF
        offset += 9
        if length > MAX_HTTP2_FRAME_BYTES or offset + length > len(raw):
            result["truncated"] = True
            break
        payload = raw[offset : offset + length]
        offset += length
        result["frames"][kind] += 1
        if kind == 0:  # DATA
            result["data_bytes"] += len(payload)
        elif kind in (1, 9):  # HEADERS / CONTINUATION
            if kind == 1 and flags & 0x20 and len(payload) >= 5:
                payload = payload[5:]  # optional priority fields
            block = pending[stream_id]
            block.extend(payload)
            if flags & 0x04 or len(block) > MAX_HEADER_BYTES:
                try:
                    headers, huffman, invalid = _hpack_decode_ex(bytes(block))
                except (IndexError, ValueError):
                    # Defensive: malformed blocks must never abort parsing of
                    # the whole capture (G-0522, W4-05-05).
                    headers, huffman, invalid = [], False, True
                if invalid:
                    result["undecodable_blocks"] += 1
                if len(result["headers"]) + len(headers) <= MAX_HTTP2_HEADERS:
                    result["headers"].extend(
                        {"stream_id": stream_id, **header} for header in headers
                    )
                else:
                    result["undecodable_blocks"] += 1
                result["huffman_fields"] += int(huffman)
                if len(block) > MAX_HEADER_BYTES:
                    result["undecodable_blocks"] += 1
                pending.pop(stream_id, None)
    if pending:
        result["truncated"] = True
    result["frames"] = dict(sorted(result["frames"].items()))
    return result


def http2_metadata(packets: Iterable[tuple]) -> list[dict]:
    """Reconstruct HTTP/2 frame and header metadata from cleartext streams.

    Only a cleartext preface is decoded: TLS-encrypted HTTP/2 cannot be
    inspected from headers without keys, so it is reported as ``None`` by the
    internal decoder and omitted here.  Bodies are counted as DATA bytes and
    never retained.
    """
    results: list[dict] = []
    for key, stream in _tcp_observations(packets).items():
        for direction, raw in stream["streams"].items():
            decoded = _http2_stream(raw)
            if decoded is None:
                continue
            results.append(
                {
                    "flow": key,
                    "direction": direction,
                    "observed_at": _iso(_flow_observation_time(stream, direction)),
                    **decoded,
                }
            )
    results.sort(key=lambda item: (item["flow"], item["direction"]))
    return results


# ---------------------------------------------------------------------------
# QUIC (G-0523)
# ---------------------------------------------------------------------------


def _quic_varint(data: bytes, offset: int) -> tuple[int, int] | None:
    if offset >= len(data):
        return None
    first = data[offset]
    length = 1 << (first >> 6)
    if offset + length > len(data):
        return None
    value = first & 0x3F
    for byte in data[offset + 1 : offset + length]:
        value = (value << 8) | byte
    return value, offset + length


def _quic_datagram(payload: bytes, source_port: int, destination_port: int) -> dict | None:
    if not payload:
        return None
    first = payload[0]
    if first & 0x80:  # long header
        if len(payload) < 5:
            return None
        version = payload[1:5].hex()
        packet_type = (first >> 4) & 0x03
        offset = 5
        dcid_len = payload[offset] if offset < len(payload) else 0
        offset += 1
        dcid = payload[offset : offset + dcid_len]
        offset += dcid_len
        if offset >= len(payload):
            return None
        scid_len = payload[offset]
        offset += 1
        scid = payload[offset : offset + scid_len]
        offset += scid_len
        if packet_type in (0, 3):  # Initial / Retry carry a token
            token = _quic_varint(payload, offset)
            if token is None:
                return None
            token_length = token[0]
        else:
            token_length = 0
        return {
            "form": "long",
            "version": version,
            "packet_type": {0: "initial", 1: "0-rtt", 2: "handshake", 3: "retry"}[
                packet_type
            ],
            "dcid": dcid.hex(),
            "dcid_length": len(dcid),
            "scid": scid.hex(),
            "scid_length": len(scid),
            "token_length": token_length,
            "version_negotiation": version == "00000000",
            "confidence": "high",
            "datagram_bytes": len(payload),
            "decrypted": False,
        }
    if 443 in (source_port, destination_port):  # short header heuristic
        return {
            "form": "short",
            "version": "",
            "packet_type": "1-rtt",
            "dcid": payload[1:9].hex(),
            "dcid_length": min(8, max(0, len(payload) - 1)),
            "scid": "",
            "scid_length": 0,
            "token_length": 0,
            "version_negotiation": False,
            "confidence": "medium",
            "datagram_bytes": len(payload),
            "decrypted": False,
        }
    return None


def quic_metadata(packets: Iterable[tuple]) -> list[dict]:
    """Report observable QUIC metadata only; no session keys are used."""
    results: list[dict] = []
    for timestamp, _linktype, packet in _checked_packets(packets):
        parsed = _transport(packet)
        if parsed is None or parsed[0] != 17:
            continue
        payload, source, destination = parsed[1], parsed[2], parsed[3]
        ports = _ports(payload)
        if ports is None:
            continue
        metadata = _quic_datagram(payload[8:], ports[0], ports[1])
        if metadata is None:
            continue
        key, endpoint_a, endpoint_b = _flow_key(source, ports[0], destination, ports[1])
        results.append(
            {
                "flow": key,
                "endpoint_a": endpoint_a,
                "endpoint_b": endpoint_b,
                "timestamp": timestamp,
                "observed_at": _iso(timestamp),
                **metadata,
            }
        )
    results.sort(key=lambda item: (item["timestamp"], item["flow"]))
    return results


# ---------------------------------------------------------------------------
# Classification and tabulation (G-0526, G-0527, G-0528, G-0529)
# ---------------------------------------------------------------------------


def _dns_metadata(payload: bytes) -> dict | None:
    if len(payload) < 12:
        return None
    flags = struct.unpack_from(">H", payload, 2)[0]
    counts = struct.unpack_from(">HHHH", payload, 4)
    if any(count > 512 for count in counts):
        return None
    opcode = (flags >> 11) & 0x0F
    rcode = flags & 0x0F
    offset = 12
    questions: list[str] = []
    for _ in range(min(counts[0], 8)):
        labels: list[str] = []
        for _ in range(64):
            if offset >= len(payload):
                return None
            length = payload[offset]
            offset += 1
            if length == 0:
                break
            if length & 0xC0 or offset + length > len(payload):
                return None
            labels.append(payload[offset : offset + length].decode("latin-1", errors="replace"))
            offset += length
        if offset + 4 > len(payload):
            return None
        offset += 4
        questions.append(".".join(labels))
    return {
        "opcode": opcode,
        "rcode": rcode,
        "truncated": bool(flags & 0x0200),
        "response": bool(flags & 0x8000),
        "questions": questions,
    }


def _flow_evidence(packets: Iterable[tuple]) -> dict[str, dict]:
    evidence: dict[str, dict] = {}
    for timestamp, _linktype, packet in _checked_packets(packets):
        parsed = _transport(packet)
        if parsed is None:
            continue
        protocol, payload, source, destination = parsed
        if protocol not in (6, 17):
            continue
        ports = _ports(payload)
        if ports is None:
            continue
        key, endpoint_a, endpoint_b = _flow_key(source, ports[0], destination, ports[1])
        item = evidence.setdefault(
            key,
            {
                "flow": key,
                "endpoint_a": endpoint_a,
                "endpoint_b": endpoint_b,
                "ip_protocol": protocol,
                "ports": set(),
                "signatures": set(),
                "packets": 0,
                "bytes": 0,
                "first_seen": timestamp,
                "last_seen": timestamp,
            },
        )
        item["ports"].update(ports)
        item["packets"] += 1
        item["bytes"] += len(packet)
        item["first_seen"] = min(item["first_seen"], timestamp)
        item["last_seen"] = max(item["last_seen"], timestamp)
        body = payload[20:] if protocol == 6 and len(payload) >= 20 else (payload[8:] if protocol == 17 and len(payload) >= 8 else b"")
        if body.startswith(b"\x16\x03") or body.startswith(b"\x14\x03"):
            item["signatures"].add("tls")
        if body.startswith(_HTTP2_PREFACE):
            item["signatures"].add("http2")
        if body.startswith(b"SSH-"):
            item["signatures"].add("ssh")
        if any(body.startswith(method + b" ") for method in _REQUEST_METHODS) or body.startswith(b"HTTP/1."):
            item["signatures"].add("http1")
        if protocol == 17:
            if 53 in ports and _dns_metadata(payload[8:]) is not None:
                item["signatures"].add("dns")
            if 67 in ports or 68 in ports:
                item["signatures"].add("dhcp")
            quic = _quic_datagram(payload[8:], ports[0], ports[1])
            if quic is not None:
                item["signatures"].add("quic")
    return evidence


def _classify(item: dict) -> tuple[str, str, list[str]]:
    signatures = item["signatures"]
    ports = item["ports"]
    chain = (
        ("http2", "http/2", ["http2 preface"]),
        ("http1", "http/1.1", ["http/1.1 message"]),
        ("tls", "tls", ["tls record header"]),
        ("ssh", "ssh", ["ssh banner"]),
        ("dns", "dns", ["dns header"]),
        ("dhcp", "dhcp", ["bootp cookie/port"]),
        ("quic", "quic", ["quic header"]),
    )
    for signature, label, reason in chain:
        if signature in signatures:
            return label, "high", reason
    if 443 in ports:
        return "tls-or-quic", "medium", ["well-known port 443"]
    if 80 in ports or 8080 in ports:
        return "http", "medium", ["well-known web port"]
    if 53 in ports:
        return "dns", "medium", ["well-known port 53"]
    if 22 in ports:
        return "ssh", "medium", ["well-known port 22"]
    if 67 in ports or 68 in ports:
        return "dhcp", "medium", ["well-known port 67/68"]
    if 123 in ports:
        return "ntp", "medium", ["well-known port 123"]
    return "unknown", "low", []


def classify_flows(packets: Iterable[tuple]) -> dict:
    """Group flows by identified protocol and classifier confidence (G-0526)."""
    flows: dict[str, dict] = {}
    groups: dict[str, list[str]] = defaultdict(list)
    for key, item in _flow_evidence(packets).items():
        protocol, confidence, reasons = _classify(item)
        summary = {
            "flow": key,
            "endpoint_a": item["endpoint_a"],
            "endpoint_b": item["endpoint_b"],
            "protocol": protocol,
            "confidence": confidence,
            "evidence": reasons,
            "ports": sorted(item["ports"]),
            "packets": item["packets"],
            "bytes": item["bytes"],
            "first_seen": item["first_seen"],
            "last_seen": item["last_seen"],
        }
        flows[key] = summary
        groups[f"{protocol}/{confidence}"].append(key)
    return {
        "flows": flows,
        "groups": {name: sorted(members) for name, members in sorted(groups.items())},
    }


def endpoint_pivot(packets: Iterable[tuple], interval_seconds: float = 60.0) -> dict:
    """Pivot endpoint activity into fixed time buckets (G-0527)."""
    if isinstance(interval_seconds, bool) or not isinstance(interval_seconds, (int, float)):
        raise ValidationError("interval_seconds must be a positive number")
    interval = float(interval_seconds)
    if not math.isfinite(interval) or not 0 < interval <= MAX_WINDOW_SECONDS:
        raise ValidationError(
            f"interval_seconds must be between 0 and {MAX_WINDOW_SECONDS:g}"
        )
    rows: dict[str, dict[float, dict[str, int]]] = defaultdict(lambda: defaultdict(lambda: {"packets": 0, "bytes": 0}))
    buckets: set[float] = set()
    for timestamp, _linktype, packet in _checked_packets(packets):
        parsed = _transport(packet)
        if parsed is None:
            continue
        _protocol, _payload, source, destination = parsed
        bucket = round(math.floor(timestamp / interval) * interval, 6)
        buckets.add(bucket)
        ports = _ports(_payload)
        for endpoint in (
            source,
            destination,
            f"{source}:{ports[0]}" if ports else source,
            f"{destination}:{ports[1]}" if ports else destination,
        ):
            cell = rows[endpoint][bucket]
            cell["packets"] += 1
            cell["bytes"] += len(packet)
    intervals = sorted(buckets)
    if len(intervals) > MAX_PIVOT_INTERVALS:
        raise ValidationError(f"capture exceeds {MAX_PIVOT_INTERVALS} pivot intervals")
    result = []
    for endpoint in sorted(rows):
        cells = rows[endpoint]
        result.append(
            {
                "endpoint": endpoint,
                "intervals": {bucket: dict(cells[bucket]) for bucket in intervals if bucket in cells},
                "packets": sum(cell["packets"] for cell in cells.values()),
                "bytes": sum(cell["bytes"] for cell in cells.values()),
            }
        )
    return {"interval_seconds": interval, "intervals": intervals, "rows": result}


def conversation_matrix(packets: Iterable[tuple]) -> dict:
    """Source/destination matrix with bytes, packets and duration (G-0528)."""
    pairs: dict[tuple[str, str], dict] = {}
    for timestamp, _linktype, packet in _checked_packets(packets):
        parsed = _transport(packet)
        if parsed is None:
            continue
        _protocol, _payload, source, destination = parsed
        entry = pairs.setdefault(
            (source, destination),
            {
                "source": source,
                "destination": destination,
                "packets": 0,
                "bytes": 0,
                "first_seen": timestamp,
                "last_seen": timestamp,
            },
        )
        entry["packets"] += 1
        entry["bytes"] += len(packet)
        entry["first_seen"] = min(entry["first_seen"], timestamp)
        entry["last_seen"] = max(entry["last_seen"], timestamp)
    rows = []
    for key in sorted(pairs):
        entry = dict(pairs[key])
        entry["duration"] = entry["last_seen"] - entry["first_seen"]
        rows.append(entry)
    return {
        "rows": rows,
        "sources": sorted({row["source"] for row in rows}),
        "destinations": sorted({row["destination"] for row in rows}),
    }


def _zone_index(zones: Mapping[str, Sequence[str]]) -> list[tuple[str, list]]:
    if not isinstance(zones, Mapping):
        raise ValidationError("zones must be a mapping of names to CIDR lists")
    if not 1 <= len(zones) <= MAX_ZONES:
        raise ValidationError(f"zones must contain between 1 and {MAX_ZONES} entries")
    index: list[tuple[str, list]] = []
    for name, networks in zones.items():
        if not isinstance(name, str) or not name.strip() or name == _UNASSIGNED:
            raise ValidationError("zone names must be non-empty and not 'unassigned'")
        if isinstance(networks, (str, bytes)) or not isinstance(networks, Sequence):
            raise ValidationError(f"zone {name!r} must map to a list of CIDRs")
        parsed: list = []
        for value in networks:
            if not isinstance(value, str):
                raise ValidationError(f"zone {name!r} contains a non-string CIDR")
            try:
                parsed.append(ipaddress.ip_network(value, strict=False))
            except ValueError as exc:
                raise ValidationError(f"invalid CIDR {value!r} in zone {name!r}") from exc
        index.append((name, parsed))
    return index


def _zone_of(address: str, index: list[tuple[str, list]]) -> str:
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return _UNASSIGNED
    for name, networks in index:
        for network in networks:
            if ip.version == network.version and ip in network:
                return name
    return _UNASSIGNED


def sankey_zones(packets: Iterable[tuple], zones: Mapping[str, Sequence[str]]) -> dict:
    """Aggregate traffic between declared zones and render local artifacts.

    The SVG and Mermaid strings are plain text produced in memory: no browser,
    script, server or external renderer is contacted.
    """
    index = _zone_index(zones)
    totals: dict[tuple[str, str], dict[str, int]] = defaultdict(
        lambda: {"bytes": 0, "packets": 0}
    )
    for timestamp, _linktype, packet in _checked_packets(packets):
        parsed = _transport(packet)
        if parsed is None:
            continue
        _protocol, _payload, source, destination = parsed
        pair = (_zone_of(source, index), _zone_of(destination, index))
        totals[pair]["bytes"] += len(packet)
        totals[pair]["packets"] += 1
    links = [
        {
            "source": source,
            "target": target,
            "bytes": values["bytes"],
            "packets": values["packets"],
        }
        for (source, target), values in sorted(totals.items())
    ][:MAX_SANKEY_LINKS]
    nodes = sorted({link["source"] for link in links} | {link["target"] for link in links})
    mermaid = "sankey-beta\n" + "".join(
        f"{link['source']},{link['target']},{link['bytes']}\n" for link in links
    )
    links_svg = []
    for link in links:
        source_index = nodes.index(link["source"])
        target_index = nodes.index(link["target"])
        y1 = 30 + source_index * 34
        y2 = 30 + target_index * 34
        width = max(1, min(24, link["bytes"] // 1024 or 1))
        links_svg.append(
            '<path d="M 200 {y1} C 340 {y1}, 460 {y2}, 600 {y2}" '
            'fill="none" stroke="#4c78a8" stroke-opacity="0.45" '
            'stroke-width="{width}"><title>{title}</title></path>'.format(
                y1=y1,
                y2=y2,
                width=width,
                title=html.escape(f"{link['source']} -> {link['target']}: {link['bytes']} bytes"),
            )
        )
    nodes_svg = []
    for position, name in enumerate(nodes):
        y = 30 + position * 34
        for x in (0, 600):
            nodes_svg.append(
                f'<rect x="{x}" y="{y}" width="12" height="20" fill="#333"/>'
                f'<text x="{x + 18}" y="{y + 14}" font-size="12">'
                f"{html.escape(name)}</text>"
            )
    height = max(120, 60 + len(nodes) * 34)
    svg = (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="760" height="{height}" '
        f'viewBox="0 0 760 {height}" role="img" aria-label="Volume between zones">'
        + "".join(links_svg)
        + "".join(nodes_svg)
        + "</svg>"
    )
    return {"nodes": nodes, "links": links, "mermaid": mermaid, "svg": svg}


# ---------------------------------------------------------------------------
# Keepalive / persistence (G-0530)
# ---------------------------------------------------------------------------


def persistent_connections(packets: Iterable[tuple]) -> list[dict]:
    """Detect persistent applications and TCP keepalive patterns (G-0530)."""
    parsed_packets = list(_checked_packets(packets))
    evidence = _flow_evidence(parsed_packets)
    classified = classify_flows(parsed_packets)["flows"]
    http_flows = http_header_analysis(parsed_packets)["flows"]
    results: list[dict] = []
    for key, stream in _tcp_observations(parsed_packets).items():
        http = http_flows.get(key, {})
        application = classified.get(key, {}).get("protocol", "unknown")
        probes = 0
        for acks in stream["acks"].values():
            previous: int | None = None
            for _timestamp, seq, _ack in sorted(acks):
                if previous is not None and seq == previous:
                    probes += 1
                previous = seq
        results.append(
            {
                "flow": key,
                "application": application,
                "confidence": classified.get(key, {}).get("confidence", "low"),
                "duration": stream["last_seen"] - stream["first_seen"],
                "packets": stream["packets"],
                "requests": http.get("requests", 0),
                "responses": http.get("responses", 0),
                "connection_persistent": http.get("persistent", False),
                "http_keepalive": any(
                    "keep-alive" in value for value in http.get("connection_values", [])
                ),
                "tcp_keepalive_probes": probes,
                "evidence": sorted(evidence.get(key, {}).get("signatures", set())),
            }
        )
    results.sort(key=lambda item: item["flow"])
    return results


# ---------------------------------------------------------------------------
# DHCP (G-0531, G-0532)
# ---------------------------------------------------------------------------


def _ip(raw: bytes) -> str:
    if len(raw) != 4:
        return ""
    return str(ipaddress.IPv4Address(raw))


def _dhcp_options(payload: bytes) -> dict[int, bytes]:
    if len(payload) < 240 or payload[236:240] != b"\x63\x82\x53\x63":
        return {}
    options: dict[int, bytes] = {}
    offset = 240
    while offset < len(payload) and len(options) < MAX_DHCP_OPTIONS:
        code = payload[offset]
        offset += 1
        if code == 255:
            break
        if code == 0:
            continue
        if offset >= len(payload):
            break
        length = payload[offset]
        offset += 1
        if offset + length > len(payload):
            break
        options[code] = payload[offset : offset + length]
        offset += length
    return options


def _dhcp_message(payload: bytes) -> dict | None:
    if len(payload) < 240 or payload[0] not in (1, 2):
        return None
    hlen = payload[2]  # BOOTP: op, htype, hlen, hops
    if not 1 <= hlen <= 16:
        return None
    options = _dhcp_options(payload)
    kind = options.get(53, b"")
    message_type = _DHCP_TYPES.get(kind[0], "UNKNOWN") if kind else "UNKNOWN"
    result: dict[str, Any] = {
        "op": "request" if payload[0] == 1 else "reply",
        "message_type": message_type,
        "xid": payload[4:8].hex(),
        "client_mac": ":".join(f"{byte:02x}" for byte in payload[28 : 28 + hlen]),
        "client_ip": _ip(payload[12:16]),
        "yiaddr": _ip(payload[16:20]),
        "server_ip": _ip(payload[20:24]),
        "gateway_ip": _ip(payload[24:28]),
    }
    if 51 in options and len(options[51]) == 4:
        result["lease_time"] = int.from_bytes(options[51], "big")
    else:
        result["lease_time"] = None
    if 50 in options:
        result["requested_ip"] = _ip(options[50])
    if 54 in options:
        result["server_id"] = _ip(options[54])
    if 12 in options:
        result["hostname"] = options[12].decode("latin-1", errors="replace")
    if 1 in options:
        result["subnet_mask"] = _ip(options[1])
    if 3 in options:
        result["routers"] = [_ip(options[3][i : i + 4]) for i in range(0, len(options[3]) - 3, 4)]
    if 6 in options:
        result["dns"] = [_ip(options[6][i : i + 4]) for i in range(0, len(options[6]) - 3, 4)]
    return result


def dhcp_transactions(packets: Iterable[tuple]) -> list[dict]:
    """Group DHCP Discover/Offer/Request/ACK/NAK messages by transaction (G-0531)."""
    groups: dict[tuple[str, str], dict] = {}
    for timestamp, _linktype, packet in _checked_packets(packets):
        parsed = _transport(packet)
        if parsed is None or parsed[0] != 17:
            continue
        payload = parsed[1]
        ports = _ports(payload)
        if ports is None or 67 not in ports and 68 not in ports:
            continue
        message = _dhcp_message(payload[8:])
        if message is None:
            continue
        key = (message["xid"], message["client_mac"])
        if key not in groups and len(groups) >= MAX_DHCP_TRANSACTIONS:
            break  # stop before creating an empty (MAX+1)-th group (G-0522, W4-05-11)
        transaction = groups.setdefault(
            key,
            {
                "xid": message["xid"],
                "client_mac": message["client_mac"],
                "first_seen": timestamp,
                "last_seen": timestamp,
                "messages": [],
            },
        )
        transaction["first_seen"] = min(transaction["first_seen"], timestamp)
        transaction["last_seen"] = max(transaction["last_seen"], timestamp)
        transaction["messages"].append(
            {
                "timestamp": timestamp,
                "observed_at": _iso(timestamp),
                **message,
            }
        )
    results: list[dict] = []
    for transaction in groups.values():
        messages = sorted(transaction["messages"], key=lambda item: item["timestamp"])
        sequence = [item["message_type"] for item in messages]
        results.append(
            {
                "xid": transaction["xid"],
                "client_mac": transaction["client_mac"],
                "first_seen": transaction["first_seen"],
                "last_seen": transaction["last_seen"],
                "duration": transaction["last_seen"] - transaction["first_seen"],
                "message_types": sequence,
                "complete_dora": all(
                    name in sequence for name in ("DISCOVER", "OFFER", "REQUEST", "ACK")
                ),
                "messages": messages,
            }
        )
    results.sort(key=lambda item: (item["first_seen"], item["xid"]))
    return results


def dhcp_leases(packets: Iterable[tuple]) -> list[dict]:
    """Reconstruct observed DHCP leases from Offer/ACK messages (G-0532)."""
    leases: dict[tuple[str, str], dict] = {}
    for transaction in dhcp_transactions(packets):
        for message in transaction["messages"]:
            kind = message["message_type"]
            if kind not in ("OFFER", "ACK") or not message["yiaddr"]:
                continue
            key = (message["client_mac"], message["yiaddr"])
            lease = leases.setdefault(
                key,
                {
                    "client_mac": message["client_mac"],
                    "ip": message["yiaddr"],
                    "xid": message["xid"],
                    "offered_at": None,
                    "acknowledged_at": None,
                    "lease_time": message["lease_time"],
                    "server_id": message.get("server_id", ""),
                    "subnet_mask": message.get("subnet_mask", ""),
                    "routers": message.get("routers", []),
                    "dns": message.get("dns", []),
                    "state": "offered" if kind == "OFFER" else "acknowledged",
                    "renewals": 0,
                },
            )
            if kind == "OFFER" and lease["offered_at"] is None:
                lease["offered_at"] = message["timestamp"]
            if kind == "ACK":
                if lease["acknowledged_at"] is not None:
                    lease["renewals"] += 1
                lease["acknowledged_at"] = message["timestamp"]
                lease["state"] = "acknowledged"
                for field in ("lease_time", "server_id", "subnet_mask", "routers", "dns"):
                    if message.get(field) not in (None, "", []):
                        lease[field] = message[field]
    results: list[dict] = []
    for lease in leases.values():
        start = lease["acknowledged_at"]
        if start is None:
            start = lease["offered_at"]
        lease["start"] = start
        lease["end"] = (
            start + lease["lease_time"]
            if start is not None and lease["lease_time"] is not None
            else None
        )
        lease["start_iso"] = _iso(start) if start is not None else ""
        lease["end_iso"] = _iso(lease["end"]) if lease["end"] is not None else ""
        results.append(lease)
    results.sort(key=lambda item: (item["start"] if item["start"] is not None else 0, item["ip"]))
    return results


# ---------------------------------------------------------------------------
# ARP (G-0533, G-0534)
# ---------------------------------------------------------------------------


def _arp_from_frame(frame: bytes, linktype: int) -> dict | None:
    if linktype == 1:  # Ethernet, with optional VLAN tags
        if len(frame) < 14:
            return None
        ethertype, offset = struct.unpack_from(">H", frame, 12)[0], 14
        while ethertype in (0x8100, 0x88A8, 0x9100) and offset + 4 <= len(frame):
            ethertype = struct.unpack_from(">H", frame, offset + 2)[0]
            offset += 4
        if ethertype != 0x0806:
            return None
        arp = frame[offset:]
    elif linktype == 0:  # NULL: family 6 means ARP; pcap may be either endian
        if len(frame) < 8:
            return None
        family_be = struct.unpack_from(">I", frame, 0)[0]
        family_le = struct.unpack_from("<I", frame, 0)[0]
        if 6 not in (family_be, family_le):
            return None
        arp = frame[4:]
    else:
        return None
    if len(arp) < 28:
        return None
    htype, ptype, hlen, plen, opcode = struct.unpack_from(">HHBBH", arp, 0)
    if htype != 1 or ptype != 0x0800 or hlen != 6 or plen != 4:
        return None
    sha = ":".join(f"{byte:02x}" for byte in arp[8:14])
    spa = _ip(arp[14:18])
    tha = ":".join(f"{byte:02x}" for byte in arp[18:24])
    tpa = _ip(arp[24:28])
    return {
        "opcode": "reply" if opcode == 2 else "request" if opcode == 1 else str(opcode),
        "sender_mac": sha,
        "sender_ip": spa,
        "target_mac": tha,
        "target_ip": tpa,
        "broadcast": tha == "ff:ff:ff:ff:ff:ff",
        # An announcement repeats its own IP in the target field; a probe asks
        # for an IP while still claiming 0.0.0.0 as the sender (RFC 5227).
        "gratuitous": spa == tpa or (opcode == 1 and spa == "0.0.0.0" and tpa != "0.0.0.0"),
    }


def arp_analysis(data: object) -> dict:
    """Analyse ARP requests/replies and flag duplicate or conflicting answers.

    Only Ethernet (with VLAN tags) and NULL link-layer frames are inspected;
    other link types are skipped.  ``gratuitous`` covers announcements and
    probe requests; ``conflicts`` groups one IP announced by different MACs.
    """
    records: list[dict] = []
    for timestamp, linktype, frame in _iter_frames(data):
        parsed = _arp_from_frame(frame, linktype)
        if parsed is None:
            continue
        records.append({"timestamp": timestamp, "observed_at": _iso(timestamp), **parsed})
        if len(records) > MAX_ARP_RECORDS:
            raise ValidationError(f"capture exceeds {MAX_ARP_RECORDS} ARP records")
    replies: dict[tuple[str, str], list[dict]] = defaultdict(list)
    announcements: dict[str, dict[str, list[dict]]] = defaultdict(lambda: defaultdict(list))
    for record in records:
        if record["opcode"] == "reply":
            replies[(record["sender_ip"], record["sender_mac"])].append(record)
        if (
            record["gratuitous"]
            and record["sender_ip"] != "0.0.0.0"
            and record["sender_ip"] == record["target_ip"]
        ):
            # Both gratuitous requests and replies announce the sender's IP.
            announcements[record["sender_ip"]][record["sender_mac"]].append(record)
    duplicate_replies = []
    for (sender_ip, sender_mac), items in sorted(replies.items()):
        targets = {item["target_mac"] for item in items}
        if len(items) > 1 or len(targets) > 1:
            duplicate_replies.append(
                {
                    "sender_ip": sender_ip,
                    "sender_mac": sender_mac,
                    "count": len(items),
                    "targets": sorted(targets),
                    "timestamps": sorted(item["timestamp"] for item in items),
                }
            )
    gratuitous = sorted(
        (record for record in records if record["gratuitous"]),
        key=lambda item: (item["timestamp"], item["sender_ip"]),
    )
    conflicts = []
    for address, by_mac in sorted(announcements.items()):
        if len(by_mac) > 1:
            conflicts.append(
                {
                    "ip": address,
                    "macs": sorted(by_mac),
                    "announcements": sum(len(items) for items in by_mac.values()),
                    "first_seen": min(
                        item["timestamp"]
                        for items in by_mac.values()
                        for item in items
                    ),
                }
            )
    return {
        "frames": records,
        "duplicate_replies": duplicate_replies,
        "gratuitous": gratuitous,
        "conflicts": conflicts,
    }
