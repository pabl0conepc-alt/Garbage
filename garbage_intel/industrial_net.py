"""Passive inventory of corporate and industrial network protocols (G-0576..G-0600).

Everything in this module reads data the operator already has: an in-memory
pcap/pcapng byte string or an exported text log.  It never opens a socket,
never sends a control command, never performs active discovery, and never
decrypts a session.  Decoders only report what was *observed*; there are no
builders for S7comm, CIP, DCP or any other control protocol.

Functions accept bytes, text, mappings or simple iterables and return plain,
JSON-ready dictionaries and lists with deterministic ordering.  A malformed
packet or log line is skipped (or reported as such) instead of aborting a whole
report.  Capture-derived findings carry the originating packet index and the
capture reference (name, SHA-256, size and format) so a reviewer can go back
to the original evidence.
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
import struct
from collections import Counter, defaultdict
from collections.abc import Iterable, Iterator, Mapping
from typing import Any

from .errors import ValidationError
from .pcap_offline import (
    _classic_endian,
    _ip_packet,
    _layer4,
    _pcapng_endian,
    _scan_classic,
    _scan_pcapng,
    validate_pcap,
)

# Hard ceilings keep hostile input from turning a local report into a memory
# denial of service.  Counts are exact; only the retained evidence is clipped.
MAX_TEXT_BYTES = 8 * 1024 * 1024
MAX_LINES = 50_000
MAX_PACKETS = 1_000_000
MAX_EVIDENCE = 200
MAX_BLOCKS = 256
MAX_ITEMS = 5_000
MAX_LINE_CLIP = 512

_PAYLOAD_KEYS = ("payload", "data", "raw", "bytes", "packet", "frame", "body")

# --- Generic helpers -------------------------------------------------------


def _bytes(value: object) -> bytes | None:
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value)
    return None


def _text(value: object) -> str:
    if isinstance(value, str):
        return value
    raw = _bytes(value)
    if raw is not None:
        return raw.decode("utf-8", errors="replace")
    return ""


def _int(value: object, default: int = 0) -> int:
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
    if isinstance(value, float) and value.is_integer():
        return int(value)
    if isinstance(value, str):
        try:
            return int(value.strip(), 0)
        except ValueError:
            try:
                return int(value.strip())
            except ValueError:
                return default
    return default


def _float(value: object, default: float = 0.0) -> float:
    if isinstance(value, bool):
        return float(value)
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        try:
            return float(value.strip())
        except ValueError:
            return default
    return default


def _clip(value: object, limit: int = MAX_LINE_CLIP) -> str:
    text = _text(value).replace("\x00", "\\0").strip()
    if len(text) > limit:
        return text[:limit] + "…"
    return text


def _hex(value: object) -> str:
    raw = _bytes(value)
    return raw.hex() if raw is not None else ""


def _mac(raw: bytes) -> str:
    return ":".join(f"{part:02x}" for part in raw[:6])


def _extract_payload(value: object) -> bytes | None:
    """Accept raw bytes, a packet mapping or a short (src, dst, ..., payload) tuple."""
    raw = _bytes(value)
    if raw is not None:
        return raw
    if isinstance(value, Mapping):
        for key in _PAYLOAD_KEYS:
            raw = _bytes(value.get(key))
            if raw is not None:
                return raw
        return None
    if isinstance(value, (tuple, list)) and value:
        for item in reversed(value):
            raw = _bytes(item)
            if raw is not None:
                return raw
    return None


def _iter_payloads(values: object) -> Iterator[bytes]:
    if values is None:
        return
    if isinstance(values, (bytes, bytearray, memoryview, Mapping)):
        values = (values,)
    try:
        iterator = iter(values)  # type: ignore[arg-type]
    except TypeError:
        return
    for item in iterator:
        raw = _extract_payload(item)
        if raw:
            yield raw


def _iter_lines(source: object) -> Iterator[tuple[int, bytes, str, bool]]:
    """Yield ``(byte_offset, raw_line, text, has_newline)`` for text sources."""
    if isinstance(source, (bytes, bytearray, memoryview)):
        raw = bytes(source)
    elif isinstance(source, str):
        raw = source.encode("utf-8", errors="replace")
    elif isinstance(source, Iterable):
        chunks: list[bytes] = []
        for item in source:
            chunk = _text(item).encode("utf-8", errors="replace")
            chunks.append(chunk if chunk.endswith(b"\n") else chunk + b"\n")
        raw = b"".join(chunks)
    else:
        return
    if len(raw) > MAX_TEXT_BYTES:
        raw = raw[:MAX_TEXT_BYTES]
    offset = 0
    for number, line in enumerate(raw.splitlines(keepends=True)):
        if number >= MAX_LINES:
            break
        has_newline = line.endswith(b"\n")
        yield offset, line, line.decode("utf-8", errors="replace").rstrip("\r\n"), has_newline
        offset += len(line)


def _kv(text: str) -> dict[str, str]:
    """Collect ``key=value`` tokens from a vendor log line."""
    found: dict[str, str] = {}
    for match in re.finditer(r"(?<![\w-])([A-Za-z][\w.-]*)=(?:\"([^\"]*)\"|'([^']*)'|([^\s,]+))", text):
        found[match.group(1).lower()] = match.group(2) or match.group(3) or match.group(4) or ""
    return found


def _first_key(mapping: Mapping[str, Any], keys: Iterable[str], default: str = "") -> str:
    for key in keys:
        value = mapping.get(key)
        if value not in (None, ""):
            return _text(value)
    return default


_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_MAC_RE = re.compile(r"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b|(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}\b")
_EMAIL_RE = re.compile(r"\b[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}\b")
_HEX_RE = re.compile(r"\b[0-9A-Fa-f]{12,}\b")
_AAA_COMMAND_RE = re.compile(r"(?i)\b(?:cmd|command)\s*=\s*[^\r\n]*")


def _normalize_mac(value: object) -> str:
    text = _text(value).strip().replace("-", ":")
    if "." in text and len(text.split(".")) == 3:
        text = ":".join(part.zfill(4) for part in text.split("."))
        # Cisco dotted notation groups two octets per hextet.
        text = ":".join(
            f"{int(part, 16) >> 8:02x}:{int(part, 16) & 0xFF:02x}"
            for part in text.split(":")
            if part
        )
    raw = re.sub(r"[^0-9A-Fa-f]", "", text)
    if len(raw) != 12:
        return ""
    return ":".join(raw[i : i + 2].lower() for i in range(0, 12, 2))


def mask_identifiers(value: object) -> str:
    """Mask IPs, MACs, e-mails, long hex tokens and ``key=value`` identities.

    Used by the AAA adapters so personal identifiers never leave a report in
    clear text.  The OUI/prefix is kept for correlation; the host part is not.
    """
    text = _text(value)
    text = _EMAIL_RE.sub(lambda m: "***@" + m.group(0).split("@", 1)[1], text)
    text = _MAC_RE.sub(lambda m: _normalize_mac(m.group(0))[:8] + ":**:**:**" if _normalize_mac(m.group(0)) else "**:**:**:**:**:**", text)
    def _mask_ip(match: re.Match[str]) -> str:
        candidate = match.group(0)
        try:
            ipaddress.IPv4Address(candidate)
        except ValueError:
            return candidate
        return ".".join(candidate.split(".")[:3] + ["***"])

    text = _IPV4_RE.sub(_mask_ip, text)
    text = _HEX_RE.sub(lambda m: m.group(0)[:4] + "…", text)
    keys = (
        "user", "username", "userid", "account", "name", "session", "session_id",
        "session-id", "calling_station_id", "nas_identifier", "common_name", "peer",
        "cmd", "command",
    )
    for key in keys:
        text = re.sub(
            rf"(?i)\b({re.escape(key)}\s*[=:]\s*)(\S+)",
            lambda m: m.group(1) + "***",
            text,
        )
    return text


# --- Capture frame access --------------------------------------------------


def iter_frames(capture: object) -> Iterator[dict[str, Any]]:
    """Yield raw link-layer frames from a validated pcap/pcapng byte string.

    Each frame is ``{index, timestamp, linktype, frame, ethertype, src_mac,
    dst_mac}``.  The capture is fully validated before the first frame is
    yielded; malformed captures raise :class:`ValidationError`.
    """
    raw = _bytes(capture)
    if raw is None:
        raise ValidationError("capture must be bytes")
    report = validate_pcap(raw)
    if report["format"] == "pcap":
        endian, nanoseconds = _classic_endian(raw)
        events: Iterable[tuple] = _scan_classic(raw, endian, nanoseconds)
    else:
        events = _scan_pcapng(raw, _pcapng_endian(raw))
    index = -1
    for event in events:
        if event[0] != "packet":
            continue
        index += 1
        if index >= MAX_PACKETS:  # pragma: no cover - pcap_offline enforces this
            raise ValidationError("capture exceeds packet limit")
        _, timestamp, linktype, frame = event
        ethertype, src_mac, dst_mac, _offset = _ethernet_info(frame, linktype)
        yield {
            "index": index,
            "timestamp": float(timestamp),
            "linktype": linktype,
            "frame": frame,
            "ethertype": ethertype,
            "src_mac": src_mac,
            "dst_mac": dst_mac,
        }


def _ethernet_info(
    frame: bytes, linktype: int
) -> tuple[int | None, str, str, int]:
    """Return (ethertype, src_mac, dst_mac, payload_offset) for Ethernet frames."""
    if linktype != 1 or len(frame) < 14:
        return None, "", "", 0
    dst_mac, src_mac = _mac(frame[0:6]), _mac(frame[6:12])
    ethertype, offset = struct.unpack_from(">H", frame, 12)[0], 14
    while ethertype in (0x8100, 0x88A8, 0x9100) and offset + 4 <= len(frame):
        ethertype = struct.unpack_from(">H", frame, offset + 2)[0]
        offset += 4
    return ethertype, src_mac, dst_mac, offset


def iter_transport(capture: object) -> Iterator[dict[str, Any]]:
    """Yield TCP/UDP payload observations from a pcap/pcapng byte string.

    Each item adds ``src``, ``dst``, ``proto``, ``sport``, ``dport`` and
    ``payload`` to the frame metadata.  Non-IP and fragmented frames are
    skipped by the shared pcap reader.
    """
    for frame in iter_frames(capture):
        packet = _ip_packet(frame["frame"], frame["linktype"])
        if packet is None:
            continue
        layer = _layer4(packet)
        if layer is None:
            continue
        proto, segment, source, destination = layer
        if proto == 6:
            if len(segment) < 20:
                continue
            sport, dport = struct.unpack_from(">HH", segment, 0)
            offset = (segment[12] >> 4) * 4
            if offset < 20 or offset > len(segment):
                continue
            payload = segment[offset:]
        elif proto == 17:
            if len(segment) < 8:
                continue
            sport, dport = struct.unpack_from(">HH", segment, 0)
            payload = segment[8:]
        else:
            continue
        version = packet[0] >> 4
        family = ipaddress.IPv4Address if version == 4 else ipaddress.IPv6Address
        item = dict(frame)
        item.update(
            src=str(family(source)),
            dst=str(family(destination)),
            proto=proto,
            sport=sport,
            dport=dport,
            payload=payload,
        )
        yield item


# --- G-0576: S7comm read/write operations ----------------------------------

_S7_FUNCTIONS = {
    0x00: "CPU services", 0x04: "Read Var", 0x05: "Write Var",
    0x06: "Download", 0x07: "Upload", 0x08: "Start", 0x09: "Stop",
    0x0A: "Download-End", 0x0B: "Upload-End", 0x0C: "Setup-Communication",
    0x0F: "READ-SZL", 0x10: "WRITE-SZL", 0x1C: "PLC control",
}
_S7_READ = {0x04, 0x0F}
_S7_WRITE = {0x05, 0x10, 0x06, 0x07}
_S7_MESSAGES = {0x01: "Job", 0x02: "Ack", 0x03: "Ack-Data", 0x07: "Userdata"}


def parse_s7comm(payload: object) -> dict[str, Any] | None:
    """G-0576: classify an observed S7comm PDU without reproducing it.

    Accepts a TCP payload (optionally with RFC1006 TPKT/ISO headers), a packet
    mapping or an already parsed observation.  Only the fixed 10-byte header
    and the leading function byte of the parameter block are read; addresses,
    values and PLC commands are never constructed or emitted.
    """
    data = _extract_payload(payload)
    if data is None:
        if isinstance(payload, Mapping) and "operation" in payload:
            return {
                "protocol": "S7comm",
                "operation": _text(payload.get("operation")),
                "function_code": _int(payload.get("function_code")),
                "function": _text(payload.get("function")) or "unknown",
                "message_type": _text(payload.get("message_type")) or "unknown",
                "item_count": _int(payload.get("item_count")),
                "pdu_reference": _int(payload.get("pdu_reference")),
                "parameter_length": _int(payload.get("parameter_length")),
                "data_length": _int(payload.get("data_length")),
            }
        return None
    start = next(
        (
            index
            for index in range(min(len(data) - 9, 16))
            if data[index] == 0x32 and data[index + 1] in _S7_MESSAGES
        ),
        None,
    )
    if start is None:
        return None
    (
        _protocol,
        message_type,
        _reserved,
        pdu_reference,
        parameter_length,
        data_length,
    ) = struct.unpack_from(">BBHHHH", data, start)
    if parameter_length > len(data) - start - 10 or data_length > len(data):
        return None
    parameter = data[start + 10 : start + 10 + parameter_length]
    function_code = parameter[0] if parameter else None
    function = _S7_FUNCTIONS.get(function_code, f"UNKNOWN_0x{function_code:02X}") if function_code is not None else "none"
    if function_code in _S7_READ:
        operation = "read"
    elif function_code in _S7_WRITE:
        operation = "write"
    elif function_code is None:
        operation = "none"
    else:
        operation = "other"
    item_count = parameter[1] if parameter and len(parameter) > 1 and function_code in (0x04, 0x05) else 0
    return {
        "protocol": "S7comm",
        "message_type": _S7_MESSAGES[message_type],
        "function_code": function_code,
        "function": function,
        "operation": operation,
        "item_count": item_count,
        "pdu_reference": pdu_reference,
        "parameter_length": parameter_length,
        "data_length": data_length,
        "header_offset": start,
    }


def s7comm_operations(payloads: object) -> dict[str, Any]:
    """Aggregate observed S7comm reads, writes and function codes."""
    functions: Counter[str] = Counter()
    operations: Counter[str] = Counter()
    observations: list[dict[str, Any]] = []
    for raw in _iter_payloads(payloads):
        parsed = parse_s7comm(raw)
        if parsed is None:
            continue
        operations[parsed["operation"]] += 1
        functions[parsed["function"]] += 1
        if len(observations) < MAX_EVIDENCE:
            observations.append(parsed)
    return {
        "protocol": "S7comm",
        "observed": sum(operations.values()),
        "reads": operations["read"],
        "writes": operations["write"],
        "other": operations["other"] + operations["none"],
        "read_items": sum(item["item_count"] for item in observations if item["operation"] == "read"),
        "write_items": sum(item["item_count"] for item in observations if item["operation"] == "write"),
        "functions": dict(sorted(functions.items())),
        "observations": observations,
    }


# --- G-0577: EtherNet/IP encapsulation and CIP services --------------------

_ENIP_COMMANDS = {
    0x0063: "List Identity", 0x0064: "List Services", 0x0065: "Register Session",
    0x0066: "Unregister Session", 0x006F: "Send RR Data", 0x0070: "Send Unit Data",
    0x0075: "List Interfaces", 0x009B: "Get_Attribute", 0x009C: "Set_Attribute",
}
_CIP_SERVICES = {
    0x01: ("Get_Attribute_All", "read"), 0x05: ("Reset", "other"),
    0x06: ("Start", "other"), 0x07: ("Stop", "other"),
    0x0A: ("Get_Attribute_Single", "read"), 0x0E: ("Get_Attribute_List", "read"),
    0x10: ("Set_Attribute_Single", "write"), 0x4C: ("Read_Tag", "read"),
    0x4D: ("Write_Tag", "write"), 0x53: ("Read_Tag_Fragmented", "read"),
    0x54: ("Write_Tag_Fragmented", "write"),
}


def parse_enip(payload: object) -> dict[str, Any] | None:
    """G-0577: decode an observed EtherNet/IP encapsulation header and CIP service."""
    data = _extract_payload(payload)
    if data is None or len(data) < 24:
        return None
    command, length, session, status, context, options = struct.unpack_from("<HHIIQI", data, 0)
    if length > len(data) - 4:
        return None
    result: dict[str, Any] = {
        "protocol": "EtherNet/IP",
        "command": _ENIP_COMMANDS.get(command, f"UNKNOWN_0x{command:04X}"),
        "command_code": command,
        "encapsulation_length": length,
        "session_handle": session,
        "status": status,
        "sender_context": context.to_bytes(8, "little").hex(),
        "options": options,
        "cip_service": None,
        "cip_service_code": None,
        "cip_operation": None,
        "cip_path_size": 0,
    }
    # Send RR Data / Send Unit Data carry an Interface Handle, a Timeout, an
    # item count and then a sequence of type/length items.  The final item is
    # the CIP request; only its leading service byte is read.
    if command in (0x006F, 0x0070) and len(data) >= 32:
        _interface, _timeout, item_count = struct.unpack_from("<IHH", data, 24)
        position = 32
        cip_position = -1
        for _ in range(min(item_count, 8)):
            if position + 4 > len(data):
                break
            item_type, item_length = struct.unpack_from("<HH", data, position)
            position += 4
            if position + item_length > len(data):
                break
            cip_position = position
            position += item_length
        if cip_position >= 0 and cip_position < len(data):
            service = data[cip_position]
            path_words = data[cip_position + 1] if cip_position + 1 < len(data) else 0
            name, operation = _CIP_SERVICES.get(service, (f"UNKNOWN_0x{service:02X}", "other"))
            result.update(
                cip_service=name,
                cip_service_code=service,
                cip_operation=operation,
                cip_path_size=path_words * 2,
            )
    return result


def enip_summary(payloads: object) -> dict[str, Any]:
    """Aggregate observed EtherNet/IP commands and CIP operations."""
    commands: Counter[str] = Counter()
    services: Counter[str] = Counter()
    operations: Counter[str] = Counter()
    sessions: set[int] = set()
    observations: list[dict[str, Any]] = []
    for raw in _iter_payloads(payloads):
        parsed = parse_enip(raw)
        if parsed is None:
            continue
        commands[parsed["command"]] += 1
        services[parsed["cip_service"] or "none"] += 1
        operations[parsed["cip_operation"] or "none"] += 1
        sessions.add(parsed["session_handle"])
        if len(observations) < MAX_EVIDENCE:
            observations.append(parsed)
    return {
        "protocol": "EtherNet/IP",
        "observed": sum(commands.values()),
        "commands": dict(sorted(commands.items())),
        "cip_services": dict(sorted(services.items())),
        "cip_operations": dict(sorted(operations.items())),
        "session_handles": sorted(sessions),
        "observations": observations,
    }


# --- G-0578: PROFINET DCP metadata -----------------------------------------

_DCP_SERVICES = {
    0x00: "Get.Set", 0x01: "Get.Get", 0x02: "Set.Set", 0x03: "Set.Get",
    0x04: "Identify.Set", 0x05: "Identify.Get", 0x06: "Identify.Indicate",
}
_DCP_SERVICE_TYPES = {0: "Request", 1: "Response", 2: "Error"}
_DCP_BLOCKS = {
    (0x01, 0x01): "NameOfStation", (0x01, 0x02): "IPSuite",
    (0x01, 0x03): "DHCP", (0x02, 0x01): "ManufacturerSpecific",
    (0x02, 0x02): "DeviceID", (0x02, 0x03): "DeviceOptions",
    (0x03, 0x01): "ControlCommand", (0x04, 0x01): "DeviceIdentification",
}
_DCP_FRAME_IDS = {0xFEFD, 0xFEFE, 0xFEFF}


def parse_profinet_dcp(frame: object, linktype: int = 1) -> dict[str, Any] | None:
    """G-0578: read PROFINET DCP metadata from a passive Ethernet frame.

    DCP uses EtherType 0x8892 and a reserved Frame ID (0xFEFD..0xFEFF).  Only
    the header and the declared block lengths are read.  Cyclic PROFINET RT
    frames (other Frame IDs) are deliberately not interpreted.
    """
    raw = _bytes(frame)
    if raw is None and isinstance(frame, Mapping):
        linktype = _int(frame.get("linktype"), 1)
        raw = _extract_payload(frame)
    if raw is None:
        return None
    ethertype, src_mac, dst_mac, offset = _ethernet_info(raw, linktype)
    if ethertype != 0x8892 or offset + 12 > len(raw):
        return None
    payload = raw[offset:]
    (
        frame_id, service_id, service_type, xid, response_delay, data_length
    ) = struct.unpack_from(">HBBIHH", payload, 0)
    if frame_id not in _DCP_FRAME_IDS:
        return None
    blocks: list[dict[str, Any]] = []
    position = 12
    stop = min(len(payload), 12 + data_length)
    while position + 4 <= stop and len(blocks) < MAX_BLOCKS:
        option, suboption, block_length = struct.unpack_from(">BBH", payload, position)
        value = payload[position + 4 : min(position + 4 + block_length, stop)]
        name = _DCP_BLOCKS.get((option, suboption), f"0x{option:02X}.0x{suboption:02X}")
        entry: dict[str, Any] = {
            "option": option, "suboption": suboption, "name": name,
            "length": block_length, "value_hex": value.hex(),
        }
        if name == "NameOfStation" and value:
            entry["station_name"] = value.split(b"\x00", 1)[0].decode("ascii", errors="replace")
        elif name == "IPSuite" and len(value) >= 4:
            entry["ip_address"] = str(ipaddress.IPv4Address(value[0:4]))
            if len(value) >= 8:
                entry["subnet_mask"] = str(ipaddress.IPv4Address(value[4:8]))
            if len(value) >= 12:
                entry["gateway"] = str(ipaddress.IPv4Address(value[8:12]))
        elif name in ("DeviceID", "ManufacturerSpecific") and len(value) >= 2:
            entry["vendor_id"] = int.from_bytes(value[0:2], "big")
            if len(value) >= 4:
                entry["device_id"] = int.from_bytes(value[2:4], "big")
        blocks.append(entry)
        position += 4 + block_length
    result: dict[str, Any] = {
        "protocol": "PROFINET-DCP",
        "frame_id": f"0x{frame_id:04X}",
        "service_id": service_id,
        "service": _DCP_SERVICES.get(service_id, f"UNKNOWN_0x{service_id:02X}"),
        "service_type": _DCP_SERVICE_TYPES.get(service_type, f"UNKNOWN_{service_type}"),
        "transaction_id": xid,
        "response_delay": response_delay,
        "data_length": data_length,
        "blocks": blocks,
        "block_truncated": position < 12 + data_length,
        "src_mac": src_mac,
        "dst_mac": dst_mac,
    }
    for entry in blocks:
        for key in ("station_name", "ip_address", "subnet_mask", "gateway", "vendor_id", "device_id"):
            if key in entry:
                result[key] = entry[key]
    return result


def profinet_dcp_inventory(capture: object) -> list[dict[str, Any]]:
    """List observed DCP metadata with the frame that carried it."""
    observations: list[dict[str, Any]] = []
    for frame in iter_frames(capture):
        parsed = parse_profinet_dcp(frame["frame"], frame["linktype"])
        if parsed is None:
            continue
        observations.append({
            **parsed,
            "packet_index": frame["index"],
            "timestamp": frame["timestamp"],
        })
        if len(observations) >= MAX_EVIDENCE:
            break
    return observations


# --- G-0579: EtherType recognition -----------------------------------------

ETHERTYPE_NAMES = {
    0x0800: "IPv4", 0x0806: "ARP", 0x86DD: "IPv6",
    0x8100: "IEEE 802.1Q", 0x88A8: "IEEE 802.1ad", 0x9100: "802.1Q-in-Q",
    0x8892: "PROFINET", 0x88A4: "EtherCAT", 0x88AB: "Ethernet POWERLINK",
    0x88CD: "SERCOS III", 0x88E3: "MRP", 0x88CC: "LLDP", 0x88F7: "PTP (layer 2)",
    0x888E: "EAPOL", 0x8847: "MPLS", 0x8863: "PPPoE Discovery",
    0x8864: "PPPoE Session", 0x88B5: "IEEE 802.1AE",
}
_INDUSTRIAL_ETHERTYPES = {0x8892, 0x88A4, 0x88AB, 0x88CD, 0x88E3, 0x88F7}


def classify_ethertype(value: object) -> dict[str, Any]:
    """G-0579: name an Ethernet protocol number without decoding its payload.

    Malformed values are reported as unrecognized instead of raising, so a
    single bad row cannot abort an inventory or a capture report.
    """
    number = _int(value)
    if isinstance(value, str) and value.strip().lower().startswith("0x"):
        try:
            number = int(value.strip(), 16)
        except ValueError:
            number = -1
    if not 0 <= number <= 0xFFFF:
        number = -1
    name = ETHERTYPE_NAMES.get(number, "unrecognized")
    return {
        "ethertype": number,
        "ethertype_hex": f"0x{number:04X}" if number >= 0 else "invalid",
        "name": name,
        "industrial": number in _INDUSTRIAL_ETHERTYPES,
        "recognized": number in ETHERTYPE_NAMES,
    }


def ethertype_inventory(capture: object) -> dict[str, Any]:
    """Count Ethernet protocol numbers observed in a capture."""
    counts: Counter[int] = Counter()
    first: dict[int, int] = {}
    last: dict[int, int] = {}
    total = 0
    for frame in iter_frames(capture):
        total += 1
        ethertype = frame["ethertype"]
        if ethertype is None:
            continue
        counts[ethertype] += 1
        first.setdefault(ethertype, frame["index"])
        last[ethertype] = frame["index"]
    protocols: dict[str, Any] = {}
    for number, count in sorted(counts.items()):
        info = classify_ethertype(number)
        info.update(count=count, first_packet=first[number], last_packet=last[number])
        protocols[info["ethertype_hex"]] = info
    return {
        "total_frames": total,
        "ethernet_frames": sum(counts.values()),
        "protocols": protocols,
        "recognized_protocols": sum(1 for item in protocols.values() if item["recognized"]),
        "industrial_protocols": sorted(
            item["name"] for item in protocols.values() if item["industrial"]
        ),
    }


# --- G-0580: PTP timestamps and reported offsets ---------------------------

_PTP_TYPES = {
    0x00: "Sync", 0x01: "Delay_Req", 0x02: "Follow_Up", 0x03: "Delay_Resp",
    0x04: "Pdelay_Req", 0x05: "Pdelay_Resp", 0x06: "Pdelay_Resp_Follow_Up",
    0x08: "Announce", 0x09: "Signaling", 0x0A: "Management",
}
_PTP_TIMESTAMP_FIELDS = {
    0x00: "origin_timestamp_ns", 0x01: "origin_timestamp_ns",
    0x02: "precise_origin_timestamp_ns", 0x03: "receive_timestamp_ns",
    0x04: "origin_timestamp_ns", 0x05: "receive_timestamp_ns",
    0x08: "origin_timestamp_ns",
}


def _ptp_timestamp(data: bytes, offset: int) -> int:
    """Decode a PTP 48-bit seconds + 32-bit nanoseconds timestamp."""
    if offset + 10 > len(data):
        return 0
    seconds = int.from_bytes(data[offset : offset + 6], "big")
    nanoseconds = int.from_bytes(data[offset + 6 : offset + 10], "big")
    return seconds * 1_000_000_000 + nanoseconds


def parse_ptp(payload: object) -> dict[str, Any] | None:
    """G-0580: decode an observed IEEE 1588 header and its reported timestamp."""
    data = _extract_payload(payload)
    # Event messages over UDP carry a 4-byte NTP-style header shortcut in some
    # captures; the common case is the bare 34-byte PTPv2 header.
    if data is None or len(data) < 34:
        return None
    message_type = data[0] & 0x0F
    version = data[1] & 0x0F
    if version != 2:
        return None
    message_length = struct.unpack_from(">H", data, 2)[0]
    if message_length > len(data) or message_length < 34:
        return None
    correction = struct.unpack_from(">q", data, 8)[0] / 65536.0
    clock_id = data[20:28].hex()
    port_number = struct.unpack_from(">H", data, 28)[0]
    sequence_id = struct.unpack_from(">H", data, 30)[0]
    result: dict[str, Any] = {
        "protocol": "PTP",
        "version": version,
        "message_type": _PTP_TYPES.get(message_type, f"UNKNOWN_0x{message_type:02X}"),
        "message_type_code": message_type,
        "message_length": message_length,
        "domain": data[4],
        "flags": struct.unpack_from(">H", data, 6)[0],
        "correction_ns": round(correction, 3),
        "source_clock_id": clock_id,
        "source_port": port_number,
        "sequence_id": sequence_id,
        "control": data[32],
        "log_message_interval": struct.unpack_from(">b", data, 33)[0],
        "origin_timestamp_ns": None,
        "precise_origin_timestamp_ns": None,
        "receive_timestamp_ns": None,
        "grandmaster_identity": None,
        "steps_removed": None,
        "utc_offset": None,
    }
    field = _PTP_TIMESTAMP_FIELDS.get(message_type)
    if field:
        result[field] = _ptp_timestamp(data, 34)
    if message_type == 0x08 and len(data) >= 64:
        result["origin_timestamp_ns"] = _ptp_timestamp(data, 34)
        result["utc_offset"] = struct.unpack_from(">h", data, 44)[0]
        result["grandmaster_identity"] = data[54:62].hex()
        result["steps_removed"] = struct.unpack_from(">H", data, 62)[0]
    return result


def ptp_offsets(messages: object) -> list[dict[str, Any]]:
    """G-0580: estimate offsets from *reported* PTP timestamps only.

    Sync/Follow_Up pairs give the master's two-step correction and
    Delay_Req/Delay_Resp pairs expose the reported receive delay component.
    No clock is read and no packet is generated.
    """
    messages = list(messages or ())
    parsed = [item for item in messages if isinstance(item, Mapping) and item.get("protocol") == "PTP"]
    if not parsed:
        parsed = [item for raw in _iter_payloads(messages) if (item := parse_ptp(raw)) is not None]
    sync: dict[tuple[str, int], int] = {}
    delays: dict[tuple[str, int], int] = {}
    for item in parsed:
        key = (_text(item.get("source_clock_id")), _int(item.get("sequence_id")))
        code = _int(item.get("message_type_code"))
        if code == 0x00 and item.get("origin_timestamp_ns") is not None:
            sync[key] = _int(item["origin_timestamp_ns"])
        elif code == 0x01 and item.get("origin_timestamp_ns") is not None:
            delays[key] = _int(item["origin_timestamp_ns"])
    offsets: list[dict[str, Any]] = []
    for item in parsed:
        key = (_text(item.get("source_clock_id")), _int(item.get("sequence_id")))
        code = _int(item.get("message_type_code"))
        if code == 0x02 and key in sync and item.get("precise_origin_timestamp_ns") is not None:
            offsets.append({
                "pair": "Sync/Follow_Up", "sequence_id": key[1],
                "source_clock_id": key[0],
                "offset_ns": _int(item["precise_origin_timestamp_ns"]) - sync[key],
                "reported": True,
            })
        elif code == 0x03 and key in delays and item.get("receive_timestamp_ns") is not None:
            offsets.append({
                "pair": "Delay_Req/Delay_Resp", "sequence_id": key[1],
                "source_clock_id": key[0],
                "offset_ns": _int(item["receive_timestamp_ns"]) - delays[key],
                "reported": True,
            })
    offsets.sort(key=lambda item: (item["pair"], item["source_clock_id"], item["sequence_id"]))
    return offsets


def ptp_summary(payloads: object) -> dict[str, Any]:
    """Aggregate observed PTP message types and reported offsets."""
    parsed = [item for raw in _iter_payloads(payloads) if (item := parse_ptp(raw)) is not None]
    types: Counter[str] = Counter(item["message_type"] for item in parsed)
    domains: Counter[int] = Counter(item["domain"] for item in parsed)
    return {
        "protocol": "PTP",
        "observed": len(parsed),
        "message_types": dict(sorted(types.items())),
        "domains": dict(sorted(domains.items())),
        "grandmasters": sorted({item["grandmaster_identity"] for item in parsed if item["grandmaster_identity"]}),
        "reported_offsets": ptp_offsets(parsed),
    }


# --- G-0581/G-0582: NTP mode, stratum and declared source ------------------

_NTP_MODES = {0: "reserved", 1: "symmetric-active", 2: "symmetric-passive",
              3: "client", 4: "server", 5: "broadcast", 6: "control", 7: "private"}
_NTP_LEAPS = {0: "no-warning", 1: "add-second", 2: "delete-second", 3: "unsynchronized"}
_NTP_EPOCH_OFFSET = 2_208_988_800


def _ntp_timestamp(data: bytes, offset: int) -> float | None:
    if offset + 8 > len(data):
        return None
    seconds, fraction = struct.unpack_from(">II", data, offset)
    return seconds + fraction / 4_294_967_296.0 - _NTP_EPOCH_OFFSET


def parse_ntp(payload: object) -> dict[str, Any] | None:
    """G-0581: report NTP mode, stratum and declared reference/source."""
    data = _extract_payload(payload)
    if data is None or len(data) < 48:
        return None
    first = data[0]
    mode = first & 0x07
    reference = data[12:16]
    reference_text = reference.decode("ascii", errors="replace").strip("\x00")
    reference_id = reference_text if reference_text.isprintable() and reference_text else reference.hex()
    return {
        "protocol": "NTP",
        "leap_indicator": _NTP_LEAPS[first >> 6],
        "version": (first >> 3) & 0x07,
        "mode": _NTP_MODES[mode],
        "mode_code": mode,
        "stratum": data[1],
        "poll": struct.unpack_from(">b", data, 2)[0],
        "precision": struct.unpack_from(">b", data, 3)[0],
        "root_delay": struct.unpack_from(">i", data, 4)[0] / 65536.0,
        "root_dispersion": struct.unpack_from(">i", data, 8)[0] / 65536.0,
        "reference_id": reference_id,
        "reference_timestamp": _ntp_timestamp(data, 16),
        "originate_timestamp": _ntp_timestamp(data, 24),
        "receive_timestamp": _ntp_timestamp(data, 32),
        "transmit_timestamp": _ntp_timestamp(data, 40),
    }


def ntp_observations(capture: object) -> list[dict[str, Any]]:
    """Collect NTP messages with the address of the declared server."""
    observations: list[dict[str, Any]] = []
    for item in iter_transport(capture):
        if 123 not in (item["sport"], item["dport"]):
            continue
        parsed = parse_ntp(item["payload"])
        if parsed is None:
            continue
        server = item["src"] if parsed["mode_code"] in (4, 5, 6) else item["dst"]
        observations.append({
            **parsed,
            "server": server,
            "client": item["dst"] if server == item["src"] else item["src"],
            "packet_index": item["index"],
            "timestamp": item["timestamp"],
        })
        if len(observations) >= MAX_EVIDENCE:
            break
    return observations


def detect_inconsistent_ntp_servers(
    observations: object, skew_seconds: float = 0.5
) -> list[dict[str, Any]]:
    """G-0582: flag NTP servers with conflicting declarations in one capture."""
    if observations is None:
        return []
    try:
        items = list(observations)
    except TypeError:
        return []
    by_server: dict[str, list[Mapping[str, Any]]] = defaultdict(list)
    for item in items:
        if not isinstance(item, Mapping) or not item.get("server"):
            continue
        by_server[_text(item["server"])].append(item)
    findings: list[dict[str, Any]] = []
    for server, messages in sorted(by_server.items()):
        strata = sorted({_int(item.get("stratum")) for item in messages})
        references = sorted({_text(item.get("reference_id")) for item in messages})
        modes = sorted({_text(item.get("mode")) for item in messages})
        times = sorted(
            _float(item.get("transmit_timestamp"))
            for item in messages
            if item.get("transmit_timestamp") is not None
        )
        spread = times[-1] - times[0] if len(times) > 1 else 0.0
        reasons: list[str] = []
        if len(strata) > 1:
            reasons.append("conflicting_strata")
        if len(references) > 1:
            reasons.append("conflicting_reference_ids")
        if any(mode in ("client", "symmetric-active") for mode in modes):
            reasons.append("unexpected_mode_for_server")
        if spread > max(0.0, skew_seconds):
            reasons.append("transmit_time_spread")
        if 0 in strata:
            reasons.append("unstratified_server")
        if reasons:
            findings.append({
                "server": server,
                "reasons": reasons,
                "strata": strata,
                "reference_ids": references,
                "modes": modes,
                "observations": len(messages),
                "transmit_spread_seconds": round(spread, 6),
            })
    return findings


# --- G-0583: firewall log adapters -----------------------------------------


def _fw_event(
    vendor: str, offset: int, line: str, *, action: str = "", protocol: str = "",
    src_ip: str = "", dst_ip: str = "", src_port: int = 0, dst_port: int = 0,
    interface: str = "", timestamp: str = "", message: str = "",
) -> dict[str, Any]:
    return {
        "vendor": vendor, "action": _canonical_action(action), "protocol": protocol.lower(),
        "src_ip": src_ip, "dst_ip": dst_ip, "src_port": src_port, "dst_port": dst_port,
        "interface": interface, "timestamp": timestamp, "message": _clip(message),
        "offset": offset, "line": _clip(line),
    }


_RFC3164_PREFIX_RE = re.compile(
    r"^([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}T[\d:.]+Z?)"
)


def _log_timestamp(line: str) -> str:
    match = _RFC3164_PREFIX_RE.match(line)
    if match:
        return match.group(1)
    iso = re.search(r"\d{4}-\d{2}-\d{2}T[\d:.]+Z?", line)
    return iso.group(0) if iso else ""
_ACTION_RE = re.compile(r"(?i)\b(accepted|accept|allowed|pass|permit|permitted|denied|deny|drop|dropped|reject|rejected|block|blocked|discard|discarded)\b")
_ACTION_CANONICAL = {
    "accept": "allow", "accepted": "allow", "allow": "allow", "allowed": "allow",
    "pass": "allow", "permit": "allow", "permitted": "allow",
    "deny": "deny", "denied": "deny", "drop": "deny", "dropped": "deny",
    "reject": "deny", "rejected": "deny", "block": "deny", "blocked": "deny",
    "discard": "deny", "discarded": "deny",
}


def _canonical_action(value: object) -> str:
    """Collapse vendor wording to the canonical ``allow``/``deny`` pair."""
    token = _text(value).lower()
    return _ACTION_CANONICAL.get(token, token)


def parse_iptables_log(source: object) -> list[dict[str, Any]]:
    """G-0583: adapter for iptables/netfilter ``IN=... SRC=...`` kernel logs."""
    events: list[dict[str, Any]] = []
    for offset, _raw, line, _eol in _iter_lines(source):
        values = _kv(line)
        if "src" not in values and "dst" not in values:
            continue
        action_match = _ACTION_RE.search(line)
        events.append(_fw_event(
            "iptables", offset, line,
            action=action_match.group(1) if action_match else "",
            protocol=values.get("proto", ""),
            src_ip=values.get("src", ""), dst_ip=values.get("dst", ""),
            src_port=_int(values.get("spt")), dst_port=_int(values.get("dpt")),
            interface=values.get("in") or values.get("out") or "",
            timestamp=_log_timestamp(line),
            message=line,
        ))
        if len(events) >= MAX_ITEMS:
            break
    return events


def parse_pfsense_log(source: object) -> list[dict[str, Any]]:
    """G-0583: adapter for pfSense/OPNsense ``filterlog:`` exports."""
    events: list[dict[str, Any]] = []
    for offset, _raw, line, _eol in _iter_lines(source):
        if "filterlog:" not in line:
            continue
        tokens = [token.strip() for token in line.split("filterlog:", 1)[1].split(",")]
        addresses = [(index, token) for index, token in enumerate(tokens) if _IPV4_RE.fullmatch(token)]
        if len(addresses) < 2:
            continue
        protocol = next((token for token in tokens if token.lower() in ("tcp", "udp", "icmp", "6", "17", "1")), "")
        protocol = {"6": "tcp", "17": "udp", "1": "icmp"}.get(protocol.lower(), protocol)
        action = ""
        for position, token in enumerate(tokens):
            if token.lower() == "match" and position + 1 < len(tokens):
                action = tokens[position + 1]
                break
        if not action:
            action = next((token for token in tokens if token.lower() in ("pass", "block", "reject")), "")
        interface = tokens[4] if len(tokens) > 4 and tokens[4] else ""
        ports: list[int] = []
        for token in tokens[addresses[1][0] + 1 :]:
            if token.isdigit() and 0 <= int(token) <= 65535:
                ports.append(int(token))
            if len(ports) == 2:
                break
        events.append(_fw_event(
            "pfsense", offset, line, action=action, protocol=protocol,
            src_ip=addresses[0][1], dst_ip=addresses[1][1],
            src_port=ports[0] if ports else 0, dst_port=ports[1] if len(ports) > 1 else 0,
            interface=interface,
            timestamp=_log_timestamp(line),
            message=line,
        ))
        if len(events) >= MAX_ITEMS:
            break
    return events


def parse_fortinet_log(source: object) -> list[dict[str, Any]]:
    """G-0583: adapter for Fortinet ``key=value`` traffic logs."""
    events: list[dict[str, Any]] = []
    for offset, _raw, line, _eol in _iter_lines(source):
        values = _kv(line)
        if "devname" not in values and "logid" not in values:
            continue
        protocol = values.get("proto", values.get("service", ""))
        if protocol.isdigit():
            protocol = {6: "tcp", 17: "udp", 1: "icmp"}.get(int(protocol), protocol)
        timestamp = " ".join(part for part in (values.get("date"), values.get("time")) if part)
        events.append(_fw_event(
            "fortinet", offset, line,
            action=values.get("action", ""), protocol=protocol,
            src_ip=values.get("srcip", ""), dst_ip=values.get("dstip", ""),
            src_port=_int(values.get("srcport")), dst_port=_int(values.get("dstport")),
            interface=values.get("intf") or values.get("srcintf") or "",
            timestamp=timestamp, message=line,
        ))
        if len(events) >= MAX_ITEMS:
            break
    return events


_ASA_RE = re.compile(
    r"(?i)%ASA-\d+-\d+:\s*(?P<action>\w+)\s+(?P<protocol>\w+)\s+src\s+"
    r"(?P<srcintf>[\w.\-]+):(?P<src>\d+\.\d+\.\d+\.\d+)/(?P<sport>\w+)\s+dst\s+"
    r"(?P<dstintf>[\w.\-]+):(?P<dst>\d+\.\d+\.\d+\.\d+)/(?P<dport>\w+)"
)


def parse_asa_log(source: object) -> list[dict[str, Any]]:
    """G-0583: adapter for Cisco ASA ``%ASA-`` firewall messages."""
    events: list[dict[str, Any]] = []
    for offset, _raw, line, _eol in _iter_lines(source):
        match = _ASA_RE.search(line)
        if match is None:
            values = _kv(line)
            if "%ASA-" not in line:
                continue
            events.append(_fw_event(
                "cisco_asa", offset, line,
                action=values.get("action", ""), protocol=values.get("protocol", ""),
                src_ip=values.get("src_ip", values.get("src", "")),
                dst_ip=values.get("dst_ip", values.get("dst", "")),
                interface=values.get("interface", ""), message=line,
                timestamp=_log_timestamp(line),
            ))
        else:
            events.append(_fw_event(
                "cisco_asa", offset, line,
                action=match.group("action"), protocol=match.group("protocol"),
                src_ip=match.group("src"), dst_ip=match.group("dst"),
                src_port=_int(match.group("sport")), dst_port=_int(match.group("dport")),
                interface=match.group("srcintf"),
                timestamp=_log_timestamp(line),
                message=line,
            ))
        if len(events) >= MAX_ITEMS:
            break
    return events


FIREWALL_ADAPTERS = {
    "iptables": parse_iptables_log,
    "pfsense": parse_pfsense_log,
    "fortinet": parse_fortinet_log,
    "cisco_asa": parse_asa_log,
}


def _detect_firewall_vendor(source: object) -> str:
    for _offset, _raw, line, _eol in _iter_lines(source):
        if not line.strip():
            continue
        if "filterlog:" in line:
            return "pfsense"
        if "devname=" in line or "logid=" in line:
            return "fortinet"
        if "%ASA-" in line:
            return "cisco_asa"
        if "IN=" in line or "SRC=" in line.upper():
            return "iptables"
    return ""


def parse_firewall_log(source: object, vendor: str = "auto") -> list[dict[str, Any]]:
    """G-0583: normalise a firewall export through a selected separate adapter."""
    if vendor == "auto":
        vendor = _detect_firewall_vendor(source)
        if not vendor:
            return []
    if vendor not in FIREWALL_ADAPTERS:
        raise ValidationError(f"unknown firewall adapter: {vendor}")
    return FIREWALL_ADAPTERS[vendor](source)


# --- G-0584: IPsec event normalisation --------------------------------------

_IPSEC_PATTERNS = (
    ("ike_sa_established", re.compile(r"(?i)(established IKE SA|IKE SA established|ISAKMP SA established|phase[- ]?1 (?:complete|established))")),
    ("child_sa_established", re.compile(r"(?i)(established CHILD SA|CHILD SA established|IPsec SA established|phase[- ]?2 (?:complete|established))")),
    ("authentication_success", re.compile(r"(?i)(authentication of .* successful|authentication succeeded|peer authenticated)")),
    ("negotiation_failed", re.compile(r"(?i)(negotiation failed|authentication failed|no matching peer config|received DELETE|cannot respond)")),
    ("tunnel_down", re.compile(r"(?i)(deleting SA|tunnel (?:down|closed|destroyed)|closed connection|SA expired)")),
)
_IPSEC_MARKERS = ("ipsec", "ike", "isakmp", "charon", "pluto", "esp", "crypto")


def parse_ipsec_log(source: object) -> list[dict[str, Any]]:
    """G-0584: normalise IPsec VPN events from an administrator's export."""
    events: list[dict[str, Any]] = []
    for offset, _raw, line, _eol in _iter_lines(source):
        lower = line.lower()
        if not any(marker in lower for marker in _IPSEC_MARKERS):
            continue
        match = next((name for name, pattern in _IPSEC_PATTERNS if pattern.search(line)), "observed")
        if "%IPSEC" in line or "Crypto" in line:
            vendor = "cisco"
        elif "charon" in lower or "<" in line and "|" in line:
            vendor = "strongswan"
        elif "pfSense" in line or "ipsec_starter" in lower:
            vendor = "pfsense"
        else:
            vendor = "generic"
        connection_match = re.search(r"<([^>|]{1,64})\|", line) or re.search(r"(?i)(?:connection|conn|tunnel)\s*[=:]\s*['\"]?([\w.\-]{1,64})", line)
        addresses = _IPV4_RE.findall(line)
        events.append({
            "protocol": "IPsec", "vendor": vendor, "event": match,
            "connection": connection_match.group(1) if connection_match else "",
            "peer": addresses[0] if addresses else "",
            "timestamp": _log_timestamp(line),
            "offset": offset, "line": _clip(line),
        })
        if len(events) >= MAX_ITEMS:
            break
    return events


def ipsec_summary(events: object) -> dict[str, Any]:
    """Count normalised IPsec events by vendor and event name."""
    by_vendor: Counter[str] = Counter()
    by_event: Counter[str] = Counter()
    peers: set[str] = set()
    for item in events or ():
        if not isinstance(item, Mapping):
            continue
        by_vendor[_text(item.get("vendor")) or "generic"] += 1
        by_event[_text(item.get("event"))] += 1
        if item.get("peer"):
            peers.add(_text(item["peer"]))
    return {
        "protocol": "IPsec", "observed": sum(by_event.values()),
        "by_vendor": dict(sorted(by_vendor.items())),
        "by_event": dict(sorted(by_event.items())),
        "peers": sorted(peers),
    }


# --- G-0585: OpenVPN and WireGuard logs ------------------------------------

_OPENVPN_PATTERNS = (
    ("certificate_verified", re.compile(r"(?i)VERIFY (?:OK|FAIL)")),
    ("peer_connected", re.compile(r"(?i)Peer Connection Initiated")),
    ("client_connected", re.compile(r"(?i)CONNECTED, from|client .* CONNECTED")),
    ("connection_reset", re.compile(r"(?i)Connection reset|client .* disconnected")),
    ("tls_handshake", re.compile(r"(?i)TLS:|Control Channel|TLS handshake")),
    ("new_connection", re.compile(r"(?i)MULTI: new connection|UDPv4 link")),
    ("process_stop", re.compile(r"(?i)SIGTERM|process exiting")),
)
_OPENVPN_MARKERS = ("openvpn", "verification", "verify", "tls:", "mult:", "mult.", "[server]", "udpv4", "peer connection", "converted", "client")


def parse_openvpn_log(source: object) -> list[dict[str, Any]]:
    """G-0585: read OpenVPN events from an exported log."""
    events: list[dict[str, Any]] = []
    for offset, _raw, line, _eol in _iter_lines(source):
        lower = line.lower()
        if not any(marker in lower for marker in _OPENVPN_MARKERS):
            continue
        event = next((name for name, pattern in _OPENVPN_PATTERNS if pattern.search(line)), "info")
        common_name_match = re.search(r"(?i)(?:CN|common_name)\s*=\s*([^,\s]+)", line)
        addresses = _IPV4_RE.findall(line)
        events.append({
            "protocol": "OpenVPN", "event": event,
            "common_name": common_name_match.group(1) if common_name_match else "",
            "peer": addresses[0] if addresses else "",
            "timestamp": _log_timestamp(line),
            "offset": offset, "line": _clip(line),
        })
        if len(events) >= MAX_ITEMS:
            break
    return events


_WG_KEY_RE = re.compile(r"(?i)(?:peer|public key)\s*[=:]?\s*([A-Za-z0-9+/=]{20,})")
_WG_EVENTS = (
    ("handshake", re.compile(r"(?i)handshake")),
    ("keepalive", re.compile(r"(?i)keepalive")),
    ("transfer", re.compile(r"(?i)transfer:|rx=|tx=")),
    ("peer_removed", re.compile(r"(?i)removing peer")),
    ("peer_added", re.compile(r"(?i)adding peer|peer add")),
    ("interface_up", re.compile(r"(?i)interface:|interface up")),
)


def parse_wireguard_log(source: object) -> list[dict[str, Any]]:
    """G-0585: read WireGuard peer/interface metadata from an exported log."""
    events: list[dict[str, Any]] = []
    for offset, _raw, line, _eol in _iter_lines(source):
        if "wireguard" not in line.lower():
            continue
        interface_match = re.search(r"(?i)interface:\s*(\S+)", line)
        key_match = _WG_KEY_RE.search(line)
        allowed_match = re.search(r"(?i)allowed ips:\s*([^\n]+)", line)
        event = next((name for name, pattern in _WG_EVENTS if pattern.search(line)), "info")
        events.append({
            "protocol": "WireGuard", "event": event,
            "interface": interface_match.group(1) if interface_match else "",
            "peer_key": (key_match.group(1)[:8] + "…") if key_match else "",
            "allowed_ips": _clip(allowed_match.group(1), 128) if allowed_match else "",
            "offset": offset, "line": _clip(line),
        })
        if len(events) >= MAX_ITEMS:
            break
    return events


def vpn_log_summary(
    openvpn_source: object = None, wireguard_source: object = None
) -> dict[str, Any]:
    """G-0585: one summary for both VPN log formats."""
    openvpn = parse_openvpn_log(openvpn_source) if openvpn_source is not None else []
    wireguard = parse_wireguard_log(wireguard_source) if wireguard_source is not None else []
    return {
        "OpenVPN": {
            "observed": len(openvpn),
            "events": dict(sorted(Counter(item["event"] for item in openvpn).items())),
            "peers": sorted({item["peer"] for item in openvpn if item["peer"]}),
        },
        "WireGuard": {
            "observed": len(wireguard),
            "events": dict(sorted(Counter(item["event"] for item in wireguard).items())),
            "interfaces": sorted({item["interface"] for item in wireguard if item["interface"]}),
        },
    }


# --- G-0586: WLAN controller metadata --------------------------------------

_WLAN_MARKERS = ("client", "assoc", "deauth", "ssid", "wlan", "radio", "channel", "access point", "ap ")
_WLAN_EVENTS = (
    ("associated", re.compile(r"(?i)(associated|association (?:success|request))")),
    ("disassociated", re.compile(r"(?i)(disassociated|deauthenticated|disconnect)")),
    ("authentication_failed", re.compile(r"(?i)(authentication fail|auth fail|wrong password)")),
    ("ap_discovered", re.compile(r"(?i)(ap .* (?:up|discovered|joined)|radio up)")),
)


def parse_wlan_controller_log(source: object) -> list[dict[str, Any]]:
    """G-0586: extract AP, SSID, client and radio metadata from local logs."""
    events: list[dict[str, Any]] = []
    for offset, _raw, line, _eol in _iter_lines(source):
        lower = line.lower()
        if not any(marker in lower for marker in _WLAN_MARKERS):
            continue
        if "unifi" in lower or "uap" in lower:
            vendor = "unifi"
        elif "aruba" in lower:
            vendor = "aruba"
        elif "wlc" in lower or "cisco" in lower or "ap '" in lower:
            vendor = "cisco_wlc"
        else:
            vendor = "generic"
        event = next((name for name, pattern in _WLAN_EVENTS if pattern.search(line)), "info")
        ap_match = re.search(r"(?i)(?:AP|access point)\s*['\"]?([^',\s]+)", line)
        ssid_match = re.search(r"(?i)(?:SSID|wlan)\s*['\"]?([^',\s]+)", line)
        channel_match = re.search(r"(?i)(?:channel|chan)\s+(\d{1,3})", line)
        band_match = re.search(r"(?i)\b(2\.4|5|6)\s*GHz\b", line)
        mac_match = _MAC_RE.search(line)
        events.append({
            "protocol": "WLAN", "vendor": vendor, "event": event,
            "access_point": ap_match.group(1) if ap_match else "",
            "ssid": ssid_match.group(1) if ssid_match else "",
            "client_mac": _normalize_mac(mac_match.group(0)) if mac_match else "",
            "channel": _int(channel_match.group(1)) if channel_match else None,
            "band": band_match.group(1) + " GHz" if band_match else "",
            "timestamp": _log_timestamp(line),
            "offset": offset, "line": _clip(line),
        })
        if len(events) >= MAX_ITEMS:
            break
    return events


def wlan_metadata_summary(events: object) -> dict[str, Any]:
    """Summarise observed WLAN controllers, SSIDs, clients and radios."""
    rows = [item for item in events or () if isinstance(item, Mapping)]
    return {
        "observed": len(rows),
        "events": dict(sorted(Counter(_text(item.get("event")) for item in rows).items())),
        "access_points": sorted({_text(item.get("access_point")) for item in rows if item.get("access_point")}),
        "ssids": sorted({_text(item.get("ssid")) for item in rows if item.get("ssid")}),
        "clients": sorted({_text(item.get("client_mac")) for item in rows if item.get("client_mac")}),
        "channels": sorted({_int(item.get("channel")) for item in rows if item.get("channel")}),
        "bands": sorted({_text(item.get("band")) for item in rows if item.get("band")}),
    }


# --- G-0587/G-0588: syslog facilities, severities and STP -------------------

_FACILITIES = (
    "kern", "user", "mail", "daemon", "auth", "syslog", "lpr", "news",
    "uucp", "cron", "authpriv", "ftp", "ntp", "audit", "alert", "clock",
    "local0", "local1", "local2", "local3", "local4", "local5", "local6", "local7",
)
_SEVERITIES = ("emergency", "alert", "critical", "error", "warning", "notice", "informational", "debug")
_PRI_RE = re.compile(r"^<(\d{1,5})>")
_RFC5424_RE = re.compile(
    r"^(?P<version>\d+)\s+(?P<timestamp>\S+)\s+(?P<host>\S+)\s+(?P<app>\S+)\s+"
    r"(?P<proc>\S+)\s+(?P<msgid>\S+)\s?(?P<message>.*)$"
)
_RFC3164_RE = re.compile(
    r"^(?P<timestamp>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+"
    r"(?P<app>[^:\[\s]+)(?:\[(?P<proc>[^\]]+)\])?:\s?(?P<message>.*)$"
)


def parse_syslog(source: object) -> list[dict[str, Any]]:
    """G-0587: parse RFC3164/RFC5424 syslog into facility/severity records."""
    events: list[dict[str, Any]] = []
    for offset, _raw, line, _eol in _iter_lines(source):
        if not line.strip():
            continue
        pri_match = _PRI_RE.match(line)
        if pri_match:
            pri = _int(pri_match.group(1))
            facility_code, severity_code = pri // 8, pri % 8
            rest = line[pri_match.end() :]
            pri_present = True
        else:
            facility_code, severity_code, rest, pri_present = 1, 5, line, False
        structured = _RFC5424_RE.match(rest)
        traditional = _RFC3164_RE.match(rest) if structured is None else None
        if structured is not None:
            parts = structured.groupdict()
            fmt = "rfc5424"
        elif traditional is not None:
            parts = traditional.groupdict()
            fmt = "rfc3164"
        else:
            parts = {"timestamp": "", "host": "", "app": "", "proc": "", "msgid": "", "message": rest}
            fmt = "unstructured"
        facility = _FACILITIES[facility_code] if facility_code < len(_FACILITIES) else f"unknown_{facility_code}"
        severity = _SEVERITIES[severity_code] if severity_code < len(_SEVERITIES) else f"unknown_{severity_code}"
        events.append({
            "facility": facility, "facility_code": facility_code,
            "severity": severity, "severity_code": severity_code,
            "pri_present": pri_present, "format": fmt,
            "timestamp": parts.get("timestamp", ""),
            "hostname": parts.get("host", ""), "app": parts.get("app", ""),
            "process_id": parts.get("proc", ""), "message_id": parts.get("msgid", ""),
            "message": parts.get("message", ""), "offset": offset, "line": _clip(line),
        })
        if len(events) >= MAX_ITEMS:
            break
    return events


def group_syslog(events: object) -> dict[str, Any]:
    """G-0587: group syslog records by facility and severity."""
    facilities: dict[str, Counter[str]] = defaultdict(Counter)
    severities: Counter[str] = Counter()
    rows = [item for item in events or () if isinstance(item, Mapping)]
    for item in rows:
        facility = _text(item.get("facility")) or "unknown"
        severity = _text(item.get("severity")) or "unknown"
        facilities[facility][severity] += 1
        severities[severity] += 1
    return {
        "total": len(rows),
        "facilities": {
            facility: {
                "total": sum(counts.values()),
                "severities": dict(sorted(counts.items())),
            }
            for facility, counts in sorted(facilities.items())
        },
        "severity_totals": dict(sorted(severities.items())),
    }


_STP_MARKERS = ("stp", "rstp", "mstp", "spanning-tree", "spanning tree", "topology change", "tcn")
_STP_PATTERNS = (
    ("topology_change", re.compile(r"(?i)(topology change|TCN|topology change notification)")),
    ("root_change", re.compile(r"(?i)(new root|root (?:bridge )?(?:change|election)|root port change)")),
    ("port_state", re.compile(r"(?i)(forwarding|blocking|discarding|learning|listening|link (?:up|down))")),
)


def stp_topology_changes(events_or_source: object) -> list[dict[str, Any]]:
    """G-0588: recognise STP events and topology changes in switch syslog."""
    if isinstance(events_or_source, (str, bytes, bytearray, memoryview)):
        events = parse_syslog(events_or_source)
    elif isinstance(events_or_source, Mapping):
        events = [events_or_source]
    else:
        events = [item for item in events_or_source or () if isinstance(item, Mapping)]
    changes: list[dict[str, Any]] = []
    for item in events:
        message = _text(item.get("message"))
        lower = message.lower()
        if not any(marker in lower for marker in _STP_MARKERS):
            continue
        event = next((name for name, pattern in _STP_PATTERNS if pattern.search(message)), "observed")
        port_match = re.search(r"(?i)(?:port|interface)\s+([\w/.\-]+)", message) or re.search(
            r"(?i)\b((?:Gi|Fa|Te|Eth|Ten|Fast|Gigabit)[\w/.\-]*)", message
        )
        vlan_match = re.search(r"(?i)vlan\s+(\d+)", message)
        bridge_match = re.search(r"(?i)(?:bridge|root)\s+([0-9A-Fa-f.:-]{4,})", message)
        changes.append({
            "event": event,
            "bridge": bridge_match.group(1) if bridge_match else "",
            "port": port_match.group(1) if port_match else "",
            "vlan": _int(vlan_match.group(1)) if vlan_match else None,
            "timestamp": _text(item.get("timestamp")),
            "severity": _text(item.get("severity")),
            "offset": _int(item.get("offset")),
            "message": _clip(message),
        })
        if len(changes) >= MAX_ITEMS:
            break
    return changes


# --- G-0589/G-0590: BGP session states and prefix snapshots ----------------

_STATE_ALIASES = {
    "UP": "ESTABLISHED", "ESTAB": "ESTABLISHED", "ESTABLISHED": "ESTABLISHED",
    "DOWN": "DOWN", "IDLE": "IDLE", "ACTIVE": "ACTIVE", "CONNECT": "CONNECT",
    "OPENSENT": "OPENSENT", "OPEN SENT": "OPENSENT",
    "OPENCONFIRM": "OPENCONFIRM", "OPEN CONFIRM": "OPENCONFIRM",
}
_STATE_WORD_RE = re.compile(r"(?i)\b(UP|DOWN|IDLE|ACTIVE|CONNECT|OPEN\s*SENT|OPEN\s*CONFIRM|ESTABLISHED)\b")
_PEER_RE = re.compile(r"(?i)(?:neighbor|peer|nbr)\s+(\d+\.\d+\.\d+\.\d+|[0-9A-Fa-f:]{2,})")


def _bgp_state(value: object) -> str:
    text = _text(value).strip().upper()
    return _STATE_ALIASES.get(text, text or "UNKNOWN")


def parse_bgp_log(source: object) -> list[dict[str, Any]]:
    """G-0589: normalise BGP neighbour state transitions from exported logs."""
    events: list[dict[str, Any]] = []
    for offset, _raw, line, _eol in _iter_lines(source):
        if "bgp" not in line.lower():
            continue
        peer_match = _PEER_RE.search(line)
        if peer_match is None:
            addresses = _IPV4_RE.search(line)
            if addresses is None:
                continue
            peer = addresses.group(0)
        else:
            peer = peer_match.group(1)
        transition = re.search(r"(?i)\bfrom\s+(\w[\w\s]{0,15}?)\s+to\s+(\w[\w\s]{0,15})", line)
        if transition:
            from_state = _bgp_state(transition.group(1))
            to_state = _bgp_state(transition.group(2))
        else:
            found = _STATE_WORD_RE.findall(line)
            from_state = _bgp_state(found[0]) if len(found) > 1 else ""
            to_state = _bgp_state(found[-1]) if found else "UNKNOWN"
        events.append({
            "protocol": "BGP", "peer": peer,
            "from_state": from_state, "to_state": to_state,
            "timestamp": _log_timestamp(line),
            "offset": offset, "line": _clip(line),
        })
        if len(events) >= MAX_ITEMS:
            break
    return events


def bgp_session_states(source: object) -> dict[str, dict[str, Any]]:
    """G-0589: build one state record per BGP peer with its transition history."""
    sessions: dict[str, dict[str, Any]] = {}
    for event in parse_bgp_log(source):
        session = sessions.setdefault(event["peer"], {
            "peer": event["peer"], "current_state": "UNKNOWN", "changes": 0,
            "transitions": [], "last_change": "",
        })
        session["current_state"] = event["to_state"]
        session["last_change"] = event["timestamp"]
        session["changes"] += 1
        if len(session["transitions"]) < MAX_EVIDENCE:
            session["transitions"].append({
                "from_state": event["from_state"], "to_state": event["to_state"],
                "timestamp": event["timestamp"], "offset": event["offset"],
            })
    return {peer: sessions[peer] for peer in sorted(sessions)}


def render_bgp_sessions(states: object) -> str:
    """G-0589: a plain-text view of BGP session states (no web assets touched)."""
    rows = [states[peer] for peer in sorted(states)] if isinstance(states, Mapping) else list(states or ())
    lines = [
        f"{'PEER':<40} {'STATE':<14} {'CHANGES':>7}  LAST CHANGE",
        "-" * 82,
    ]
    for row in rows:
        if not isinstance(row, Mapping):
            continue
        lines.append(
            f"{_text(row.get('peer'))[:40]:<40} {_text(row.get('current_state'))[:14]:<14} "
            f"{_int(row.get('changes')):>7}  {_text(row.get('last_change'))}"
        )
    return "\n".join(lines) + "\n"


_PREFIX_RE = re.compile(r"^\s*(?:\*>?\s*)?(\S+/\d{1,3})\s+(.*)$")
_AS_PATH_RE = re.compile(r"(?i)as[-_ ]?path\s+([\d,\s]+)")


def parse_bgp_prefixes(snapshot: object) -> dict[str, dict[str, Any]]:
    """Read a BGP prefix snapshot (text table or mapping) into canonical entries."""
    result: dict[str, dict[str, Any]] = {}
    if isinstance(snapshot, Mapping):
        for prefix, value in snapshot.items():
            if not isinstance(value, Mapping):
                value = {"as_path": _text(value)}
            as_path = value.get("as_path", value.get("aspath", ""))
            if isinstance(as_path, str):
                as_path = re.findall(r"\d+", as_path)
            result[_text(prefix)] = {
                "prefix": _text(prefix),
                "as_path": [str(part) for part in as_path or ()],
                "next_hop": _text(value.get("next_hop", value.get("nexthop", ""))),
            }
        return dict(sorted(result.items()))
    for offset, _raw, line, _eol in _iter_lines(snapshot):
        match = _PREFIX_RE.match(line)
        if match is None:
            continue
        prefix, rest = match.group(1), match.group(2)
        path_match = _AS_PATH_RE.search(rest)
        if path_match:
            as_path = re.findall(r"\d+", path_match.group(1))
        else:
            numbers = re.findall(r"(?<![\d.])\d{1,7}(?![\d.])", rest)
            as_path = numbers[-4:]
        addresses = [address for address in _IPV4_RE.findall(rest) if address + "/" not in line]
        result[prefix] = {
            "prefix": prefix, "as_path": as_path,
            "next_hop": addresses[0] if addresses else "",
            "line": _clip(line), "offset": offset,
        }
    return dict(sorted(result.items()))


def compare_bgp_prefixes(
    snapshot_a: object, snapshot_b: object
) -> dict[str, Any]:
    """G-0590: compare two supplied prefix snapshots for changes."""
    first = parse_bgp_prefixes(snapshot_a)
    second = parse_bgp_prefixes(snapshot_b)
    added = {key: second[key] for key in sorted(set(second) - set(first))}
    removed = {key: first[key] for key in sorted(set(first) - set(second))}
    changed: dict[str, Any] = {}
    for prefix in sorted(set(first) & set(second)):
        before, after = first[prefix], second[prefix]
        differences: dict[str, Any] = {}
        if before["as_path"] != after["as_path"]:
            differences["as_path"] = {"from": before["as_path"], "to": after["as_path"]}
        if before["next_hop"] != after["next_hop"]:
            differences["next_hop"] = {"from": before["next_hop"], "to": after["next_hop"]}
        if differences:
            changed[prefix] = differences
    return {
        "snapshot_a": len(first), "snapshot_b": len(second),
        "common": len(set(first) & set(second)),
        "added": added, "removed": removed, "changed": changed,
    }


# --- G-0591: OSPF adjacency changes ----------------------------------------

_OSPF_STATES = ("DOWN", "INIT", "2WAY", "EXSTART", "EXCHANGE", "LOADING", "FULL")
_OSPF_ADJ_RE = re.compile(
    r"(?i)(?:%OSPF-\d+-\w+:)?[^\n]*?Nbr\s+(\S+)\s+on\s+(\S+)\s+from\s+([\w-]+)\s+to\s+([\w-]+)"
)
_OSPF_SIMPLE_RE = re.compile(r"(?i)Neighbor\s+(\d+\.\d+\.\d+\.\d+)[^\n]*?state\s+([\w-]+)")


def _ospf_state(value: object) -> str:
    text = _text(value).upper().replace("2-WAY", "2WAY").replace("TWO-WAY", "2WAY")
    return text if text in _OSPF_STATES else text


def ospf_adjacency_changes(source: object) -> list[dict[str, Any]]:
    """G-0591: list OSPF adjacency state transitions seen in exported logs."""
    events: list[dict[str, Any]] = []
    for offset, _raw, line, _eol in _iter_lines(source):
        if "ospf" not in line.lower():
            continue
        match = _OSPF_ADJ_RE.search(line)
        if match:
            neighbor, interface = match.group(1), match.group(2)
            from_state, to_state = _ospf_state(match.group(3)), _ospf_state(match.group(4))
        else:
            simple = _OSPF_SIMPLE_RE.search(line)
            if simple is None:
                continue
            neighbor, interface = simple.group(1), ""
            from_state, to_state = "", _ospf_state(simple.group(2))
        events.append({
            "protocol": "OSPF", "neighbor": neighbor, "interface": interface,
            "from_state": from_state, "to_state": to_state,
            "timestamp": _log_timestamp(line),
            "offset": offset, "line": _clip(line),
        })
        if len(events) >= MAX_ITEMS:
            break
    return events


def ospf_summary(events: object) -> dict[str, Any]:
    """Count observed OSPF transitions by neighbour and target state."""
    rows = [item for item in events or () if isinstance(item, Mapping)]
    return {
        "protocol": "OSPF", "observed": len(rows),
        "neighbors": dict(sorted(Counter(_text(item.get("neighbor")) for item in rows).items())),
        "states": dict(sorted(Counter(_text(item.get("to_state")) for item in rows).items())),
    }


# --- G-0592: LLDP/CDP declared neighbours ----------------------------------

_LLDP_PORT_RE = re.compile(r"(?i)^(?:gi|fa|te|eth|ge|xe|ten|fast|gigabit)[\w/.\-]*$")
_CAPABILITY_RE = re.compile(r"^[BRISCTPHOD,\s]{1,10}$")


def parse_lldp_inventory(source: object) -> list[dict[str, Any]]:
    """G-0592: read LLDP neighbour inventories exported by a device."""
    events: list[dict[str, Any]] = []
    pending: dict[str, Any] = {}

    def flush() -> None:
        if pending.get("local_port"):
            events.append({
                "protocol": "LLDP", **pending,
                "line": _clip(pending.get("line", "")),
            })

    for offset, _raw, line, _eol in _iter_lines(source):
        stripped = line.strip()
        detail = re.match(r"(?i)^(Local Port|Port ID|System Name|Port Description|Platform)\s*:\s*(.+)$", stripped)
        if detail:
            if detail.group(1).lower() == "local port" and pending:
                flush()
                pending = {}
            key_map = {
                "local port": "local_port", "port id": "peer_port",
                "system name": "peer_device", "port description": "peer_description",
                "platform": "platform",
            }
            pending[key_map[detail.group(1).lower()]] = _clip(detail.group(2), 128)
            pending.setdefault("offset", offset)
            pending.setdefault("line", line)
            continue
        columns = re.split(r"\s{2,}", stripped)
        if len(columns) >= 3 and _LLDP_PORT_RE.match(columns[0]):
            events.append({
                "protocol": "LLDP", "local_port": columns[0],
                "peer_device": columns[1], "peer_port": columns[2],
                "platform": columns[3] if len(columns) > 3 and not _CAPABILITY_RE.match(columns[3]) else "",
                "capabilities": next((item for item in columns if _CAPABILITY_RE.match(item)), ""),
                "offset": offset, "line": _clip(line),
            })
        if len(events) >= MAX_ITEMS:
            break
    flush()
    return events


def parse_cdp_inventory(source: object) -> list[dict[str, Any]]:
    """G-0592: read CDP neighbour inventories exported by a device."""
    events: list[dict[str, Any]] = []
    pending: dict[str, Any] = {}

    def flush() -> None:
        if pending.get("local_port"):
            events.append({"protocol": "CDP", **pending, "line": _clip(pending.get("line", ""))})

    for offset, _raw, line, _eol in _iter_lines(source):
        stripped = line.strip()
        detail = re.match(r"(?i)^(Device ID|Interface|Port ID \(outgoing port\)|Platform)\s*:\s*(.+)$", stripped)
        if detail:
            if detail.group(1).lower() == "device id" and pending:
                flush()
                pending = {}
            key_map = {
                "device id": "peer_device", "interface": "local_port",
                "port id (outgoing port)": "peer_port", "platform": "platform",
            }
            pending[key_map[detail.group(1).lower()]] = _clip(detail.group(2), 128)
            pending.setdefault("offset", offset)
            pending.setdefault("line", line)
            continue
        columns = re.split(r"\s{2,}", stripped)
        if len(columns) >= 4 and columns[1].isdigit() is False and _LLDP_PORT_RE.match(columns[1] or ""):
            events.append({
                "protocol": "CDP", "peer_device": columns[0], "local_port": columns[1],
                "holdtime": _int(columns[2]),
                "platform": columns[-2] if len(columns) >= 4 else "",
                "peer_port": columns[-1],
                "offset": offset, "line": _clip(line),
            })
        if len(events) >= MAX_ITEMS:
            break
    flush()
    return events


def reconstruct_neighbors(
    lldp_source: object = None, cdp_source: object = None
) -> dict[str, Any]:
    """G-0592: rebuild the declared neighbour graph from LLDP/CDP inventories."""
    rows: list[dict[str, Any]] = []
    if lldp_source is not None:
        rows.extend(parse_lldp_inventory(lldp_source))
    if cdp_source is not None:
        rows.extend(parse_cdp_inventory(cdp_source))
    adjacency: dict[str, list[dict[str, Any]]] = defaultdict(list)
    edges: list[dict[str, Any]] = []
    for row in rows:
        if not row.get("local_port") or not row.get("peer_device"):
            continue
        edge = {
            "local_port": row["local_port"], "peer": row["peer_device"],
            "peer_port": row.get("peer_port", ""), "source": row["protocol"],
            "platform": row.get("platform", ""), "offset": row.get("offset", 0),
        }
        adjacency[edge["local_port"]].append(edge)
        edges.append(edge)
    edges.sort(key=lambda item: (item["local_port"], item["peer"], item["source"]))
    for port in adjacency:
        adjacency[port].sort(key=lambda item: (item["peer"], item["source"]))
    return {
        "adjacency": {port: adjacency[port] for port in sorted(adjacency)},
        "edges": edges,
        "peer_count": len({item["peer"] for item in edges}),
        "port_count": len(adjacency),
        "sources": sorted({item["source"] for item in edges}),
    }


# --- G-0593: ARP / MAC tables ----------------------------------------------

_CISCO_ARP_RE = re.compile(
    r"(?i)^\s*Internet\s+(\d+\.\d+\.\d+\.\d+)\s+\S+\s+([0-9A-Fa-f.:\-]{12,23})\s+\S+\s+(\S+)"
)
_LINUX_ARP_RE = re.compile(
    r"(?i)\(\s*(\d+\.\d+\.\d+\.\d+)\s*\)\s+at\s+([0-9A-Fa-f:\-]{17})\s+.*?\bon\s+(\S+)"
)
_WIN_ARP_RE = re.compile(
    r"^\s*(\d+\.\d+\.\d+\.\d+)\s+([0-9A-Fa-f\-]{17})\s+(\w+)"
)
_CISCO_MAC_RE = re.compile(
    r"(?i)^\s*(\d+)?\s*([0-9A-Fa-f.:\-]{12,23})\s+(DYNAMIC|STATIC|PERMANENT|SECURE)\s+(\S+)"
)
_LINUX_MAC_RE = re.compile(
    r"(?i)\b([0-9A-Fa-f:]{17})\s+dev\s+(\S+)(?:\s+vlan\s+(\d+))?"
)


def parse_arp_table(source: object) -> list[dict[str, Any]]:
    """G-0593: normalise exported ARP tables from several device families."""
    rows: list[dict[str, Any]] = []
    for offset, _raw, line, _eol in _iter_lines(source):
        match = _CISCO_ARP_RE.match(line) or _LINUX_ARP_RE.search(line) or _WIN_ARP_RE.match(line)
        if match is None:
            continue
        address, mac, interface = match.group(1), match.group(2), match.group(3)
        try:
            ipaddress.IPv4Address(address)
        except ValueError:
            continue
        normalized = _normalize_mac(mac)
        if not normalized:
            continue
        rows.append({
            "ip": address, "mac": normalized, "interface": interface,
            "vlan": None, "offset": offset, "line": _clip(line),
        })
        if len(rows) >= MAX_ITEMS:
            break
    return rows


def parse_mac_table(source: object) -> list[dict[str, Any]]:
    """G-0593: normalise exported MAC address tables."""
    rows: list[dict[str, Any]] = []
    for offset, _raw, line, _eol in _iter_lines(source):
        match = _CISCO_MAC_RE.match(line) or _LINUX_MAC_RE.search(line)
        if match is None:
            continue
        groups = match.groups()
        if _CISCO_MAC_RE.match(line):
            vlan, mac, kind, interface = groups[0], groups[1], groups[2], groups[3]
        else:
            vlan, mac, kind, interface = groups[2], groups[0], "dynamic", groups[1]
        normalized = _normalize_mac(mac)
        if not normalized:
            continue
        rows.append({
            "mac": normalized, "interface": interface,
            "vlan": _int(vlan) if vlan else None, "type": kind.lower(),
            "offset": offset, "line": _clip(line),
        })
        if len(rows) >= MAX_ITEMS:
            break
    return rows


_IFACE_ALIASES = (
    ("fastethernet", "fa"), ("gigabitethernet", "gi"),
    ("tengigabitethernet", "te"), ("ethernet", "et"),
)


def _short_iface(value: object) -> str:
    text = _text(value).lower().replace(" ", "")
    for long_name, short_name in _IFACE_ALIASES:
        if text.startswith(long_name):
            return short_name + text[len(long_name) :]
    return text


def compare_network_segments(
    arp_source: object, mac_source: object
) -> dict[str, Any]:
    """G-0593: compare ARP and MAC tables to spot segment inconsistencies."""
    arp = parse_arp_table(arp_source)
    mac = parse_mac_table(mac_source)
    by_mac: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in mac:
        by_mac[row["mac"]].append(row)
    matches: list[dict[str, Any]] = []
    mismatches: list[dict[str, Any]] = []
    arp_only: list[dict[str, Any]] = []
    for row in arp:
        entries = by_mac.get(row["mac"], [])
        if not entries:
            arp_only.append(row)
            continue
        for entry in entries:
            record = {
                "ip": row["ip"], "mac": row["mac"],
                "arp_interface": row["interface"], "mac_interface": entry["interface"],
                "vlan": entry["vlan"],
                "agree": _short_iface(row["interface"]) == _short_iface(entry["interface"]),
            }
            (matches if record["agree"] else mismatches).append(record)
    mac_only = [row for row in mac if not any(item["mac"] == row["mac"] for item in arp)]
    arp_mac_counts = Counter(row["mac"] for row in arp)
    return {
        "arp_entries": len(arp), "mac_entries": len(mac),
        "matches": sorted(matches, key=lambda item: (item["ip"], item["mac_interface"])),
        "interface_mismatches": sorted(mismatches, key=lambda item: (item["ip"], item["mac_interface"])),
        "arp_only": sorted(arp_only, key=lambda item: (item["ip"], item["mac"])),
        "mac_only": sorted(mac_only, key=lambda item: (item["mac"], item["interface"])),
        "duplicate_arp_macs": sorted(mac for mac, count in arp_mac_counts.items() if count > 1),
    }


# --- G-0594: DHCP snooping / Dynamic ARP Inspection ------------------------

_SWITCH_VLAN_RE = re.compile(r"(?i)\b(?:vlan|vid)\s+(\d{1,4})")
_SWITCH_PORT_RE = re.compile(r"(?i)\b(?:port|interface|intf)\s+([\w/.\-]+)")


def parse_dhcp_snooping_log(source: object) -> list[dict[str, Any]]:
    """G-0594: recognise DHCP snooping bindings and trust violations."""
    events: list[dict[str, Any]] = []
    for offset, _raw, line, _eol in _iter_lines(source):
        lower = line.lower()
        if "dhcp" not in lower or not any(
            marker in lower for marker in ("snoop", "binding", "option 82", "trusted", "untrusted")
        ):
            continue
        if "untrusted" in lower:
            event = "untrusted_port"
        elif "trusted" in lower:
            event = "trusted_port"
        elif "option 82" in lower:
            event = "option82"
        elif any(word in lower for word in ("delete", "remove")):
            event = "binding_removed"
        elif any(word in lower for word in ("add", "create", "learn")):
            event = "binding_added"
        else:
            event = "observed"
        addresses = _IPV4_RE.findall(line)
        mac_match = _MAC_RE.search(line)
        vlan_match = _SWITCH_VLAN_RE.search(line)
        port_match = _SWITCH_PORT_RE.search(line)
        action_match = _ACTION_RE.search(line)
        action = _canonical_action(action_match.group(1)) if action_match else ""
        events.append({
            "protocol": "DHCP-snooping", "event": event, "action": action,
            "vlan": _int(vlan_match.group(1)) if vlan_match else None,
            "ip": addresses[0] if addresses else "",
            "mac": _normalize_mac(mac_match.group(0)) if mac_match else "",
            "port": port_match.group(1) if port_match else "",
            "offset": offset, "line": _clip(line),
        })
        if len(events) >= MAX_ITEMS:
            break
    return events


def parse_dai_log(source: object) -> list[dict[str, Any]]:
    """G-0594: recognise Dynamic ARP Inspection drops and binding mismatches."""
    events: list[dict[str, Any]] = []
    for offset, _raw, line, _eol in _iter_lines(source):
        lower = line.lower()
        if not any(marker in lower for marker in ("dynamic arp inspection", "dai", "arp inspection")):
            continue
        addresses = _IPV4_RE.findall(line)
        mac_match = _MAC_RE.search(line)
        vlan_match = _SWITCH_VLAN_RE.search(line)
        port_match = _SWITCH_PORT_RE.search(line)
        if "rate" in lower and "limit" in lower:
            event = "rate_limit"
        elif "mismatch" in lower or "invalid" in lower:
            event = "binding_mismatch"
        elif any(word in lower for word in ("permit", "allowed")):
            event = "permitted"
        else:
            event = "observed"
        action_match = _ACTION_RE.search(line)
        action = _canonical_action(action_match.group(1)) if action_match else ""
        events.append({
            "protocol": "DAI", "event": event, "action": action,
            "vlan": _int(vlan_match.group(1)) if vlan_match else None,
            "sender_ip": addresses[0] if addresses else "",
            "sender_mac": _normalize_mac(mac_match.group(0)) if mac_match else "",
            "target_ip": addresses[1] if len(addresses) > 1 else "",
            "port": port_match.group(1) if port_match else "",
            "offset": offset, "line": _clip(line),
        })
        if len(events) >= MAX_ITEMS:
            break
    return events


def switch_security_events(source: object) -> list[dict[str, Any]]:
    """G-0594: combined, offset-ordered switch security event stream."""
    events = parse_dhcp_snooping_log(source) + parse_dai_log(source)
    return sorted(events, key=lambda item: item["offset"])


# --- G-0595: RADIUS/TACACS+ with identifier masking ------------------------

_RADIUS_EVENTS = (
    ("accept", re.compile(r"(?i)Access-Accept|authentication (?:success|accepted)")),
    ("reject", re.compile(r"(?i)Access-Reject|authentication (?:fail|rejected)")),
    ("request", re.compile(r"(?i)Access-Request|authentication request")),
    ("accounting", re.compile(r"(?i)Accounting-Request|Acct-|accounting")),
)
_TACACS_EVENTS = (
    ("accept", re.compile(r"(?i)(authentication|authorization).*(pass|accept|success)")),
    ("reject", re.compile(r"(?i)(authentication|authorization).*(fail|reject|deny)")),
    ("command", re.compile(r"(?i)cmd=|command=|exec")),
)


def _aaa_event(
    protocol: str, event: str, offset: int, line: str, fields: dict[str, Any],
    keys: Iterable[str], mask: bool,
) -> dict[str, Any]:
    masked_fields: list[str] = []
    if mask:
        # Bare usernames, sessions and commands have no ``key=value`` marker for
        # mask_identifiers to recognise, so they are redacted wholesale.
        wholesale = {"user", "session", "task_id", "command"}
        for key in keys:
            if fields.get(key):
                fields[key] = "***" if key in wholesale else mask_identifiers(fields[key])
                masked_fields.append(key)
        text = mask_identifiers(line)
        # A command may contain spaces or arguments; redact the whole value in
        # the free-text copy as well, not just the parsed ``command`` field.
        if "command" in keys:
            text = _AAA_COMMAND_RE.sub("cmd=***", text)
    else:
        text = _clip(line)
    result = {
        "protocol": protocol, "event": event, "offset": offset,
        "message": text, "masked": mask, "masked_fields": sorted(masked_fields),
        "line": text,
    }
    result.update(fields)
    return result


def parse_radius_log(source: object, mask: bool = True) -> list[dict[str, Any]]:
    """G-0595: interpret RADIUS logs, masking personal identifiers by default."""
    events: list[dict[str, Any]] = []
    for offset, _raw, line, _eol in _iter_lines(source):
        lower = line.lower()
        if "radius" not in lower and not any(word in lower for word in ("access-request", "access-accept", "access-reject", "accounting-request")):
            continue
        event = next((name for name, pattern in _RADIUS_EVENTS if pattern.search(line)), "observed")
        values = _kv(line)
        mac_match = _MAC_RE.search(line)
        addresses = _IPV4_RE.findall(line)
        fields: dict[str, Any] = {
            "user": _first_key(values, ("user-name", "user", "username", "account")),
            "mac": _first_key(values, ("calling-station-id", "mac", "client-mac")) or (mac_match.group(0) if mac_match else ""),
            "nas_ip": _first_key(values, ("nas-ip-address", "nas-ip", "nas")) or (addresses[0] if addresses else ""),
            "session": _first_key(values, ("session-id", "acct-session-id", "session")),
        }
        events.append(_aaa_event("RADIUS", event, offset, line, fields, tuple(fields), mask))
        if len(events) >= MAX_ITEMS:
            break
    return events


def parse_tacacs_log(source: object, mask: bool = True) -> list[dict[str, Any]]:
    """G-0595: interpret TACACS+ logs, masking personal identifiers by default."""
    events: list[dict[str, Any]] = []
    for offset, _raw, line, _eol in _iter_lines(source):
        lower = line.lower()
        if not any(marker in lower for marker in ("tacacs", "tac_plus", "tacacs+")):
            continue
        event = next((name for name, pattern in _TACACS_EVENTS if pattern.search(line)), "observed")
        values = _kv(line)
        addresses = _IPV4_RE.findall(line)
        fields: dict[str, Any] = {
            "user": _first_key(values, ("user", "username", "user-name", "name")),
            "task_id": _first_key(values, ("task-id", "task_id", "task")),
            "command": _first_key(values, ("cmd", "command")),
            "nas_ip": _first_key(values, ("address", "nas-ip", "peer")) or (addresses[0] if addresses else ""),
        }
        events.append(_aaa_event(
            "TACACS+", event, offset, line, fields,
            ("user", "nas_ip", "task_id", "command"), mask,
        ))
        if len(events) >= MAX_ITEMS:
            break
    return events


def aaa_log_summary(events: object) -> dict[str, Any]:
    """Summarise normalised AAA events without exposing raw identifiers."""
    rows = [item for item in events or () if isinstance(item, Mapping)]
    return {
        "observed": len(rows),
        "events": dict(sorted(Counter(_text(item.get("event")) for item in rows).items())),
        "protocols": dict(sorted(Counter(_text(item.get("protocol")) for item in rows).items())),
        "masked_records": sum(1 for item in rows if item.get("masked")),
        "masked_fields": sum(len(item.get("masked_fields") or ()) for item in rows),
    }


# --- G-0596: QoS configuration ---------------------------------------------

def parse_qos_config(source: object) -> dict[str, Any]:
    """G-0596: map declared QoS classes, policies and interfaces."""
    class_maps: dict[str, dict[str, Any]] = {}
    policy_maps: dict[str, dict[str, Any]] = {}
    service_policies: list[dict[str, Any]] = []
    current_class_map = ""
    current_policy = ""
    current_class = ""
    current_interface = ""
    unparsed = 0
    for _offset, _raw, line, _eol in _iter_lines(source):
        stripped = line.strip()
        if not stripped or stripped.startswith("!"):
            current_class_map = current_class = ""
            continue
        match = re.match(r"(?i)^class-map\s+(match-any|match-all)?\s*(\S+)?", stripped)
        if match:
            current_class_map = match.group(2) or ""
            class_maps.setdefault(current_class_map, {
                "name": current_class_map, "match_type": match.group(1) or "match-all",
                "matches": [],
            })
            continue
        match = re.match(r"(?i)^policy-map\s+(\S+)", stripped)
        if match:
            current_policy = match.group(1)
            current_class = ""
            policy_maps.setdefault(current_policy, {"name": current_policy, "classes": {}})
            continue
        match = re.match(r"(?i)^interface\s+(\S+)", stripped)
        if match:
            current_interface = match.group(1)
            continue
        match = re.match(r"(?i)^service-policy\s+(input|output)\s+(\S+)", stripped)
        if match:
            service_policies.append({
                "interface": current_interface, "direction": match.group(1).lower(),
                "policy": match.group(2),
            })
            continue
        match = re.match(r"(?i)^class\s+(\S+)", stripped)
        if match and current_policy:
            current_class = match.group(1)
            policy_maps[current_policy]["classes"].setdefault(current_class, {"actions": []})
            continue
        if current_class_map and re.match(r"(?i)^match\s+", stripped):
            class_maps[current_class_map]["matches"].append(stripped)
            continue
        if current_policy and current_class:
            policy_maps[current_policy]["classes"][current_class]["actions"].append(stripped)
            continue
        unparsed += 1
    return {
        "class_maps": {name: class_maps[name] for name in sorted(class_maps)},
        "policy_maps": {name: policy_maps[name] for name in sorted(policy_maps)},
        "service_policies": sorted(
            service_policies,
            key=lambda item: (item["interface"], item["direction"], item["policy"]),
        ),
        "unparsed_lines": unparsed,
    }


# --- G-0597: ACL comparison -------------------------------------------------

_ACL_ACTIONS = {
    "permit": "allow", "accept": "allow", "pass": "allow", "allowed": "allow",
    "deny": "deny", "drop": "deny", "reject": "deny", "discard": "deny",
}


def _acl_rule(
    vendor: str, action: str, protocol: str, src: str, src_port: str,
    dst: str, dst_port: str, raw: str, offset: int, sequence: int = 0,
) -> dict[str, Any]:
    normalized = _ACL_ACTIONS.get(action.lower(), action.lower())
    return {
        "vendor": vendor, "sequence": sequence, "action": normalized,
        "protocol": protocol.lower(), "src": src, "src_port": src_port,
        "dst": dst, "dst_port": dst_port, "raw": _clip(raw), "offset": offset,
    }


def _acl_signature(rule: Mapping[str, Any]) -> tuple[str, ...]:
    return tuple(
        _text(rule.get(key)).lower()
        for key in ("action", "protocol", "src", "src_port", "dst", "dst_port")
    )


def _cisco_acl_rules(source: object) -> list[dict[str, Any]]:
    rules: list[dict[str, Any]] = []
    for offset, _raw, line, _eol in _iter_lines(source):
        stripped = line.strip()
        if not stripped or stripped.startswith("!") or "remark" in stripped.lower():
            continue
        match = re.match(
            r"(?i)^(?:access-list\s+(\S+)\s+|(?P<seq>\d+)\s+)?"
            r"(?P<action>permit|deny)\s+(?P<protocol>\S+)\s+(?P<rest>.*)$",
            stripped,
        )
        if match is None:
            continue
        tokens = match.group("rest").split()
        operators = ("eq", "gt", "lt", "neq")

        def read_address(position: int) -> tuple[str, int]:
            if position >= len(tokens):
                return "any", position
            token = tokens[position].lower()
            if token == "any":
                return "any", position + 1
            if token == "host" and position + 1 < len(tokens):
                return tokens[position + 1], position + 2
            end = position + 1
            if end < len(tokens) and re.fullmatch(r"0x[0-9A-Fa-f]+|(?:\d+\.){3}\d+", tokens[end]):
                end += 1  # wildcard mask belongs to the same address
            return tokens[position], end

        def read_port(position: int) -> tuple[str, int]:
            if position + 1 < len(tokens) and tokens[position].lower() in operators:
                return tokens[position + 1], position + 2
            return "", position

        src, position = read_address(0)
        src_port, position = read_port(position)
        dst, position = read_address(position)
        dst_port, _position = read_port(position)
        rules.append(_acl_rule(
            "cisco", match.group("action"), match.group("protocol"), src, src_port,
            dst, dst_port, stripped, offset, _int(match.group("seq")),
        ))
    return rules


def _juniper_acl_rules(source: object) -> list[dict[str, Any]]:
    rules: list[dict[str, Any]] = []
    current: dict[str, Any] = {}
    for offset, _raw, line, _eol in _iter_lines(source):
        stripped = line.strip().rstrip(";")
        if re.match(r"(?i)^term\s+\S+", stripped):
            current = {"offset": offset, "raw": line}
            continue
        match = re.match(r"(?i)^(source-address|destination-address|protocol|source-port|destination-port)\s+(.+)$", stripped)
        if match and current:
            key_map = {
                "source-address": "src", "destination-address": "dst",
                "protocol": "protocol", "source-port": "src_port",
                "destination-port": "dst_port",
            }
            current[key_map[match.group(1).lower()]] = _text(match.group(2)).strip()
            continue
        match = re.match(r"(?i)^then\s+(accept|discard|reject|deny)\b", stripped)
        if match and current:
            rules.append(_acl_rule(
                "juniper", match.group(1), current.get("protocol", "any"),
                current.get("src", "any"), current.get("src_port", ""),
                current.get("dst", "any"), current.get("dst_port", ""),
                current["raw"], current["offset"],
            ))
            current = {}
    return rules


def _iptables_acl_rules(source: object) -> list[dict[str, Any]]:
    rules: list[dict[str, Any]] = []
    for offset, _raw, line, _eol in _iter_lines(source):
        if "-A" not in line and "-I" not in line:
            continue
        tokens = line.split()
        def flag(name: str) -> str:
            return tokens[tokens.index(name) + 1] if name in tokens and tokens.index(name) + 1 < len(tokens) else ""
        rules.append(_acl_rule(
            "iptables", flag("-j"), flag("-p") or "any", flag("-s") or "any", "",
            flag("-d") or "any", flag("--dport"), line, offset,
        ))
    return rules


ACL_ADAPTERS = {
    "cisco": _cisco_acl_rules,
    "juniper": _juniper_acl_rules,
    "iptables": _iptables_acl_rules,
}


def parse_acl(source: object, vendor: str = "auto") -> list[dict[str, Any]]:
    """Parse one ACL export into vendor-neutral rules."""
    if vendor == "auto":
        text = _text(source).lower()
        if "iptables" in text or "-j accept" in text or "-j drop" in text:
            vendor = "iptables"
        elif "set firewall" in text or "term " in text:
            vendor = "juniper"
        elif "access-list" in text or "permit " in text:
            vendor = "cisco"
        else:
            return []
    if vendor not in ACL_ADAPTERS:
        raise ValidationError(f"unknown ACL adapter: {vendor}")
    return ACL_ADAPTERS[vendor](source)


def compare_acls(
    source_a: object, vendor_a: str, source_b: object, vendor_b: str
) -> dict[str, Any]:
    """G-0597: compare ACLs across manufacturers and syntaxes."""
    first = parse_acl(source_a, vendor_a)
    second = parse_acl(source_b, vendor_b)
    by_signature_a = {_acl_signature(rule): rule for rule in first}
    by_signature_b = {_acl_signature(rule): rule for rule in second}
    common = sorted(set(by_signature_a) & set(by_signature_b))
    only_a = sorted(set(by_signature_a) - set(by_signature_b))
    only_b = sorted(set(by_signature_b) - set(by_signature_a))
    return {
        "vendor_a": vendor_a, "vendor_b": vendor_b,
        "count_a": len(first), "count_b": len(second),
        "common": [by_signature_a[signature] for signature in common],
        "only_a": [by_signature_a[signature] for signature in only_a],
        "only_b": [by_signature_b[signature] for signature in only_b],
        "equivalent": not only_a and not only_b,
    }


# --- G-0598: per-vendor syslog field dictionary ----------------------------

CANONICAL_SYSLOG_FIELDS = (
    "timestamp", "hostname", "facility", "severity", "app", "event_id",
    "src_ip", "dst_ip", "src_port", "dst_port", "protocol", "action",
    "interface", "user", "message",
)

SYSLOG_FIELD_DICTIONARY: dict[str, dict[str, str]] = {
    "cisco_asa": {
        "timestamp": "timestamp", "host": "hostname", "device": "hostname",
        "level": "severity", "message_id": "event_id", "src": "src_ip",
        "dst": "dst_ip", "sport": "src_port", "dport": "dst_port",
        "proto": "protocol", "action": "action", "intf": "interface",
        "user": "user", "text": "message",
    },
    "fortinet": {
        "date": "timestamp", "time": "timestamp", "devname": "hostname",
        "logid": "event_id", "severity": "severity", "srcip": "src_ip",
        "dstip": "dst_ip", "srcport": "src_port", "dstport": "dst_port",
        "proto": "protocol", "action": "action", "intf": "interface",
        "user": "user", "msg": "message",
    },
    "pfsense": {
        "time": "timestamp", "host": "hostname", "filterlog": "event_id",
        "src": "src_ip", "dst": "dst_ip", "proto": "protocol",
        "action": "action", "interface": "interface", "user": "user",
        "message": "message",
    },
    "linux": {
        "timestamp": "timestamp", "host": "hostname", "facility": "facility",
        "severity": "severity", "proc": "app", "msgid": "event_id",
        "message": "message",
    },
    "juniper": {
        "timestamp": "timestamp", "host": "hostname", "facility": "facility",
        "severity": "severity", "daemon": "app", "message-id": "event_id",
        "src-ip": "src_ip", "dst-ip": "dst_ip", "interface": "interface",
        "user": "user", "message": "message",
    },
    "iptables": {
        "timestamp": "timestamp", "host": "hostname", "in": "interface",
        "out": "interface", "src": "src_ip", "dst": "dst_ip",
        "spt": "src_port", "dpt": "dst_port", "proto": "protocol",
        "message": "message",
    },
    "openvpn": {
        "timestamp": "timestamp", "host": "hostname", "process": "app",
        "common_name": "user", "peer": "src_ip", "message": "message",
    },
    "wireguard": {
        "timestamp": "timestamp", "host": "hostname", "interface": "interface",
        "peer": "event_id", "allowed_ips": "message", "message": "message",
    },
}


def syslog_field_map(vendor: str) -> dict[str, str]:
    """G-0598: return a copy of the field map declared for a vendor."""
    return dict(SYSLOG_FIELD_DICTIONARY.get(vendor, {}))


def normalize_syslog_fields(
    vendor: str, fields: Mapping[str, Any]
) -> dict[str, Any]:
    """G-0598: map vendor-specific keys onto the canonical field names."""
    mapping = syslog_field_map(vendor)
    result: dict[str, Any] = {"vendor": vendor}
    unmapped: dict[str, Any] = {}
    for key in sorted(fields):
        canonical = mapping.get(key.lower())
        if canonical:
            result[canonical] = fields[key]
        else:
            unmapped[key] = fields[key]
    for field in CANONICAL_SYSLOG_FIELDS:
        result.setdefault(field, None)
    result["unmapped"] = dict(sorted(unmapped.items()))
    return result


# --- G-0599: truncated syslog detection ------------------------------------

_OCTET_COUNT_RE = re.compile(r"^(\d{1,5})\s")


def detect_truncated_syslog(
    source: object, max_line_bytes: int = 65536
) -> dict[str, Any]:
    """G-0599: report syslog records cut short, with affected byte offsets."""
    rows = list(_iter_lines(source))
    truncated: list[dict[str, Any]] = []
    affected_lines: set[int] = set()
    for number, (offset, raw, text, has_newline) in enumerate(rows):
        reasons: list[dict[str, Any]] = []
        count_match = _OCTET_COUNT_RE.match(text)
        if count_match:
            declared = _int(count_match.group(1))
            body_start = count_match.end()
            actual = len(raw[body_start:].rstrip(b"\r\n"))
            if actual < declared:
                reasons.append({
                    "reason": "octet_count_mismatch", "byte_offset": offset + body_start + actual,
                    "declared": declared, "actual": actual,
                })
        nul = raw.find(b"\x00")
        if nul >= 0:
            reasons.append({"reason": "nul_terminated", "byte_offset": offset + nul, "position": nul})
        control = next(
            (index for index, value in enumerate(raw) if value < 0x20 and value not in (0x09, 0x0A, 0x0D)),
            -1,
        )
        if control >= 0:
            reasons.append({"reason": "control_character", "byte_offset": offset + control, "position": control})
        if len(raw) > max_line_bytes:
            reasons.append({"reason": "line_too_long", "byte_offset": offset + max_line_bytes, "length": len(raw)})
        if not has_newline and number == len(rows) - 1:
            reasons.append({"reason": "missing_final_newline", "byte_offset": offset + len(raw), "length": len(raw)})
        for reason in reasons:
            affected_lines.add(number)
            truncated.append({
                "reason": reason["reason"], "byte_offset": reason["byte_offset"],
                "line_offset": offset, "line_length": len(raw),
                "excerpt": _clip(text, 64), "detail": reason,
            })
    truncated.sort(key=lambda item: (item["byte_offset"], item["reason"]))
    return {
        "total_lines": len(rows),
        "complete_lines": len(rows) - len(affected_lines),
        "truncated": truncated,
        "by_reason": dict(sorted(Counter(item["reason"] for item in truncated).items())),
        "max_line_bytes": max_line_bytes,
    }


# --- G-0600: passive protocol inventory with capture provenance ------------

def protocol_inventory(capture: object, capture_name: str = "capture") -> dict[str, Any]:
    """G-0600: inventory every recognised protocol in one capture.

    Findings always refer back to the original evidence: the report carries
    the capture's name, SHA-256, size, format and packet count, and each
    protocol lists the packet indexes and timestamps where it was seen.
    Nothing here opens a file, a socket or a live interface.
    """
    raw = _bytes(capture)
    if raw is None:
        raise ValidationError("capture must be bytes")
    metadata = validate_pcap(raw)
    reference = {
        "name": _text(capture_name) or "capture",
        "sha256": hashlib.sha256(raw).hexdigest(),
        "size_bytes": len(raw),
        "format": metadata["format"],
        "packets": metadata["packets"],
        "linktypes": metadata["linktypes"],
    }
    protocols: dict[str, dict[str, Any]] = {}
    unknown: Counter[str] = Counter()

    def observe(
        name: str, frame: Mapping[str, Any], detail: str,
        fields: Mapping[str, Any] | None = None,
    ) -> None:
        record = protocols.setdefault(name, {
            "protocol": name, "observations": 0, "first_packet": frame["index"],
            "last_packet": frame["index"], "first_timestamp": frame["timestamp"],
            "last_timestamp": frame["timestamp"], "details": defaultdict(Counter),
            "evidence": [], "evidence_truncated": False,
        })
        record["observations"] += 1
        record["last_packet"] = frame["index"]
        record["last_timestamp"] = frame["timestamp"]
        if len(record["evidence"]) < MAX_EVIDENCE:
            record["evidence"].append({
                "packet_index": frame["index"], "timestamp": frame["timestamp"],
                "detail": detail, "src": frame.get("src", ""),
                "dst": frame.get("dst", ""),
            })
        else:
            record["evidence_truncated"] = True
        for key, value in (fields or {}).items():
            if value in (None, ""):
                continue
            record["details"][key][_text(value)] += 1

    total_frames = 0
    for frame in iter_frames(raw):
        total_frames += 1
        ethertype = frame["ethertype"]
        if ethertype is not None:
            info = classify_ethertype(ethertype)
            if info["recognized"]:
                observe(info["name"], frame, "Ethernet frame", {"ethertype": info["ethertype_hex"]})
            else:
                unknown[info["ethertype_hex"]] += 1
            if ethertype == 0x8892:
                dcp = parse_profinet_dcp(frame["frame"], frame["linktype"])
                if dcp is not None:
                    observe("PROFINET-DCP", frame, dcp["service"], {
                        "service": dcp["service"],
                        "station_name": dcp.get("station_name", ""),
                        "ip_address": dcp.get("ip_address", ""),
                    })
        packet = _ip_packet(frame["frame"], frame["linktype"])
        if packet is None:
            continue
        layer = _layer4(packet)
        if layer is None:
            continue
        proto, segment, source, destination = layer
        if proto == 6:
            if len(segment) < 20:
                continue
            sport, dport = struct.unpack_from(">HH", segment, 0)
            header = (segment[12] >> 4) * 4
            if header < 20 or header > len(segment):
                continue
            payload = segment[header:]
        elif proto == 17:
            if len(segment) < 8:
                continue
            sport, dport = struct.unpack_from(">HH", segment, 0)
            payload = segment[8:]
        else:
            continue
        version = packet[0] >> 4
        family = ipaddress.IPv4Address if version == 4 else ipaddress.IPv6Address
        connection = dict(frame)
        connection.update(src=str(family(source)), dst=str(family(destination)))
        ports = (sport, dport)
        if 102 in ports:
            s7 = parse_s7comm(payload)
            if s7 is not None:
                observe("S7comm", connection, f"{s7['operation']}: {s7['function']}", {
                    "operation": s7["operation"], "function": s7["function"],
                })
        if 44818 in ports:
            enip = parse_enip(payload)
            if enip is not None:
                observe("EtherNet/IP", connection, enip["command"], {
                    "command": enip["command"],
                    "cip_service": enip["cip_service"] or "",
                })
        if 123 in ports:
            ntp = parse_ntp(payload)
            if ntp is not None:
                observe("NTP", connection, ntp["mode"], {
                    "mode": ntp["mode"], "stratum": ntp["stratum"],
                    "reference_id": ntp["reference_id"],
                })
        if 319 in ports or 320 in ports:
            ptp = parse_ptp(payload)
            if ptp is not None:
                observe("PTP", connection, ptp["message_type"], {
                    "message_type": ptp["message_type"], "domain": ptp["domain"],
                })
        if 34964 in ports:
            observe("PROFINET-IO", connection, "context manager", {})

    result: dict[str, Any] = {}
    for name in sorted(protocols):
        record = protocols[name]
        record["details"] = {
            key: dict(sorted(values.items()))
            for key, values in sorted(record["details"].items())
        }
        result[name] = record
    return {
        "reference": reference,
        "total_frames": total_frames,
        "protocols": result,
        "summary": {name: result[name]["observations"] for name in sorted(result)},
        "unrecognized": {
            "frames": sum(unknown.values()),
            "ethertypes": dict(sorted(unknown.items())),
        },
        "non_goals": [
            "no active discovery or control command was sent",
            "no live interface was opened and no session was decrypted",
        ],
    }


def render_protocol_inventory(inventory: Mapping[str, Any]) -> str:
    """Render a protocol inventory as a deterministic plain-text table."""
    reference = inventory.get("reference") or {}
    lines = [
        f"Capture: {_text(reference.get('name'))}",
        f"SHA-256: {_text(reference.get('sha256'))}",
        f"Format: {_text(reference.get('format'))}  Frames: {_int(inventory.get('total_frames'))}",
        "",
        f"{'PROTOCOL':<20} {'OBS':>6} {'FIRST':>6} {'LAST':>6}",
        "-" * 44,
    ]
    protocols = inventory.get("protocols") or {}
    for name in sorted(protocols):
        record = protocols[name] if isinstance(protocols[name], Mapping) else {}
        lines.append(
            f"{name[:20]:<20} {_int(record.get('observations')):>6} "
            f"{_int(record.get('first_packet')):>6} {_int(record.get('last_packet')):>6}"
        )
    return "\n".join(lines) + "\n"
