"""Read-only SMB2 header parser for captures supplied by the operator.

Only the fixed 64-byte header defined by [MS-SMB2] is read.  The module
answers three questions about a capture: what each message asked for
(``parse_smb2``), which session/tree pairs were used (``group_sessions``)
and how often each command/status pair appeared (``operation_counts``).

There is no network access, no decryption or decompression of SMB3
transform headers, no reassembly of TCP streams and no interpretation of
the bytes that follow the header (the transferred file content is never
inspected).  Malformed and non-SMB2 messages are skipped by returning
``None``; the counters never raise because of a single bad packet.
"""

from __future__ import annotations

import struct
from typing import Any, Iterable, Mapping

HEADER_SIZE = 64

# 0xFE 'S' 'M' 'B' is the SMB2 (and SMB3 dialect) header protocol ID.  The
# literal ASCII form is accepted for synthetic messages produced by tools.
# 0xFD and 0xFC are encrypted/compressed *transform* headers, not SMB2
# headers, and are deliberately not parsed here.
_MAGICS = {b"\xfeSMB": "SMB2", b"SMB2": "SMB2"}
_TRANSFORM_MAGICS = (b"\xfdSMB", b"\xfcSMB")

_COMMANDS = {
    0x00: "NEGOTIATE",
    0x01: "SESSION_SETUP",
    0x02: "LOGOFF",
    0x03: "TREE_CONNECT",
    0x04: "TREE_DISCONNECT",
    0x05: "CREATE",
    0x06: "CLOSE",
    0x07: "FLUSH",
    0x08: "READ",
    0x09: "WRITE",
    0x0A: "LOCK",
    0x0B: "IOCTL",
    0x0C: "CANCEL",
    0x0D: "ECHO",
    0x0E: "QUERY_DIRECTORY",
    0x0F: "CHANGE_NOTIFY",
    0x10: "QUERY_INFO",
    0x11: "SET_INFO",
    0x12: "OFFLOAD_READ",
    0x13: "OFFLOAD_WRITE",
    0x14: "TREE_COPY",
    0x15: "OPLOCK_BREAK",
}
_COMMAND_CODES = {name: code for code, name in _COMMANDS.items()}

# A short NTSTATUS table with the codes usually seen in SMB2 captures.
# Unknown values keep a deterministic STATUS_0xXXXXXXXX label.
_STATUSES = {
    0x00000000: "STATUS_SUCCESS",
    0x00000001: "STATUS_PENDING",
    0x00000005: "STATUS_MORE_ENTRIES",
    0x00000103: "STATUS_NO_MORE_FILES",
    0xC0000001: "STATUS_UNSUCCESSFUL",
    0xC0000002: "STATUS_NOT_IMPLEMENTED",
    0xC0000004: "STATUS_INFO_LENGTH_MISMATCH",
    0xC000000D: "STATUS_INVALID_PARAMETER",
    0xC0000010: "STATUS_INVALID_DEVICE_REQUEST",
    0xC0000022: "STATUS_ACCESS_DENIED",
    0xC0000034: "STATUS_OBJECT_NAME_NOT_FOUND",
    0xC000003A: "STATUS_OBJECT_PATH_NOT_FOUND",
    0xC000006D: "STATUS_LOGON_FAILURE",
    0xC000020C: "STATUS_CONNECTION_DISCONNECTED",
    0xC0000409: "STATUS_STACK_BUFFER_OVERRUN",
}
_STATUS_CODES = {name: code for code, name in _STATUSES.items()}
_SEVERITIES = {0: "success", 1: "informational", 2: "warning", 3: "error"}

_PACKET_BYTES_KEYS = ("payload", "data", "raw", "bytes", "packet", "frame")
_MESSAGE_KEYS = (
    "command",
    "command_code",
    "command_id",
    "status",
    "status_code",
    "status_id",
    "session_id",
    "tree_id",
    "message_id",
)


def _as_bytes(value: object) -> bytes | None:
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value)
    return None


def _to_int(value: object) -> int:
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        try:
            return int(value, 0)
        except ValueError:
            return 0
    return 0


def _command_name(value: object) -> str:
    if isinstance(value, str) and value.upper() in _COMMAND_CODES:
        return value.upper()
    if isinstance(value, str) and value:
        return value[:64]
    code = _to_int(value)
    return _COMMANDS.get(code, f"UNKNOWN_0x{code:04X}")


def _status_name(value: object) -> str:
    if isinstance(value, str):
        if value.upper() in _STATUS_CODES:
            return value.upper()
        if value.startswith(("0x", "0X")):
            try:
                value = int(value, 16)
            except ValueError:
                return value[:64]
        elif value:
            return value[:64]
    code = _to_int(value)
    return _STATUSES.get(code, f"STATUS_0x{code:08X}")


def _code_from_label(value: object, codes: dict[str, int], prefix: str) -> int:
    """Recover a numeric code from a symbolic label produced by this module."""
    if isinstance(value, str):
        label = value.upper()
        if label in codes:
            return codes[label]
        marker = prefix.upper()
        if label.startswith(marker):
            try:
                return int(label[len(marker):], 16)
            except ValueError:
                return 0
        return 0
    return _to_int(value)


def _severity(code: int) -> str:
    return _SEVERITIES[(code & 0xFFFFFFFF) >> 30]


def _first(mapping: Mapping[str, Any], keys: tuple[str, ...]) -> object:
    for key in keys:
        if key in mapping:
            return mapping[key]
    return 0


def parse_smb2(payload: object) -> dict[str, Any] | None:
    """Summarise one SMB2 header, or return ``None`` when there is none.

    ``payload`` may be raw bytes, a packet mapping carrying the bytes under
    ``payload``/``data``/``raw``/``bytes``/``packet``/``frame``, or an
    already-extracted header mapping.  Incomplete, SMB1 and transform
    (encrypted/compressed) headers are not SMB2 headers and are skipped.

    The result uses symbolic ``command``/``status`` labels alongside the
    numeric ``command_code``/``status_code`` (also exposed as
    ``command_id``/``status_id``).  ``body_size`` only reports how many
    bytes follow the header; their content is never read.

    Catalogue item G-0551 (area 12).
    """
    data = _as_bytes(payload)
    if data is None:
        if isinstance(payload, Mapping):
            for key in _PACKET_BYTES_KEYS:
                data = _as_bytes(payload.get(key))
                if data is not None:
                    break
            if data is None:
                if not any(key in payload for key in _MESSAGE_KEYS):
                    return None
                command = _first(payload, ("command", "command_code", "command_id"))
                status = _first(payload, ("status", "status_code", "status_id"))
                command_code = _code_from_label(command, _COMMAND_CODES, "UNKNOWN_0x")
                status_code = _code_from_label(status, _STATUS_CODES, "STATUS_0x")
                return {
                    "protocol": str(payload.get("protocol") or "SMB2"),
                    "command": _command_name(command),
                    "command_code": command_code,
                    "command_id": command_code,
                    "status": _status_name(status),
                    "status_code": status_code,
                    "status_id": status_code,
                    "status_class": _severity(status_code),
                    "success": status_code == 0,
                    "session_id": _to_int(payload.get("session_id")),
                    "tree_id": _to_int(payload.get("tree_id")),
                    "message_id": _to_int(payload.get("message_id")),
                }
            return parse_smb2(data)
        return None

    if len(data) < HEADER_SIZE or data[:4] in _TRANSFORM_MAGICS:
        return None
    protocol = _MAGICS.get(data[:4])
    if protocol is None:
        return None

    (
        structure_size,
        credit_charge,
        status_code,
        command_code,
        credit_response,
        flags,
        next_command,
    ) = struct.unpack_from("<HHIHHII", data, 4)
    message_id = struct.unpack_from("<Q", data, 24)[0]
    process_id = struct.unpack_from("<I", data, 32)[0]
    tree_id = struct.unpack_from("<I", data, 36)[0]
    session_id = struct.unpack_from("<Q", data, 40)[0]
    signature = data[48:HEADER_SIZE]

    return {
        "protocol": protocol,
        "magic": data[:4].hex(),
        "structure_size": structure_size,
        "credit_charge": credit_charge,
        "command": _command_name(command_code),
        "command_code": command_code,
        "command_id": command_code,
        "status": _status_name(status_code),
        "status_code": status_code,
        "status_id": status_code,
        "status_class": _severity(status_code),
        "success": status_code == 0,
        "credit_response": credit_response,
        "flags": flags,
        "next_command": next_command,
        "message_id": message_id,
        "process_id": process_id,
        "tree_id": tree_id,
        "session_id": session_id,
        "signature_present": any(signature),
        "header_size": HEADER_SIZE,
        "body_size": len(data) - HEADER_SIZE,
    }


def _message(value: object) -> dict[str, Any] | None:
    """Accept raw bytes, a packet wrapper or an already parsed message."""
    if isinstance(value, (bytes, bytearray, memoryview, Mapping)):
        return parse_smb2(value)
    return None


def _iter_messages(messages: object) -> Iterable[dict[str, Any]]:
    if messages is None:
        return ()
    if isinstance(messages, (bytes, bytearray, memoryview, Mapping)):
        messages = (messages,)
    try:
        iterator = iter(messages)  # type: ignore[arg-type]
    except TypeError:
        return ()
    for value in iterator:
        parsed = _message(value)
        if parsed is not None:
            yield parsed


def group_sessions(messages: object) -> list[dict[str, Any]]:
    """Group parsed messages by ``(session_id, tree_id)``.

    Groups are ordered by session and tree ID; messages keep their input
    order.  Packets that are not SMB2 headers are ignored.  Each group has
    ``session_id``, ``tree_id``, ``message_count`` and ``messages``.

    Catalogue item G-0552 (area 12).
    """
    groups: dict[tuple[int, int], list[dict[str, Any]]] = {}
    for parsed in _iter_messages(messages):
        key = (parsed["session_id"], parsed["tree_id"])
        groups.setdefault(key, []).append(parsed)
    return [
        {
            "session_id": session_id,
            "tree_id": tree_id,
            "message_count": len(items),
            "messages": items,
        }
        for (session_id, tree_id), items in sorted(groups.items())
    ]


def operation_counts(messages: object) -> dict[str, dict[str, int]]:
    """Count operations as ``{command: {status: count}}``.

    Both keys are symbolic labels (numeric values are accepted on input).
    Command and status keys are sorted for reproducible reports.  Packets
    that are not SMB2 headers are ignored.

    Catalogue item G-0553 (area 12).
    """
    counts: dict[str, dict[str, int]] = {}
    for parsed in _iter_messages(messages):
        statuses = counts.setdefault(parsed["command"], {})
        status = parsed["status"]
        statuses[status] = statuses.get(status, 0) + 1
    return {
        command: dict(sorted(statuses.items()))
        for command, statuses in sorted(counts.items())
    }
