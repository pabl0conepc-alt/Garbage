"""Passive metadata decoders for industrial protocols in supplied captures.

Every function consumes bytes or pre-extracted fields supplied by the
operator.  Nothing here opens a socket, sends a request, writes to a PLC,
generates test commands, performs active discovery or decrypts a session.
Outputs describe only what was observable in the capture; register values and
process data are deliberately discarded.

Covers catalogue items G-0566 to G-0575 (area 12).
"""

from __future__ import annotations

import struct
from collections import Counter
from typing import Any, Iterable, Mapping

MAX_ITEMS = 4096

_PAYLOAD_KEYS = ("payload", "data", "raw", "bytes", "packet", "frame", "message")

# Modbus application function codes (Modbus Application Protocol spec).
_MODBUS_FUNCTIONS: dict[int, tuple[str, str]] = {
    1: ("READ_COILS", "read"),
    2: ("READ_DISCRETE_INPUTS", "read"),
    3: ("READ_HOLDING_REGISTERS", "read"),
    4: ("READ_INPUT_REGISTERS", "read"),
    5: ("WRITE_SINGLE_COIL", "write"),
    6: ("WRITE_SINGLE_REGISTER", "write"),
    7: ("READ_EXCEPTION_STATUS", "read"),
    8: ("DIAGNOSTICS", "diagnostic"),
    11: ("GET_COM_EVENT_COUNTER", "read"),
    12: ("GET_COM_EVENT_LOG", "read"),
    15: ("WRITE_MULTIPLE_COILS", "write"),
    16: ("WRITE_MULTIPLE_REGISTERS", "write"),
    17: ("REPORT_SLAVE_ID", "other"),
    20: ("READ_FILE_RECORD", "read"),
    21: ("WRITE_FILE_RECORD", "write"),
    22: ("MASK_WRITE_REGISTER", "write"),
    23: ("READ_WRITE_MULTIPLE_REGISTERS", "write"),
    24: ("READ_FIFO_QUEUE", "read"),
    43: ("ENCAPSULATED_INTERFACE_TRANSPORT", "other"),
}
_MODBUS_ADDRESS_FUNCTIONS = {1, 2, 3, 4, 5, 6, 15, 16, 20, 21, 22, 23, 24}

# DNP3 link and application function codes (IEEE 1815).
_DNP3_LINK = {
    0: "RESET_REMOTE_LINK", 1: "RESET_USER_PROCESS", 2: "TEST",
    3: "CONFIRMED_USER_DATA", 4: "UNCONFIRMED_USER_DATA",
    9: "REQUEST_LINK_STATUS", 10: "RESPOND_LINK_STATUS",
    11: "CONFIRM", 12: "RESET_LINK", 13: "RESET_USER_PROCESS",
    14: "TEST_LINK_STATUS", 15: "RETRIEVE_LINK_STATUS",
}
_DNP3_APP = {
    0x00: "CONFIRM", 0x01: "READ", 0x02: "WRITE", 0x03: "SELECT",
    0x04: "OPERATE", 0x05: "DIRECT_OPERATE", 0x06: "DIRECT_OPERATE_NR",
    0x07: "IMMEDIATE_FREEZE", 0x08: "IMMEDIATE_FREEZE_NR",
    0x09: "FREEZE_CLEAR", 0x0A: "FREEZE_CLEAR_NR",
    0x0B: "FREEZE_AT_TIME", 0x0C: "FREEZE_AT_TIME_NR",
    0x0D: "COLD_RESTART", 0x0E: "WARM_RESTART", 0x0F: "INITIALIZE_DATA",
    0x10: "INITIALIZE_APPLICATION", 0x11: "START_APPLICATION",
    0x12: "STOP_APPLICATION", 0x13: "SAVE_CONFIG",
    0x14: "ENABLE_UNSOLICITED", 0x15: "DISABLE_UNSOLICITED",
    0x16: "ASSIGN_CLASS", 0x17: "DELAY_MEASURE",
    0x18: "RECORD_CURRENT_TIME", 0x19: "OPEN_FILE", 0x1A: "CLOSE_FILE",
    0x1B: "DELETE_FILE", 0x1C: "GET_FILE_INFO",
    0x1D: "AUTHENTICATE_FILE", 0x1E: "ABORT_FILE",
    0x1F: "ACTIVATE_CONFIG", 0x20: "AUTHENTICATE_REQUEST",
    0x21: "AUTHENTICATE_REQUEST_NR",
}
_DNP3_APP_RESPONSES = {
    1: "RESPONSE", 2: "UNSOLICITED_RESPONSE", 3: "AUTHENTICATE_RESPONSE",
}

# OPC UA message headers and security negotiation values (OPC 10000-6/4).
_OPCUA_TYPES = {"HEL", "ACK", "OPN", "MSG", "CLO", "ERR"}
_OPCUA_MODES = {1: "NONE", 2: "SIGN", 3: "SIGN_AND_ENCRYPT"}
_OPCUA_POLICIES = {
    "none": "None",
    "basic128rsa15": "Basic128Rsa15",
    "basic256": "Basic256",
    "basic256sha256": "Basic256Sha256",
    "aes128_sha256_rsa_oaep": "Aes128_Sha256_RsaOaep",
    "aes256_sha256_rsa_pss": "Aes256_Sha256_RsaPss",
}

# BACnet BVLC functions and APDU/service choices (ASHRAE 135).
_BACNET_BVLC = {
    0x00: "BVLC_RESULT",
    0x01: "WRITE_BROADCAST_DISTRIBUTION_TABLE",
    0x02: "READ_BROADCAST_DISTRIBUTION_TABLE",
    0x03: "READ_BROADCAST_DISTRIBUTION_TABLE_ACK",
    0x04: "FORWARDED_NPDU", 0x05: "REGISTER_FOREIGN_DEVICE",
    0x06: "READ_FOREIGN_DEVICE_TABLE", 0x07: "READ_FOREIGN_DEVICE_TABLE_ACK",
    0x08: "DELETE_FOREIGN_DEVICE_TABLE_ENTRY",
    0x09: "DISTRIBUTE_BROADCAST_TO_NETWORK",
    0x0A: "ORIGINAL_UNICAST_NPDU", 0x0B: "ORIGINAL_BROADCAST_NPDU",
}
_BACNET_APDU = {
    0: "ALARM_AND_EVENT", 1: "FILE", 2: "OBJECT_ACCESS", 3: "PROPERTY_VALUE",
    4: "STATE_CHANGE", 5: "UNCONFIRMED_SERVICE_REQUEST",
    6: "CONFIRMED_SERVICE_REQUEST", 7: "SERVICE_ACK", 8: "ERROR", 9: "REJECT",
}
_BACNET_UNCONFIRMED = {
    0: "I_AM", 1: "I_HAVE", 2: "COV_NOTIFICATION", 3: "EVENT_NOTIFICATION",
    4: "PRIVATE_TRANSFER", 5: "TEXT_MESSAGE", 6: "TIME_SYNCHRONIZATION",
    7: "WHO_HAS", 8: "WHO_IS", 9: "UTC_TIME_SYNCHRONIZATION",
    10: "WRITE_GROUP", 11: "COV_NOTIFICATION_MULTIPLE",
    12: "AUDIT_NOTIFICATION", 13: "WHO_AM_I", 14: "YOU_ARE",
}
_BACNET_CONFIRMED = {
    0: "ACKNOWLEDGE_ALARM", 1: "COV_NOTIFICATION", 2: "EVENT_NOTIFICATION",
    3: "GET_ALARM_SUMMARY", 4: "GET_ENROLLMENT_SUMMARY", 5: "SUBSCRIBE_COV",
    6: "ATOMIC_READ_FILE", 7: "ATOMIC_WRITE_FILE", 8: "ADD_LIST_ELEMENT",
    9: "REMOVE_LIST_ELEMENT", 10: "CREATE_OBJECT", 11: "DELETE_OBJECT",
    12: "READ_PROPERTY", 13: "READ_PROPERTY_CONDITIONAL",
    14: "READ_PROPERTY_MULTIPLE", 15: "WRITE_PROPERTY",
    16: "WRITE_PROPERTY_MULTIPLE", 17: "DEVICE_COMMUNICATION_CONTROL",
    18: "PRIVATE_TRANSFER", 19: "TEXT_MESSAGE", 20: "REINITIALIZE_DEVICE",
    21: "VT_OPEN", 22: "VT_CLOSE", 23: "VT_DATA", 24: "AUTHENTICATE",
    25: "REQUEST_KEY", 26: "READ_RANGE", 27: "LIFE_SAFETY_OPERATION",
    28: "SUBSCRIBE_COV_PROPERTY", 29: "GET_EVENT_INFORMATION",
    30: "SUBSCRIBE_COV_PROPERTY_MULTIPLE", 31: "COV_NOTIFICATION_MULTIPLE",
}

# S7comm (RFC 1006 transport + ISO COTP + S7 header) constants.
_S7_MESSAGES = {0x01: "JOB", 0x02: "ACK", 0x03: "ACK_DATA", 0x07: "USER_DATA"}
_S7_FUNCTIONS = {
    0x00: "CONNECT", 0x01: "DISCONNECT", 0x03: "READ", 0x04: "READ",
    0x05: "WRITE", 0x06: "GET_BLOCK_INFO", 0x07: "BLOCK_DOWNLOAD",
    0x08: "BLOCK_UPLOAD", 0x09: "BLOCK_DELETE", 0x0A: "INSERT_BLOCK",
    0x0B: "START", 0x0C: "STOP", 0x0D: "SET_PLC_TIME",
    0x0E: "READ_CLOCK", 0x0F: "WRITE_CLOCK", 0x10: "READ_STATUS",
    0x11: "READ_BLOCK_LIST", 0x12: "READ_SZL",
}
_S7_AREAS = {
    0x81: "INPUT", 0x82: "OUTPUT", 0x83: "MERKER", 0x84: "DATA_BLOCK",
    0x85: "COUNTER", 0x86: "TIMER", 0x87: "I_SLICE", 0x88: "Q_SLICE",
    0x89: "M_SLICE", 0x8A: "DB_SLICE",
}


def _as_bytes(value: object) -> bytes | None:
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value)
    return None


def _payload(value: object) -> bytes | None:
    data = _as_bytes(value)
    if data is not None:
        return data
    if isinstance(value, Mapping):
        for key in _PAYLOAD_KEYS:
            data = _as_bytes(value.get(key))
            if data is not None:
                return data
    return None


def _to_int(value: object, default: int = 0) -> int:
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        try:
            return int(value, 0)
        except ValueError:
            return default
    return default


def _first(mapping: Mapping[str, Any], keys: tuple[str, ...], default: Any = None) -> Any:
    for key in keys:
        if key in mapping:
            return mapping[key]
    return default


def _records(values: object) -> Iterable[Any]:
    if values is None:
        return ()
    if isinstance(values, (bytes, bytearray, memoryview, Mapping)):
        return (values,)
    try:
        return iter(values)  # type: ignore[arg-type]
    except TypeError:
        return ()


def _parsed_or_bytes(values: object, parser: Any) -> Iterable[dict[str, Any]]:
    """Apply a decoder to raw records or to already-normalised mappings."""
    for value in _records(values):
        parsed = parser(value)
        if parsed is not None:
            yield parsed


# ---------------------------------------------------------------------------
# G-0566 / G-0567 / G-0568: Modbus TCP.
# ---------------------------------------------------------------------------


def _modbus_function(code: int) -> tuple[str, str, int]:
    if code & 0x80:
        base = code & 0x7F
        name, _category = _MODBUS_FUNCTIONS.get(base, (f"FUNCTION_{base}", "other"))
        return f"EXCEPTION_{name}", "exception", base
    name, category = _MODBUS_FUNCTIONS.get(code, (f"FUNCTION_{code}", "other"))
    return name, category, code


def parse_modbus_tcp(payload: object) -> dict[str, Any] | None:
    """Decode Modbus TCP MBAP/PDU metadata without generating commands.

    Catalogue item G-0566 (area 12).
    """
    if isinstance(payload, Mapping) and "function_code" in payload:
        code = _to_int(payload["function_code"])
        name, category, base = _modbus_function(code)
        result: dict[str, Any] = {
            "protocol": "Modbus TCP",
            "transaction_id": _to_int(payload.get("transaction_id")),
            "unit_id": _to_int(payload.get("unit_id")),
            "function_code": code, "function": name, "category": category,
            "start_address": payload.get("start_address"),
            "quantity": payload.get("quantity"),
            "complete": bool(payload.get("complete", True)),
            "values_recorded": False,
        }
        if payload.get("exception_code") is not None:
            result["exception_code"] = _to_int(payload["exception_code"])
        return result
    data = _payload(payload)
    if data is None or len(data) < 8:
        return None
    transaction_id, protocol_id, length, unit_id = struct.unpack_from(">HHHB", data, 0)
    if protocol_id != 0 or length < 2:
        return None
    complete = length == len(data) - 6
    if length > len(data) - 6:  # declared but not captured
        return None
    pdu = data[7:]
    if not pdu:
        return None
    code = pdu[0]
    name, category, base = _modbus_function(code)
    result = {
        "protocol": "Modbus TCP", "transaction_id": transaction_id,
        "unit_id": unit_id, "function_code": code, "function": name,
        "category": category, "pdu_bytes": len(pdu), "complete": complete,
        "values_recorded": False,
    }
    if category == "exception" and len(pdu) >= 2:
        result["exception_code"] = pdu[1]
    if base in _MODBUS_ADDRESS_FUNCTIONS and len(pdu) >= 5:
        result["start_address"] = struct.unpack_from(">H", pdu, 1)[0]
        if base in {1, 2, 3, 4, 15, 16, 23}:
            result["quantity"] = struct.unpack_from(">H", pdu, 3)[0]
        elif base in {5, 6}:
            result["value_withheld"] = True
    if base in {1, 2, 3, 4} and category != "exception":
        if result.get("quantity") is not None:
            result["role"] = "request"
        elif len(pdu) >= 2 and pdu[1] == len(pdu) - 2:
            result["role"] = "response"
            result["item_count"] = pdu[1]
    return result


def catalog_modbus_functions(codes: object = None) -> list[dict[str, Any]]:
    """List known Modbus function codes; no request/test frames are produced.

    Catalogue item G-0567 (area 12).
    """
    selected: Iterable[int]
    if codes is None:
        selected = sorted(_MODBUS_FUNCTIONS)
    elif isinstance(codes, int):
        selected = [codes]
    else:
        selected = [_to_int(value) for value in _records(codes)]
    catalog: list[dict[str, Any]] = []
    for code in sorted(set(selected)):
        name, category = _MODBUS_FUNCTIONS.get(code, (f"FUNCTION_{code}", "unknown"))
        catalog.append({
            "code": code, "name": name, "category": category,
            "read": category == "read", "write": category == "write",
            "generates_commands": False,
        })
    return catalog


def summarize_modbus_units(messages: object) -> list[dict[str, Any]]:
    """Group observed Modbus units, functions and register address ranges.

    Catalogue item G-0568 (area 12).
    """
    units: dict[int, list[dict[str, Any]]] = {}
    for parsed in _parsed_or_bytes(messages, parse_modbus_tcp):
        units.setdefault(_to_int(parsed.get("unit_id")), []).append(parsed)
    result: list[dict[str, Any]] = []
    for unit_id, items in sorted(units.items()):
        functions = sorted({item["function"] for item in items})
        addresses = [item["start_address"] for item in items
                     if isinstance(item.get("start_address"), int)]
        result.append({
            "unit_id": unit_id, "message_count": len(items),
            "functions": functions,
            "address_min": min(addresses) if addresses else None,
            "address_max": max(addresses) if addresses else None,
            "categories": sorted({item["category"] for item in items}),
        })
    return result


# ---------------------------------------------------------------------------
# G-0569 / G-0570: DNP3 link/application metadata and capture gaps.
# ---------------------------------------------------------------------------


def parse_dnp3(payload: object) -> dict[str, Any] | None:
    """Read DNP3 link-control and application function metadata passively.

    Catalogue item G-0569 (area 12).
    """
    if isinstance(payload, Mapping) and "link_function" in payload:
        return {
            "protocol": "DNP3", "link_function": str(payload["link_function"]),
            "source": _to_int(payload.get("source")),
            "destination": _to_int(payload.get("destination")),
            "application_function": payload.get("application_function"),
            "transport_seq": payload.get("transport_seq"),
            "fir": bool(payload.get("fir", False)), "fin": bool(payload.get("fin", False)),
            "complete": bool(payload.get("complete", True)),
            "timestamp": payload.get("timestamp"),
        }
    data = _payload(payload)
    if data is None:
        return None
    start = data.find(b"\x05\x64")
    if start < 0 or len(data) - start < 10:
        return None
    frame = data[start:]
    length = frame[2]  # bytes after the length octet, including both CRCs
    total = length + 3  # start (2) + length (1)
    complete = len(frame) >= total
    control = frame[3]
    destination, source = struct.unpack_from("<HH", frame, 4)
    link_code = control & 0x0F
    result: dict[str, Any] = {
        "protocol": "DNP3", "frame_length": length, "complete": complete,
        "direction": "primary_to_outstation" if control & 0x40 else "outstation_to_primary",
        "primary": bool(control & 0x40), "direction_bit": bool(control & 0x80),
        "frame_count_bit": bool(control & 0x20), "frame_count_valid": bool(control & 0x10),
        "link_function": _DNP3_LINK.get(link_code, f"LINK_0x{link_code:02X}"),
        "link_code": link_code, "destination": destination, "source": source,
        "transport_seq": None, "fir": None, "fin": None,
        "application_function": None, "application_code": None,
        "is_response": None,
    }
    user_data = frame[10 : length + 1] if complete and length >= 7 else b""  # drop data CRC
    if user_data:
        transport = user_data[0]
        result.update({
            "transport_seq": transport & 0x3F,
            "fir": bool(transport & 0x80), "fin": bool(transport & 0x40),
        })
        application = user_data[1:]
        if len(application) >= 2:
            code = application[1]
            is_response = bool(code & 0x80)
            value = code & 0x7F
            label = (_DNP3_APP_RESPONSES.get(value) if is_response else None) or \
                _DNP3_APP.get(value, f"FC_0x{value:02X}")
            result.update({
                "application_code": value, "is_response": is_response,
                "application_function": label,
            })
    return result


def find_dnp3_gaps(messages: object, max_gap_seconds: float = 1.0) -> dict[str, Any]:
    """Report incomplete DNP3 fragments, missing sequence numbers and capture gaps.

    Catalogue item G-0570 (area 12).
    """
    if not 0 < max_gap_seconds <= 86400:
        raise ValueError("max_gap_seconds must be between 0 and 86400")
    frames = [parsed for parsed in _parsed_or_bytes(messages, parse_dnp3)]
    groups: dict[tuple[int, int], list[dict[str, Any]]] = {}
    for frame in frames:
        key = (frame["source"], frame["destination"])
        groups.setdefault(key, []).append(frame)
    missing: list[dict[str, Any]] = []
    incomplete: list[dict[str, Any]] = []
    gaps: list[dict[str, Any]] = []
    for (source, destination), items in sorted(groups.items()):
        ordered = sorted(items, key=lambda item: (
            item.get("timestamp") if item.get("timestamp") is not None else 0.0,
            item.get("transport_seq") if item.get("transport_seq") is not None else -1,
        ))
        for frame in ordered:
            if not frame["complete"]:
                gaps.append({
                    "source": source, "destination": destination,
                    "reason": "truncated_frame", "position": None,
                })
        sequences = [item["transport_seq"] for item in ordered
                     if item.get("transport_seq") is not None]
        for previous, current in zip(sequences, sequences[1:]):
            expected = (previous + 1) % 64
            if current != expected:
                missing.append({
                    "source": source, "destination": destination,
                    "after": previous, "expected": expected, "observed": current,
                })
        pending: dict[int, int] = {}
        for frame in ordered:
            seq = frame.get("transport_seq")
            if seq is None:
                continue
            if frame["fir"] and frame["fin"]:
                pending.pop(seq, None)
            elif frame["fir"]:
                pending[seq] = seq
            elif frame["fin"]:
                if seq in pending:
                    pending.pop(seq)
                else:
                    incomplete.append({
                        "source": source, "destination": destination,
                        "sequence": seq, "reason": "fin_without_fir",
                    })
        for seq in sorted(pending):
            incomplete.append({
                "source": source, "destination": destination,
                "sequence": seq, "reason": "fir_without_fin",
            })
        previous_time: float | None = None
        for frame in ordered:
            stamp = frame.get("timestamp")
            try:
                current_time = float(stamp) if stamp is not None else None
            except (TypeError, ValueError):
                current_time = None
            if current_time is not None and previous_time is not None:
                delta = current_time - previous_time
                if delta > max_gap_seconds:
                    gaps.append({
                        "source": source, "destination": destination,
                        "reason": "timestamp_gap", "seconds": round(delta, 6),
                        "position": current_time,
                    })
            if current_time is not None:
                previous_time = current_time
    return {
        "protocol": "DNP3", "frame_count": len(frames),
        "missing_sequences": missing, "incomplete_fragments": incomplete,
        "capture_gaps": gaps,
    }


# ---------------------------------------------------------------------------
# G-0571 / G-0572: OPC UA SecureChannel metadata and declared security modes.
# ---------------------------------------------------------------------------


def _opcua_string(data: bytes, offset: int) -> tuple[str | None, int]:
    if offset + 4 > len(data):
        return None, offset
    length = struct.unpack_from("<i", data, offset)[0]
    offset += 4
    if length == -1:
        return None, offset
    if length < 0 or length > MAX_ITEMS or length > len(data) - offset:
        return None, offset
    return data[offset : offset + length].decode("utf-8", "replace"), offset + length


def parse_opcua(payload: object) -> dict[str, Any] | None:
    """Read OPC UA TCP message headers, HEL fields and SecureChannel IDs.

    Catalogue item G-0571 (area 12).
    """
    if isinstance(payload, Mapping) and "message_type" in payload:
        message_type = str(payload["message_type"]).upper()
        result: dict[str, Any] = {
            "protocol": "OPC UA", "message_type": message_type,
            "chunk_type": str(payload.get("chunk_type") or "F"),
            "secure_channel_id": payload.get("secure_channel_id"),
            "request_id": payload.get("request_id"),
            "security_policy": payload.get("security_policy"),
            "security_mode": payload.get("security_mode"),
            "session_id": payload.get("session_id"),
            "complete": bool(payload.get("complete", True)),
        }
        if payload.get("security_mode") is not None:
            code = _to_int(payload["security_mode"], -1)
            mode = payload["security_mode"] if isinstance(payload["security_mode"], str) \
                else _OPCUA_MODES.get(code, f"MODE_0x{code:02X}")
            result["security_mode"] = str(mode).upper()
        return result
    data = _payload(payload)
    if data is None or len(data) < 8:
        return None
    message_type = data[:3].decode("ascii", "replace")
    if message_type not in _OPCUA_TYPES:
        return None
    chunk_type = chr(data[3]) if 32 <= data[3] < 127 else "?"
    size = struct.unpack_from("<I", data, 4)[0]
    result = {
        "protocol": "OPC UA", "message_type": message_type, "chunk_type": chunk_type,
        "message_size": size, "complete": size == len(data),
        "secure_channel_id": None, "request_id": None,
        "security_policy": None, "security_mode": None, "session_id": None,
        "certificate_present": False,
    }
    if message_type in {"HEL", "ACK"} and len(data) >= 28:
        version, receive, send, max_message, max_chunk = struct.unpack_from("<IIIII", data, 8)
        endpoint, _ = _opcua_string(data, 28)
        result.update({
            "protocol_version": version, "receive_buffer_size": receive,
            "send_buffer_size": send, "max_message_size": max_message,
            "max_chunk_count": max_chunk, "endpoint_url": endpoint,
        })
    elif len(data) >= 12:
        result["secure_channel_id"] = struct.unpack_from("<I", data, 8)[0]
        if message_type == "OPN":
            policy, offset = _opcua_string(data, 12)
            result["security_policy"] = policy
            if offset + 4 <= len(data):
                certificate_length = struct.unpack_from("<i", data, offset)[0]
                result["certificate_present"] = certificate_length > 0
            # An OPN message ends with its SequenceHeader (SequenceNumber and
            # RequestId), after the variable-length SenderCertificate and
            # ReceiverCertificateThumbprint ByteStrings.  Reading those two
            # fields at a fixed offset mistook certificate bytes for the
            # sequence/request IDs whenever a certificate was present.
            if result["complete"] and len(data) >= 8:
                sequence, request = struct.unpack_from("<II", data, len(data) - 8)
                result.update({"sequence_number": sequence, "request_id": request})
        elif message_type in {"MSG", "CLO"} and len(data) >= 24:
            token, sequence, request = struct.unpack_from("<III", data, 12)
            result.update({
                "token_id": token, "sequence_number": sequence, "request_id": request,
            })
    return result


def group_opcua_sessions(messages: object) -> list[dict[str, Any]]:
    """Group OPC UA messages by SecureChannel/session identifiers only.

    Catalogue item G-0571 (area 12).
    """
    groups: dict[tuple[Any, Any], list[dict[str, Any]]] = {}
    for value in _records(messages):
        parsed = parse_opcua(value)
        if parsed is None:
            continue
        key = (parsed.get("secure_channel_id"), parsed.get("session_id"))
        groups.setdefault(key, []).append(parsed)
    result: list[dict[str, Any]] = []
    for (channel, session), items in sorted(groups.items(), key=lambda pair: (
        str(pair[0][0]), str(pair[0][1])
    )):
        result.append({
            "secure_channel_id": channel, "session_id": session,
            "message_count": len(items),
            "message_types": sorted({item["message_type"] for item in items}),
            "security_policy": next((item["security_policy"] for item in items
                                     if item.get("security_policy")), None),
        })
    return result


def describe_opcua_security(messages: object) -> list[dict[str, Any]]:
    """List declared OPC UA security modes/policies seen in negotiation.

    Catalogue item G-0572 (area 12).
    """
    seen: dict[tuple[Any, Any, Any], int] = {}
    for value in _records(messages):
        parsed = parse_opcua(value)
        if parsed is None:
            continue
        mode = parsed.get("security_mode")
        policy = parsed.get("security_policy")
        if mode is None and policy is None:
            continue
        if mode is None:
            label = None
        elif isinstance(mode, str):
            label = mode.upper()
        else:
            code = _to_int(mode, -1)
            label = _OPCUA_MODES.get(code, f"MODE_0x{code & 0xFF:02X}")
        policy_name = policy
        if isinstance(policy, str):
            tail = policy.rsplit("#", 1)[-1].replace("_", "").lower()
            policy_name = _OPCUA_POLICIES.get(tail, policy)
        key = (parsed.get("secure_channel_id"), label, policy_name)
        seen[key] = seen.get(key, 0) + 1
    return [
        {
            "secure_channel_id": channel, "security_mode": mode,
            "security_policy": policy, "observations": count,
            "decrypted": False,
        }
        for (channel, mode, policy), count in sorted(
            seen.items(), key=lambda pair: (str(pair[0][0]), str(pair[0][1]), str(pair[0][2]))
        )
    ]


# ---------------------------------------------------------------------------
# G-0573 / G-0574: BACnet/IP BVLC/NPDU metadata and announced services.
# ---------------------------------------------------------------------------


def parse_bacnet(payload: object) -> dict[str, Any] | None:
    """Read BACnet/IP BVLC and NPDU headers from a passive frame.

    Catalogue item G-0573 (area 12).
    """
    if isinstance(payload, Mapping) and "bvlc_function" in payload:
        return {
            "protocol": "BACnet/IP",
            "bvlc_function": str(payload["bvlc_function"]),
            "bvlc_code": _to_int(payload["bvlc_code"]) if payload.get("bvlc_code") is not None else None,
            "npdu_version": payload.get("npdu_version"),
            "network_layer_message": bool(payload.get("network_layer_message", False)),
            "apdu_type": payload.get("apdu_type"),
            "service": payload.get("service"),
            "complete": bool(payload.get("complete", True)),
        }
    data = _payload(payload)
    if data is None or len(data) < 4 or data[0] != 0x81:
        return None
    function = data[1]
    length = struct.unpack_from(">H", data, 2)[0]
    result: dict[str, Any] = {
        "protocol": "BACnet/IP",
        "bvlc_function": _BACNET_BVLC.get(function, f"BVLC_0x{function:02X}"),
        "bvlc_code": function, "bvlc_length": length,
        "complete": length == len(data),
        "npdu_version": None, "network_layer_message": None,
        "reply_expected": None, "apdu_type": None, "service": None,
    }
    npdu = data[10:] if function == 0x04 else data[4:]  # forwarded NPDU has a 6-byte source
    if function not in {0x04, 0x0A, 0x0B} or len(npdu) < 2 or npdu[0] != 1:
        return result
    control = npdu[1]
    offset = 2
    result.update({
        "npdu_version": 1, "network_layer_message": bool(control & 0x80),
        "reply_expected": bool(control & 0x04), "network_priority": control & 0x03,
    })
    if control & 0x20 and offset + 3 <= len(npdu):  # DNET, DLEN, DADR
        result["destination_network"] = struct.unpack_from(">H", npdu, offset)[0]
        address_length = npdu[offset + 2]
        offset += 3 + address_length
        if offset < len(npdu):
            result["hop_count"] = npdu[offset]
            offset += 1
    if control & 0x08 and offset + 3 <= len(npdu):  # SNET, SLEN, SADR
        result["source_network"] = struct.unpack_from(">H", npdu, offset)[0]
        offset += 3 + npdu[offset + 2]
    if control & 0x80:  # network layer message: message type only
        if offset < len(npdu):
            result["network_message_type"] = npdu[offset]
        return result
    if offset < len(npdu):
        apdu = npdu[offset]
        apdu_type = apdu >> 4
        result["apdu_type"] = _BACNET_APDU.get(apdu_type, f"APDU_{apdu_type}")
        if apdu_type in {5, 6} and offset + 1 < len(npdu):
            choice = npdu[offset + 1]
            table = _BACNET_UNCONFIRMED if apdu_type == 5 else _BACNET_CONFIRMED
            result["service"] = table.get(choice, f"SERVICE_{choice}")
            result["service_code"] = choice
    return result


def list_bacnet_services(messages: object) -> list[dict[str, Any]]:
    """Count BACnet services announced in captured frames (no discovery sent).

    Catalogue item G-0574 (area 12).
    """
    counts: Counter[tuple[str, str]] = Counter()
    for value in _records(messages):
        parsed = parse_bacnet(value)
        if parsed is None or not parsed.get("service"):
            continue
        counts[(parsed["service"], str(parsed["apdu_type"]))] += 1
    return [
        {"service": service, "apdu_type": apdu_type, "observations": count,
         "active_discovery": False}
        for (service, apdu_type), count in sorted(counts.items())
    ]


# ---------------------------------------------------------------------------
# G-0575: S7comm job/ack metadata (ISO-on-TCP + COTP + S7 header).
# ---------------------------------------------------------------------------


def parse_s7comm(payload: object) -> dict[str, Any] | None:
    """Read S7comm message type, function and item metadata (never values).

    Catalogue item G-0575 (area 12).
    """
    if isinstance(payload, Mapping) and "message_type" in payload:
        message_type = str(payload["message_type"]).upper()
        function = str(payload.get("function") or "").upper()
        return {
            "protocol": "S7comm", "message_type": message_type,
            "function": function, "pdu_reference": payload.get("pdu_reference"),
            "items": [dict(item) for item in payload.get("items", ())],
            "values_recorded": False,
            "complete": bool(payload.get("complete", True)),
        }
    data = _payload(payload)
    if data is None or len(data) < 13 or data[0] != 0x03:
        return None
    tpkt_length = struct.unpack_from(">H", data, 2)[0]
    if tpkt_length > len(data):
        return None
    if data[4] != 0x02:  # ISO COTP DT TPDU
        return None
    offset = 5 + data[5]  # COTP length (usually 1)
    if offset + 12 > len(data) or data[offset] != 0x32:
        return None
    message_code = data[offset + 1]
    redundancy, reference, param_length, data_length = struct.unpack_from(">HHHH", data, offset + 2)
    parameter = data[offset + 10 : offset + 10 + param_length]
    payload_data = data[offset + 10 + param_length : offset + 10 + param_length + data_length]
    if len(parameter) < param_length or len(payload_data) < data_length:
        return None
    message_type = _S7_MESSAGES.get(message_code, f"MESSAGE_0x{message_code:02X}")
    function_code = parameter[0] if parameter else None
    function = _S7_FUNCTIONS.get(function_code, f"FUNCTION_0x{function_code:02X}") \
        if function_code is not None else None
    result: dict[str, Any] = {
        "protocol": "S7comm", "message_type": message_type,
        "message_code": message_code, "function": function,
        "function_code": function_code, "redundancy_id": redundancy,
        "pdu_reference": reference, "parameter_length": param_length,
        "data_length": data_length, "complete": tpkt_length == len(data),
        "values_recorded": False, "items": [],
    }
    if function_code in {3, 4, 5} and len(parameter) >= 12:
        count = parameter[1]
        items: list[dict[str, Any]] = []
        for index in range(min(count, (len(parameter) - 2) // 10)):
            base = 2 + index * 10
            area = parameter[base + 6]
            pointer = parameter[base + 7 : base + 10]
            items.append({
                "syntax_id": parameter[base],
                "request_type": parameter[base + 1],
                "quantity": struct.unpack_from(">H", parameter, base + 2)[0],
                "db_number": struct.unpack_from(">H", parameter, base + 4)[0],
                "area": _S7_AREAS.get(area, f"AREA_0x{area:02X}"),
                "start_address": (pointer[0] << 5) | (pointer[1] >> 3),
                "bit_offset": pointer[2] & 0x07,
            })
        result["items"] = items
        result["item_count"] = count
    if message_code in {2, 3} and payload_data:
        result["return_codes"] = list(payload_data[:MAX_ITEMS])
    return result
