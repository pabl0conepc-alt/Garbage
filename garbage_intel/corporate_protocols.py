"""Passive metadata decoders for corporate protocols in supplied captures.

This module reads only bytes/lines handed to it by the operator.  It never
opens a socket, resolves a name, authenticates, retransmits a request or
decrypts a session.  Every decoder returns a small metadata summary or
``None`` when the input is not a message of that protocol; unknown fields are
labelled deterministically and payload content (credentials, file data,
requested DNs, filter values) is never copied into the result.

Covers catalogue items G-0554 to G-0565 (area 12).  SMB2/SMB3 messages
(G-0551 to G-0553) are handled by :mod:`garbage_intel.smb_parser`.
"""

from __future__ import annotations

import re
import struct
from collections import Counter
from typing import Any, Iterable, Mapping

MAX_ITEMS = 4096
MAX_STRING = 512

_PAYLOAD_KEYS = ("payload", "data", "raw", "bytes", "packet", "frame", "message")
_RPC_RECORD_LAST = 0x80000000

# NFSv3 (RFC 1813) procedure numbers.
_NFS3_PROCS = {
    0: "NULL", 1: "GETATTR", 2: "SETATTR", 3: "LOOKUP", 4: "ACCESS",
    5: "READLINK", 6: "READ", 7: "WRITE", 8: "CREATE", 9: "MKDIR",
    10: "SYMLINK", 11: "REMOVE", 12: "RMDIR", 13: "RENAME", 14: "LINK",
    15: "READDIR", 16: "READDIRPLUS", 17: "FSSTAT", 18: "FSINFO",
    19: "PATHCONF", 20: "COMMIT",
}
_NFS3_WRITE = {2, 7, 8, 9, 10, 11, 12, 13, 14, 20}
_NFS3_READ = {1, 3, 4, 5, 6, 15, 16, 17, 18, 19}

# NFSv4 compound operations (RFC 3530 / 5661) and status codes.
_NFS4_OPS = {
    0: "ACCESS", 1: "CLOSE", 2: "COMMIT", 3: "CREATE", 4: "DELEGPURGE",
    5: "DELEGRETURN", 6: "GETATTR", 7: "GETFH", 8: "LINK", 9: "LOCK",
    10: "LOCKT", 11: "LOCKU", 12: "LOOKUP", 13: "LOOKUPP", 14: "NVERIFY",
    15: "OPEN", 16: "OPENATTR", 17: "OPEN_CONFIRM", 18: "OPEN_DOWNGRADE",
    19: "PUTFH", 20: "PUTPUBFH", 21: "PUTROOTFH", 22: "READ", 23: "READDIR",
    24: "READLINK", 25: "REMOVE", 26: "RENAME", 27: "RESTOREFH",
    28: "SAVEFH", 29: "SECINFO", 30: "SETATTR", 31: "SETCLIENTID",
    32: "SETCLIENTID_CONFIRM", 33: "VERIFY", 34: "WRITE",
    35: "BACKCHANNEL_CTL", 36: "BIND_CONN_TO_SESSION", 37: "EXCHANGE_ID",
    38: "CREATE_SESSION", 39: "DESTROY_SESSION", 40: "FREE_STATEID",
    41: "GET_DIR_DELEGATION", 42: "GETDEVICEINFO", 43: "GETDEVICELIST",
    44: "LAYOUTCOMMIT", 45: "LAYOUTGET", 46: "LAYOUTRETURN",
    47: "SECINFO_NO_NAME", 48: "SEQUENCE", 49: "SET_SSV",
    50: "TEST_STATEID", 51: "WANT_DELEGATION", 52: "DESTROY_CLIENTID",
    53: "RECLAIM_COMPLETE", 54: "SEEK",
}
_NFS4_PROCS = {0: "NULL", 1: "COMPOUND", 2: "EXCHANGE_ID", 3: "CREATE_SESSION",
               4: "DESTROY_SESSION", 5: "SEQUENCE"}
_NFS4ERR = {
    0: "NFS4_OK", 1: "NFS4ERR_ACCESS", 2: "NFS4ERR_BADHANDLE",
    3: "NFS4ERR_BADCOOKIE", 4: "NFS4ERR_DENIED", 5: "NFS4ERR_DIRNOTEMPTY",
    6: "NFS4ERR_EXCL", 7: "NFS4ERR_FAULT", 8: "NFS4ERR_INVAL",
    9: "NFS4ERR_IO", 10: "NFS4ERR_ISDIR", 11: "NFS4ERR_KEYEXPIRED",
    12: "NFS4ERR_LOCKED", 13: "NFS4ERR_MFILE", 14: "NFS4ERR_NAMETOOLONG",
    15: "NFS4ERR_NETUNREACH", 16: "NFS4ERR_NFILE", 17: "NFS4ERR_NOENT",
    18: "NFS4ERR_NOSPC", 19: "NFS4ERR_NODEV", 20: "NFS4ERR_NOSHARE",
    21: "NFS4ERR_NOTDIR", 22: "NFS4ERR_NOTSUPP", 23: "NFS4ERR_NOTSYNC",
    24: "NFS4ERR_PERM", 25: "NFS4ERR_ROFS", 26: "NFS4ERR_RESTART",
    27: "NFS4ERR_STALE", 28: "NFS4ERR_TOOSMALL", 29: "NFS4ERR_SERVERFAULT",
    30: "NFS4ERR_BADTYPE", 31: "NFS4ERR_DELEG_ALERT_WEAK",
    32: "NFS4ERR_EXPIRED", 33: "NFS4ERR_WRONGSEC", 34: "NFS4ERR_CLID_INUSE",
    35: "NFS4ERR_NO_GRACE", 36: "NFS4ERR_RECLAIM_BAD",
    37: "NFS4ERR_RECLAIM_CONFLICT", 38: "NFS4ERR_BAD_XID",
    100: "NFS4ERR_DELAY", 10003: "NFS4ERR_BADCHAR", 10018: "NFS4ERR_BADNAME",
    10020: "NFS4ERR_BADRANGE", 10024: "NFS4ERR_LOCK_RANGE",
    10025: "NFS4ERR_COMBINING_DENIED", 10026: "NFS4ERR_BAD_SESSION",
    10027: "NFS4ERR_BAD_SEQID",
}

# Kerberos message types (RFC 4120).
_KRB_MESSAGES = {10: "AS-REQ", 11: "AS-REP", 12: "TGS-REQ", 13: "TGS-REP"}

# LDAP application protocolOp tags and result codes (RFC 4511).
_LDAP_OPS = {
    0: "BIND_REQUEST", 1: "BIND_RESPONSE", 2: "UNBIND_REQUEST",
    3: "SEARCH_REQUEST", 4: "SEARCH_RESULT_ENTRY", 5: "SEARCH_RESULT_DONE",
    6: "MODIFY_REQUEST", 7: "MODIFY_RESPONSE", 8: "ADD_REQUEST",
    9: "ADD_RESPONSE", 10: "DEL_REQUEST", 11: "DEL_RESPONSE",
    12: "MODIFY_DN_REQUEST", 13: "MODIFY_DN_RESPONSE",
    14: "COMPARE_REQUEST", 15: "COMPARE_RESPONSE", 16: "ABANDON_REQUEST",
    19: "SEARCH_RESULT_REFERENCE", 23: "EXTENDED_REQUEST",
    24: "EXTENDED_RESPONSE", 25: "INTERMEDIATE_RESPONSE",
}
_LDAP_CATEGORY = {
    "BIND_REQUEST": "auth", "BIND_RESPONSE": "auth", "UNBIND_REQUEST": "auth",
    "SEARCH_REQUEST": "query", "COMPARE_REQUEST": "query",
    "SEARCH_RESULT_ENTRY": "query", "SEARCH_RESULT_DONE": "query",
    "SEARCH_RESULT_REFERENCE": "query",
    "MODIFY_REQUEST": "modify", "MODIFY_RESPONSE": "modify",
    "ADD_REQUEST": "modify", "ADD_RESPONSE": "modify",
    "DEL_REQUEST": "modify", "DEL_RESPONSE": "modify",
    "MODIFY_DN_REQUEST": "modify", "MODIFY_DN_RESPONSE": "modify",
    "EXTENDED_REQUEST": "extended", "EXTENDED_RESPONSE": "extended",
    "INTERMEDIATE_RESPONSE": "extended", "ABANDON_REQUEST": "other",
}
_LDAP_FILTERS = {
    0: "AND", 1: "OR", 2: "NOT", 3: "EQUALITY", 4: "SUBSTRINGS",
    5: "GREATER_OR_EQUAL", 6: "LESS_OR_EQUAL", 7: "PRESENT",
    8: "APPROXIMATE", 9: "EXTENSIBLE",
}
_LDAP_RESULTS = {
    0: "success", 1: "operationsError", 2: "protocolError", 3: "timeLimitExceeded",
    4: "sizeLimitExceeded", 5: "compareFalse", 6: "compareTrue",
    7: "authMethodNotSupported", 8: "strongerAuthRequired", 10: "referral",
    11: "adminLimitExceeded", 12: "unavailableCriticalExtension",
    13: "confidentialityRequired", 14: "saslBindInProgress", 16: "noSuchAttribute",
    17: "undefinedAttributeType", 18: "inappropriateMatching",
    19: "constraintViolation", 20: "attributeOrValueExists",
    21: "invalidAttributeSyntax", 32: "noSuchObject", 33: "aliasProblem",
    34: "invalidDNSyntax", 36: "aliasDereferencingProblem",
    48: "inappropriateAuthentication", 49: "invalidCredentials",
    50: "insufficientAccessRights", 51: "busy", 52: "unavailable",
    53: "unwillingToPerform", 54: "loopDetect", 64: "namingViolation",
    65: "objectClassViolation", 66: "notAllowedOnNonLeaf",
    67: "notAllowedOnRDN", 68: "entryAlreadyExists",
    69: "objectClassModsProhibited", 80: "other",
}

# RDP negotiation constants ([MS-RDPBCGR] 2.2.1).
_RDP_PROTOCOLS = {
    0x00000000: "RDP4", 0x00000001: "RDP5", 0x00000002: "SSL",
    0x00000008: "HYBRID", 0x00000010: "RDSTLS", 0x00000020: "AUTH",
    0x00000080: "HYBRID_EX",
}

_FTP_COMMANDS = {
    "USER", "PASS", "ACCT", "CWD", "CDUP", "SMNT", "REIN", "QUIT", "PORT",
    "PASV", "TYPE", "STRU", "MODE", "RETR", "STOR", "STOU", "APPE", "ALLO",
    "REST", "RMD", "MKD", "PWD", "LIST", "NLST", "SITE", "SYST", "STAT",
    "HELP", "NOOP", "FEAT", "OPTS", "EPSV", "EPRT", "AUTH", "PBSZ", "PROT",
    "CCC", "MLSD", "MLST", "CLNT",
}
_FTP_PRODUCTS = (
    "vsftpd", "ProFTPD", "FileZilla Server", "Pure-FTPd", "Microsoft FTP",
    "WS_FTP Server", "Cerberus FTP Server", "Serv-U",
)
_TLS_RECORD = re.compile(rb"\x16\x03[\x00-\x04]")


def _as_bytes(value: object) -> bytes | None:
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value)
    return None


def _payload(value: object) -> bytes | None:
    """Return raw bytes from a buffer or a packet wrapper (never a copy of text)."""
    data = _as_bytes(value)
    if data is not None:
        return data
    if isinstance(value, Mapping):
        for key in _PAYLOAD_KEYS:
            data = _as_bytes(value.get(key))
            if data is not None:
                return data
    return None


def _text(value: object) -> str:
    if isinstance(value, str):
        return value.strip()
    data = _as_bytes(value)
    if data is None:
        return ""
    return data.decode("ascii", "replace").strip()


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
    if isinstance(values, (bytes, bytearray, memoryview, Mapping, str)):
        return (values,)
    try:
        return iter(values)  # type: ignore[arg-type]
    except TypeError:
        return ()


def _lines(values: object) -> list[str]:
    """Accept a multi-line string/bytes or an iterable of lines/mappings."""
    result: list[str] = []
    for value in _records(values):
        if isinstance(value, Mapping):
            value = _first(value, ("line", "text", "message", "command", "payload"), "")
        if isinstance(value, bytes):
            result.extend(part.strip() for part in value.decode("ascii", "replace").splitlines())
        elif isinstance(value, str):
            result.extend(part.strip() for part in value.splitlines())
        if len(result) >= MAX_ITEMS:
            break
    return [line for line in result if line]


def _tls_version(data: bytes) -> str | None:
    match = _TLS_RECORD.search(data)
    if match is None:
        return None
    return f"0x{match.group()[1]:02x}{match.group()[2]:02x}"


# ---------------------------------------------------------------------------
# Minimal definite-length BER/DER reader (used by Kerberos and LDAP).
# ---------------------------------------------------------------------------


def _ber_one(data: bytes, offset: int) -> tuple[dict[str, Any] | None, int]:
    if offset + 2 > len(data):
        return None, offset
    first = data[offset]
    offset += 1
    cls, constructed, tag = first >> 6, bool(first & 0x20), first & 0x1F
    if tag == 0x1F:  # high-tag-number form
        tag = 0
        for _ in range(4):
            if offset >= len(data):
                return None, offset
            byte = data[offset]
            offset += 1
            tag = (tag << 7) | (byte & 0x7F)
            if not byte & 0x80:
                break
        else:
            return None, offset
    if offset >= len(data):
        return None, offset
    length = data[offset]
    offset += 1
    if length & 0x80:
        count = length & 0x7F
        if count == 0 or count > 4 or offset + count > len(data):
            return None, offset
        length = int.from_bytes(data[offset : offset + count], "big")
        offset += count
    if length > len(data) - offset:
        return None, offset
    content = data[offset : offset + length]
    node: dict[str, Any] = {
        "class": cls, "constructed": constructed, "tag": tag,
        "content": content, "children": [],
    }
    if constructed:
        node["children"] = _ber_nodes(content)
    return node, offset + length


def _ber_nodes(data: bytes) -> list[dict[str, Any]]:
    nodes: list[dict[str, Any]] = []
    offset = 0
    while offset < len(data) and len(nodes) < MAX_ITEMS:
        node, new_offset = _ber_one(data, offset)
        if node is None or new_offset <= offset:
            break
        nodes.append(node)
        offset = new_offset
    return nodes


def _find(nodes: list[dict[str, Any]], cls: int, tag: int,
          constructed: bool | None = None) -> dict[str, Any] | None:
    for node in nodes:
        if node["class"] == cls and node["tag"] == tag:
            if constructed is None or node["constructed"] is constructed:
                return node
        found = _find(node["children"], cls, tag, constructed)
        if found is not None:
            return found
    return None


def _find_all(nodes: list[dict[str, Any]], cls: int, tag: int) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []
    for node in nodes:
        if node["class"] == cls and node["tag"] == tag:
            found.append(node)
        found.extend(_find_all(node["children"], cls, tag))
        if len(found) >= MAX_ITEMS:
            break
    return found


def _der_int(node: dict[str, Any] | None) -> int | None:
    """Read an INTEGER/ENUMERATED value, including context-tagged wrappers."""
    if node is None:
        return None
    if node["constructed"]:
        for child in node["children"]:
            if child["class"] == 0 and child["tag"] in (2, 10):
                return _der_int(child)
        return None
    if node["class"] == 0 and node["tag"] in (2, 10) and node["content"]:
        return int.from_bytes(node["content"], "big", signed=True)
    if node["class"] == 2 and node["content"]:
        return int.from_bytes(node["content"], "big", signed=True)
    return None


def _der_strings(node: dict[str, Any] | None) -> list[str]:
    """Collect short printable strings without copying binary/encrypted fields."""
    if node is None:
        return []
    values: list[str] = []
    stack = [node]
    while stack and len(values) < 8:
        current = stack.pop()
        content = current["content"]
        printable_string = not current["constructed"] and (
            current["class"] == 2 or current["class"] == 0 and current["tag"] in (4, 12) \
            or current["class"] == 0 and 18 <= current["tag"] <= 30
        )
        if printable_string and 0 < len(content) <= MAX_STRING:
            try:
                candidate = content.decode("ascii")
            except UnicodeDecodeError:
                candidate = ""
            if candidate and all(32 <= ord(char) < 127 for char in candidate):
                values.append(candidate)
        stack.extend(reversed(current["children"]))
    return values


def _strip_tcp_length(data: bytes) -> bytes:
    if len(data) >= 4:
        declared = int.from_bytes(data[:4], "big")
        if declared == len(data) - 4:
            return data[4:]
    return data


# ---------------------------------------------------------------------------
# G-0554 / G-0555: NFSv3 and NFSv4 over ONC RPC.
# ---------------------------------------------------------------------------


def _rpc_message(data: bytes) -> dict[str, Any] | None:
    """Read an ONC RPC call/reply, including TCP record-marking fragments."""
    if len(data) < 4:
        return None
    first = struct.unpack_from(">I", data, 0)[0]
    # Only record-marked TCP RPC streams have a last-fragment bit or a single
    # fragment covering the whole payload; UDP RPC starts with the XID.
    marked = bool(first & _RPC_RECORD_LAST) or (first & 0x7FFFFFFF) == len(data) - 4
    if not marked:
        message, count = data, 1
    else:
        fragments: list[bytes] = []
        count = 0
        while len(data) >= 4 and count < 64:
            word = struct.unpack_from(">I", data, 0)[0]
            length = word & 0x7FFFFFFF
            if length > len(data) - 4:
                return None
            fragments.append(data[4 : 4 + length])
            data = data[4 + length :]
            count += 1
            if word & _RPC_RECORD_LAST:
                break
        message = b"".join(fragments)
    if len(message) < 24:
        return None
    xid, msg_type = struct.unpack_from(">II", message, 0)
    common = {"xid": xid, "fragments": count, "complete": True}
    if msg_type == 0:  # CALL
        rpc_version, program, version, procedure = struct.unpack_from(">IIII", message, 8)
        offset = 24
        for _ in range(2):  # credential and verifier
            if offset + 8 > len(message):
                common["complete"] = False
                break
            flavor, length = struct.unpack_from(">II", message, offset)
            offset += 8
            if length > len(message) - offset:
                common["complete"] = False
                break
            offset += length
        if not common["complete"]:
            return None
        common.update({
            "role": "call", "rpc_version": rpc_version, "program": program,
            "version": version, "procedure": procedure, "body": message[offset:],
        })
        return common
    if msg_type == 1:  # REPLY
        reply_stat = struct.unpack_from(">I", message, 8)[0]
        accept_stat: int | None = None
        offset = 12
        if reply_stat == 0:
            if offset + 8 > len(message):
                common["complete"] = False
            else:
                flavor, length = struct.unpack_from(">II", message, offset)
                offset += 8
                # Check the verifier against the bytes that remain *before*
                # advancing past it; otherwise a long verifier is rejected
                # even though the whole reply was captured.
                if length > len(message) - offset:
                    common["complete"] = False
                else:
                    offset += length
                    if offset + 4 > len(message):
                        common["complete"] = False
                    else:
                        accept_stat = struct.unpack_from(">I", message, offset)[0]
                        offset += 4
        if not common["complete"]:
            return None
        common.update({
            "role": "reply", "reply_stat": reply_stat, "accept_stat": accept_stat,
            "body": message[offset:],
        })
        return common
    return None


def parse_nfs3(payload: object) -> dict[str, Any] | None:
    """Summarise an NFSv3 RPC call/reply without reconstructing file data.

    Catalogue item G-0554 (area 12).
    """
    if isinstance(payload, Mapping) and "operation" in payload and "program" not in payload:
        procedure = _to_int(_first(payload, ("procedure", "procedure_id", "operation_code")))
        if procedure == 0 and str(payload["operation"]).isdigit():
            procedure = _to_int(payload["operation"])
        return {
            "protocol": "NFSv3", "xid": _to_int(payload.get("xid")),
            "role": str(payload.get("role") or "call"),
            "procedure": procedure,
            "operation": _NFS3_PROCS.get(procedure, f"PROC_{procedure}"),
            "operation_class": ("write" if procedure in _NFS3_WRITE else
                                "read" if procedure in _NFS3_READ else "metadata"),
            "complete": bool(payload.get("complete", True)),
            "fragments": _to_int(payload.get("fragments", 1), 1),
        }
    data = _payload(payload)
    rpc = _rpc_message(data) if data is not None else None
    if rpc is None:
        return None
    if rpc["role"] == "call" and (rpc["program"] != 100003 or rpc["version"] != 3):
        return None
    # Replies do not carry program/version/procedure: attribution comes from
    # the flow, or from an explicit caller hint in a normalised mapping.
    if rpc["role"] == "call":
        procedure: int | None = rpc["procedure"]
        operation = _NFS3_PROCS.get(procedure, f"PROC_{procedure}")
    else:
        hint = _first(payload, ("procedure", "procedure_id"), None) if isinstance(payload, Mapping) else None
        procedure = _to_int(hint) if hint is not None else None
        operation = _NFS3_PROCS.get(procedure, f"PROC_{procedure}") if procedure is not None else "REPLY"
    result: dict[str, Any] = {
        "protocol": "NFSv3", "xid": rpc["xid"], "role": rpc["role"],
        "procedure": procedure, "operation": operation,
        "operation_class": ("write" if procedure in _NFS3_WRITE else
                            "read" if procedure in _NFS3_READ else "metadata"),
        "fragments": rpc["fragments"], "complete": rpc["complete"],
    }
    if rpc["role"] == "reply":
        result["accept_stat"] = rpc["accept_stat"]
        result["success"] = rpc["accept_stat"] == 0
    return result


def parse_nfs4(payload: object) -> dict[str, Any] | None:
    """Summarise NFSv4 procedure/compound metadata and NFS4ERR statuses.

    Raw bytes expose the RPC header, compound tag, minor version and declared
    operation count.  Operation names are read only when the supplied record
    contains a plainly enumerated operation list (as produced by an offline
    exporter or a synthetic capture); otherwise ``operations_source`` says so.
    Callers may pass a mapping with an ``operations`` list to label operations
    decoded by their own tool.

    Catalogue item G-0555 (area 12).
    """
    supplied: list[Any] | None = None
    if isinstance(payload, Mapping):
        raw_ops = payload.get("operations")
        if isinstance(raw_ops, (list, tuple)):
            supplied = list(raw_ops)
    data = _payload(payload)
    rpc = _rpc_message(data) if data is not None else None
    if rpc is None:
        if supplied is None or not isinstance(payload, Mapping):
            return None
        procedure = _to_int(payload.get("procedure"), 1)
        status = _to_int(_first(payload, ("status", "status_code", "nfs4err")))
        labels = [_nfs4_operation_name(item) for item in supplied]
        return {
            "protocol": "NFSv4", "xid": _to_int(payload.get("xid")),
            "role": str(payload.get("role") or "call"),
            "procedure": procedure,
            "operation": _NFS4_PROCS.get(procedure, f"PROC_{procedure}"),
            "operations": labels, "operation_count": len(labels),
            "operations_source": "supplied", "status": status,
            "status_label": _NFS4ERR.get(status, f"NFS4ERR_{status}"),
        }
    if rpc["role"] == "call" and (rpc["program"] != 100003 or rpc["version"] != 4):
        return None
    if rpc["role"] == "call":
        procedure: int | None = rpc["procedure"]
        operation = _NFS4_PROCS.get(procedure, f"PROC_{procedure}")
    else:
        hint = _first(payload, ("procedure", "procedure_id"), None) if isinstance(payload, Mapping) else None
        procedure = _to_int(hint) if hint is not None else None
        operation = _NFS4_PROCS.get(procedure, f"PROC_{procedure}") if procedure is not None else "REPLY"
    result: dict[str, Any] = {
        "protocol": "NFSv4", "xid": rpc["xid"], "role": rpc["role"],
        "procedure": procedure, "operation": operation,
        "fragments": rpc["fragments"], "complete": rpc["complete"],
    }
    body = rpc["body"]
    if rpc["role"] == "call" and procedure == 1:
        if len(body) >= 8:
            tag_length = struct.unpack_from(">i", body, 0)[0]
            if 0 <= tag_length <= MAX_STRING and 12 + tag_length <= len(body):
                tag = body[4 : 4 + tag_length].decode("ascii", "replace")
                minor, count = struct.unpack_from(">II", body, 4 + tag_length)
                result.update({"tag": tag, "minorversion": minor, "operation_count": count})
                start = 12 + tag_length  # skip tag length, tag, minorversion and count
                if supplied is not None:
                    labels = [_nfs4_operation_name(item) for item in supplied]
                    result.update({"operations": labels, "operations_source": "supplied"})
                elif count <= MAX_ITEMS and 0 <= len(body) - start - 4 * count <= 8:
                    operations = [
                        struct.unpack_from(">I", body, start + 4 * index)[0]
                        for index in range(count)
                    ]
                    result.update({
                        "operations": [_nfs4_operation_name(code) for code in operations],
                        "operations_source": "enumerated_record",
                    })
                else:
                    result.update({"operations": [], "operations_source": "not_observable"})
            else:
                result.update({"operations": [], "operations_source": "not_observable"})
        else:
            result.update({"operations": [], "operations_source": "not_observable"})
    elif rpc["role"] == "reply":
        status = struct.unpack_from(">I", body, 0)[0] if len(body) >= 4 else 0
        result.update({
            "status": status, "status_label": _NFS4ERR.get(status, f"NFS4ERR_{status}"),
            "success": status == 0, "accept_stat": rpc["accept_stat"],
        })
    return result


def _nfs4_operation_name(value: object) -> str:
    if isinstance(value, str):
        label = value.upper()
        if label in _NFS4_OPS.values() or label.startswith("OP_"):
            return label.removeprefix("OP_")
        return label[:64]
    code = _to_int(value)
    return _NFS4_OPS.get(code, f"OP_0x{code:02X}")


# ---------------------------------------------------------------------------
# G-0556: Kerberos KDC messages.
# ---------------------------------------------------------------------------


def parse_kerberos(payload: object) -> dict[str, Any] | None:
    """Read public Kerberos AS/TGS request/reply metadata from DER bytes.

    Catalogue item G-0556 (area 12).
    """
    data = _payload(payload)
    if data is None:
        if not isinstance(payload, Mapping):
            return None
        code = _to_int(_first(payload, ("message_code", "msg_type")))
        label = str(payload.get("message") or _KRB_MESSAGES.get(code, ""))
        return {
            "protocol": "Kerberos", "message": label, "message_code": code,
            "pvno": _to_int(payload.get("pvno"), 5) or None,
            "realm": str(payload["realm"]) if payload.get("realm") else None,
            "pa_data_types": [int(item) for item in payload.get("pa_data_types", ())
                              if isinstance(item, int)][:MAX_ITEMS],
            "encrypted": bool(payload.get("encrypted", False)),
        }
    data = _strip_tcp_length(data)
    top = _ber_nodes(data)
    node = None
    for candidate in top:
        if candidate["class"] == 1 and candidate["tag"] in _KRB_MESSAGES:
            node = candidate
            break
    if node is None:
        return None
    code = node["tag"]
    is_reply = code in (11, 13)
    pvno_tag, type_tag = (0, 1) if is_reply else (1, 2)
    pvno = _der_int(_find(node["children"], 2, pvno_tag))
    message_code = _der_int(_find(node["children"], 2, type_tag))
    if message_code != code:
        return None
    realm_tag = 3 if is_reply else 1
    client_tag = 4 if is_reply else 2
    pa_tag = 2 if is_reply else 3
    realm_node = _find(node["children"], 2, realm_tag, constructed=False)
    realm = _der_strings(realm_node)
    pa_node = _find(node["children"], 2, pa_tag, constructed=True)
    pa_types = [
        value for item in _find_all([pa_node], 2, 1)
        if (value := _der_int(item)) is not None
    ]
    if is_reply:
        client_node = _find(node["children"], 2, client_tag, constructed=True)
    else:
        request_body = _find(node["children"], 2, 4, constructed=True)
        client_node = _find(request_body["children"], 2, client_tag, constructed=True) \
            if request_body is not None else None
    client = _der_strings(client_node)
    return {
        "protocol": "Kerberos",
        "message": _KRB_MESSAGES[code], "message_code": code,
        "pvno": pvno, "realm": realm[0] if realm else None,
        "client_principal": client[:4],
        "pa_data_types": pa_types[:MAX_ITEMS],
        "encrypted": is_reply,
    }


# ---------------------------------------------------------------------------
# G-0557 / G-0558: LDAP message groups and query/modify classification.
# ---------------------------------------------------------------------------


def parse_ldap(payload: object) -> dict[str, Any] | None:
    """Read an LDAPMessage's ID, protocolOp and public result/filter metadata.

    Catalogue item G-0557 / G-0558 (area 12).
    """
    data = _payload(payload)
    if data is None:
        if not isinstance(payload, Mapping) or "operation" not in payload:
            return None
        operation = str(payload["operation"]).upper()
        category = _LDAP_CATEGORY.get(operation, "other")
        code = payload.get("result_code")
        return {
            "protocol": "LDAP", "message_id": _to_int(payload.get("message_id")),
            "operation": operation, "category": category,
            "filter_type": str(payload["filter_type"]).upper() if payload.get("filter_type") else None,
            "result_code": _to_int(code) if code is not None else None,
            "result_label": _LDAP_RESULTS.get(_to_int(code), "unknown") if code is not None else None,
        }
    nodes = _ber_nodes(_strip_tcp_length(data))
    if not nodes or nodes[0]["class"] != 0 or nodes[0]["tag"] != 16:
        return None
    children = nodes[0]["children"]
    if len(children) < 2:
        return None
    message_id = _der_int(children[0])
    if message_id is None:
        return None
    op = children[1]
    if op["class"] != 1 or op["tag"] not in _LDAP_OPS:
        return None
    operation = _LDAP_OPS[op["tag"]]
    if not op["constructed"]:  # Unbind/Abandon carry no protocolOp payload
        return {
            "protocol": "LDAP", "message_id": message_id, "operation": operation,
            "category": _LDAP_CATEGORY.get(operation, "other"),
            "filter_type": None, "result_code": None, "result_label": None,
        }
    result: dict[str, Any] = {
        "protocol": "LDAP", "message_id": message_id, "operation": operation,
        "category": _LDAP_CATEGORY.get(operation, "other"),
        "filter_type": None, "result_code": None, "result_label": None,
    }
    if operation == "SEARCH_REQUEST" and len(op["children"]) >= 7:
        filter_node = op["children"][6]
        result["filter_type"] = _LDAP_FILTERS.get(filter_node["tag"])
        attributes = op["children"][7] if len(op["children"]) > 7 else None
        result["attribute_count"] = len(attributes["children"]) if attributes else 0
    result_code = _der_int(_find([op], 0, 10))
    if result_code is not None:
        result["result_code"] = result_code
        result["result_label"] = _LDAP_RESULTS.get(result_code, "unknown")
    return result


def group_ldap_transactions(messages: object) -> list[dict[str, Any]]:
    """Group LDAP messages by message ID (no values or DNs retained).

    Catalogue item G-0557 (area 12).
    """
    groups: dict[int, list[dict[str, Any]]] = {}
    for value in _records(messages):
        parsed = parse_ldap(value)
        if parsed is not None:
            groups.setdefault(parsed["message_id"], []).append(parsed)
    transactions: list[dict[str, Any]] = []
    for message_id, items in sorted(groups.items()):
        operations = [item["operation"] for item in items]
        transactions.append({
            "message_id": message_id, "message_count": len(items),
            "operations": operations, "categories": sorted({item["category"] for item in items}),
            "complete": any("RESPONSE" in name or "DONE" in name for name in operations)
            and any("REQUEST" in name for name in operations),
            "messages": items,
        })
    return transactions


def classify_ldap_operations(messages: object) -> dict[str, Any]:
    """Count LDAP queries, modifications, authentication and other operations.

    Catalogue item G-0558 (area 12).
    """
    counts: Counter[str] = Counter()
    details: list[dict[str, Any]] = []
    for value in _records(messages):
        parsed = parse_ldap(value)
        if parsed is None:
            continue
        counts[parsed["category"]] += 1
        details.append({
            "message_id": parsed["message_id"], "operation": parsed["operation"],
            "category": parsed["category"], "filter_type": parsed["filter_type"],
        })
    return {"counts": dict(sorted(counts.items())), "messages": details}


# ---------------------------------------------------------------------------
# G-0559: RDP negotiation and early TLS, without decryption.
# ---------------------------------------------------------------------------


def parse_rdp_negotiation(payload: object) -> dict[str, Any] | None:
    """Summarise an RDP Negotiation Request/Response or Failure packet.

    Catalogue item G-0559 (area 12).
    """
    data = _payload(payload)
    if data is None:
        if not isinstance(payload, Mapping) or "stage" not in payload:
            return None
        stage = str(payload["stage"])
        protocols = payload.get("protocols", ())
        return {
            "protocol": "RDP", "stage": stage, "flags": _to_int(payload.get("flags")),
            "requested_protocols": [str(item) for item in protocols] if stage == "request" else [],
            "selected_protocols": [str(item) for item in protocols] if stage == "response" else [],
            "failure_code": payload.get("failure_code") if stage == "failure" else None,
            "cookie_present": bool(payload.get("cookie_present", False)),
            "tls_record_version": payload.get("tls_record_version"),
            "decrypted": False,
        }
    if len(data) < 8:
        return None
    offset = 0
    cookie = data.lower().startswith(b"cookie:")
    if cookie:
        end = data.find(b"\r\n")
        offset = end + 2 if end >= 0 else 0
        if offset + 8 > len(data):
            return None
    packet_type = data[offset]
    if packet_type not in (1, 2, 3):
        return None
    flags = data[offset + 1]
    length = struct.unpack_from("<H", data, offset + 2)[0]
    if length != 8 or offset + 8 > len(data):
        return None
    value = struct.unpack_from("<I", data, offset + 4)[0]
    stages = {1: "request", 2: "response", 3: "failure"}
    result: dict[str, Any] = {
        "protocol": "RDP", "stage": stages[packet_type], "flags": flags,
        "requested_protocols": [], "selected_protocols": [],
        "failure_code": None, "cookie_present": cookie,
        "tls_record_version": _tls_version(data[offset + 8 :]),
        "decrypted": False,
    }
    if packet_type == 1:
        # RDP4 is represented by a zero bitmask: a plain ``value & bit`` test
        # can never select it.  Name it explicitly instead of emitting an
        # opaque "0x00000000" label.
        result["requested_protocols"] = (
            ["RDP4"] if value == 0 else
            [name for bit, name in _RDP_PROTOCOLS.items() if bit and value & bit]
        ) or [f"0x{value:08X}"]
    elif packet_type == 2:
        result["selected_protocols"] = [_RDP_PROTOCOLS.get(value, f"0x{value:08X}")]
    else:
        result["failure_code"] = value
    return result


# ---------------------------------------------------------------------------
# G-0560: SSH banner and cleartext KEXINIT algorithm lists.
# ---------------------------------------------------------------------------


_SSH_BANNER = re.compile(rb"^SSH-(?P<version>\d+\.\d+)-(?P<software>[^\s]+)(?:\s+(?P<comment>[^\r\n]*))?")


def parse_ssh_banner(payload: object) -> dict[str, Any] | None:
    """Read the cleartext SSH identification string (no host/user data).

    Catalogue item G-0560 (area 12).
    """
    if isinstance(payload, Mapping):
        version = str(payload.get("protocol_version") or "")
        if not version:
            return None
        return {
            "protocol": "SSH", "protocol_version": version,
            "software": str(payload.get("software") or "unknown"),
            "comment_present": bool(payload.get("comment")),
        }
    data = _payload(payload)
    if data is None:
        return None
    match = _SSH_BANNER.match(data.lstrip(b"\r\n"))
    if match is None:
        return None
    version = match.group("version").decode("ascii", "replace")
    software = match.group("software").decode("ascii", "replace")[:MAX_STRING]
    if not re.fullmatch(r"\d+\.\d+", version):
        return None
    return {
        "protocol": "SSH", "protocol_version": version, "software": software,
        "comment_present": bool(match.group("comment")),
    }


_SSH_KEX_FIELDS = (
    "kex_algorithms", "server_host_key_algorithms",
    "encryption_client_to_server", "encryption_server_to_client",
    "mac_client_to_server", "mac_server_to_client",
    "compression_client_to_server", "compression_server_to_client",
    "languages_client_to_server", "languages_server_to_client",
)


def parse_ssh_algorithms(payload: object) -> dict[str, Any] | None:
    """Read a cleartext SSH KEXINIT packet's announced algorithm name-lists.

    Catalogue item G-0560 (area 12).
    """
    if isinstance(payload, Mapping):
        fields = {
            name: [str(item) for item in payload.get(name, ())]
            for name in _SSH_KEX_FIELDS
        }
        if not any(fields.values()):
            return None
    else:
        data = _payload(payload)
        if data is None or len(data) < 8:
            return None
        declared = struct.unpack_from(">I", data, 0)[0]
        if declared == len(data) - 4:
            data = data[4:]
        if len(data) < 4 or data[1] != 20:  # SSH_MSG_KEXINIT
            return None
        offset = 2 + 16  # padding length + message type + cookie
        fields = {}
        for name in _SSH_KEX_FIELDS:
            if offset + 4 > len(data):
                return None
            length = struct.unpack_from(">I", data, offset)[0]
            offset += 4
            if length > MAX_STRING or length > len(data) - offset:
                return None
            raw = data[offset : offset + length].decode("ascii", "replace")
            offset += length
            fields[name] = [item for item in raw.split(",") if item]
        if offset < len(data):
            fields["_first_kex_follows"] = bool(data[offset])
    first_follows = bool(fields.pop("_first_kex_follows", False))
    return {
        "protocol": "SSH", "message": "KEXINIT", "algorithm_lists": fields,
        "counts": {name: len(values) for name, values in fields.items()},
        "first_kex_packet_follows": first_follows,
    }


# ---------------------------------------------------------------------------
# G-0561 / G-0562: FTP cleartext command inventory and FTPS negotiation.
# ---------------------------------------------------------------------------


_FTP_VERSION = re.compile(
    r"(?i)\b(vsftpd|proftpd|filezilla(?:\s+server)?|pure-ftpd|microsoft\s+ftp|"
    r"ws_ftp(?:\s+server)?|cerberus\s+ftp(?:\s+server)?|serv-u)\D{0,24}(\d+(?:\.\d+){1,3})"
)


def inventory_ftp(messages: object) -> dict[str, Any] | None:
    """Inventory FTP versions and cleartext command names (never arguments).

    Catalogue item G-0561 (area 12).
    """
    lines = _lines(messages)
    if not lines:
        return None
    commands: Counter[str] = Counter()
    servers: set[str] = set()
    credential_lines = 0
    for line in lines:
        match = _FTP_VERSION.search(line)
        if match:
            servers.add(f"{match.group(1).title()} {match.group(2)}")
        token = line.split(None, 1)[0].upper() if line.split() else ""
        if token in _FTP_COMMANDS:
            commands[token] += 1
            if token in {"USER", "PASS"}:
                credential_lines += 1
    if not commands and not servers:
        return None
    return {
        "protocol": "FTP", "message_count": len(lines),
        "commands": dict(sorted(commands.items())),
        "servers": sorted(servers),
        "credential_lines_ignored": credential_lines,
        "arguments_recorded": False,
    }


def detect_ftps(messages: object) -> dict[str, Any] | None:
    """Recognise explicit/implicit FTPS from negotiation only; never decrypt.

    Catalogue item G-0562 (area 12).
    """
    lines = _lines(messages)
    auth_commands: set[str] = set()
    protection: set[str] = set()
    greeting = False
    for line in lines:
        token = line.split()
        if not token:
            continue
        command = token[0].upper()
        if command == "AUTH" and len(token) > 1:
            auth_commands.add(token[1].upper())
        if command in {"PBSZ", "PROT", "CCC"}:
            protection.add(command)
        if re.match(r"^220[- ]", line):
            greeting = True
    raw = b""
    for value in _records(messages):
        data = _payload(value)
        if data is not None:
            raw += data[:MAX_STRING]
    tls_version = _tls_version(raw)
    if not auth_commands and not protection and not tls_version:
        return None
    if auth_commands or protection:
        mode = "explicit"
    elif tls_version and not greeting:
        mode = "implicit"
    elif tls_version:
        mode = "explicit"
    else:
        mode = "unknown"
    return {
        "protocol": "FTP", "mode": mode,
        "auth_commands": sorted(auth_commands), "protection_commands": sorted(protection),
        "cleartext_greeting_seen": greeting, "tls_record_version": tls_version,
        "decrypted": False,
    }


# ---------------------------------------------------------------------------
# G-0563 / G-0564: SMTP EHLO capabilities and STARTTLS negotiation.
# ---------------------------------------------------------------------------


def parse_smtp_ehlo(messages: object) -> dict[str, Any] | None:
    """Read SMTP EHLO/HELO capabilities advertised in a captured dialogue.

    Catalogue item G-0563 (area 12).
    """
    lines = _lines(messages)
    if not lines:
        return None
    hello: str | None = None
    capabilities: set[str] = set()
    mechanisms: set[str] = set()
    size_limit: int | None = None
    complete = False
    started = False
    for line in lines:
        token = line.split()
        if not token:
            continue
        if token[0].upper() in {"EHLO", "HELO"}:
            if hello is None:
                hello = token[0].upper()
            started = True
            continue
        if not re.match(r"^250[- ]", line):
            continue
        started = True
        parts = line[4:].split()  # skip the "250-" / "250 " prefix
        if not parts:
            continue
        capability = parts[0].upper()
        if capability in {"AUTH", "SIZE"} and len(parts) > 1:
            if capability == "AUTH":
                mechanisms.update(part.upper() for part in parts[1:])
            else:
                try:
                    size_limit = int(parts[1])
                except ValueError:
                    pass
        elif re.fullmatch(r"[A-Z0-9][A-Z0-9-]{1,30}", capability) and capability != "OK":
            capabilities.add(capability)
        if line.startswith("250 "):
            complete = True
    if hello is None and not started:
        return None
    return {
        "protocol": "SMTP", "hello": hello,
        "capabilities": sorted(capabilities), "auth_mechanisms": sorted(mechanisms),
        "size_limit": size_limit, "multiline_complete": complete,
    }


_STARTTLS_COMMANDS = {
    "SMTP": "STARTTLS", "IMAP": "STARTTLS", "POP3": "STLS",
}
_STARTTLS_SUCCESS = {"SMTP": "220", "POP3": "+OK"}


def parse_starttls(messages: object) -> dict[str, Any] | None:
    """Summarise an observed STARTTLS/STLS negotiation (no TLS is executed).

    Catalogue item G-0564 (area 12).
    """
    if isinstance(messages, Mapping):
        protocol = str(messages.get("protocol") or "").upper()
        response = str(messages.get("response") or "")
        command = str(messages.get("command") or _STARTTLS_COMMANDS.get(protocol, ""))
        if protocol not in _STARTTLS_COMMANDS or not command:
            return None
        success = (response.startswith(_STARTTLS_SUCCESS.get(protocol, "\x00")) or
                   (protocol == "IMAP" and " OK " in f" {response.upper()} "))
    else:
        lines = _lines(messages)
        protocol = command = response = ""
        for index, line in enumerate(lines):
            fields = line.split()
            if not fields:
                continue
            head = fields[0].upper()
            if not command and head == "STARTTLS":
                protocol, command = "SMTP", "STARTTLS"
            elif not command and head == "STLS":
                protocol, command = "POP3", "STLS"
            elif not command and head == "STARTTLS" and len(fields) > 1:
                protocol, command = "IMAP", "STARTTLS"
            elif not command and re.fullmatch(r"[A-Za-z0-9]{1,8}", head) and len(fields) > 1 \
                    and fields[1].upper() == "STARTTLS":
                protocol, command = "IMAP", "STARTTLS"
            if command and index + 1 < len(lines):
                response = lines[index + 1]
                break
        if not command:
            return None
        success = (response.startswith(_STARTTLS_SUCCESS.get(protocol, "\x00")) or
                   (protocol == "IMAP" and " OK " in f" {response.upper()} "))
    raw = b""
    for value in _records(messages):
        data = _payload(value)
        if data is not None:
            raw += data[:MAX_STRING]
    return {
        "protocol": protocol, "command": command,
        "response_code": response.split(None, 1)[0] if response else None,
        "result": "ready" if success else "refused_or_unknown",
        "tls_record_version": _tls_version(raw),
        "decrypted": False,
    }


# ---------------------------------------------------------------------------
# G-0565: cleartext legacy protocol signatures.
# ---------------------------------------------------------------------------


_LEGACY_SIGNATURES: tuple[tuple[str, bytes], ...] = (
    ("SMB1", b"\xffSMB"),
    ("Telnet", b"\xff\xfb"),
    ("Telnet", b"\xff\xfc"),
    ("Telnet", b"\xff\xfd"),
    ("Telnet", b"\xff\xfe"),
    ("VNC-RFB", b"RFB 003."),
    ("VNC-RFB", b"RFB 004."),
)

_LEGACY_LINE = (
    ("FTP", re.compile(rb"(?m)^220[- ][^\r\n]{0,100}\r?$")),
    ("SMTP", re.compile(rb"(?m)^220[- ][^\r\n]{0,100}(?:ESMTP|SMTP|Mail|mail)[^\r\n]{0,100}\r?$")),
    ("POP3", re.compile(rb"(?m)^\+OK[ \r\n]")),
    ("IMAP4", re.compile(rb"(?m)^\* (?:OK|PREAUTH)[ \r\n]")),
    ("NNTP", re.compile(rb"(?m)^200[ \r\n]")),
    ("Finger", re.compile(rb"(?m)^Login: ")),
    # A request line ("GET / HTTP/1.0") and a status line
    # ("HTTP/1.0 200 OK") are both passive HTTP/1.0 evidence.  A plain
    # substring required a leading space, so only request lines matched.
    ("HTTP/1.0", re.compile(rb"(?m)^(?:[A-Z]+\s+\S+\s+)?HTTP/1\.0[ \r\n]")),
)


def detect_legacy_plaintext(payload: object) -> list[dict[str, Any]]:
    """Match passive signatures of cleartext legacy protocols in supplied bytes.

    Catalogue item G-0565 (area 12).
    """
    data = _payload(payload)
    if data is None:
        text = _text(payload)
        data = text.encode("ascii", "replace")
    matches: list[dict[str, Any]] = []
    seen: set[tuple[str, str, int]] = set()
    for protocol, signature in _LEGACY_SIGNATURES:
        offset = data.find(signature)
        if offset >= 0:
            key = (protocol, signature.hex(), offset)
            if key not in seen:
                seen.add(key)
                matches.append({
                    "protocol": protocol, "signature": signature.hex(), "offset": offset,
                })
    for protocol, pattern in _LEGACY_LINE:
        match = pattern.search(data)
        if match is not None:
            key = (protocol, "line", match.start())
            if key not in seen:
                seen.add(key)
                matches.append({
                    "protocol": protocol, "signature": "line", "offset": match.start(),
                })
    return sorted(matches, key=lambda item: (item["offset"], item["protocol"]))
