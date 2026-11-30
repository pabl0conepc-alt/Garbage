"""Offline macOS artifact analyzers for catalog area 05 (G-0204..G-0225).

This module is deliberately self-contained: it imports only the Python standard
library, never starts a process or a network connection, never writes to disk,
and never executes a sample. Every input must be material the analyst already
exported (text, JSON, plist, a SQLite file, or an inventory of paths).

Privacy limits: the analyzers describe systems and applications, not people.
Home-directory components, e-mail addresses and values stored under
credential-like key names are redacted. Only *reported* verdicts are surfaced;
no signature, notarization or FileVault check is re-evaluated and no
cryptographic material is read.

All results are plain dictionaries with deterministic ordering, bounded lists,
and ``warnings`` explaining records that could not be interpreted.
"""

from __future__ import annotations

import hashlib
import html
import json
import plistlib
import re
import sqlite3
import struct
from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

__all__ = [
    "MAX_ITEMS",
    "QUARANTINE_FLAGS",
    "SPOTLIGHT_ATTRIBUTES",
    "correlate_fsevents",
    "parse_plist_document",
    "inspect_spotlight_store",
    "extract_spotlight_attributes",
    "parse_quarantine_attribute",
    "parse_quarantine_events",
    "parse_launch_item",
    "read_launch_items",
    "compare_launch_items",
    "parse_pkg_install_log",
    "parse_pkg_receipts",
    "parse_gatekeeper_assessment",
    "parse_notarization_report",
    "parse_timemachine_metadata",
    "compare_tm_snapshots",
    "inspect_sqlite_artifacts",
    "parse_extension_log",
    "inventory_configuration_profiles",
    "read_filevault_status",
    "compare_filevault_policies",
    "parse_system_profiler_report",
    "group_crash_reports",
    "analyze_diagnostic_reports",
    "parse_softwareupdate_log",
]

MAX_ITEMS = 10_000
MAX_WARNINGS = 20

# com.apple.quarantine flag bits (QTN_FLAG_* from Finder.h / quarantining APIs).
QUARANTINE_FLAGS: dict[str, int] = {
    "Download": 0x0001,
    "Sandbox": 0x0002,
    "Hard": 0x0004,
    "UserApproved": 0x0040,
    "InProgress": 0x0080,
    "Quarantine": 0x0100,
    "TrustUser": 0x0200,
    "Hide": 0x0400,
    "Orphaned": 0x0800,
}

# Technical Spotlight attributes only: no text content, names or people.
SPOTLIGHT_ATTRIBUTES: tuple[str, ...] = (
    "kMDItemContentType",
    "kMDItemContentTypeTree",
    "kMDItemKind",
    "kMDItemFSSize",
    "kMDItemFSCreationDate",
    "kMDItemFSContentChangeDate",
)

_SPOTLIGHT_DENIED_PREFIXES = (
    "kMDItemTextContent",
    "kMDItemAuthors",
    "kMDItemRecipients",
    "kMDItemCreator",
    "kMDItemWhereFroms",
    "kMDItemDisplayName",
    "kMDItemTitle",
    "kMDItemComment",
)

_SECRET_RE = re.compile(
    r"password|passwd|pwd|secret|token|credential|recoverykey|recovery|"
    r"seed|privatekey|masterkey|apikey|keychain|challenge|passphrase",
    re.IGNORECASE,
)
_NON_SECRET_SUFFIXES = (
    "format", "type", "status", "enabled", "allowed", "version",
    "count", "state", "method", "policy",
)
_HOME_RE = re.compile(r"(?i)(/Users/|/home/)[^/\s\"']+")
_EMAIL_RE = re.compile(r"[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}")
_LINE_SPLIT_RE = re.compile(r"\s*\|\s*")
_BUNDLE_RE = re.compile(r"\b([A-Za-z][A-Za-z0-9-]*(?:\.[A-Za-z0-9_-]+){2,})\b")
_VERSION_RE = re.compile(r"\b(\d+(?:\.\d+){1,3}(?:[A-Za-z][\w.]*)?)\b")

_PROFILER_ALLOWED = frozenset(
    key.lower()
    for key in (
        "model_name", "model_identifier", "machine_model", "chip", "cpu_type",
        "processor_name", "processor_speed", "number_of_processors",
        "total_number_of_cores", "memory", "boot_rom_version", "hardware_uuid",
        "serial_number", "os_version", "build_version", "kernel_version",
        "system_integrity", "boot_volume", "file_system", "bus_speed",
        "controller", "medium_type", "protocol", "vendor", "device_name",
        "firmware_version", "smc_version", "activation_lock_status",
    )
)
_FILEVAULT_POLICY_FIELDS = (
    "enabled",
    "deferred",
    "on_demand",
    "recovery_key_format",
    "institutional_recovery_key",
    "encrypt_external_volumes",
)


# ---------------------------------------------------------------------------
# Shared helpers


def _text(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, str):
        return value
    return str(value)


def _safe_text(value: Any) -> str | None:
    """Return text with home-directory components and e-mails redacted."""
    text = _text(value)
    if text is None:
        return None
    text = _HOME_RE.sub(r"\1<redacted>", text)
    return _EMAIL_RE.sub("<email>", text)


def _int(value: Any) -> int | None:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float) and value.is_integer():
        return int(value)
    if isinstance(value, str):
        token = value.strip()
        if not token:
            return None
        try:
            return int(token, 16 if token.lower().startswith("0x") else 10)
        except ValueError:
            return None
    return None


def _hex_int(value: Any) -> int | None:
    """Parse a hexadecimal field such as a quarantine flag or epoch."""
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int):
        return value
    token = _text(value)
    if token is None:
        return None
    token = token.strip().removeprefix("0x").removeprefix("0X")
    if not token:
        return None
    try:
        return int(token, 16)
    except ValueError:
        return None


def _bool(value: Any) -> bool | None:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        token = value.strip().lower()
        if token in {"true", "yes", "on", "1", "enabled", "active"}:
            return True
        if token in {"false", "no", "off", "0", "disabled", "inactive"}:
            return False
    if isinstance(value, int) and not isinstance(value, bool):
        return bool(value)
    return None


def _digest(value: Any) -> str:
    raw = _text(value) or ""
    return hashlib.sha256(raw.encode("utf-8", errors="replace")).hexdigest()[:16]


def _warn(result: dict[str, Any], message: str) -> None:
    warnings = result["warnings"]
    if len(warnings) < MAX_WARNINGS:
        warnings.append(message)


def _base(kind: str) -> dict[str, Any]:
    return {
        "kind": kind,
        "items": [],
        "skipped": 0,
        "warnings": [],
        "truncated": False,
    }


def _finish(result: dict[str, Any]) -> dict[str, Any]:
    result["count"] = len(result["items"])
    return result


def _as_text(source: Any) -> str:
    if isinstance(source, str):
        return source
    if isinstance(source, Path):
        return source.read_bytes().decode("utf-8", errors="replace")
    if isinstance(source, (bytes, bytearray, memoryview)):
        return bytes(source).decode("utf-8", errors="replace")
    raise TypeError("expected str, bytes or Path")


def _as_bytes(source: Any) -> bytes:
    if isinstance(source, (bytes, bytearray, memoryview)):
        return bytes(source)
    if isinstance(source, Path):
        return source.read_bytes()
    if isinstance(source, str):
        return source.encode("utf-8")
    raise TypeError("expected str, bytes or Path")


def _iter_sources(sources: Any) -> Iterable[Any]:
    if isinstance(sources, (str, bytes, bytearray, memoryview, Path)):
        return [sources]
    if isinstance(sources, Mapping):
        return [sources]
    if isinstance(sources, Iterable):
        return list(sources)
    raise TypeError("expected a source or an iterable of sources")


def _records(source: Any, *, max_records: int = MAX_ITEMS) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Normalize text/JSON/plist sources into mappings plus parse statistics.

    Plain text lines become ``{"__line__": text}``. ``__raw__`` always keeps
    the original line or JSON object for traceability.
    """
    stats: dict[str, Any] = {
        "lines": 0,
        "skipped": 0,
        "format": "empty",
        "truncated": False,
        "warnings": [],
    }
    records: list[dict[str, Any]] = []
    if isinstance(source, (bytes, bytearray, memoryview, Path)):
        raw_bytes = _as_bytes(source)
        if raw_bytes.startswith(b"bplist00") or re.match(rb"\s*<\?xml|\s*<plist", raw_bytes):
            try:
                loaded = plistlib.loads(raw_bytes)
            except Exception as exc:
                stats["format"] = "plist"
                stats["skipped"] = 1
                stats["warnings"].append(f"invalid plist: {exc}")
                return records, stats
            stats["format"] = "plist"
            if isinstance(loaded, Mapping):
                records.append(dict(loaded))
            elif isinstance(loaded, list) and all(isinstance(x, Mapping) for x in loaded):
                records.extend(dict(x) for x in loaded[:max_records])
                stats["truncated"] = len(loaded) > max_records
            else:
                stats["skipped"] = 1
                stats["warnings"].append("plist root is not a dictionary or array of dictionaries")
            return records, stats
    text = _as_text(source)
    if not text.strip():
        return records, stats
    stats["lines"] = sum(1 for line in text.splitlines() if line.strip())
    formats: set[str] = set()
    stripped = text.strip()
    if stripped[0] in "[{":
        try:
            document = json.loads(stripped)
        except ValueError:
            document = None
        if isinstance(document, (list, dict)):
            items = document if isinstance(document, list) else [document]
            for item in items[:max_records]:
                if isinstance(item, Mapping):
                    record = dict(item)
                    record["__raw__"] = dict(item)
                    records.append(record)
                else:
                    stats["skipped"] += 1
                    stats["warnings"].append("JSON document item is not an object")
            stats["truncated"] = len(items) > max_records
            stats["format"] = "json"
            return records, stats
    for number, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        if len(records) >= max_records:
            stats["truncated"] = True
            break
        candidate = line.lstrip()
        if candidate.startswith("{") or candidate.startswith("["):
            try:
                item = json.loads(line)
            except ValueError:
                stats["skipped"] += 1
                stats["warnings"].append(f"line {number}: invalid JSON")
                continue
            formats.add("json")
            if isinstance(item, Mapping):
                record = dict(item)
                record["__raw__"] = dict(item)
                records.append(record)
            elif isinstance(item, list):
                for sub_item in item:
                    if isinstance(sub_item, Mapping):
                        record = dict(sub_item)
                        record["__raw__"] = dict(sub_item)
                        records.append(record)
                    else:
                        stats["skipped"] += 1
            else:
                stats["skipped"] += 1
                stats["warnings"].append(f"line {number}: JSON value is not an object")
            continue
        formats.add("text")
        records.append({"__line__": line, "__raw__": line})
    stats["format"] = "mixed" if len(formats) > 1 else (next(iter(formats)) if formats else "empty")
    return records, stats


def _merge_stats(result: dict[str, Any], stats: Mapping[str, Any]) -> None:
    result["skipped"] = int(stats.get("skipped", 0))
    result["truncated"] = bool(stats.get("truncated", False))
    for message in stats.get("warnings", [])[:MAX_WARNINGS]:
        _warn(result, message)


def _first(record: Mapping[str, Any], *keys: str) -> Any:
    for key in keys:
        if key in record and record[key] is not None:
            return record[key]
    return None


def _redact(value: Any, *, redacted: list[str]) -> Any:
    """Copy a plist/JSON value, replacing credential-like fields."""
    if isinstance(value, Mapping):
        clean: dict[str, Any] = {}
        for key, item in value.items():
            name = str(key)
            if _SECRET_RE.search(name) and not name.lower().endswith(_NON_SECRET_SUFFIXES):
                redacted.append(name)
                clean[name] = "<redacted>"
            else:
                clean[name] = _redact(item, redacted=redacted)
        return clean
    if isinstance(value, (list, tuple)):
        return [_redact(item, redacted=redacted) for item in value]
    if isinstance(value, datetime):
        return value.isoformat() + ("Z" if value.tzinfo is None else "")
    if isinstance(value, bytes):
        return "<data:%d bytes>" % len(value)
    return value


def _redact_inline_credentials(text: str) -> tuple[str, list[str]]:
    """Redact every ``CredentialKey: value`` pair found on one text line.

    ``fdesetup`` exports sometimes place several ``key: value`` pairs on the
    same line. Looking only at the first colon leaves a later recovery key or
    password untouched, so all credential-like keys are located first and
    their values replaced without discarding non-secret fields.
    """
    pairs = list(re.finditer(r"([^\s:]+)\s*:\s*", text))
    redacted: list[str] = []
    cleaned = text
    for index in reversed(range(len(pairs))):
        match = pairs[index]
        key = match.group(1)
        if not _SECRET_RE.search(key) or key.lower().endswith(_NON_SECRET_SUFFIXES):
            continue
        stop = pairs[index + 1].start() if index + 1 < len(pairs) else len(cleaned)
        value = cleaned[match.end() : stop]
        trailing = value[len(value.rstrip()) :]
        cleaned = cleaned[: match.end()] + "<redacted>" + trailing + cleaned[stop:]
        redacted.append(key)
    return cleaned, list(reversed(redacted))


def _normalize_value(value: Any, *, depth: int = 0) -> Any:
    if depth > 32:
        return "<max-depth>"
    if isinstance(value, Mapping):
        return {str(k): _normalize_value(v, depth=depth + 1) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_normalize_value(v, depth=depth + 1) for v in value]
    if isinstance(value, datetime):
        return value.isoformat() + ("Z" if value.tzinfo is None else "")
    if isinstance(value, bytes):
        return {"__data_hex__": value.hex()}
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    return str(value)


def _path_key(value: Any) -> str | None:
    """Normalize an exported POSIX path without touching the filesystem."""
    text = _text(value)
    if not text or not isinstance(text, str):
        return None
    text = _safe_text(text) or ""
    if not text.startswith("/"):
        return None
    while len(text) > 1 and text.endswith("/"):
        text = text[:-1]
    return text


def _event_path(event: Mapping[str, Any]) -> str | None:
    return _path_key(_first(event, "path", "Path", "filePath", "filename"))


def _events_from(value: Any) -> list[Mapping[str, Any]]:
    if isinstance(value, Mapping) and "items" in value:
        value = value["items"]
    elif isinstance(value, Mapping) and "events" in value:
        value = value["events"]
    if isinstance(value, Mapping):
        value = [value]
    return [item for item in (value or []) if isinstance(item, Mapping)]


# ---------------------------------------------------------------------------
# G-0204: FSEvents correlated with an exported APFS path inventory


def correlate_fsevents(
    events: Any,
    inventory: Any,
    *,
    max_results: int = MAX_ITEMS,
) -> dict[str, Any]:
    """Match FSEvents paths against an exported APFS file/directory listing.

    ``inventory`` is a text listing (one POSIX path per line), a mapping of
    path to metadata, or an iterable of paths. The image itself is never
    opened. A directory event matches when the directory path is listed; a
    file event may also match through a listed parent directory.
    """
    result = _base("fsevents_apfs_correlation")
    paths: set[str] = set()
    if isinstance(inventory, Mapping):
        candidates: Iterable[Any] = inventory.keys()
    elif isinstance(inventory, (str, bytes, bytearray, memoryview, Path)):
        candidates = _as_text(inventory).splitlines()
    else:
        candidates = list(inventory)
    for candidate in candidates:
        key = _path_key(candidate)
        if key:
            paths.add(key)
    directories = {path for path in paths if path != "/"}
    matched = 0
    for event in _events_from(events):
        if len(result["items"]) >= max(0, int(max_results)):
            result["truncated"] = True
            break
        path = _event_path(event)
        if not path:
            result["skipped"] += 1
            _warn(result, "FSEvent without a usable path was skipped")
            continue
        is_dir = _bool(event.get("is_dir")) is True or any(
            "dir" in str(name).lower() for name in (event.get("flag_names") or [])
        )
        if path in paths or (is_dir and path in directories):
            status = "present"
        else:
            parent = path.rsplit("/", 1)[0] or "/"
            status = "parent_present" if parent in paths else "absent"
        matched += status != "absent"
        result["items"].append(
            {
                "path": path,
                "status": status,
                "is_dir": is_dir,
                "timestamp": _safe_text(_first(event, "timestamp", "time")),
                "event_id": _int(event.get("event_id")),
                "action": _safe_text(event.get("action")),
            }
        )
    result["inventory_paths"] = len(paths)
    result["matched"] = matched
    result["unmatched"] = len(result["items"]) - matched
    return _finish(result)


# ---------------------------------------------------------------------------
# G-0216: generic plist reader with original value preservation


def _xml_scalar_values(raw: bytes):
    """Yield ``(position, key, tag, text)`` for every XML plist scalar.

    ``<true/>`` and ``<false/>`` are self-closing: they have no end tag. A
    single pattern expecting ``</tag>`` for every scalar can span from one
    boolean key to a later value and silently corrupt the key name. Keeping
    the two shapes separate also preserves document order for duplicate-key
    detection.
    """
    key = rb"<key>\s*([^<]*?)\s*</key>"
    scalar = re.compile(
        key + rb"\s*<(string|integer|real|date)>(.*?)</\2>",
        re.S | re.I,
    )
    boolean = re.compile(key + rb"\s*<(true|false)\s*/>", re.I)
    found = []
    for match in scalar.finditer(raw):
        found.append((match.start(), match.group(1), match.group(2), match.group(3)))
    for match in boolean.finditer(raw):
        found.append((match.start(), match.group(1), match.group(2), match.group(2)))
    for position, name, tag, text in sorted(found, key=lambda item: item[0]):
        yield position, name, tag, text


def parse_plist_document(
    data: Any,
    *,
    max_items: int = MAX_ITEMS,
) -> dict[str, Any]:
    """Read an XML or binary plist and preserve source values.

    Strings, numbers and booleans keep their original type and text. plist
    dates are rendered as ISO 8601 with ``Z`` (UTC, no local-time shift) and
    ``raw_values`` keeps the exact XML text for scalar keys when available.
    Binary plists have no source text, so ``raw_values`` is empty for them.
    """
    raw = _as_bytes(data)
    fmt = "binary" if raw.startswith(b"bplist00") else "xml"
    try:
        loaded = plistlib.loads(raw)
    except Exception as exc:
        raise ValueError(f"invalid plist: {exc}") from exc
    result: dict[str, Any] = {
        "kind": "plist_document",
        "format": fmt,
        "root": _normalize_value(loaded),
        "raw_values": {},
        "warnings": [],
    }
    if not isinstance(loaded, Mapping):
        _warn(result, "plist root is not a dictionary")
    if fmt == "xml":
        seen: set[str] = set()
        for _position, name, tag, text in _xml_scalar_values(raw):
            key = html.unescape(name.decode("utf-8", errors="replace"))
            kind = tag.decode("ascii", errors="replace").lower().strip("/ ")
            if key in seen:
                _warn(result, f"duplicate key in XML plist: {key}")
                continue
            if len(result["raw_values"]) >= max(0, int(max_items)):
                result["truncated"] = True
                break
            seen.add(key)
            result["raw_values"][key] = {
                "type": kind,
                "text": html.unescape(text.decode("utf-8", errors="replace").strip()),
            }
    else:
        _warn(result, "binary plists do not carry original scalar text")
    return result


# ---------------------------------------------------------------------------
# G-0205 / G-0206: Spotlight Metadata Store


def _sqlite_header(path: Path) -> dict[str, Any]:
    with path.open("rb") as handle:
        head = handle.read(100)
    if len(head) < 100 or not head.startswith(b"SQLite format 3\x00"):
        raise ValueError("not a SQLite database")
    reserved = head[20]
    return {
        "page_size": struct.unpack(">H", head[16:18])[0] or 65536,
        "reserved_bytes": reserved,
        "page_count": struct.unpack(">I", head[28:32])[0],
        "schema_format": struct.unpack(">I", head[40:44])[0],
        "user_version": struct.unpack(">I", head[60:64])[0],
        "text_encoding": struct.unpack(">I", head[56:60])[0],
    }


def _sidecars(path: Path) -> dict[str, bool]:
    return {
        "wal": path.with_name(path.name + "-wal").is_file(),
        "shm": path.with_name(path.name + "-shm").is_file(),
        "journal": path.with_name(path.name + "-journal").is_file(),
    }


def _readonly_connection(path: Path) -> sqlite3.Connection:
    uri = path.resolve().as_uri() + "?mode=ro&immutable=1"
    return sqlite3.connect(uri, uri=True)


def _quote_identifier(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def inspect_spotlight_store(path: str | Path, *, max_tables: int = MAX_ITEMS) -> dict[str, Any]:
    """Inventory the schema of an authorized Spotlight Metadata Store copy.

    Only table names, column names and capped row counts are read. No row
    value is extracted and the database is opened read-only/immutable.
    """
    target = Path(path).expanduser()
    result: dict[str, Any] = {
        "kind": "spotlight_store",
        "source": str(target.absolute()),
        "tables": [],
        "warnings": [],
    }
    if not target.is_file():
        raise FileNotFoundError(f"Spotlight store not found: {target}")
    try:
        result["header"] = _sqlite_header(target)
    except (OSError, ValueError) as exc:
        raise ValueError(f"invalid Spotlight store: {exc}") from exc
    result["sidecars"] = _sidecars(target)
    connection = _readonly_connection(target)
    try:
        names = [
            str(row[0])
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type IN ('table','view') ORDER BY name"
            )
        ]
        for name in names[: max(0, int(max_tables))]:
            columns = [
                str(row[1])
                for row in connection.execute(f"PRAGMA table_info({_quote_identifier(name)})")
            ]
            try:
                count_row = connection.execute(
                    f"SELECT COUNT(*) FROM (SELECT 1 FROM {_quote_identifier(name)} LIMIT 10001)"
                ).fetchone()
                count = int(count_row[0]) if count_row else 0
            except sqlite3.Error as exc:
                count = 0
                _warn(result, f"could not count rows in {name}: {exc}")
            result["tables"].append(
                {
                    "name": name,
                    "columns": columns,
                    "row_count": min(count, 10_000),
                    "row_count_capped": count > 10_000,
                }
            )
        result["truncated"] = len(names) > max(0, int(max_tables))
    except sqlite3.Error as exc:
        raise ValueError(f"could not read Spotlight store: {exc}") from exc
    finally:
        connection.close()
    return result


def extract_spotlight_attributes(
    path: str | Path,
    attributes: Sequence[str] | None = None,
    *,
    max_rows: int = 1000,
) -> dict[str, Any]:
    """Extract only allow-listed technical Spotlight attributes.

    ``kMDItemTextContent``, author/recipient/name-like attributes and any
    credential-like attributes are refused. Rows are keyed by a short digest,
    never by a file name; no full-text indexing or content extraction occurs.
    """
    requested = list(attributes) if attributes is not None else list(SPOTLIGHT_ATTRIBUTES)
    result: dict[str, Any] = {
        "kind": "spotlight_attributes",
        "source": str(Path(path).absolute()),
        "requested": [],
        "refused": [],
        "found": [],
        "rows": {},
        "rows_examined": 0,
        "content_indexed": False,
        "warnings": [],
    }
    for attribute in requested:
        name = _text(attribute) or ""
        if not name:
            continue
        if any(name.lower().startswith(prefix.lower()) for prefix in _SPOTLIGHT_DENIED_PREFIXES) or _SECRET_RE.search(name):
            result["refused"].append(name)
        else:
            result["requested"].append(name)
    target = Path(path).expanduser()
    if not target.is_file():
        raise FileNotFoundError(f"Spotlight store not found: {target}")
    connection = _readonly_connection(target)
    try:
        schema: dict[str, list[str]] = {}
        for (name,) in connection.execute(
            "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name"
        ):
            schema[str(name)] = [
                str(row[1])
                for row in connection.execute(f"PRAGMA table_info({_quote_identifier(str(name))})")
            ]
        for table, columns in schema.items():
            wanted = [
                column
                for column in columns
                if any(column.lower() == attr.lower() or column.lower().endswith(attr.lower())
                       for attr in result["requested"])
            ]
            if not wanted:
                continue
            result["found"].extend(
                {"table": table, "column": column} for column in wanted
            )
            select = ", ".join(_quote_identifier(column) for column in wanted)
            query = f"SELECT rowid, {select} FROM {_quote_identifier(table)} LIMIT {max(0, int(max_rows))}"
            for row in connection.execute(query):
                if len(result["rows"]) >= max(0, int(max_rows)):
                    result["truncated"] = True
                    break
                result["rows_examined"] += 1
                values: dict[str, Any] = {}
                for column, value in zip(wanted, row[1:]):
                    clean = _normalize_value(value)
                    if isinstance(clean, str) and "\x00" in clean:
                        clean = clean.replace("\x00", "").strip()
                    values[column] = _safe_text(clean) if isinstance(clean, str) else clean
                result["rows"][_digest(f"{table}:{row[0]}")] = values
    except sqlite3.Error as exc:
        raise ValueError(f"could not read Spotlight attributes: {exc}") from exc
    finally:
        connection.close()
    result["found"] = result["found"][:MAX_ITEMS]
    return result


# ---------------------------------------------------------------------------
# G-0207: quarantine attributes and events


def parse_quarantine_attribute(value: Any) -> dict[str, Any]:
    """Decode one ``com.apple.quarantine`` extended attribute string."""
    raw = _safe_text(value) or ""
    result: dict[str, Any] = {
        "kind": "quarantine_attribute",
        "raw": raw,
        "flags": None,
        "flag_names": [],
        "timestamp": None,
        "timestamp_utc": None,
        "agent": None,
        "event_id": None,
        "origin": None,
        "warnings": [],
    }
    parts = [part.strip() for part in raw.split(";")]
    if not parts or not parts[0]:
        result["warnings"].append("empty quarantine attribute")
        return result
    flags = _hex_int(parts[0])
    result["flags"] = flags
    if flags is None:
        result["warnings"].append("quarantine flags are not numeric")
    else:
        result["flag_names"] = [
            name for name, bit in QUARANTINE_FLAGS.items() if flags & bit
        ]
    if len(parts) > 1:
        result["timestamp"] = parts[1]
        epoch = (
            _hex_int(parts[1])
            if re.search(r"[a-fA-F]", parts[1])
            else _int(parts[1])
        )
        if epoch is not None:
            try:
                result["timestamp_utc"] = datetime.fromtimestamp(
                    epoch, tz=timezone.utc
                ).isoformat().replace("+00:00", "Z")
            except (OverflowError, OSError, ValueError):
                result["warnings"].append("quarantine timestamp out of range")
        else:
            result["warnings"].append("quarantine timestamp is not numeric")
    if len(parts) > 2:
        result["agent"] = _safe_text(parts[2]) or None
    if len(parts) > 3:
        result["event_id"] = _safe_text(parts[3]) or None
    if len(parts) > 4:
        result["origin"] = _safe_text(parts[4]) or None
    return result


def parse_quarantine_events(source: Any, *, max_events: int = MAX_ITEMS) -> dict[str, Any]:
    """Parse exported quarantine attributes (JSON records or text lines)."""
    records, stats = _records(source)
    result = _base("quarantine_events")
    _merge_stats(result, stats)
    agents: Counter[str] = Counter()
    flags: Counter[str] = Counter()
    for record in records:
        if len(result["items"]) >= max(0, int(max_events)):
            result["truncated"] = True
            break
        line = record.get("__line__")
        if line is not None:
            fields = [part.strip() for part in _LINE_SPLIT_RE.split(line)]
            if len(fields) < 2:
                result["skipped"] += 1
                _warn(result, "quarantine line needs a path and an attribute")
                continue
            path = _path_key(fields[0])
            attribute = _safe_text("|".join(fields[1:]))
        else:
            path = _path_key(_first(record, "path", "file", "filePath"))
            attribute = _safe_text(_first(record, "attribute", "value", "quarantine"))
            if attribute is None and isinstance(record.get("__raw__"), Mapping):
                attribute = _safe_text(
                    _first(record["__raw__"], "com.apple.quarantine", "quarantine")
                )
        if not attribute:
            result["skipped"] += 1
            _warn(result, "record has no quarantine attribute")
            continue
        parsed = parse_quarantine_attribute(attribute)
        parsed["path"] = path
        result["items"].append(parsed)
        if parsed["agent"]:
            agents[parsed["agent"]] += 1
        for name in parsed["flag_names"]:
            flags[name] += 1
    result["by_agent"] = dict(sorted(agents.items(), key=lambda pair: pair[0].casefold()))
    result["by_flag"] = dict(sorted(flags.items()))
    return _finish(result)


# ---------------------------------------------------------------------------
# G-0208 / G-0209: LaunchAgents and LaunchDaemons


def parse_launch_item(data: Any, *, name: str | None = None) -> dict[str, Any]:
    """Validate the structure of one LaunchAgent/LaunchDaemon plist.

    Structural problems are reported in ``issues`` rather than raised; only an
    unreadable plist raises ``ValueError``. No property list is executed.
    """
    document = parse_plist_document(data)
    root = document["root"]
    item: dict[str, Any] = {
        "kind": "launch_item",
        "name": name,
        "label": None,
        "program": None,
        "program_arguments": [],
        "run_at_load": None,
        "keep_alive": None,
        "start_interval": None,
        "watch_paths": [],
        "session": None,
        "issues": list(document["warnings"]),
    }
    if not isinstance(root, Mapping):
        item["issues"].append("plist root is not a dictionary")
        return item
    label = root.get("Label")
    if not isinstance(label, str) or not label.strip():
        item["issues"].append("missing or invalid Label")
    else:
        item["label"] = label
    program = root.get("Program")
    arguments = root.get("ProgramArguments")
    if program is not None:
        if isinstance(program, str) and program.strip():
            item["program"] = _safe_text(program)
        else:
            item["issues"].append("Program is not a non-empty string")
    if arguments is not None:
        if isinstance(arguments, list) and arguments:
            item["program_arguments"] = [
                _safe_text(arg) or "" for arg in arguments if isinstance(arg, str)
            ]
            if len(item["program_arguments"]) != len(arguments):
                item["issues"].append("ProgramArguments contains non-string values")
        else:
            item["issues"].append("ProgramArguments is not a non-empty array")
    if not item["program"] and not item["program_arguments"]:
        item["issues"].append("neither Program nor ProgramArguments is usable")
    run_at_load = root.get("RunAtLoad")
    if run_at_load is not None:
        item["run_at_load"] = _bool(run_at_load)
        if item["run_at_load"] is None:
            item["issues"].append("RunAtLoad is not a boolean")
    keep_alive = root.get("KeepAlive")
    if keep_alive is not None:
        if isinstance(keep_alive, (bool, dict)):
            item["keep_alive"] = (
                keep_alive if isinstance(keep_alive, bool) else sorted(str(k) for k in keep_alive)
            )
        else:
            item["issues"].append("KeepAlive is not a boolean or dictionary")
    interval = root.get("StartInterval")
    if interval is not None:
        item["start_interval"] = _int(interval)
        if item["start_interval"] is None or item["start_interval"] <= 0:
            item["issues"].append("StartInterval must be a positive integer")
            item["start_interval"] = None
    watch = root.get("WatchPaths")
    if watch is not None:
        if isinstance(watch, list):
            item["watch_paths"] = [
                path for path in (_path_key(p) for p in watch) if path is not None
            ]
            if len(item["watch_paths"]) != len(watch):
                item["issues"].append("WatchPaths contains non-absolute paths")
        else:
            item["issues"].append("WatchPaths is not an array")
    if bool(root.get("Disabled", False)):
        item["issues"].append("item is declared disabled")
    return item


def read_launch_items(path: str | Path, *, max_items: int = MAX_ITEMS) -> dict[str, Any]:
    """Read LaunchAgents/LaunchDaemons plists from a file or exported tree."""
    target = Path(path).expanduser()
    result: dict[str, Any] = {
        "kind": "launch_items",
        "source": str(target.absolute()),
        "items": [],
        "warnings": [],
    }
    if target.is_dir():
        files = sorted(candidate for candidate in target.rglob("*.plist") if candidate.is_file())
        result["truncated"] = len(files) > max(0, int(max_items))
        files = files[: max(0, int(max_items))]
    elif target.is_file():
        files = [target]
    else:
        raise FileNotFoundError(f"launch item path does not exist: {target}")
    for candidate in files:
        session = (
            "LaunchDaemons"
            if "LaunchDaemons" in candidate.parts
            else "LaunchAgents"
            if "LaunchAgents" in candidate.parts
            else None
        )
        try:
            item = parse_launch_item(candidate.read_bytes(), name=candidate.name)
        except ValueError as exc:
            result["skipped"] += 1
            _warn(result, f"could not parse {candidate.name}: {exc}")
            continue
        item["session"] = session
        item["source"] = candidate.name
        result["items"].append(item)
    result["labels"] = sorted(
        {item["label"] for item in result["items"] if item["label"]}
    )
    return _finish(result)


_LAUNCH_COMPARE_FIELDS = (
    "program",
    "program_arguments",
    "run_at_load",
    "keep_alive",
    "start_interval",
    "watch_paths",
    "session",
)


def _redact_text_tree(value: Any) -> Any:
    """Copy caller-supplied data, redacting home directories and e-mails."""
    if isinstance(value, str):
        return _safe_text(value)
    if isinstance(value, Mapping):
        return {str(key): _redact_text_tree(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_redact_text_tree(item) for item in value]
    return value


def _launch_map(value: Any) -> tuple[dict[str, dict[str, Any]], list[str]]:
    warnings: list[str] = []
    if isinstance(value, (str, Path)):
        items = read_launch_items(value)["items"]
    elif isinstance(value, Mapping) and "items" in value:
        items = value["items"]
    elif isinstance(value, Mapping):
        items = list(value.values())
    else:
        items = list(value or [])
    mapping: dict[str, dict[str, Any]] = {}
    for item in items:
        if not isinstance(item, Mapping):
            warnings.append("non-mapping launch item ignored")
            continue
        label = _text(item.get("label"))
        if not label:
            warnings.append("launch item without a label ignored")
            continue
        mapping[label] = _redact_text_tree(dict(item))
    return mapping, warnings


def compare_launch_items(before: Any, after: Any) -> dict[str, Any]:
    """Compare declared startup items between two macOS snapshots."""
    left, left_warnings = _launch_map(before)
    right, right_warnings = _launch_map(after)
    result: dict[str, Any] = {
        "kind": "launch_items_diff",
        "added": [],
        "removed": [],
        "changed": [],
        "unchanged": [],
        "warnings": [],
    }
    for message in left_warnings + right_warnings:
        _warn(result, message)
    for label in sorted(set(right) - set(left)):
        result["added"].append({"label": label, "item": right[label]})
    for label in sorted(set(left) - set(right)):
        result["removed"].append({"label": label, "item": left[label]})
    for label in sorted(set(left) & set(right)):
        changes = {
            field: {"before": left[label].get(field), "after": right[label].get(field)}
            for field in _LAUNCH_COMPARE_FIELDS
            if left[label].get(field) != right[label].get(field)
        }
        if changes:
            result["changed"].append({"label": label, "fields": changes})
        else:
            result["unchanged"].append(label)
    return result


# ---------------------------------------------------------------------------
# G-0210 / G-0211: PKG installation logs and receipts


def parse_pkg_install_log(source: Any, *, max_events: int = MAX_ITEMS) -> dict[str, Any]:
    """Parse exported installer logs for package id, version and result."""
    records, stats = _records(source)
    result = _base("pkg_install_log")
    _merge_stats(result, stats)
    result["format"] = stats["format"]
    by_result: Counter[str] = Counter()
    for record in records:
        if len(result["items"]) >= max(0, int(max_events)):
            result["truncated"] = True
            break
        line = record.get("__line__")
        if line is not None:
            bundle = _BUNDLE_RE.search(line)
            version = _VERSION_RE.search(line)
            lowered = line.lower()
            outcome = next(
                (
                    name
                    for name in ("installed", "failed", "skipped", "removed", "downloaded")
                    if name in lowered
                ),
                "unknown",
            )
            entry = {
                "timestamp": _safe_text(line.split(" ", 2)[0]) if line[:1].isdigit() else None,
                "package_id": bundle.group(1) if bundle else None,
                "version": version.group(1) if version else None,
                "result": outcome,
                "receipt": None,
                "install_location": None,
            }
            if not entry["package_id"]:
                result["skipped"] += 1
                _warn(result, "installer line has no package identifier")
                continue
        else:
            entry = {
                "timestamp": _safe_text(
                    _first(record, "timestamp", "time", "date", "eventTime")
                ),
                "package_id": _safe_text(
                    _first(record, "package_id", "packageId", "id", "identifier")
                ),
                "version": _safe_text(_first(record, "version", "packageVersion")),
                "result": _safe_text(_first(record, "result", "status", "outcome")) or "unknown",
                "receipt": _safe_text(_first(record, "receipt", "receiptPath")),
                "install_location": _path_key(
                    _first(record, "install_location", "installLocation", "target")
                ),
            }
        result["items"].append(entry)
        by_result[entry["result"]] += 1
    result["by_result"] = dict(sorted(by_result.items()))
    return _finish(result)


def parse_pkg_receipts(source: Any, *, max_files: int = MAX_ITEMS) -> dict[str, Any]:
    """Inventory installer receipts and files declared by a package."""
    records, stats = _records(source)
    result: dict[str, Any] = {
        "kind": "pkg_receipts",
        "receipts": [],
        "warnings": [],
    }
    _merge_stats(result, stats)
    for record in records:
        line = record.get("__line__")
        if line is not None:
            fields = [part.strip() for part in _LINE_SPLIT_RE.split(line)]
            if len(fields) < 2:
                result["skipped"] += 1
                _warn(result, "receipt line needs an identifier and a path")
                continue
            receipt = {
                "package_id": _safe_text(fields[0]),
                "version": _safe_text(fields[1]),
                "install_location": None,
                "files": [_path_key(field) for field in fields[2:] if _path_key(field)],
            }
        else:
            files = _first(record, "files", "declaredFiles", "bom", "paths") or []
            if isinstance(files, str):
                files = files.splitlines()
            receipt = {
                "package_id": _safe_text(
                    _first(record, "package_id", "packageId", "id", "identifier")
                ),
                "version": _safe_text(_first(record, "version", "packageVersion")),
                "install_location": _path_key(
                    _first(record, "install_location", "installLocation", "volume")
                ),
                "files": [],
            }
            for entry in files[:max_files]:
                path = _path_key(entry if not isinstance(entry, Mapping) else _first(entry, "path", "name"))
                if path:
                    receipt["files"].append(path)
            if len(files) > max_files:
                result["truncated"] = True
        if not receipt["package_id"]:
            result["skipped"] += 1
            _warn(result, "receipt without a package identifier")
            continue
        receipt["file_count"] = len(receipt["files"])
        result["receipts"].append(receipt)
    result["receipts"].sort(key=lambda item: (item["package_id"] or "", item["version"] or ""))
    result["package_ids"] = sorted(
        {item["package_id"] for item in result["receipts"] if item["package_id"]}
    )
    result["file_count"] = sum(item["file_count"] for item in result["receipts"])
    return result


# ---------------------------------------------------------------------------
# G-0212 / G-0213: Gatekeeper and notarization reports


def _verdict(value: Any) -> str:
    text = (_text(value) or "").strip().lower()
    if text.startswith("accept") or text in {"valid", "allowed", "ok", "1"}:
        return "accepted"
    if text.startswith("reject") or text in {"invalid", "denied", "blocked", "0"}:
        return "rejected"
    return "unknown"


def parse_gatekeeper_assessment(source: Any, *, max_items: int = MAX_ITEMS) -> dict[str, Any]:
    """Read previously exported Gatekeeper/spctl assessments.

    Verdicts are reported, never recomputed: this function does not invoke
    ``spctl`` and does not inspect the target binary.
    """
    records, stats = _records(source)
    result = _base("gatekeeper_assessment")
    _merge_stats(result, stats)
    result["re_evaluated"] = False
    by_verdict: Counter[str] = Counter()
    for record in records:
        if len(result["items"]) >= max(0, int(max_items)):
            result["truncated"] = True
            break
        line = record.get("__line__")
        if line is not None:
            bundle = _BUNDLE_RE.search(line)
            source_match = re.search(r"source\s*=\s*([^,;]+)", line, re.I)
            entry = {
                "target": _safe_text(line.split(":", 1)[0] if ":" in line else line.split()[0]),
                "verdict": _verdict(line.split(":")[-1] if ":" in line else line),
                "source": _safe_text(source_match.group(1).strip()) if source_match else None,
                "bundle_id": bundle.group(1) if bundle else None,
                "team_id": None,
            }
        else:
            entry = {
                "target": _safe_text(_first(record, "target", "path", "file", "bundlePath")),
                "verdict": _verdict(_first(record, "verdict", "result", "assessment", "status")),
                "source": _safe_text(_first(record, "source", "origin", "sourceType")),
                "bundle_id": _safe_text(_first(record, "bundle_id", "bundleID", "identifier")),
                "team_id": _safe_text(_first(record, "team_id", "teamIdentifier")),
            }
        result["items"].append(entry)
        by_verdict[entry["verdict"]] += 1
    result["by_verdict"] = dict(sorted(by_verdict.items()))
    return _finish(result)


def parse_notarization_report(source: Any, *, max_items: int = MAX_ITEMS) -> dict[str, Any]:
    """Read exported notarization/stapler status without contacting Apple."""
    records, stats = _records(source)
    result = _base("notarization_report")
    _merge_stats(result, stats)
    result["network_used"] = False
    notarized = 0
    for record in records:
        if len(result["items"]) >= max(0, int(max_items)):
            result["truncated"] = True
            break
        line = record.get("__line__")
        if line is not None:
            lowered = line.lower()
            ticket = "ticket" in lowered
            status = "accepted" if "valid" in lowered or "accepted" in lowered else "unknown"
            if "invalid" in lowered or "rejected" in lowered or "missing" in lowered:
                status = "rejected"
            source_match = re.search(r"source\s*=\s*([^,;]+)", line, re.I)
            team_match = re.search(r"team(?:id|identifier)\s*[=:]\s*([A-Z0-9]+)", line, re.I)
            bundle_match = _BUNDLE_RE.search(line)
            entry = {
                "status": status,
                "source": _safe_text(source_match.group(1).strip()) if source_match else None,
                "ticket_present": ticket,
                "bundle_id": bundle_match.group(1) if bundle_match else None,
                "team_id": _safe_text(team_match.group(1)) if team_match else None,
            }
        else:
            entry = {
                "status": _text(_first(record, "status", "result", "state")) or "unknown",
                "source": _safe_text(_first(record, "source", "origin")),
                "ticket_present": _bool(_first(record, "ticket", "stapled", "ticketPresent")),
                "bundle_id": _safe_text(
                    _first(record, "bundle_id", "bundleID", "identifier")
                ),
                "team_id": _safe_text(_first(record, "team_id", "teamIdentifier")),
            }
        entry["notarized"] = "notarized" in (entry["source"] or "").lower() or (
            entry["status"] in {"accepted", "valid"} and entry["ticket_present"] is True
        )
        notarized += bool(entry["notarized"])
        result["items"].append(entry)
    result["notarized"] = notarized
    result["not_notarized"] = len(result["items"]) - notarized
    return _finish(result)


# ---------------------------------------------------------------------------
# G-0214 / G-0215: Time Machine metadata and snapshot comparison


def _walk_values(value: Any, depth: int = 0) -> Iterable[tuple[str, Any]]:
    if depth > 12:
        return
    if isinstance(value, Mapping):
        for key, item in value.items():
            yield str(key), item
            yield from _walk_values(item, depth + 1)
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from _walk_values(item, depth + 1)


def parse_timemachine_metadata(source: Any, *, max_items: int = MAX_ITEMS) -> dict[str, Any]:
    """Parse exported Time Machine plists/JSON into destinations and snapshots."""
    records, stats = _records(source)
    result: dict[str, Any] = {
        "kind": "timemachine_metadata",
        "destinations": [],
        "snapshots": [],
        "properties": {},
        "warnings": [],
    }
    _merge_stats(result, stats)
    for record in records:
        line = record.get("__line__")
        if line is not None:
            fields = [part.strip() for part in _LINE_SPLIT_RE.split(line)]
            if len(fields) < 2:
                result["skipped"] += 1
                _warn(result, "snapshot line needs a name and a date")
                continue
            result["snapshots"].append(
                {
                    "name": _safe_text(fields[0]),
                    "date": _safe_text(fields[1]),
                    "volume": _safe_text(fields[2]) if len(fields) > 2 else None,
                    "encrypted": _bool(fields[3]) if len(fields) > 3 else None,
                }
            )
            continue
        for key, value in _walk_values(record):
            lowered = key.lower()
            if lowered in {"lastbackupdate", "lastbackup", "backupdate"}:
                result["properties"]["last_backup"] = _normalize_value(value)
            elif lowered in {"destination", "destinationuuid", "volumeuuid", "mountpoint"}:
                result["destinations"].append(
                    {"key": key, "value": _safe_text(_normalize_value(value))}
                )
            elif lowered in {"snapshots", "localsnapshots", "availablesnapshots"} and isinstance(
                value, (list, tuple)
            ):
                for snapshot in value[:max_items]:
                    if not isinstance(snapshot, Mapping):
                        continue
                    result["snapshots"].append(
                        {
                            "name": _safe_text(_first(snapshot, "SnapshotName", "name", "Name")),
                            "date": _normalize_value(
                                _first(snapshot, "Date", "date", "CreationDate")
                            ),
                            "volume": _safe_text(
                                _first(snapshot, "Volume", "volume", "VolumeName")
                            ),
                            "encrypted": _bool(_first(snapshot, "Encrypted", "encrypted")),
                        }
                    )
            elif isinstance(value, Mapping) and any(
                str(inner).lower() in {"snapshotname", "name", "date", "creationdate"}
                for inner in value
            ):
                result["snapshots"].append(
                    {
                        "name": _safe_text(_first(value, "SnapshotName", "name", "Name")),
                        "date": _normalize_value(_first(value, "Date", "date", "CreationDate")),
                        "volume": _safe_text(_first(value, "Volume", "volume", "VolumeName")),
                        "encrypted": _bool(_first(value, "Encrypted", "encrypted")),
                    }
                )
    result["destinations"] = result["destinations"][:max_items]
    result["snapshots"] = result["snapshots"][:max_items]
    return result


def _snapshot_map(source: Any) -> tuple[dict[str, dict[str, Any]], list[str]]:
    warnings: list[str] = []
    if isinstance(source, Mapping) and "items" in source:
        source = source["items"]
    if isinstance(source, Mapping):
        source = source.keys()
    if isinstance(source, (str, bytes, bytearray, memoryview, Path)):
        source = _as_text(source).splitlines()
    mapping: dict[str, dict[str, Any]] = {}
    for entry in source or ():
        if isinstance(entry, Mapping):
            path = _path_key(_first(entry, "path", "Path", "name"))
            if not path:
                warnings.append("snapshot entry without a path ignored")
                continue
            mapping[path] = {
                "size": _int(_first(entry, "size", "Size")),
                "hash": _safe_text(_first(entry, "hash", "sha256", "checksum")),
                "version": _safe_text(_first(entry, "version", "Version")),
            }
            continue
        fields = [part.strip() for part in _LINE_SPLIT_RE.split(_text(entry) or "")]
        path = _path_key(fields[0]) if fields else None
        if not path:
            continue
        mapping[path] = {
            "size": _int(fields[1]) if len(fields) > 1 else None,
            "hash": _safe_text(fields[2]) if len(fields) > 2 else None,
            "version": _safe_text(fields[3]) if len(fields) > 3 else None,
        }
    return mapping, warnings


def compare_tm_snapshots(before: Any, after: Any) -> dict[str, Any]:
    """Compare file versions between two preserved Time Machine snapshots."""
    left, left_warnings = _snapshot_map(before)
    right, right_warnings = _snapshot_map(after)
    result: dict[str, Any] = {
        "kind": "timemachine_diff",
        "added": [],
        "removed": [],
        "modified": [],
        "warnings": [],
    }
    for message in left_warnings + right_warnings:
        _warn(result, message)
    for path in sorted(set(right) - set(left)):
        result["added"].append({"path": path, **right[path]})
    for path in sorted(set(left) - set(right)):
        result["removed"].append({"path": path, **left[path]})
    unchanged = 0
    for path in sorted(set(left) & set(right)):
        old, new = left[path], right[path]
        if old == new:
            unchanged += 1
            continue
        result["modified"].append(
            {
                "path": path,
                "size_before": old["size"],
                "size_after": new["size"],
                "hash_before": old["hash"],
                "hash_after": new["hash"],
                "version_before": old["version"],
                "version_after": new["version"],
            }
        )
    result["unchanged"] = unchanged
    return result


# ---------------------------------------------------------------------------
# G-0217: generic SQLite artifact recognition with WAL/SHM indication


def inspect_sqlite_artifacts(paths: Any, *, max_files: int = MAX_ITEMS) -> dict[str, Any]:
    """Identify SQLite artifacts and their WAL/SHM/journal sidecars.

    Only file headers and file names are read. Row content is never queried
    and no connection to the database is opened.
    """
    limit = max(0, int(max_files))
    if isinstance(paths, (str, Path)):
        root = Path(paths).expanduser()
        candidates = (
            sorted(item for item in root.rglob("*") if item.is_file())
            if root.is_dir()
            else [root]
            if root.is_file()
            else []
        )
    else:
        candidates = [Path(item).expanduser() for item in paths]
    result: dict[str, Any] = {
        "kind": "sqlite_artifacts",
        "files": [],
        "warnings": [],
    }
    for candidate in candidates[:limit]:
        try:
            header = _sqlite_header(candidate)
        except (OSError, ValueError):
            continue
        sidecars = _sidecars(candidate)
        stat = candidate.stat()
        result["files"].append(
            {
                "name": candidate.name,
                "size_bytes": stat.st_size,
                "modified_utc": datetime.fromtimestamp(
                    stat.st_mtime, tz=timezone.utc
                ).isoformat().replace("+00:00", "Z"),
                "header": header,
                "sidecars": sidecars,
                "app_hint": candidate.stem.lower(),
            }
        )
    result["truncated"] = len(candidates) > limit
    result["sqlite_files"] = len(result["files"])
    result["with_wal"] = sum(1 for item in result["files"] if item["sidecars"]["wal"])
    result["with_shm"] = sum(1 for item in result["files"] if item["sidecars"]["shm"])
    if isinstance(paths, (str, Path)) and not candidates:
        _warn(result, "no files found at the supplied path")
    return result


# ---------------------------------------------------------------------------
# G-0218: system/kernel extension installation logs


def parse_extension_log(source: Any, *, max_items: int = MAX_ITEMS) -> dict[str, Any]:
    """Parse exported system/kernel extension installation logs."""
    records, stats = _records(source)
    result = _base("extension_log")
    _merge_stats(result, stats)
    result["format"] = stats["format"]
    states: Counter[str] = Counter()
    for record in records:
        if len(result["items"]) >= max(0, int(max_items)):
            result["truncated"] = True
            break
        line = record.get("__line__")
        if line is not None:
            bundle = _BUNDLE_RE.search(line)
            version = _VERSION_RE.search(line)
            lowered = line.lower()
            state = next(
                (
                    name
                    for name in (
                        "activated", "installed", "enabled", "disabled",
                        "terminated", "failed", "waiting", "removed",
                    )
                    if name in lowered
                ),
                "unknown",
            )
            team = re.search(r"team(?:id)?\s*[=:]\s*([A-Z0-9]+)", line, re.I)
            entry = {
                "timestamp": _safe_text(line.split(" ", 2)[0]) if line[:1].isdigit() else None,
                "bundle_id": bundle.group(1) if bundle else None,
                "version": version.group(1) if version else None,
                "state": state,
                "team_id": team.group(1) if team else None,
                "kind": "kernel" if "kext" in lowered or "kernel" in lowered else "system",
            }
        else:
            entry = {
                "timestamp": _safe_text(_first(record, "timestamp", "time", "date")),
                "bundle_id": _safe_text(
                    _first(record, "bundle_id", "bundleID", "identifier", "id")
                ),
                "version": _safe_text(_first(record, "version", "bundleVersion")),
                "state": _safe_text(_first(record, "state", "status", "result")) or "unknown",
                "team_id": _safe_text(_first(record, "team_id", "teamIdentifier")),
                "kind": _safe_text(_first(record, "kind", "type")) or "system",
            }
        if not entry["bundle_id"]:
            result["skipped"] += 1
            _warn(result, "extension line has no bundle identifier")
            continue
        result["items"].append(entry)
        states[entry["state"]] += 1
    result["by_state"] = dict(sorted(states.items()))
    return _finish(result)


# ---------------------------------------------------------------------------
# G-0219: mobileconfig profiles


def inventory_configuration_profiles(
    source: Any, *, max_items: int = MAX_ITEMS
) -> dict[str, Any]:
    """Inventory applied mobileconfig profiles from authorized exports.

    Payload values are never emitted: only payload types/identifiers and the
    *names* of redacted keys are reported.
    """
    records, stats = _records(source)
    result: dict[str, Any] = {
        "kind": "configuration_profiles",
        "profiles": [],
        "payload_types": {},
        "redacted_fields": [],
        "warnings": [],
    }
    _merge_stats(result, stats)
    payload_counts: Counter[str] = Counter()
    for record in records:
        if len(result["profiles"]) >= max(0, int(max_items)):
            result["truncated"] = True
            break
        line = record.get("__line__")
        if line is not None:
            result["skipped"] += 1
            _warn(result, "text line is not a mobileconfig profile")
            continue
        redacted: list[str] = []
        clean = _redact(record, redacted=redacted)
        result["redacted_fields"].extend(redacted)
        payloads = clean.get("PayloadContent")
        if not isinstance(payloads, list):
            payloads = [payloads] if isinstance(payloads, Mapping) else []
        summary: list[dict[str, Any]] = []
        for payload in payloads[:max_items]:
            if not isinstance(payload, Mapping):
                continue
            payload_type = _safe_text(payload.get("PayloadType"))
            if payload_type:
                payload_counts[payload_type] += 1
            summary.append(
                {
                    "payload_type": payload_type,
                    "payload_identifier": _safe_text(payload.get("PayloadIdentifier")),
                    "payload_version": _safe_text(payload.get("PayloadVersion")),
                    "content_keys": sorted(str(key) for key in payload.get("PayloadContent", {}))
                    if isinstance(payload.get("PayloadContent"), Mapping)
                    else [],
                }
            )
        result["profiles"].append(
            {
                "identifier": _safe_text(
                    _first(record, "ProfileIdentifier", "Identifier", "identifier")
                ),
                "display_name": _safe_text(_first(record, "ProfileDisplayName", "DisplayName")),
                "profile_type": _safe_text(_first(record, "ProfileType", "Type")),
                "organization": _safe_text(_first(record, "Organization")),
                "version": _safe_text(_first(record, "ProfileVersion", "Version")),
                "removal_allowed": _bool(_first(record, "RemovalAllowed", "removalAllowed")),
                "payload_count": len(summary),
                "payloads": summary,
            }
        )
    result["payload_types"] = dict(sorted(payload_counts.items()))
    result["redacted_fields"] = sorted(set(result["redacted_fields"]))
    return result


# ---------------------------------------------------------------------------
# G-0220 / G-0221: FileVault state and declared policy comparison


def read_filevault_status(source: Any) -> dict[str, Any]:
    """Record only the reported FileVault protection state.

    Any credential-looking field is discarded. No key, password, recovery
    material or encrypted volume is accessed.
    """
    records, stats = _records(source)
    result: dict[str, Any] = {
        "kind": "filevault_status",
        "state": "unknown",
        "reported": [],
        "encrypted_percent": None,
        "crypto_material_accessed": False,
        "redacted_fields": [],
        "warnings": [],
    }
    _merge_stats(result, stats)
    for record in records:
        line = record.get("__line__")
        if line is not None:
            cleaned = _safe_text(line) or ""
            cleaned, redacted = _redact_inline_credentials(cleaned)
            result["redacted_fields"].extend(redacted)
            result["reported"].append(cleaned)
            lowered = cleaned.lower()
            if "is on" in lowered or "filevault is on" in lowered:
                result["state"] = "on"
            elif "is off" in lowered or "filevault is off" in lowered:
                result["state"] = "off"
            elif "decrypt" in lowered:
                result["state"] = "decrypting"
            elif "encrypt" in lowered or "in progress" in lowered:
                result["state"] = "in_progress"
            percent = re.search(r"(\d{1,3})\s*%", cleaned)
            if percent:
                result["encrypted_percent"] = min(100, int(percent.group(1)))
            continue
        redacted: list[str] = []
        clean = _redact(record.get("__raw__") or record, redacted=redacted)
        result["redacted_fields"].extend(redacted)
        value = _first(
            clean,
            "state", "status", "FileVaultStatus", "FileVault", "Enabled", "enabled",
        )
        state = _bool(value)
        if state is True:
            result["state"] = "on"
        elif state is False:
            result["state"] = "off"
        else:
            text = (_text(value) or "").lower()
            if "decrypt" in text:
                result["state"] = "decrypting"
            elif "encrypt" in text or "progress" in text:
                result["state"] = "in_progress"
        for key in ("percent", "encrypted_percent", "Progress"):
            if key in clean:
                result["encrypted_percent"] = _int(clean[key])
                break
        if result["state"] == "unknown":
            for key in sorted(str(k) for k in clean):
                if key.lower() in {"filevault", "state", "status", "corestorage", "volume"}:
                    result["reported"].append(f"{key}: {_safe_text(clean[key])}")
    result["redacted_fields"] = sorted(set(result["redacted_fields"]))
    result["reported"] = result["reported"][:MAX_ITEMS]
    return result


def _filevault_policy(source: Any) -> tuple[dict[str, Any], list[str]]:
    """Extract declared (never inferred) FileVault policy fields."""
    status = read_filevault_status(source)
    policy: dict[str, Any] = {"enabled": status["state"]}
    warnings = list(status["warnings"])
    records, _ = _records(source)
    for record in records:
        if "__line__" in record:
            continue
        clean = record.get("__raw__") or record
        if not isinstance(clean, Mapping):
            continue
        redacted: list[str] = []
        safe = _redact(clean, redacted=redacted)
        warnings.extend(f"redacted field: {name}" for name in redacted)
        for key, value in safe.items():
            lowered = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", str(key))
            lowered = lowered.lower().replace("-", "_").replace(" ", "_")
            if lowered in _FILEVAULT_POLICY_FIELDS:
                policy[lowered] = _normalize_value(value)
    return policy, warnings


def compare_filevault_policies(before: Any, after: Any) -> dict[str, Any]:
    """Compare declared FileVault policies from two administrative collections."""
    left, left_warnings = _filevault_policy(before)
    right, right_warnings = _filevault_policy(after)
    result: dict[str, Any] = {
        "kind": "filevault_policy_diff",
        "before": left,
        "after": right,
        "changes": [],
        "warnings": [],
    }
    for message in left_warnings + right_warnings:
        _warn(result, message)
    for field in sorted(set(left) | set(right)):
        if left.get(field) != right.get(field):
            result["changes"].append(
                {"field": field, "before": left.get(field), "after": right.get(field)}
            )
    return result


# ---------------------------------------------------------------------------
# G-0222: system_profiler reports


def parse_system_profiler_report(source: Any, *, max_items: int = MAX_ITEMS) -> dict[str, Any]:
    """Interpret exported ``system_profiler`` JSON or text reports.

    Only technical hardware/software keys are emitted; user-related keys are
    ignored. No command is executed and no live system is queried.
    """
    records, stats = _records(source)
    result: dict[str, Any] = {
        "kind": "system_profiler",
        "sections": {},
        "ignored_keys": [],
        "warnings": [],
    }
    _merge_stats(result, stats)
    ignored: set[str] = set()
    for record in records:
        line = record.get("__line__")
        if line is not None:
            section = "TextReport"
            match = re.match(r"^([A-Za-z][\w ]+):\s*$", line)
            if match:
                section = match.group(1).strip()
                result["sections"].setdefault(section, [])
                continue
            if ":" not in line:
                continue
            key, value = line.split(":", 1)
            norm = key.strip().lower().replace(" ", "_")
            if norm not in _PROFILER_ALLOWED:
                ignored.add(key.strip())
                continue
            result["sections"].setdefault(section, []).append(
                {"key": norm, "value": _safe_text(value.strip())}
            )
            continue
        for section, value in record.items():
            if section in {"__raw__", "__line__"}:
                continue
            entries = value if isinstance(value, list) else [value]
            for entry in entries[:max_items]:
                if not isinstance(entry, Mapping):
                    continue
                clean: dict[str, Any] = {}
                for key, item in entry.items():
                    norm = str(key).lower()
                    if norm in _PROFILER_ALLOWED:
                        clean[norm] = _safe_text(_normalize_value(item))
                    else:
                        ignored.add(str(key))
                if clean:
                    result["sections"].setdefault(str(section), []).append(clean)
    result["ignored_keys"] = sorted(ignored)
    return result


# ---------------------------------------------------------------------------
# G-0223 / G-0224: crash and diagnostic reports


def _crash_reports(sources: Any) -> tuple[list[dict[str, Any]], list[str]]:
    reports: list[dict[str, Any]] = []
    warnings: list[str] = []
    for source in _iter_sources(sources):
        if isinstance(source, (str, bytes, bytearray, memoryview)):
            text = _as_text(source)
            if text.lstrip().startswith(("{", "[")):
                records, _ = _records(text)
                for record in records:
                    raw = record.get("__raw__") if "__raw__" in record else record
                    reports.append({**raw, "__source__": "ips"})
                continue
        try:
            records, stats = _records(source)
        except (OSError, ValueError) as exc:
            warnings.append(f"could not read report: {exc}")
            continue
        if stats["format"] == "plist":
            for record in records:
                reports.append({**record, "__source__": "plist"})
            continue
        text = _as_text(source)
        report: dict[str, Any] = {"__source__": "crash"}
        for line in text.splitlines():
            if ":" not in line:
                continue
            key, value = line.split(":", 1)
            norm = key.strip().lower().replace(" ", "_").replace("/", "_")
            if norm in {
                "process", "identifier", "version", "code_type", "exception_type",
                "exception_codes", "termination_reason", "date/time", "dat_time",
                "os_version", "bug_type", "incident_id", "app_version", "bundle_id",
            }:
                report[norm] = _safe_text(value.strip())
        if report:
            reports.append(report)
    return reports, warnings


def _report_identity(report: Mapping[str, Any]) -> tuple[str, str | None]:
    bundle = _text(
        _first(report, "bundle_id", "identifier", "bundleID", "bundle_identifier")
    )
    process = _text(_first(report, "process", "Process", "app_name", "AppName"))
    identity = bundle or process or "(unknown)"
    identity = _safe_text(identity) or "(unknown)"
    version = _text(_first(report, "version", "Version", "app_version", "CFBundleShortVersionString"))
    return identity, _safe_text(version)


def group_crash_reports(sources: Any, *, max_reports: int = MAX_ITEMS) -> dict[str, Any]:
    """Group application crash files (.crash/.ips) by bundle id and version."""
    reports, warnings = _crash_reports(sources)
    result: dict[str, Any] = {
        "kind": "crash_groups",
        "groups": [],
        "warnings": warnings,
    }
    grouped: dict[tuple[str, str | None], dict[str, Any]] = {}
    for report in reports[:max(0, int(max_reports))]:
        identity, version = _report_identity(report)
        group = grouped.setdefault(
            (identity, version),
            {
                "bundle_id": identity,
                "version": version,
                "count": 0,
                "exception_types": Counter(),
                "timestamps": [],
            },
        )
        group["count"] += 1
        exception = _text(_first(report, "exception_type", "exception", "Exception Type", "exceptionType"))
        if exception:
            group["exception_types"][_safe_text(exception) or "unknown"] += 1
        timestamp = _text(_first(report, "timestamp", "date/time", "date_time", "dateTime", "date"))
        if timestamp and len(group["timestamps"]) < 100:
            group["timestamps"].append(_safe_text(timestamp))
    result["truncated"] = len(reports) > max(0, int(max_reports))
    for group in grouped.values():
        group["exception_types"] = dict(sorted(group["exception_types"].items()))
        group["timestamps"].sort()
        result["groups"].append(group)
    result["groups"].sort(key=lambda item: (item["bundle_id"].casefold(), item["version"] or ""))
    result["reports"] = len(result["groups"])
    return result


def analyze_diagnostic_reports(sources: Any, *, max_reports: int = MAX_ITEMS) -> dict[str, Any]:
    """Summarize macOS diagnostic reports by bundle id, version and bug type."""
    reports, warnings = _crash_reports(sources)
    result: dict[str, Any] = {
        "kind": "diagnostic_reports",
        "by_bundle": {},
        "by_bug_type": {},
        "warnings": warnings,
    }
    bundles: dict[tuple[str, str | None], dict[str, Any]] = {}
    bug_types: Counter[str] = Counter()
    for report in reports[:max(0, int(max_reports))]:
        identity, version = _report_identity(report)
        key = (identity, version)
        entry = bundles.setdefault(
            key,
            {
                "bundle_id": identity,
                "version": version,
                "count": 0,
                "termination_reasons": Counter(),
                "os_versions": Counter(),
            },
        )
        entry["count"] += 1
        reason = _first(report, "termination_reason", "Termination Reason", "terminationReason")
        if reason:
            entry["termination_reasons"][_safe_text(_normalize_value(reason)) or "unknown"] += 1
        os_version = _first(report, "os_version", "OS Version", "osVersion")
        if os_version:
            entry["os_versions"][_safe_text(os_version) or "unknown"] += 1
        bug_type = _first(report, "bug_type", "Bug Type", "bugType")
        if bug_type is not None:
            bug_types[_safe_text(bug_type) or "unknown"] += 1
    result["truncated"] = len(reports) > max(0, int(max_reports))
    for entry in bundles.values():
        entry["termination_reasons"] = dict(sorted(entry["termination_reasons"].items()))
        entry["os_versions"] = dict(sorted(entry["os_versions"].items()))
    result["by_bundle"] = [
        bundles[key]
        for key in sorted(bundles, key=lambda item: (item[0].casefold(), item[1] or ""))
    ]
    result["by_bug_type"] = dict(sorted(bug_types.items()))
    return result


# ---------------------------------------------------------------------------
# G-0225: software update logs and preserved catalog


def parse_softwareupdate_log(source: Any, *, max_items: int = MAX_ITEMS) -> dict[str, Any]:
    """Parse exported software update history and a preserved update catalog."""
    records, stats = _records(source)
    result: dict[str, Any] = {
        "kind": "softwareupdate_log",
        "entries": [],
        "catalog": [],
        "warnings": [],
    }
    _merge_stats(result, stats)
    result["format"] = stats["format"]
    by_result: Counter[str] = Counter()
    for record in records:
        line = record.get("__line__")
        if line is not None:
            lowered = line.lower()
            outcome = next(
                (
                    name
                    for name in ("installed", "downloaded", "failed", "available", "skipped")
                    if name in lowered
                ),
                "observed",
            )
            version = _VERSION_RE.search(line)
            entry = {
                "timestamp": _safe_text(line.split(" ", 2)[0]) if line[:1].isdigit() else None,
                "product_id": _safe_text(
                    re.search(r"\b([A-Z]{2,}[A-Z0-9]*\d{4}-\d{3})\b", line).group(1)
                    if re.search(r"\b([A-Z]{2,}[A-Z0-9]*\d{4}-\d{3})\b", line)
                    else None
                ),
                "version": version.group(1) if version else None,
                "display_name": _safe_text(line.strip())[:200],
                "result": outcome,
            }
            result["entries"].append(entry)
            by_result[outcome] += 1
            continue
        products = _first(record, "Products", "products", "catalog")
        if isinstance(products, Mapping) and products:
            for product_id, product in products.items():
                if not isinstance(product, Mapping):
                    continue
                result["catalog"].append(
                    {
                        "product_id": _safe_text(product_id),
                        "version": _safe_text(
                            _first(product, "ProductVersion", "version", "Version")
                        ),
                        "display_name": _safe_text(
                            _first(product, "DisplayName", "displayName", "title")
                        ),
                        "update_type": _safe_text(
                            _first(product, "UpdateType", "updateType", "Type")
                        ),
                    }
                )
            continue
        entry = {
            "timestamp": _safe_text(_first(record, "timestamp", "time", "date", "eventTime")),
            "product_id": _safe_text(
                _first(record, "product_id", "productKey", "productId", "identifier")
            ),
            "version": _safe_text(_first(record, "version", "productVersion")),
            "display_name": _safe_text(_first(record, "displayName", "DisplayName", "name")),
            "result": _safe_text(_first(record, "result", "status", "outcome")) or "observed",
        }
        result["entries"].append(entry)
        by_result[entry["result"]] += 1
    result["entries"] = result["entries"][:max_items]
    result["catalog"] = sorted(
        result["catalog"][:max_items], key=lambda item: item["product_id"] or ""
    )
    result["by_result"] = dict(sorted(by_result.items()))
    return result
