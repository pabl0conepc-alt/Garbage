"""Bounded, deterministic, escaped export of anomaly/time series (ETAPA 003/T008).

This module closes the *exportar* capability for series.  It is pure: the
Python standard library only, no network, no subprocess, no database, no file
write, no scheduler, no wall-clock value and no execution of caller data.  A
serializer returns ``str`` (or ``bytes`` when asked); it never returns a file,
a stream or a handle.  :func:`exportar_result` is the only entry point that
wraps the rendered text in a result object, and its ``content`` is still just
text/bytes.

The input is any of the shapes used by the rest of the series domain:

* a list of event mappings (as returned by :func:`series_common.coerce_events`);
* a ``{"events": [...]}`` wrapper, JSON text or UTF-8/JSON bytes;
* a catalog dictionary from :mod:`garbage_intel.series_catalog` (its ``series``
  or ``catalog`` entries become rows);
* a single series mapping with ``series_id``, ``provenance`` and ``records``;
* a shared :class:`~garbage_intel.series_common.Result` carrying any of the
  above in ``data``/``payload``/``result``, or an exported JSON document in
  ``content``.

Guarantees
----------
``series_id`` and ``provenance`` travel with the export.  JSON uses sorted
keys and is byte-for-byte stable when its own output is exported again.  CSV
lets :mod:`csv` quote commas and newlines and prefixes spreadsheet-formula
cells with an apostrophe.  Markdown escapes record text before it is placed
in a table cell.  Every collection is capped (``MAX_EXPORT_ITEMS`` rows,
``MAX_COLUMNS`` columns, bounded cells and a byte ceiling); exceeding a cap
sets ``truncated=True`` rather than silently losing data.  People/account
fields are omitted.  No causal or attribution claim is made.

The shared contract is bound when ``series_common`` is on disk and falls back
to minimal local equivalents otherwise, so this module remains testable in
isolation during staged integration.  See ``docs/SERIES_EXPORT.md``.
"""

from __future__ import annotations

import csv
import hashlib
import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from io import StringIO
from typing import Any

__all__ = [
    "FORMAT_VERSION",
    "FORMATS",
    "SUPPORTED_FORMATS",
    "DEFAULT_MAX_RECORDS",
    "MAX_RECORDS",
    "MAX_COLUMNS",
    "MAX_BYTES",
    "MAX_CELL_TEXT",
    "ValidationError",
    "SeriesLimitError",
    "Result",
    "ExportResult",
    "validate_format",
    "canonical_cell",
    "csv_cell",
    "escape_markdown",
    "exportar",
    "export_series",
    "serialize",
    "to_json",
    "to_csv",
    "to_markdown",
    "to_md",
    "export",
    "exportar_result",
    "export_result",
]


# ---------------------------------------------------------------------------
# Shared contract bindings (with staged-integration fallbacks).
# ---------------------------------------------------------------------------

try:  # pragma: no cover - the branch depends on integration timing
    from . import series_common as _common
except ImportError:  # pragma: no cover
    _common = None


class _FallbackValidationError(ValueError):
    """Invalid export argument (bad format, bad limit, bad source type)."""


class _FallbackSeriesLimitError(_FallbackValidationError):
    """An explicit bound was exceeded (only raised when ``strict=True``)."""

    code = "SERIES_LIMIT_EXCEEDED"

    def __init__(self, kind: str, value: int, limit: int, detail: str = "") -> None:
        self.kind = kind
        self.value = value
        self.limit = limit
        self.detail = detail
        message = f"{kind} limit exceeded: {value} > {limit}"
        super().__init__(f"{message} ({detail})" if detail else message)


@dataclass
class _FallbackResult:
    valid: bool = True
    issues: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    totals: dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return {
            "valid": bool(self.valid),
            "issues": list(self.issues),
            "notes": list(self.notes),
            "totals": dict(self.totals),
        }


ValidationError = getattr(_common, "ValidationError", None) or _FallbackValidationError
SeriesLimitError = getattr(_common, "SeriesLimitError", None) or _FallbackSeriesLimitError
Result = getattr(_common, "Result", None) or _FallbackResult

_COERCE = getattr(_common, "coerce_events", None)
_VALIDATE = getattr(_common, "validate_events", None)
_SERIES_ID = getattr(_common, "series_id", None)
_CANONICAL = getattr(_common, "canonical", None)

FORMAT_VERSION = 1
FORMATS = ("json", "csv", "markdown")
SUPPORTED_FORMATS = FORMATS
DEFAULT_MAX_RECORDS = getattr(_common, "MAX_EXPORT_ITEMS", 2_000)
MAX_RECORDS = DEFAULT_MAX_RECORDS
MAX_COLUMNS = 64
MAX_CELL_TEXT = getattr(_common, "MAX_FIELD_TEXT", 240)
MAX_BYTES = 4 * 1024 * 1024
MAX_ISSUES = 100

TRUNCATION_MARK = "… [truncated]"
_CONTROL_CHARS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_FORMULA_PREFIXES = ("=", "+", "-", "@")

# Names that identify people or accounts; never copied into an export.
_PEOPLE_FIELDS = frozenset(
    {
        "author", "committer", "tagger", "name", "full_name", "fullname",
        "display_name", "nickname", "email", "e_mail", "email_address", "mail",
        "user", "username", "user_name", "user_id", "login", "actor",
        "actor_name", "owner", "owner_id", "who", "contact", "author_name",
        "author_email", "author_id", "committer_name", "committer_email",
        "created_by", "updated_by", "modified_by", "password", "token", "api_key",
    }
)

def _people_key(name: Any) -> str:
    """Normalise a field name so ``EmailAddress`` matches ``email_address``."""
    return re.sub(r"[^a-z0-9]", "", str(name).casefold())


_PEOPLE_KEYS = frozenset(_people_key(name) for name in _PEOPLE_FIELDS)


_STANDARD_NOTES = (
    "Offline only: no network, subprocess, execution or file write occurred.",
    "No people or account fields are exported; no attribution is inferred.",
    "Exported records describe supplied observations, not causes.",
)


# ---------------------------------------------------------------------------
# Small deterministic helpers (public so callers can reuse the escaping rules).
# ---------------------------------------------------------------------------


def _clean_text(value: Any, limit: int = MAX_CELL_TEXT) -> str:
    """Return safe text for a cell: control characters removed, CR unified."""
    if value is None:
        return ""
    if isinstance(value, bytes):
        text = bytes(value).decode("utf-8", "replace")
    elif isinstance(value, str):
        text = value
    elif isinstance(value, bool):
        text = "true" if value else "false"
    elif isinstance(value, (int, float)):
        text = str(value)
    elif isinstance(value, Mapping):
        text = canonical_cell(value)
    elif isinstance(value, (list, tuple, set, frozenset)):
        text = canonical_cell(value)
    else:
        text = str(value)
    text = _CONTROL_CHARS.sub("", text).replace("\r\n", "\n").replace("\r", "\n")
    if len(text) > limit:
        return text[:limit] + TRUNCATION_MARK
    return text


def canonical_cell(value: Any) -> str:
    """Deterministic JSON text for an arbitrary value (shared canonical form)."""
    if _CANONICAL is not None:
        try:
            return _CANONICAL(value)
        except (TypeError, ValueError, RecursionError):
            pass
    return json.dumps(
        _jsonable(value), sort_keys=True, separators=(",", ":"), ensure_ascii=True, default=str
    )


def _stable_key(value: Any) -> str:
    """Hash-seed-independent ordering key for an already JSON-ready value."""
    try:
        return json.dumps(value, sort_keys=True, separators=(",", ":"),
                          ensure_ascii=True, default=str)
    except (TypeError, ValueError, RecursionError):  # pragma: no cover - defensive
        return str(value)


def _jsonable(value: Any) -> Any:
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value).hex()
    if isinstance(value, Mapping):
        return {str(key): _jsonable(item) for key, item in sorted(value.items(), key=lambda row: str(row[0]))}
    if isinstance(value, (set, frozenset)):
        return sorted((_jsonable(item) for item in value), key=_stable_key)
    if isinstance(value, (list, tuple)):
        return [_jsonable(item) for item in value]
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return str(value)


def _scrub(value: Any) -> Any:
    """Return a detached JSON-ready copy of a value (no people fields)."""
    if isinstance(value, Mapping):
        return {
            str(key): _scrub(item)
            for key, item in sorted(value.items(), key=lambda row: str(row[0]))
            if _people_key(key) not in _PEOPLE_KEYS
        }
    if isinstance(value, (list, tuple)):
        return [_scrub(item) for item in value]
    if isinstance(value, (set, frozenset)):
        return sorted((_scrub(item) for item in value), key=_stable_key)
    if isinstance(value, (bytes, bytearray, memoryview)):
        return {"__bytes__": bytes(value).hex()}
    if isinstance(value, (str, int, bool)) or value is None:
        return value
    if isinstance(value, float):
        return value if value == value and value not in (float("inf"), float("-inf")) else str(value)
    return str(value)


def _clip_text(value: Any, limit: int) -> tuple[Any, bool]:
    """Bound every string cell, preserving JSON types; report any clipping."""
    if isinstance(value, str):
        if len(value) > limit:
            return _clean_text(value, limit), True
        return value, False
    if isinstance(value, Mapping):
        result: dict[str, Any] = {}
        clipped = False
        for key, item in value.items():
            result[key], hit = _clip_text(item, limit)
            clipped = clipped or hit
        return result, clipped
    if isinstance(value, (list, tuple)):
        items = []
        clipped = False
        for item in value:
            new_item, hit = _clip_text(item, limit)
            items.append(new_item)
            clipped = clipped or hit
        return items, clipped
    return value, False


def csv_cell(value: Any) -> str:
    """Guard a cell against spreadsheet formula injection.

    A leading ``=``, ``+``, ``-``, ``@``, tab or carriage return is prefixed
    with an apostrophe even when preceded by any Unicode whitespace (including
    a non-breaking space).  Commas and newlines are left for :mod:`csv` to
    quote, so the value remains readable.
    """
    text = _clean_text(value)
    if text[:1] in ("\t", "\r"):
        return "'" + text
    if text.lstrip()[:1] in _FORMULA_PREFIXES:
        return "'" + text
    return text


def escape_markdown(value: Any) -> str:
    """Escape record text before it is placed in a Markdown table cell."""
    text = _clean_text(value)
    text = text.replace("\\", "\\\\")
    for char in ("|", "`", "*", "_", "<", ">", "[", "]"):
        text = text.replace(char, "\\" + char)
    return text.replace("\n", "<br>")


def _header_cell(value: Any) -> str:
    """Escape a column name without mangling its underscores.

    Caller-supplied column names are rendered as Markdown cells too, so the
    same hostile characters as record text must be escaped. Only ``_`` is
    preserved so generated names such as ``series_id`` stay readable.
    """
    text = _clean_text(value)
    text = text.replace("\\", "\\\\")
    for char in ("|", "`", "*", "<", ">", "[", "]"):
        text = text.replace(char, "\\" + char)
    return text.replace("\n", "<br>")


def validate_format(format: Any) -> str:
    """Normalise a format name; an unknown name raises ``ValidationError``."""
    if not isinstance(format, str):
        raise ValidationError("format must be a string")
    name = format.strip().casefold()
    if name == "md":
        name = "markdown"
    if name not in FORMATS:
        raise ValidationError(f"unknown export format: {format}")
    return name


def _bounded_int(value: Any, label: str, minimum: int, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{label} must be an integer")
    if value < minimum:
        raise ValueError(f"{label} must be >= {minimum}")
    if value > maximum:
        raise SeriesLimitError("bytes" if label == "max_bytes" else "events", value, maximum, label)
    return value


def _stable_id(value: Any) -> str:
    return hashlib.sha256(canonical_cell(value).encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------------
# Input coercion: accept every series-domain shape without mutating it.
# ---------------------------------------------------------------------------


def _as_mapping(value: Any) -> dict[str, Any] | None:
    if isinstance(value, Mapping):
        return dict(value)
    as_dict = getattr(value, "as_dict", None)
    if not callable(as_dict):
        return None
    try:
        converted = as_dict()
    except Exception:
        return None
    if not isinstance(converted, Mapping):
        return None
    result = dict(converted)
    # A shared Result fixes valid/issues/notes/totals but downstream modules
    # attach their payload as a plain attribute. Keep those public slots too.
    for name in ("data", "payload", "result", "records", "events", "series", "content"):
        if name not in result:
            attached = getattr(value, name, None)
            if attached is not None:
                result[name] = attached
    return result


def _meta_from(mapping: Mapping[str, Any]) -> dict[str, Any]:
    meta: dict[str, Any] = {"truncated": False, "series_id": "", "provenance": None}
    totals = mapping.get("totals")
    if isinstance(totals, Mapping):
        meta["truncated"] = bool(totals.get("truncated", False))
    meta["truncated"] = meta["truncated"] or bool(mapping.get("truncated", False))
    identifier = mapping.get("series_id")
    if isinstance(identifier, str) and identifier.strip():
        meta["series_id"] = identifier.strip()
    if "provenance" in mapping:
        meta["provenance"] = mapping["provenance"]
    return meta


def _merge_meta(target: dict[str, Any], other: dict[str, Any]) -> None:
    target["truncated"] = bool(target["truncated"] or other["truncated"])
    if not target["series_id"]:
        target["series_id"] = other["series_id"]
    if target["provenance"] is None:
        target["provenance"] = other["provenance"]


def _pick_source(data: Any, meta: dict[str, Any], depth: int = 0) -> Any:
    """Find the record-carrying value inside ``data`` and collect metadata."""
    if depth > 4:
        return data
    if isinstance(data, (str, bytes, bytearray, memoryview)):
        raw = data if isinstance(data, str) else bytes(data).decode("utf-8", "replace")
        if not raw.strip():
            return []
        try:
            parsed = json.loads(raw)
        except (ValueError, TypeError):
            return [line for line in raw.splitlines() if line.strip()]
        _merge_meta(meta, _meta_from(parsed)) if isinstance(parsed, Mapping) else None
        return _pick_source(parsed, meta, depth + 1)
    mapping = _as_mapping(data)
    if mapping is None:
        if isinstance(data, (list, tuple)):
            return list(data)
        raise ValidationError(
            f"series data must be a mapping, a sequence, JSON text or bytes, not {type(data).__name__}"
        )
    _merge_meta(meta, _meta_from(mapping))
    for key in ("records", "events", "series", "catalog", "entries", "rows",
                "data", "payload", "result"):
        nested = mapping.get(key)
        if isinstance(nested, (list, tuple)):
            return list(nested)
        if isinstance(nested, Mapping) and nested:
            return _pick_source(nested, meta, depth + 1)
        if isinstance(nested, (str, bytes, bytearray)) and nested:
            return _pick_source(nested, meta, depth + 1)
    content = mapping.get("content")
    if isinstance(content, (str, bytes, bytearray)):
        return _pick_source(content, meta, depth + 1)
    return mapping


def _coerce(source: Any) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Return canonical records plus the coercion report (issues/totals)."""
    if isinstance(source, Mapping) and "events" not in source:
        # A single event mapping, not a wrapper: keep it as one row.
        source = [source]
    if _COERCE is not None and _VALIDATE is not None:
        try:
            report = _VALIDATE(source)
            records = _COERCE(source)
        except (TypeError, ValueError, RecursionError) as exc:
            raise ValidationError(f"series data could not be coerced: {exc}") from exc
        reported = _as_mapping(report) or {}
        totals = dict(reported.get("totals") or {})
        issues = list(reported.get("issues") or [])
        notes = list(reported.get("notes") or [])
        if not isinstance(records, list):
            records = list(records or [])
        return records, {"totals": totals, "issues": issues, "notes": notes}
    # Local fallback used only before series_common is integrated.
    if isinstance(source, Mapping) and "events" in source:
        source = source["events"]
    if isinstance(source, (str, bytes, bytearray, memoryview)):
        raw = source if isinstance(source, str) else bytes(source).decode("utf-8", "replace")
        try:
            parsed = json.loads(raw)
        except (ValueError, TypeError):
            parsed = [line for line in raw.splitlines() if line.strip()]
        source = parsed.get("events", []) if isinstance(parsed, Mapping) else parsed
    if not isinstance(source, (list, tuple)):
        raise ValidationError("series data must be a sequence of event mappings")
    records: list[dict[str, Any]] = []
    skipped = 0
    for item in source:
        if not isinstance(item, Mapping):
            skipped += 1
            continue
        records.append(_scrub(item))
    return records, {"totals": {"events": len(records), "skipped": skipped, "truncated": False},
                     "issues": [], "notes": []}


def _derive_series_id(records: list[dict[str, Any]]) -> str:
    if _SERIES_ID is not None:
        try:
            value = _SERIES_ID(records)
            if isinstance(value, str) and value:
                return value
        except (TypeError, ValueError, RecursionError):
            pass
    return _stable_id(records)


# ---------------------------------------------------------------------------
# Export result: a Result-compatible object that carries rendered content.
# ---------------------------------------------------------------------------


@dataclass
class ExportResult:
    """Rendered export plus its bounded result metadata.

    ``content`` is always ``str`` or ``bytes``.  ``truncated`` is set when a
    row, column, text or byte ceiling was reached.  ``result`` is the shared
    :class:`series_common.Result` describing coercion, for callers that want
    the usual ``valid``/``issues``/``notes``/``totals`` surface.
    """

    format: str
    content: str | bytes
    series_id: str = ""
    provenance: Any = None
    columns: tuple[str, ...] = ()
    row_count: int = 0
    truncated: bool = False
    valid: bool = True
    issues: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    totals: dict[str, Any] = field(default_factory=dict)
    result: Any = None

    def as_dict(self) -> dict[str, Any]:
        """Return a detached, JSON-ready copy (``content`` stays text/bytes)."""
        return {
            "format": self.format,
            "content": self.content,
            "series_id": self.series_id,
            "provenance": _scrub(self.provenance),
            "columns": list(self.columns),
            "row_count": self.row_count,
            "truncated": bool(self.truncated),
            "valid": bool(self.valid),
            "issues": list(self.issues),
            "notes": list(self.notes),
            "totals": dict(self.totals),
        }

    to_dict = as_dict


# ---------------------------------------------------------------------------
# Rendering.
# ---------------------------------------------------------------------------


def _build(
    data: Any,
    format: Any,
    *,
    columns: Sequence[Any] | None,
    max_records: int,
    max_columns: int,
    max_bytes: int,
    max_text: int,
    strict: bool,
    as_bytes: bool,
) -> ExportResult:
    fmt = validate_format(format)
    max_records = _bounded_int(max_records, "max_records", 1, DEFAULT_MAX_RECORDS)
    max_columns = _bounded_int(max_columns, "max_columns", 1, MAX_COLUMNS)
    max_bytes = _bounded_int(max_bytes, "max_bytes", 1, MAX_BYTES)
    max_text = _bounded_int(max_text, "max_text", 1, getattr(_common, "MAX_TEXT", 100_000))

    meta: dict[str, Any] = {"truncated": False, "series_id": "", "provenance": None}
    source = _pick_source(data, meta)
    records, report = _coerce(source)
    # Events may carry person/account fields supplied by the caller. The
    # export contract never copies them, including as raw record content.
    records = [_scrub(record) if isinstance(record, Mapping) else {"index": index, "value": _scrub(record)}
               for index, record in enumerate(records)]
    # Cell bounds apply to every format, including JSON, and clipping a cell
    # is a truncation that must be reported rather than silently absorbed.
    clipped_records: list[Any] = []
    text_clipped = False
    for record in records:
        clipped, hit = _clip_text(record, max_text)
        clipped_records.append(clipped)
        text_clipped = text_clipped or hit
    records = clipped_records
    totals = dict(report.get("totals") or {})
    raw_issues = [str(item) for item in report.get("issues", [])]
    raw_notes = [str(item) for item in report.get("notes", [])]
    issues = raw_issues[:MAX_ISSUES]
    notes = raw_notes[:MAX_ISSUES]
    report_clipped = len(raw_issues) > MAX_ISSUES or len(raw_notes) > MAX_ISSUES
    truncated = bool(meta["truncated"] or totals.get("truncated", False)
                     or text_clipped or report_clipped)

    if len(records) > max_records:
        truncated = True
        if strict:
            raise SeriesLimitError("events", len(records), max_records, "export rows")
        records = records[:max_records]

    provenance = meta["provenance"]
    if provenance is None and isinstance(source, Mapping):
        provenance = source.get("provenance")
    if provenance is None and records:
        first = records[0]
        if isinstance(first, Mapping) and "provenance" in first:
            provenance = first["provenance"]
    provenance = _scrub(provenance) if provenance is not None else None
    if provenance is not None:
        provenance, prov_clipped = _clip_text(provenance, max_text)
        truncated = bool(truncated or prov_clipped)
    series_id = meta["series_id"] or _derive_series_id(records)
    if len(series_id) > max_text:  # rendered as a cell in CSV/Markdown
        truncated = True

    names: list[str] = []
    if columns is not None:
        if isinstance(columns, (str, bytes)) or not isinstance(columns, Sequence):
            raise ValidationError("columns must be a sequence of names")
        names = [str(name) for name in columns]
    else:
        for record in records:
            if isinstance(record, Mapping):
                names.extend(str(name) for name in record)
    derived = [
        name for name in dict.fromkeys(names)
        if name and _people_key(name) not in _PEOPLE_KEYS and name not in ("series_id", "content")
    ]
    if len(derived) > max_columns:
        truncated = True
    names = derived[:max_columns]
    if provenance is not None and "provenance" not in names:
        names.insert(0, "provenance")
    names.insert(0, "series_id")
    columns_out = tuple(names[: max_columns + 2])

    payload = {
        "format": "series-export",
        "format_version": FORMAT_VERSION,
        "series_id": series_id,
        "provenance": provenance,
        "columns": list(columns_out),
        "records": records,
        "totals": {"events": len(records), "exported": len(records),
                   "columns": len(columns_out), "truncated": truncated},
        "truncated": truncated,
    }

    def render(selected: list[dict[str, Any]], cut: bool) -> str:
        current = dict(payload)
        current["records"] = selected
        current["totals"] = dict(payload["totals"], events=len(selected), exported=len(selected),
                                 truncated=bool(payload["truncated"] or cut))
        current["truncated"] = bool(payload["truncated"] or cut)
        if fmt == "json":
            return json.dumps(current, ensure_ascii=False, sort_keys=True, indent=2) + "\n"
        rows = [[_clean_text(record.get(name), max_text) for name in columns_out]
                for record in selected] if selected else []
        if fmt == "csv":
            buffer = StringIO()
            writer = csv.writer(buffer, lineterminator="\n")
            writer.writerow([csv_cell(name) for name in columns_out])
            for record in selected:
                writer.writerow([
                    csv_cell(_cell_for(record, name, series_id, provenance))
                    for name in columns_out
                ])
            content = buffer.getvalue()
        else:  # markdown
            lines = ["| " + " | ".join(_header_cell(name) for name in columns_out) + " |",
                     "| " + " | ".join("---" for _ in columns_out) + " |"]
            for record in selected:
                lines.append("| " + " | ".join(
                    escape_markdown(_cell_for(record, name, series_id, provenance))
                    for name in columns_out
                ) + " |")
            content = "\n".join(lines) + "\n"
        if cut:
            content += f"> TRUNCATED: output bounded to {len(selected)} row(s).\n"
        return content

    rows = payload["records"]
    content = render(rows, truncated)
    if len(content.encode("utf-8")) > max_bytes:
        truncated = True
        if strict:
            raise SeriesLimitError("bytes", len(content.encode("utf-8")), max_bytes, "export bytes")
        low, high = 0, len(rows)
        while low < high:
            middle = (low + high + 1) // 2
            if len(render(rows[:middle], True).encode("utf-8")) <= max_bytes:
                low = middle
            else:
                high = middle - 1
        content = render(rows[:low], True)
        rows = rows[:low]
        if len(content.encode("utf-8")) > max_bytes:
            raise SeriesLimitError("bytes", len(content.encode("utf-8")), max_bytes, "empty export")

    if as_bytes:
        content = content.encode("utf-8")

    all_notes = list(notes) + list(_STANDARD_NOTES)
    if truncated:
        all_notes.append("TRUNCATED: at least one export bound was reached; output is a bounded view.")
    full_totals = dict(totals)
    full_totals.update({
        "exported": len(rows), "columns": len(columns_out),
        "export_bytes": len(content.encode("utf-8") if isinstance(content, str) else content),
        "truncated": truncated,
    })
    contract = None
    try:
        contract = Result(valid=not issues, issues=list(issues), notes=list(all_notes),
                          totals=dict(full_totals))
    except TypeError:
        contract = None
    return ExportResult(
        format=fmt, content=content, series_id=series_id, provenance=provenance,
        columns=columns_out, row_count=len(rows), truncated=truncated,
        valid=not issues, issues=issues, notes=all_notes, totals=full_totals,
        result=contract,
    )


def _cell_for(record: Any, name: str, series_id: str, provenance: Any) -> Any:
    """Read one cell, falling back to the series-level series_id/provenance."""
    value = record.get(name) if isinstance(record, Mapping) else None
    if value is None or value == "":
        if name == "series_id":
            return series_id
        if name == "provenance" and provenance is not None:
            return canonical_cell(provenance)
    return value if value is not None else ""


def _serialise(data: Any, format: Any, kwargs: dict[str, Any]) -> str | bytes:
    return _build(data, format, **kwargs).content


def exportar(
    data: Any,
    format: str = "json",
    *,
    fmt: str | None = None,
    columns: Sequence[Any] | None = None,
    max_records: int = DEFAULT_MAX_RECORDS,
    max_columns: int = MAX_COLUMNS,
    max_bytes: int = MAX_BYTES,
    max_text: int = 100_000,
    strict: bool = False,
    as_bytes: bool = False,
) -> str | bytes:
    """Render ``data`` as deterministic text; no file or network is touched.

    Supported formats: ``json``, ``csv`` and ``markdown`` (``md`` alias).  An
    unknown format raises :class:`ValidationError`.  Rows, columns, cell text
    and output bytes are capped; exceeding a cap marks the export truncated
    (or raises :class:`SeriesLimitError` when ``strict=True``).
    """
    chosen = fmt if fmt is not None else format
    return _serialise(
        data, chosen,
        {"columns": columns, "max_records": max_records, "max_columns": max_columns,
         "max_bytes": max_bytes, "max_text": max_text, "strict": strict, "as_bytes": as_bytes},
    )


export_series = exportar
serialize = exportar
export = exportar


def exportar_result(
    data: Any,
    format: str = "json",
    *,
    fmt: str | None = None,
    columns: Sequence[Any] | None = None,
    max_records: int = DEFAULT_MAX_RECORDS,
    max_columns: int = MAX_COLUMNS,
    max_bytes: int = MAX_BYTES,
    max_text: int = 100_000,
    strict: bool = False,
    as_bytes: bool = False,
) -> ExportResult:
    """Like :func:`exportar` but return :class:`ExportResult` metadata.

    ``result.content`` is still only ``str``/``bytes``; ``result.truncated``,
    ``result.totals`` and ``result.result`` (the shared ``Result``) describe the
    bounded coercion and rendering.
    """
    chosen = fmt if fmt is not None else format
    return _build(
        data, chosen,
        columns=columns, max_records=max_records, max_columns=max_columns,
        max_bytes=max_bytes, max_text=max_text, strict=strict, as_bytes=as_bytes,
    )


export_result = exportar_result


def to_json(data: Any, **kwargs: Any) -> str | bytes:
    """Export as sorted-key JSON text (``as_bytes=True`` returns UTF-8 bytes)."""
    kwargs.setdefault("format", "json")
    return exportar(data, **kwargs)


def to_csv(data: Any, **kwargs: Any) -> str | bytes:
    """Export as CSV with quoted commas/newlines and formula-safe cells."""
    kwargs.setdefault("format", "csv")
    return exportar(data, **kwargs)


def to_markdown(data: Any, **kwargs: Any) -> str | bytes:
    """Export as an escaped Markdown table."""
    kwargs.setdefault("format", "markdown")
    return exportar(data, **kwargs)


to_md = to_markdown
