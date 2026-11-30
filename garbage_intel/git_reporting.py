"""Offline explanation, export, reporting and tracking for Git-domain snapshots.

This module closes the ``explicar``, ``exportar``, ``gerar relatorio`` and
``acompanhar`` verbs for the offline Git domain. It is deliberately bounded and
self-contained: Python standard library only, no subprocess, no network, no
webhooks, no scheduler, no execution of input and no wall-clock values in its
output (so results are reproducible byte for byte). It never mutates the
caller's data.

The four entry points share a single, tolerant "snapshot" shape - a mapping
with any of these optional keys::

    root          source root label (a stable id is emitted, never the raw path)
    objects       mapping of object id -> bytes or -> mapping of object fields
    refs          mapping of reference name -> object id
    packed_refs   mapping of packed reference name -> object id
    packs         mapping of pack id -> bytes or -> mapping of pack fields
    issues        list of mappings with ``code``/``reason_code``, ``subject``
                  and ``detail``
    totals        mapping of counter name -> number
    notes         list of strings recorded by upstream analysis
    valid         boolean validation outcome
    changes       list of change mappings (used by :func:`explain_git`)

A ``Result`` from ``validate_git`` or ``verify_git_integrity`` (which exposes
``as_dict()``) is therefore accepted directly. A ``GitSource`` is accepted via
``coerce_source`` when ``git_model`` is available.

Every statement carries a *reason code* (why the statement exists) and
*provenance* (which supplied artifact and field it came from). Statements are
strictly descriptive of what was supplied: they never assert that one thing
caused another. People and username fields are omitted everywhere.

When ``git_model`` is present its ``ValidationError``, ``GitLimitError`` and
``coerce_source`` are reused; local equivalents keep the module usable before
that dependency is integrated. See ``docs/GIT_REPORTING.md``.
"""

from __future__ import annotations

import csv
import hashlib
import html
import json
import re
from collections.abc import Mapping, Sequence
from io import StringIO
from typing import Any

try:  # Prefer the shared contract when it is on disk; fall back standalone.
    from .git_model import (  # type: ignore
        GitLimitError,
        ValidationError,
        coerce_source,
    )
except Exception:  # pragma: no cover - used until git_model is integrated
    class ValidationError(ValueError):
        """Invalid request (bad format, unknown section, bad limit)."""

    class GitLimitError(ValueError):
        """A configured bound would be exceeded."""

    def coerce_source(source: Any) -> Any:  # type: ignore[misc]
        return source


__all__ = [
    "FORMAT_VERSION",
    "SECTIONS",
    "FORMATS",
    "REASON_CODES",
    "ValidationError",
    "GitLimitError",
    "canonical",
    "stable_id",
    "parse_sections",
    "explain_git",
    "export_git",
    "git_report_sections",
    "track_git",
]

FORMAT_VERSION = 1

# Bounds. Every collection is capped before rendering so no output can grow
# without limit, irrespective of the size of the supplied snapshot.
MAX_STATEMENTS = 200
MAX_ROWS = 500
MAX_COLUMNS = 64
MAX_ITEMS = 256
MAX_TEXT_CHARS = 2000
MAX_SECTION_ITEMS = 100
MAX_TRACK_CHANGES = 500

TRUNCATION_MARK = "… [truncated]"
_CONTROL_CHARS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

SECTIONS = (
    "summary",
    "methodology",
    "objects",
    "refs",
    "packs",
    "integrity",
    "changes",
    "limitations",
)
FORMATS = ("json", "jsonl", "csv", "markdown", "html")

# Only these reason codes are ever emitted by this module. Each explains *why*
# a statement or change exists, never what produced it.
REASON_CODES = {
    "SOURCE_ROOT_SUPPLIED": "A source root label was present in the supplied snapshot.",
    "OBJECT_PRESENT": "An object entry was present in the supplied snapshot.",
    "OBJECT_FIELD_MISSING": "An object entry lacked an expected field.",
    "REF_PRESENT": "A reference was present in the supplied snapshot.",
    "PACK_PRESENT": "A pack entry was present in the supplied snapshot.",
    "ISSUE_RECORDED": "An issue was recorded in the supplied snapshot.",
    "TOTAL_RECORDED": "A counter was recorded in the supplied snapshot.",
    "VALIDATION_PASSED": "A validation result reported valid=true.",
    "VALIDATION_FAILED": "A validation result reported valid=false.",
    "CHANGE_OBSERVED": "A difference was observed between supplied snapshots.",
    "NO_CAUSAL_INFERENCE": "Statements are descriptive only; no causality is inferred.",
    "PEOPLE_FIELDS_OMITTED": "People and username fields were omitted from the output.",
    "OUTPUT_BOUNDED": "Output was bounded to the configured limits.",
    "MALFORMED_INPUT": "A malformed entry was recorded as an issue instead of being executed.",
    "METHOD_FROM_SUPPLIED_DATA": "Method text was generated only from the supplied snapshot.",
}

# Keys that identify people or accounts. Git commits carry author/committer
# names and e-mails; these are never copied into an output.
_PEOPLE_FIELDS = frozenset({
    "author", "committer", "tagger", "name", "email", "e_mail", "user",
    "username", "user_name", "login", "actor", "owner", "who", "contact",
    "author_name", "author_email", "committer_name", "committer_email",
    "tagger_name", "tagger_email", "full_name", "display_name",
})

# Causal language must never appear in an explanatory statement. The test
# suite asserts this; keeping the list here documents the contract.
_CAUSAL_WORDS = (
    "caused", "because", "led to", "leads to", "due to", "triggered",
    "resulted", "therefore", "consequently", "as a result", "implies",
)

_FORMULA_PREFIXES = ("=", "+", "-", "@")


# ---------------------------------------------------------------------------
# Small shared helpers
# ---------------------------------------------------------------------------


def _canonical_text(value: Any) -> str:
    """JSON text of the canonical form (no dependence on hash seed or key order)."""
    return json.dumps(
        _canonical(value), ensure_ascii=False, sort_keys=True,
        separators=(",", ":"), default=str,
    )


def _ordered(values: Any) -> list[Any]:
    """Turn a set/frozenset into a deterministically ordered list.

    ``set`` iteration order depends on ``PYTHONHASHSEED``; sorting by the
    canonical JSON text of each member makes the result reproducible across
    processes. The sort key is itself canonical, so sets of sets are safe too.
    """
    return sorted(values, key=_canonical_text)


def _canonical(value: Any) -> Any:
    """Return a JSON-canonical copy (sorted mapping keys, order kept for lists)."""
    if isinstance(value, Mapping):
        return {str(k): _canonical(value[k]) for k in sorted(value, key=str)}
    if isinstance(value, (list, tuple)):
        return [_canonical(item) for item in value]
    if isinstance(value, (set, frozenset)):
        return [_canonical(item) for item in _ordered(value)]
    if isinstance(value, (bytes, bytearray, memoryview)):
        return {"__bytes__": bytes(value).hex()}
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return {"__repr__": repr(value)}


def canonical(value: Any) -> Any:
    """Public canonical form; deterministic and independent of input order."""
    return _canonical(value)


def stable_id(value: Any) -> str:
    """Stable SHA-256 identifier for any JSON-serialisable value."""
    encoded = _canonical_text(value).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _as_mapping(value: Any) -> dict[str, Any]:
    if isinstance(value, Mapping):
        return dict(value)
    as_dict = getattr(value, "as_dict", None)
    if callable(as_dict):
        try:
            result = as_dict()
            if isinstance(result, Mapping):
                return dict(result)
        except Exception:
            pass
    if hasattr(value, "__dict__"):
        return {k: v for k, v in vars(value).items() if not k.startswith("_")}
    return {}


def _coerce(value: Any) -> dict[str, Any]:
    """Normalise a source/snapshot through ``coerce_source`` when available."""
    if value is None:
        return {}
    try:
        return _as_mapping(coerce_source(value))
    except Exception:
        return _as_mapping(value)


def _clean_text(value: Any, limit: int = MAX_TEXT_CHARS) -> str:
    if isinstance(value, (set, frozenset)):
        # A raw repr()/str() of a set follows hash-seed-dependent iteration
        # order; render its canonical JSON form instead.
        value = _canonical_text(value)
    text = "" if value is None else str(value)
    text = _CONTROL_CHARS.sub(" ", text)
    if len(text) > limit:
        return text[:limit] + TRUNCATION_MARK
    return text


def _scrub(value: Any) -> Any:
    """Recursively drop people/username fields and bound nested collections."""
    if isinstance(value, Mapping):
        result: dict[str, Any] = {}
        for key in sorted(value, key=str):
            name = str(key)
            if name.casefold() in _PEOPLE_FIELDS:
                continue
            result[name] = _scrub(value[key])
            if len(result) >= MAX_ITEMS:
                break
        return result
    if isinstance(value, (list, tuple)):
        return [_scrub(item) for item in list(value)[:MAX_ITEMS]]
    if isinstance(value, (set, frozenset)):
        return [_scrub(item) for item in _ordered(value)[:MAX_ITEMS]]
    if isinstance(value, (bytes, bytearray, memoryview)):
        return {"__bytes__": bytes(value).hex()}
    if isinstance(value, str):
        return _clean_text(value)
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    return _clean_text(value)


def _bounded(items: Sequence[Any], limit: int) -> tuple[list[Any], bool]:
    items = list(items)
    if len(items) <= limit:
        return items, False
    return items[:limit], True


def _bounded_int(value: Any, name: str, low: int, high: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValidationError(f"{name} must be an integer")
    if value < low or value > high:
        raise ValidationError(f"{name} must be between {low} and {high}")
    return value


def _issue(code: str, subject: str, detail: str = "") -> dict[str, str]:
    code = _clean_text(code, 120) or "MALFORMED_INPUT"
    if code not in REASON_CODES:
        code = "MALFORMED_INPUT"
    return {
        "reason_code": code,
        "subject": stable_id(subject),
        "detail": _clean_text(detail, 400),
    }


def _object_entries(snapshot: Mapping[str, Any]) -> dict[str, Any]:
    raw = snapshot.get("objects") or {}
    if not isinstance(raw, Mapping):
        return {}
    return dict(raw)


def _ref_entries(snapshot: Mapping[str, Any], key: str = "refs") -> dict[str, Any]:
    raw = snapshot.get(key) or {}
    if not isinstance(raw, Mapping):
        return {}
    return dict(raw)


def _pack_entries(snapshot: Mapping[str, Any]) -> dict[str, Any]:
    raw = snapshot.get("packs") or {}
    if not isinstance(raw, Mapping):
        return {}
    return dict(raw)


def _issue_entries(snapshot: Mapping[str, Any]) -> list[Any]:
    raw = snapshot.get("issues") or []
    if isinstance(raw, (list, tuple)):
        return list(raw)
    return []


def _note_entries(snapshot: Mapping[str, Any]) -> list[str]:
    raw = snapshot.get("notes") or []
    if isinstance(raw, (list, tuple)):
        return [_clean_text(item, 400) for item in raw if isinstance(item, (str, int, float))]
    return []


# ---------------------------------------------------------------------------
# explicar - explanation with provenance and reason codes
# ---------------------------------------------------------------------------


def _statement(
    kind: str,
    text: str,
    subject: str,
    predicate: str,
    value: Any,
    reason_codes: Sequence[str],
    provenance: Mapping[str, Any],
) -> dict[str, Any]:
    codes = sorted({c for c in reason_codes if c in REASON_CODES})
    if not codes:
        codes = ["MALFORMED_INPUT"]
    statement = {
        "kind": kind,
        "text": _clean_text(text),
        "subject": stable_id(subject),
        "predicate": predicate,
        "value": _scrub(value),
        "reason_codes": codes,
        "provenance": {
            "artifact": _clean_text(provenance.get("artifact", ""), 120),
            "field": _clean_text(provenance.get("field", ""), 120),
            "stable_id": stable_id(provenance.get("stable_id", subject)),
        },
    }
    return statement


def explain_git(
    snapshot: Any = None,
    *,
    source: Any = None,
    max_statements: int = MAX_STATEMENTS,
) -> dict[str, Any]:
    """Explain a supplied Git snapshot without inferring causality.

    Each returned statement is descriptive, cites one or more reason codes and
    carries provenance pointing at the artifact/field it was read from. Raw
    root paths and people/username fields are never included; stable ids are
    used instead. Malformed entries become issues, never exceptions or code
    execution.
    """
    max_statements = _bounded_int(max_statements, "max_statements", 1, MAX_STATEMENTS)
    data = _coerce(snapshot if snapshot is not None else source)
    if source is not None and snapshot is not None:
        merged = _coerce(source)
        merged.update(data)
        data = merged

    statements: list[dict[str, Any]] = []
    issues: list[dict[str, str]] = []

    def add(statement: dict[str, Any]) -> None:
        if len(statements) < max_statements:
            statements.append(statement)
        else:
            issues.append(_issue("OUTPUT_BOUNDED", "statements", "statement limit reached"))

    if "root" in data and data.get("root") not in (None, ""):
        root = data["root"]
        add(_statement(
            "observation",
            "A source root label was supplied.",
            "root", "was_supplied", stable_id(root),
            ["SOURCE_ROOT_SUPPLIED"],
            {"artifact": "root", "field": "root", "stable_id": root},
        ))

    for oid, entry in sorted(_object_entries(data).items(), key=lambda pair: str(pair[0]))[:MAX_ITEMS]:
        key = str(oid)
        if isinstance(entry, Mapping):
            obj_type = entry.get("type")
            size = entry.get("size")
            codes = ["OBJECT_PRESENT"]
            if not obj_type:
                codes.append("OBJECT_FIELD_MISSING")
            value: dict[str, Any] = {"object": key}
            if obj_type:
                value["type"] = _clean_text(obj_type, 80)
            if size is not None:
                value["size"] = size if isinstance(size, (int, float)) else _clean_text(size, 80)
            if "reason_codes" in entry:
                rc = entry.get("reason_codes")
                if isinstance(rc, (list, tuple)):
                    codes.extend(str(c) for c in rc if str(c) in REASON_CODES)
            add(_statement(
                "observation",
                f"Object {key} was present in the supplied snapshot.",
                key, "was_present", value, codes,
                {"artifact": "objects", "field": key, "stable_id": entry},
            ))
        elif isinstance(entry, (bytes, bytearray, memoryview)):
            add(_statement(
                "observation",
                f"Object {key} was present in the supplied snapshot.",
                key, "was_present", {"object": key, "byte_length": len(bytes(entry))},
                ["OBJECT_PRESENT"],
                {"artifact": "objects", "field": key, "stable_id": bytes(entry)},
            ))
        else:
            issues.append(_issue("MALFORMED_INPUT", key, "object entry was not a mapping or bytes"))

    for ref, oid in sorted(_ref_entries(data).items(), key=lambda pair: str(pair[0]))[:MAX_ITEMS]:
        name = str(ref)
        target = _clean_text(oid, 200)
        add(_statement(
            "observation",
            f"Reference {name} pointed to object {target}.",
            name, "pointed_to", {"ref": name, "object": stable_id(target)},
            ["REF_PRESENT"],
            {"artifact": "refs", "field": name, "stable_id": {"ref": name, "object": target}},
        ))

    for ref, oid in sorted(_ref_entries(data, "packed_refs").items(), key=lambda pair: str(pair[0]))[:MAX_ITEMS]:
        name = str(ref)
        target = _clean_text(oid, 200)
        add(_statement(
            "observation",
            f"Packed reference {name} pointed to object {target}.",
            name, "pointed_to", {"ref": name, "object": stable_id(target)},
            ["REF_PRESENT"],
            {"artifact": "packed_refs", "field": name, "stable_id": {"ref": name, "object": target}},
        ))

    for pack_id, entry in sorted(_pack_entries(data).items(), key=lambda pair: str(pair[0]))[:MAX_ITEMS]:
        key = str(pack_id)
        value: dict[str, Any] = {"pack": key}
        if isinstance(entry, (bytes, bytearray, memoryview)):
            value["byte_length"] = len(bytes(entry))
        elif isinstance(entry, Mapping):
            value.update({k: _scrub(v) for k, v in entry.items() if k not in _PEOPLE_FIELDS})
        else:
            issues.append(_issue("MALFORMED_INPUT", key, "pack entry was not a mapping or bytes"))
        add(_statement(
            "observation",
            f"Pack {key} was present in the supplied snapshot.",
            key, "was_present", value, ["PACK_PRESENT"],
            {"artifact": "packs", "field": key, "stable_id": entry},
        ))

    for item in _issue_entries(data)[:MAX_ITEMS]:
        if not isinstance(item, Mapping):
            issues.append(_issue("MALFORMED_INPUT", item, "issue entry was not a mapping"))
            continue
        code = str(item.get("code") or item.get("reason_code") or "MALFORMED_INPUT")
        subject = _clean_text(item.get("subject", ""), 200)
        detail = _clean_text(item.get("detail", ""), 400)
        code = code if code in REASON_CODES else "MALFORMED_INPUT"
        add(_statement(
            "observation",
            f"Issue {code} was recorded on {subject or 'an unlabelled subject'}.",
            subject or code, "was_recorded", {"code": code, "detail": detail},
            [code, "ISSUE_RECORDED"],
            {"artifact": "issues", "field": code, "stable_id": item},
        ))

    if "valid" in data and isinstance(data.get("valid"), bool):
        valid = data["valid"]
        code = "VALIDATION_PASSED" if valid else "VALIDATION_FAILED"
        add(_statement(
            "observation",
            f"A validation result reported valid={str(valid).lower()}.",
            "validation", "was_reported", {"valid": valid}, [code],
            {"artifact": "validation", "field": "valid", "stable_id": valid},
        ))

    totals = data.get("totals")
    if isinstance(totals, Mapping):
        for key in sorted(totals, key=str)[:MAX_ITEMS]:
            value = totals[key]
            add(_statement(
                "observation",
                f"Total {key} was recorded as {value}.",
                f"totals:{key}", "was_recorded", {str(key): _scrub(value)},
                ["TOTAL_RECORDED"],
                {"artifact": "totals", "field": str(key), "stable_id": {str(key): value}},
            ))

    for item in (data.get("changes") or [])[:MAX_ITEMS] if isinstance(data.get("changes"), (list, tuple)) else []:
        if not isinstance(item, Mapping):
            issues.append(_issue("MALFORMED_INPUT", item, "change entry was not a mapping"))
            continue
        kind = _clean_text(item.get("kind", "change"), 80)
        artifact = _clean_text(item.get("artifact", ""), 80)
        subject = _clean_text(item.get("subject", ""), 200)
        add(_statement(
            "observation",
            f"Change {kind} was observed on {subject or artifact or 'an unlabelled subject'}.",
            subject or kind, "was_observed",
            {"kind": kind, "artifact": artifact, "subject": stable_id(subject)},
            ["CHANGE_OBSERVED"],
            {"artifact": artifact or "changes", "field": kind, "stable_id": item},
        ))

    add(_statement(
        "limitation",
        "Statements describe the supplied data only; no causal relationship is inferred.",
        "explanation", "no_causal_inference", None,
        ["NO_CAUSAL_INFERENCE"],
        {"artifact": "method", "field": "policy", "stable_id": "NO_CAUSAL_INFERENCE"},
    ))
    add(_statement(
        "limitation",
        "People and username fields were omitted from the explanation.",
        "explanation", "people_fields_omitted", None,
        ["PEOPLE_FIELDS_OMITTED"],
        {"artifact": "method", "field": "policy", "stable_id": "PEOPLE_FIELDS_OMITTED"},
    ))

    used_codes = sorted({code for s in statements for code in s["reason_codes"]})
    used_codes = sorted(set(used_codes) | {issue["reason_code"] for issue in issues})
    return {
        "format": "git-explanation",
        "format_version": FORMAT_VERSION,
        "statement_count": len(statements),
        "statements": statements,
        "reason_codes": used_codes,
        "issues": issues,
        "limitations": [s["text"] for s in statements if s["kind"] == "limitation"],
        "notes": ["No network access, scheduling or execution of input occurred."],
    }


# ---------------------------------------------------------------------------
# exportar - bounded, escaped, deterministic interchange formats
# ---------------------------------------------------------------------------


def _csv_safe_cell(value: Any) -> str:
    """Stop spreadsheet formula injection without changing ordinary values."""
    text = _clean_text(value)
    if text[:1] in ("\t", "\r"):
        return "'" + text
    stripped = text.lstrip(" \t\r\n")
    if stripped[:1] in _FORMULA_PREFIXES:
        return "'" + text
    return text


def _md_cell(value: Any) -> str:
    text = _clean_text(value).replace("\\", "\\\\")
    for char in ("|", "`", "*", "_", "<", ">", "[", "]"):
        text = text.replace(char, "\\" + char)
    return text.replace("\r", " ").replace("\n", "<br>")


def _row_key(row: Mapping[str, Any]) -> str:
    return stable_id(row)


def export_git(
    records: Any,
    *,
    format: str = "json",
    columns: Sequence[str] | None = None,
    max_rows: int = MAX_ROWS,
    max_columns: int = MAX_COLUMNS,
) -> dict[str, Any]:
    """Render supplied records in a bounded, escaped, deterministic format.

    Supported formats: ``json``, ``jsonl``, ``csv``, ``markdown`` and ``html``.
    CSV cells are formula-safe; HTML and Markdown are escaped; JSON uses sorted
    keys. Rows and columns are deterministically ordered, people/username
    fields are omitted and over-long lists/strings are truncated.
    """
    fmt = str(format).casefold()
    if fmt not in FORMATS:
        raise ValidationError(f"unknown export format: {format}")
    max_rows = _bounded_int(max_rows, "max_rows", 1, MAX_ROWS)
    max_columns = _bounded_int(max_columns, "max_columns", 1, MAX_COLUMNS)

    if isinstance(records, Mapping):
        records = [records]
    elif isinstance(records, (list, tuple)):
        records = list(records)
    else:
        raise ValidationError("records must be a mapping or a sequence of mappings")

    rows: list[dict[str, Any]] = []
    for index, record in enumerate(records[:max_rows]):
        if isinstance(record, Mapping):
            rows.append({
                str(k): _scrub(record[k])
                for k in sorted(record, key=str)
                if str(k).casefold() not in _PEOPLE_FIELDS
            })
        else:
            rows.append({"index": index, "value": _scrub(record)})
    truncated = len(records) > max_rows

    if columns is None:
        seen: set[str] = set()
        for row in rows:
            seen.update(row.keys())
        columns = [c for c in sorted(seen)[:max_columns]]
    else:
        if isinstance(columns, str) or not isinstance(columns, Sequence):
            raise ValidationError("columns must be a sequence of names")
        columns = [
            str(c) for c in list(columns)[:max_columns]
            if str(c).casefold() not in _PEOPLE_FIELDS
        ]
    columns = list(dict.fromkeys(columns))
    rows.sort(key=_row_key)
    rows = [{name: row.get(name) for name in columns} for row in rows]

    stringified = [
        ["" if row.get(name) is None else _clean_text(row.get(name)) for name in columns]
        for row in rows
    ]

    if fmt == "json":
        content = json.dumps(
            {"format_version": FORMAT_VERSION, "columns": columns,
             "row_count": len(rows), "rows": rows},
            ensure_ascii=False, sort_keys=True, indent=2,
        ) + "\n"
    elif fmt == "jsonl":
        content = "".join(
            json.dumps(row, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n"
            for row in rows
        )
    elif fmt == "csv":
        buffer = StringIO()
        writer = csv.writer(buffer, lineterminator="\n")
        writer.writerow([_csv_safe_cell(name) for name in columns])
        for row in stringified:
            writer.writerow([_csv_safe_cell(cell) for cell in row])
        content = buffer.getvalue()
    elif fmt == "markdown":
        lines = ["| " + " | ".join(_md_cell(name) for name in columns) + " |"]
        lines.append("| " + " | ".join("---" for _ in columns) + " |")
        for row in stringified:
            lines.append("| " + " | ".join(_md_cell(cell) for cell in row) + " |")
        content = "\n".join(lines) + "\n"
    else:  # html
        head = "".join(f"<th>{html.escape(name, quote=True)}</th>" for name in columns)
        body = []
        for row in stringified:
            cells = "".join(f"<td>{html.escape(cell, quote=True)}</td>" for cell in row)
            body.append(f"<tr>{cells}</tr>")
        content = (
            "<table>\n<thead><tr>" + head + "</tr></thead>\n<tbody>"
            + "".join(body) + "</tbody>\n</table>\n"
        )

    return {
        "format": fmt,
        "format_version": FORMAT_VERSION,
        "content": content,
        "columns": columns,
        "row_count": len(rows),
        "truncated": truncated,
        "reason_codes": ["PEOPLE_FIELDS_OMITTED", "OUTPUT_BOUNDED"] if truncated else ["PEOPLE_FIELDS_OMITTED"],
    }


# ---------------------------------------------------------------------------
# gerar relatorio - validated sections with a generated method statement
# ---------------------------------------------------------------------------


def parse_sections(raw: Any) -> tuple[str, ...]:
    """Validate a comma-separated section selection in a stable order."""
    if raw in (None, "", "all"):
        return SECTIONS
    if isinstance(raw, (list, tuple)):
        names = [str(part).strip() for part in raw if str(part).strip()]
    else:
        names = [part.strip() for part in str(raw).split(",") if part.strip()]
    unknown = [name for name in names if name not in SECTIONS]
    if unknown:
        raise ValidationError(f"unknown report sections: {', '.join(unknown)}")
    return tuple(name for name in SECTIONS if name in names)


def _method_statement(data: Mapping[str, Any]) -> str:
    objects = len(_object_entries(data))
    refs = len(_ref_entries(data)) + len(_ref_entries(data, "packed_refs"))
    packs = len(_pack_entries(data))
    issues = len(_issue_entries(data))
    valid = data.get("valid")
    validity = "was not reported" if not isinstance(valid, bool) else (
        "was reported as valid" if valid else "was reported as not valid"
    )
    parts = [
        "This report was generated from the supplied offline snapshot only.",
        f"{objects} objects, {refs} references and {packs} packs were supplied.",
        f"{issues} issues were recorded and a validation result {validity}.",
        "No network access, scheduling, webhook or execution of input occurred.",
        "Statements are descriptive; no causal relationship is asserted.",
    ]
    return " ".join(parts)


def git_report_sections(
    sections: Any = None,
    *,
    snapshot: Any = None,
    source: Any = None,
    max_items: int = MAX_SECTION_ITEMS,
) -> dict[str, Any]:
    """Compose validated report sections from a supplied snapshot.

    Only allow-listed sections are produced. The methodology section is
    generated from the snapshot itself and never claims more than the supplied
    records. People/username fields are omitted and every list is bounded.
    """
    max_items = _bounded_int(max_items, "max_items", 1, MAX_SECTION_ITEMS)
    chosen = parse_sections(sections)
    data = _coerce(snapshot if snapshot is not None else source)
    if source is not None and snapshot is not None:
        merged = _coerce(source)
        merged.update(data)
        data = merged

    objects, objects_truncated = _bounded(
        sorted(_object_entries(data).items(), key=lambda pair: str(pair[0])), max_items
    )
    object_rows = []
    for oid, entry in objects:
        row: dict[str, Any] = {"object": str(oid)}
        if isinstance(entry, Mapping):
            row.update({k: _scrub(v) for k, v in entry.items() if k not in _PEOPLE_FIELDS})
        elif isinstance(entry, (bytes, bytearray, memoryview)):
            row["byte_length"] = len(bytes(entry))
        else:
            row["malformed"] = True
        object_rows.append(row)

    ref_items: list[tuple[str, str, str]] = []
    for artifact, key in (("refs", "refs"), ("packed_refs", "packed_refs")):
        for name, oid in _ref_entries(data, key).items():
            ref_items.append((artifact, str(name), _clean_text(oid, 200)))
    ref_items.sort(key=lambda item: (item[0], item[1]))
    refs, refs_truncated = _bounded(ref_items, max_items)

    packs, packs_truncated = _bounded(
        sorted(_pack_entries(data).items(), key=lambda pair: str(pair[0])), max_items
    )
    pack_rows = []
    for pack_id, entry in packs:
        row = {"pack": str(pack_id)}
        if isinstance(entry, (bytes, bytearray, memoryview)):
            row["byte_length"] = len(bytes(entry))
        elif isinstance(entry, Mapping):
            row.update({k: _scrub(v) for k, v in entry.items() if k not in _PEOPLE_FIELDS})
        else:
            row["malformed"] = True
        pack_rows.append(row)

    issues, issues_truncated = _bounded(_issue_entries(data), max_items)
    issue_rows = []
    for item in issues:
        if isinstance(item, Mapping):
            issue_rows.append({
                "reason_code": str(item.get("code") or item.get("reason_code") or "MALFORMED_INPUT"),
                "subject": stable_id(_clean_text(item.get("subject", ""), 200)),
                "detail": _clean_text(item.get("detail", ""), 400),
            })
        else:
            issue_rows.append({"reason_code": "MALFORMED_INPUT", "subject": stable_id(item)})

    changes_raw = data.get("changes") if isinstance(data.get("changes"), (list, tuple)) else []
    changes, changes_truncated = _bounded(
        [c for c in changes_raw if isinstance(c, Mapping)], max_items
    )
    change_rows = [
        {
            "kind": _clean_text(c.get("kind", "change"), 80),
            "artifact": _clean_text(c.get("artifact", ""), 80),
            "subject": stable_id(_clean_text(c.get("subject", ""), 200)),
            "reason_codes": ["CHANGE_OBSERVED"],
        }
        for c in changes
    ]

    totals = data.get("totals")
    totals_dict = {str(k): _scrub(v) for k, v in totals.items()} if isinstance(totals, Mapping) else {}

    method = _method_statement(data)
    steps = [
        "Read the supplied object entries.",
        "Read the supplied loose and packed references.",
        "Read the supplied pack entries.",
        "Recorded issues with reason codes.",
        "Generated this method text from the supplied snapshot.",
    ]

    payloads: dict[str, Any] = {
        "summary": {
            "object_count": len(object_rows),
            "ref_count": len(refs),
            "pack_count": len(pack_rows),
            "issue_count": len(issue_rows),
            "valid": data.get("valid") if isinstance(data.get("valid"), bool) else None,
            "totals": totals_dict,
        },
        "methodology": {
            "statement": method,
            "steps": steps,
            "reason_codes": ["METHOD_FROM_SUPPLIED_DATA"],
        },
        "objects": {"items": object_rows, "truncated": objects_truncated},
        "refs": {
            "items": [{"artifact": a, "ref": n, "object": stable_id(o)} for a, n, o in refs],
            "truncated": refs_truncated,
        },
        "packs": {"items": pack_rows, "truncated": packs_truncated},
        "integrity": {
            "valid": data.get("valid") if isinstance(data.get("valid"), bool) else None,
            "issues": issue_rows,
            "notes": _note_entries(data),
            "truncated": issues_truncated,
        },
        "changes": {"items": change_rows, "truncated": changes_truncated},
        "limitations": {
            "items": [
                "Statements describe the supplied data only; no causal relationship is inferred.",
                "People and username fields were omitted from this report.",
                "No network access, scheduler, webhook or execution of input occurred.",
            ]
        },
    }
    return {
        "format": "git-report",
        "format_version": FORMAT_VERSION,
        "section_count": len(chosen),
        "order": list(chosen),
        "sections": {name: payloads[name] for name in chosen},
        "method_statement": method,
        "reason_codes": ["METHOD_FROM_SUPPLIED_DATA", "PEOPLE_FIELDS_OMITTED"],
    }


# ---------------------------------------------------------------------------
# acompanhar - offline comparison of supplied snapshots only
# ---------------------------------------------------------------------------


def _names(values: Mapping[str, Any]) -> set[str]:
    return {str(k) for k in values.keys()}


def _diff_pairs(
    before: Mapping[str, Any], after: Mapping[str, Any], artifact: str, check: int
) -> list[dict[str, Any]]:
    changes: list[dict[str, Any]] = []
    for key in sorted(_names(before) | _names(after)):
        existed = key in before
        exists = key in after
        if existed and not exists:
            kind = "removed"
        elif exists and not existed:
            kind = "added"
        else:
            if stable_id(before[key]) == stable_id(after[key]):
                continue
            kind = "changed"
        changes.append({
            "kind": kind,
            "artifact": artifact,
            "subject": stable_id(key),
            "reason_code": "CHANGE_OBSERVED",
            "provenance": {"check": check, "artifact": artifact, "field": stable_id(key)},
        })
    return changes


def track_git(
    snapshots: Any,
    *,
    max_changes: int = MAX_TRACK_CHANGES,
    notes: Sequence[str] | None = None,
) -> dict[str, Any]:
    """Compare supplied snapshots in order (no scheduler, webhook or network).

    Consecutive snapshots are diffed by object, reference, packed-reference and
    pack identity. No wall-clock timestamps are produced and nothing outside
    the caller's snapshots is consulted.
    """
    max_changes = _bounded_int(max_changes, "max_changes", 1, MAX_TRACK_CHANGES)
    if isinstance(snapshots, Mapping):
        sequence = [snapshots]
    elif isinstance(snapshots, (list, tuple)):
        sequence = list(snapshots)
    else:
        raise ValidationError("snapshots must be a mapping or a sequence of mappings")
    if len(sequence) < 2:
        return {
            "format": "git-tracking",
            "format_version": FORMAT_VERSION,
            "check_count": 0,
            "checks": [],
            "changes": [],
            "reason_codes": [],
            "notes": ["At least two snapshots are required for a comparison."]
            + [_clean_text(n, 400) for n in (notes or []) if isinstance(n, str)],
        }

    normalised = [_coerce(item) for item in sequence]
    checks: list[dict[str, Any]] = []
    changes: list[dict[str, Any]] = []
    for index, (before, after) in enumerate(zip(normalised, normalised[1:])):
        check_changes: list[dict[str, Any]] = []
        check_changes.extend(_diff_pairs(_object_entries(before), _object_entries(after), "objects", index))
        check_changes.extend(_diff_pairs(_ref_entries(before), _ref_entries(after), "refs", index))
        check_changes.extend(
            _diff_pairs(_ref_entries(before, "packed_refs"), _ref_entries(after, "packed_refs"), "packed_refs", index)
        )
        check_changes.extend(_diff_pairs(_pack_entries(before), _pack_entries(after), "packs", index))

        before_issues = {stable_id(i) for i in _issue_entries(before) if isinstance(i, Mapping)}
        after_issues = {stable_id(i) for i in _issue_entries(after) if isinstance(i, Mapping)}
        for subject in sorted(before_issues - after_issues):
            check_changes.append({
                "kind": "resolved", "artifact": "issues", "subject": subject,
                "reason_code": "CHANGE_OBSERVED",
                "provenance": {"check": index, "artifact": "issues", "field": subject},
            })
        for subject in sorted(after_issues - before_issues):
            check_changes.append({
                "kind": "recorded", "artifact": "issues", "subject": subject,
                "reason_code": "CHANGE_OBSERVED",
                "provenance": {"check": index, "artifact": "issues", "field": subject},
            })

        check_changes.sort(key=lambda c: (c["artifact"], c["kind"], c["subject"]))
        room = max_changes - len(changes)
        kept, truncated = _bounded(check_changes, max(room, 0))
        changes.extend(kept)
        checks.append({
            "check": index,
            "before": stable_id(before),
            "after": stable_id(after),
            "change_count": len(kept),
            "truncated": truncated,
        })
        if truncated:
            break

    return {
        "format": "git-tracking",
        "format_version": FORMAT_VERSION,
        "check_count": len(checks),
        "checks": checks,
        "changes": changes,
        "truncated": len(changes) >= max_changes,
        "reason_codes": ["CHANGE_OBSERVED"],
        "notes": [
            "Offline comparison of supplied snapshots only; no scheduler, webhook, polling or network access.",
            "No cause is inferred for any recorded difference.",
        ] + [_clean_text(n, 400) for n in (notes or []) if isinstance(n, str)],
    }
