"""Shared pieces for the offline, read-only analysis domains.

Each backlog domain (Nmap, endpoint inventory, ...) reads an export the
analyst supplied and answers the same twelve verbs. The parts that must
behave identically everywhere live here: canonical JSON and stable ids,
removal of people fields, tamper-evidence digests, and table export with
spreadsheet-formula and markup escaping.

Standard library only. No network, no subprocess, no execution of input.
"""

from __future__ import annotations

import csv
import hashlib
import html
import io
import json
import re
from typing import Any, Iterable, Sequence

FORMATS = ("json", "jsonl", "csv", "markdown", "html")

# Keys that name or contact a person. Matching is on the key, normalised to
# lowercase letters, so "User_Name", "e-mail" and "fullName" all match.
PEOPLE_KEYS = frozenset({
    "username", "user", "users", "author", "email", "emails", "owner", "person",
    "fullname", "createdby", "analyst", "operator", "loggedinusers", "enduser",
    "endusers", "devicemapping", "uid", "gid", "homedirectory", "phone", "mobile",
})
_PEOPLE_FRAGMENTS = ("username", "email", "fullname", "enduser", "devicemapping")


class OfflineError(ValueError):
    """Invalid argument or unacceptable input."""


def canonical(value: Any) -> str:
    """Deterministic JSON: sorted keys, no whitespace, sets sorted, bytes hex."""

    def conv(v: Any) -> Any:
        if isinstance(v, bytes):
            return v.hex()
        if isinstance(v, (set, frozenset)):
            return sorted(conv(x) for x in v)
        if isinstance(v, dict):
            return {str(k): conv(x) for k, x in sorted(v.items(), key=lambda kv: str(kv[0]))}
        if isinstance(v, (list, tuple)):
            return [conv(x) for x in v]
        return v

    try:
        return json.dumps(conv(value), sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    except (TypeError, ValueError) as exc:
        raise OfflineError(f"CANNOT_CANONICALISE: {exc}") from exc


def stable_id(value: Any) -> str:
    """SHA-256 of the canonical representation."""
    return hashlib.sha256(canonical(value).encode("utf-8")).hexdigest()


def clean_text(value: Any, limit: int = 4096) -> str:
    """Text without control characters, cut to ``limit``."""
    return re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", str(value))[:limit]


def is_people_key(key: Any) -> bool:
    norm = re.sub(r"[^a-z]", "", str(key).lower())
    return norm in PEOPLE_KEYS or any(fragment in norm for fragment in _PEOPLE_FRAGMENTS)


def drop_people(obj: Any) -> Any:
    """Copy of ``obj`` without people keys at any depth; input untouched."""
    if isinstance(obj, dict):
        return {str(k): drop_people(v) for k, v in obj.items() if not is_people_key(k)}
    if isinstance(obj, (list, tuple)):
        return [drop_people(v) for v in obj]
    return obj


def verify_digests(items: Sequence[Any], declared: Any = None) -> dict:
    """Tamper evidence over ``items``.

    ``declared`` is the ``head`` of an earlier run (one string) or its
    ``item_digests`` list. Only the list can say which item differs:
    ``first_mismatch`` is the first differing position, or the length of the
    shorter list when one side has extra items.
    """
    digests = [stable_id(item) for item in items]
    head = hashlib.sha256("".join(digests).encode("utf-8")).hexdigest()
    first_mismatch = None
    reasons: list[str] = []
    if isinstance(declared, str) and declared:
        if declared != head:
            reasons.append("DIGEST_MISMATCH")
    elif isinstance(declared, (list, tuple)):
        wanted = [str(d) for d in declared]
        for i, (want, got) in enumerate(zip(wanted, digests)):
            if want != got:
                first_mismatch = i
                break
        else:
            if len(wanted) != len(digests):
                first_mismatch = min(len(wanted), len(digests))
        if first_mismatch is not None:
            reasons.append("DIGEST_MISMATCH")
    elif declared not in (None, ""):
        raise TypeError("declared digest must be a string or a list of strings")
    return {
        "valid": not reasons,
        "head": head,
        "item_digests": digests,
        "first_mismatch": first_mismatch,
        "reason_codes": reasons,
        "notes": ["tamper evidence only", "not a digital signature", "not a trusted timestamp"],
    }


def cell(value: Any) -> str:
    """One table cell: JSON for structures, one line, formula prefix neutralised."""
    text = value if isinstance(value, str) else json.dumps(value, sort_keys=True, ensure_ascii=False)
    text = text.replace("\r", " ").replace("\n", " ")
    return "'" + text if text[:1] in ("=", "+", "-", "@") else text


def export_table(records: Iterable[dict], columns: Sequence[str], fmt: str) -> str:
    """Render records as JSON, JSON Lines, CSV, Markdown or HTML."""
    if fmt not in FORMATS:
        raise OfflineError(f"INVALID_FORMAT: {fmt}")
    rows = list(records)
    if fmt == "json":
        return json.dumps(rows, sort_keys=True, ensure_ascii=False)
    if fmt == "jsonl":
        return "\n".join(json.dumps(r, sort_keys=True, ensure_ascii=False) for r in rows)
    table = [[cell(r.get(c, "")) for c in columns] for r in rows]
    if fmt == "csv":
        buf = io.StringIO()
        writer = csv.writer(buf, lineterminator="\n")
        writer.writerow(columns)
        writer.writerows(table)
        return buf.getvalue()
    if fmt == "markdown":
        def md(text: str) -> str:
            return text.replace("\\", "\\\\").replace("|", "\\|")
        lines = ["| " + " | ".join(columns) + " |", "| " + " | ".join("---" for _ in columns) + " |"]
        lines += ["| " + " | ".join(md(c) for c in row) + " |" for row in table]
        return "\n".join(lines)
    head = "".join(f"<th>{html.escape(c)}</th>" for c in columns)
    body = "".join("<tr>" + "".join(f"<td>{html.escape(c)}</td>" for c in row) + "</tr>" for row in table)
    return f"<table><tr>{head}</tr>{body}</table>"


MAX_JSON_DEPTH = 64


def json_depth_ok(value: Any, max_depth: int = MAX_JSON_DEPTH) -> bool:
    """Whether ``value`` nests at most ``max_depth`` containers deep.

    Iterative on purpose. CPython's own limit on JSON nesting depends on the
    C stack of the machine (3.14 parses 100,000 levels on one host and
    raises RecursionError on another), so the bound has to be explicit.
    """
    stack = [(value, 1)]
    while stack:
        item, depth = stack.pop()
        if isinstance(item, (dict, list)):
            if depth > max_depth:
                return False
            children = item.values() if isinstance(item, dict) else item
            stack.extend((child, depth + 1) for child in children if isinstance(child, (dict, list)))
    return True


def load_json(source: Any, max_bytes: int, error: type = OfflineError) -> Any:
    """Decode a JSON export from text, bytes, a dict/list or a ``pathlib.Path``.

    Text is always JSON, never a path: an HTTP caller cannot make the server
    open a file. Oversize input raises ``TOO_LARGE``, bad or too-deep JSON
    raises ``JSON_INVALID``; any other type raises ``TypeError``.
    """
    from pathlib import Path

    if isinstance(source, Path):
        with source.open("rb") as handle:
            source = handle.read(max_bytes + 1)
    if isinstance(source, (dict, list)):
        return source
    if isinstance(source, (bytes, bytearray, memoryview)):
        data = bytes(source)
    elif isinstance(source, str):
        data = source.encode("utf-8")
    else:
        raise TypeError("source must be JSON text, bytes, a dict, a list or a pathlib.Path")
    if len(data) > max_bytes:
        raise error("TOO_LARGE")
    try:
        value = json.loads(data.decode("utf-8", "replace").lstrip("\ufeff"))
    except RecursionError as exc:
        raise error("JSON_INVALID: nesting too deep") from exc
    except ValueError as exc:
        raise error(f"JSON_INVALID: {exc}") from exc
    if not json_depth_ok(value):
        raise error("JSON_INVALID: nesting too deep")
    return value
