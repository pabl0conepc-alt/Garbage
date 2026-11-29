"""CSV dialect validation and static external-link inventory in spreadsheets.

No formula is evaluated and no connection is attempted.  Connection strings
are redacted before they are placed in a result.
"""

from __future__ import annotations

import csv
import io
import re
from typing import Any
from xml.etree import ElementTree as ET

from ._common import (
    MAX_ITEMS,
    MAX_TEXT,
    as_bytes,
    as_text,
    clean,
    limit,
    local_name,
    member_text,
    note,
    open_zip,
    result,
    safe_xml,
    zip_names,
)

_CREDENTIAL = re.compile(r"(?i)\b(password|pwd|user\s*id|uid|token|secret)\s*=\s*[^;\"]+")
_EXTERNAL_FORMULA = re.compile(r"\[\d+\]|'[^']+\.xlsx?\]|https?://", re.IGNORECASE)

def _printable(line: str, limit_chars: int = 300) -> str:
    return "".join(char if (char.isprintable() or char == "\t") else "?" for char in line)[:limit_chars]


def _redact(value: str) -> str:
    return _CREDENTIAL.sub(lambda match: f"{match.group(1)}=<redacted>", clean(value, 800))


# ---------------------------------------------------------------------------
# G-0392: CSV with detected dialect and preserved original quoting


def analyse_csv(data: bytes) -> dict[str, Any]:
    """Detect a CSV dialect and validate rows without rewriting the source."""
    payload = result("csv", "G-0392")
    text, notes = as_text(data, label="CSV")
    for message in notes:
        note(payload, message)
    if b"\x00" in as_bytes(data, label="CSV"):
        note(payload, "Source contains NUL bytes; they were not removed from the source")
    sample = text[:65536]
    try:
        dialect = csv.Sniffer().sniff(sample, delimiters=",;\t|:\x1f")
    except csv.Error as error:
        dialect = csv.excel()
        note(payload, f"Dialect could not be detected ({error}); default comma dialect used")
    reader = csv.reader(io.StringIO(text, newline=""), dialect, strict=True)
    header: list[str] = []
    row_count = 0
    column_count = 0
    ragged: list[int] = []
    issues: list[str] = []
    try:
        for index, row in enumerate(reader):
            if index == 0:
                header = [_printable(value, MAX_TEXT) for value in row[:200]]
                column_count = len(row)
            elif column_count and len(row) != column_count:
                ragged.append(index)
            row_count += 1
            if row_count >= MAX_ITEMS:
                limit(payload, f"Only the first {MAX_ITEMS} CSV rows are validated")
                break
    except csv.Error as error:
        issues.append(f"parser stopped at row {row_count + 1}: {error}")
    raw_lines = text.splitlines(keepends=True)[:8]
    payload["dialect"] = {
        "delimiter": dialect.delimiter,
        "quotechar": dialect.quotechar,
        "doublequote": bool(dialect.doublequote),
        "escapechar": dialect.escapechar or "",
        "skipinitialspace": bool(dialect.skipinitialspace),
        "lineterminator": dialect.lineterminator[:8],
        "quoting": int(dialect.quoting),
    }
    payload["header"] = header
    payload["row_count"] = row_count
    payload["column_count"] = column_count
    payload["ragged_rows"] = ragged[:MAX_ITEMS]
    payload["raw_preview"] = [_printable(line) for line in raw_lines]
    payload["issues"] = issues[:MAX_ITEMS]
    payload["counts"] = {"rows": row_count, "columns": column_count, "ragged": len(ragged)}
    limit(payload, "Quotes, delimiters and line endings are reported from the original bytes; the source is not normalised")
    return payload


# ---------------------------------------------------------------------------
# Shared spreadsheet helpers


def _sheet(data: bytes, idea: str) -> dict[str, Any]:
    payload = result("spreadsheet", idea)
    raw = as_bytes(data, label="spreadsheet")
    payload["source_bytes"] = len(raw)
    if raw.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        payload["container"] = "ole-binary"
        note(payload, "Legacy binary XLS/XLSB workbooks need a specialised parser; no formula was evaluated")
        limit(payload, "Binary OOXML/OLE workbooks are detected only; structured XML workbooks are inspected")
    else:
        payload["container"] = "zip-xml"
    return payload


def _rels_targets(archive: Any, name: str) -> list[dict[str, str]]:
    text = member_text(archive, name)
    if not text:
        return []
    try:
        root = safe_xml(text.encode("utf-8", "replace"), label=name)
    except Exception:
        return []
    found = []
    for element in root.iter():
        if local_name(element.tag) != "Relationship":
            continue
        target = clean(element.attrib.get("Target", ""), 800)
        mode = clean(element.attrib.get("TargetMode", ""), 40)
        if mode.casefold() == "external":
            found.append({"kind": clean(element.attrib.get("Type", "").rsplit("/", 1)[-1], 120), "target": _redact(target), "declared_at": name})
    return found[:MAX_ITEMS]


# ---------------------------------------------------------------------------
# G-0393: external formulas


def spreadsheet_external_formulas(data: bytes) -> dict[str, Any]:
    """List externally referencing formulas and external link targets."""
    payload = _sheet(data, "G-0393")
    if payload["container"] != "zip-xml":
        return payload
    archive = open_zip(data)
    names = zip_names(archive)
    formulas: list[dict[str, str]] = []
    links: list[dict[str, str]] = []
    for name in names:
        lower = name.casefold()
        if lower.startswith("xl/worksheets/") and lower.endswith(".xml"):
            text = member_text(archive, name)
            if not text:
                continue
            try:
                root = safe_xml(text.encode("utf-8", "replace"), label=name)
            except Exception as error:
                note(payload, f"{name}: {error}")
                continue
            for element in root.iter():
                if local_name(element.tag) != "f":
                    continue
                expression = clean("".join(element.itertext()), 800)
                if not expression or not _EXTERNAL_FORMULA.search(expression):
                    continue
                parent = next((item for item in root.iter() if element in list(item) and local_name(item.tag) == "c"), None)
                formulas.append({
                    "member": name,
                    "cell": clean(parent.attrib.get("r", ""), 40) if parent is not None else "",
                    "formula": expression,
                })
                if len(formulas) >= MAX_ITEMS:
                    break
        elif lower.startswith("xl/externallinks/") and lower.endswith(".rels"):
            links.extend(_rels_targets(archive, name))
        elif lower in ("content.xml", "styles.xml"):
            text = member_text(archive, name)
            if not text or "table:formula" not in text:
                continue
            try:
                root = safe_xml(text.encode("utf-8", "replace"), label=name)
            except Exception as error:
                note(payload, f"{name}: {error}")
                continue
            for element in root.iter():
                for key, value in element.attrib.items():
                    if local_name(key) != "formula":
                        continue
                    expression = clean(value, 800)
                    if expression and ("//" in expression or ".ods#" in expression or ".xlsx#" in expression):
                        formulas.append({"member": name, "cell": "", "formula": expression})
                        if len(formulas) >= MAX_ITEMS:
                            break
    payload["formulas"] = formulas[:MAX_ITEMS]
    payload["external_link_targets"] = links[:MAX_ITEMS]
    payload["counts"] = {"external_formulas": len(formulas), "link_targets": len(links)}
    if len(formulas) >= MAX_ITEMS:
        limit(payload, f"Formula listings are capped at {MAX_ITEMS} items")
    limit(payload, "Formulas are recorded as text only; no value is recalculated or fetched")
    return payload


# ---------------------------------------------------------------------------
# G-0394: external data connections


def spreadsheet_external_connections(data: bytes) -> dict[str, Any]:
    """List declared spreadsheet data connections without connecting."""
    payload = _sheet(data, "G-0394")
    if payload["container"] != "zip-xml":
        return payload
    archive = open_zip(data)
    names = zip_names(archive)
    connections: list[dict[str, str]] = []
    for name in names:
        lower = name.casefold()
        if lower == "xl/connections.xml":
            text = member_text(archive, name)
            if not text:
                continue
            try:
                root = safe_xml(text.encode("utf-8", "replace"), label=name)
            except Exception as error:
                note(payload, f"{name}: {error}")
                continue
            for element in root.iter():
                if local_name(element.tag) != "connection":
                    continue
                connections.append({
                    "kind": clean(element.attrib.get("type", "unknown"), 80),
                    "name": clean(element.attrib.get("name", ""), 200),
                    "target": _redact(element.attrib.get("connectionString", "")),
                    "declared_at": name,
                    "refresh_on_load": clean(element.attrib.get("refreshOnLoad", "0"), 10),
                })
        elif lower.endswith(".rels"):
            for item in _rels_targets(archive, name):
                connections.append({**item, "name": "", "refresh_on_load": ""})
        elif lower.startswith(("xl/querytables/", "xl/tables/", "xl/pivotcache/")) and lower.endswith(".xml"):
            text = member_text(archive, name)
            if not text:
                continue
            try:
                root = safe_xml(text.encode("utf-8", "replace"), label=name)
            except Exception:
                continue
            for element in root.iter():
                tag = local_name(element.tag)
                if tag not in ("queryTable", "cacheSource", "worksheetSource", "dbPr", "olapPr"):
                    continue
                target = clean(element.attrib.get("connectionId", element.attrib.get("name", "")), 200)
                if target:
                    connections.append({
                        "kind": tag,
                        "name": clean(element.attrib.get("name", ""), 200),
                        "target": target,
                        "declared_at": name,
                        "refresh_on_load": clean(element.attrib.get("refreshOnLoad", ""), 10),
                    })
        elif lower in ("content.xml", "styles.xml"):
            text = member_text(archive, name)
            if not text or "database-range" not in text:
                continue
            try:
                root = safe_xml(text.encode("utf-8", "replace"), label=name)
            except Exception as error:
                note(payload, f"{name}: {error}")
                continue
            for element in root.iter():
                if local_name(element.tag) not in ("database-range", "source-cell-range"):
                    continue
                target = " ".join(
                    clean(value, 400)
                    for key, value in element.attrib.items()
                    if local_name(key) in ("database-name", "cell-range-address", "name")
                )
                if target:
                    connections.append({
                        "kind": local_name(element.tag),
                        "name": clean(element.attrib.get("name", ""), 200),
                        "target": _redact(target),
                        "declared_at": name,
                        "refresh_on_load": "",
                    })
    payload["connections"] = connections[:MAX_ITEMS]
    payload["counts"] = {"connections": len(connections)}
    if len(connections) >= MAX_ITEMS:
        limit(payload, f"Connection listings are capped at {MAX_ITEMS} items")
    limit(payload, "Credentials in connection strings are redacted; no data source is contacted")
    return payload
