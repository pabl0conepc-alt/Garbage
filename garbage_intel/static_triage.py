"""Static triage helpers for local files and scanner outputs (W3-17C).

This module implements ideas G-0835 to G-0850 of the catalogue: bounded,
offline inspection of local bytes and structured normalization of scanner
results. It is additive: nothing here changes an existing API, storage schema
or web surface.

Scope and non-goals
-------------------
Every function is read-only with respect to the analysed bytes. Samples are
never executed, emulated, detonated, fetched or opened by an application. No
network access is performed. Nothing here is a malware verdict: matches,
scores and scanner positions are signals that stay in separate fields. There
are no people or personal data in this module's outputs. ``store_sample`` is
the only function that writes bytes, and it does so only to an explicitly
chosen local directory with a strict size limit and private permissions.

Only the Python standard library and sibling read-only helpers are used.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import struct
from collections.abc import Callable, Iterable, Mapping, Sequence
from html.parser import HTMLParser
from typing import Any

from .errors import ValidationError
from .modules import yara_engine

# --- shared bounds ---------------------------------------------------------

MAX_INPUT_BYTES = 8 * 1024 * 1024
MAX_YARA_SOURCE_BYTES = 2 * 1024 * 1024
MAX_SCAN_BYTES = 1024 * 1024
MAX_BENIGN_BYTES = 256 * 1024
MAX_SAMPLE_STORE_BYTES = 1024 * 1024
MAX_ISO_ENTRIES = 300
MAX_ISO_FILE_BYTES = 64 * 1024
MAX_RECORDS = 100
MAX_PREVIEW = 200

_SHA256 = re.compile(r"[0-9a-f]{64}\Z", re.IGNORECASE)
_FILENAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,120}\Z")
_ATTR_EVENT = re.compile(r"on[a-z]{3,32}\Z", re.IGNORECASE)
_JS_URL = re.compile(r"\s*javascript\s*:", re.IGNORECASE)
_AUTORUN_NAME = "AUTORUN.INF"
_SIG_VERSION = re.compile(r"(\d{4,8})\b")
_HEX = re.compile(r"[0-9a-fA-F]{64}\Z")


def _bytes(data: object, field: str, *, limit: int = MAX_INPUT_BYTES) -> bytes:
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise ValidationError(f"{field} must be bytes")
    raw = bytes(data)
    if len(raw) > limit:
        raise ValidationError(f"{field} exceeds the {limit} byte limit")
    return raw


def _text(value: object, field: str, *, limit: int = MAX_PREVIEW) -> str:
    if not isinstance(value, str):
        raise ValidationError(f"{field} must be a string")
    if len(value) > limit:
        raise ValidationError(f"{field} exceeds {limit} characters")
    return value.strip()


def _preview(value: object, limit: int = MAX_PREVIEW) -> str:
    return " ".join(str(value or "").split())[:limit]


def _sha256(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _u16(data: bytes, offset: int) -> int:
    if offset < 0 or offset + 2 > len(data):
        return 0
    return struct.unpack_from("<H", data, offset)[0]


def _u32(data: bytes, offset: int) -> int:
    if offset < 0 or offset + 4 > len(data):
        return 0
    return struct.unpack_from("<I", data, offset)[0]


# ---------------------------------------------------------------------------
# G-0835 — event handlers in local HTML, without opening the page
# ---------------------------------------------------------------------------


class _HandlerCollector(HTMLParser):
    """Collect inline event handlers and script references from markup text."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=False)
        self.handlers: list[dict[str, Any]] = []
        self.javascript_urls: list[dict[str, str]] = []
        self.external_scripts: list[dict[str, str]] = []
        self.inline_documents = 0
        self.count = 0
        self.truncated = False

    def _record(self, tag: str, name: str, value: str | None, kind: str) -> None:
        self.count += 1
        if len(self.handlers) >= MAX_RECORDS:
            self.truncated = True
            return
        self.handlers.append(
            {
                "kind": kind,
                "tag": tag.lower()[:40],
                "attribute": name.lower()[:40],
                "value_preview": _preview(value or ""),
            }
        )

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        for name, value in attrs:
            lowered = name.lower()
            if _ATTR_EVENT.fullmatch(lowered):
                self._record(tag, name, value, "event-handler")
            elif lowered in {"href", "src", "action", "formaction", "data", "xlink:href"} and value and _JS_URL.match(value):
                if len(self.javascript_urls) < MAX_RECORDS:
                    self.javascript_urls.append({"tag": tag.lower()[:40], "attribute": lowered, "value_preview": _preview(value)})
                else:
                    self.truncated = True
            elif lowered == "srcdoc":
                self.inline_documents += 1
                self._record(tag, name, value, "inline-document")
            elif tag.lower() == "script" and lowered == "src" and value:
                if len(self.external_scripts) < MAX_RECORDS:
                    self.external_scripts.append({"attribute": "src", "value_preview": _preview(value)})
                else:
                    self.truncated = True


def html_event_handlers(data: object) -> dict[str, Any]:
    """G-0835: list event-handler attributes in local HTML, without loading it.

    The bytes are parsed as text only: no URL is fetched, no script runs and no
    page is opened. Long inputs are capped and overlong attribute values are
    shown as truncated previews.
    """

    raw = _bytes(data, "data")
    collector = _HandlerCollector()
    try:
        collector.feed(raw.decode("utf-8", errors="replace"))
        collector.close()
    except AssertionError:  # defensive: a malformed parser state is not a verdict
        pass
    return {
        "format": "html",
        "event_handlers": collector.handlers,
        "javascript_urls": collector.javascript_urls,
        "external_scripts": collector.external_scripts,
        "inline_documents": collector.inline_documents,
        "count": collector.count,
        "truncated": collector.truncated,
        "not_executed": True,
        "notes": [
            "Attributes are declared in the markup; the page was not opened and no handler was executed.",
            "Presence of a handler is a lead, not proof of malicious intent.",
        ],
    }


# ---------------------------------------------------------------------------
# G-0836 — LNK analysis already exists in modules/legacy_formats.analyse_lnk
# (declared targets, arguments, string data, extra blocks and target ID list).
# Intentionally not duplicated here; see docs/W3_17C.md.
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# G-0837 — boot entries and declared autorun files in ISO 9660 images
# ---------------------------------------------------------------------------


def _iso_directories(data: bytes) -> tuple[dict[str, Any], bool, list[str]]:
    """Return the primary descriptor, the boot flag and opening notes."""

    notes: list[str] = []
    if len(data) < 0x8800 or data[0x8001 : 0x8006] != b"CD001":
        raise ValidationError("not an ISO 9660 image")
    primary: dict[str, Any] | None = None
    boot = False
    boot_catalog: int | None = None
    for index in range(16, 80):
        offset = index * 2048
        descriptor = data[offset : offset + 2048]
        if len(descriptor) < 2048 or descriptor[1:6] != b"CD001":
            break
        kind = descriptor[0]
        if kind == 255:
            break
        if kind == 0:
            boot = boot or descriptor[7:30].startswith(b"EL TORITO SPECIFICATION")
            if boot and boot_catalog is None:
                boot_catalog = _u32(descriptor, 71)
        elif kind == 1 and primary is None:
            primary = {
                "root_extent": _u32(descriptor, 158),
                "root_size": _u32(descriptor, 166),
                "logical": _u16(descriptor, 128) or 2048,
            }
    if primary is None:
        raise ValidationError("missing primary volume descriptor")
    if boot_catalog is not None:
        notes.append(f"boot catalogue declared at sector {boot_catalog}; not followed")
    if boot:
        notes.append("El Torito boot descriptor declared; boot code was not read or executed")
    primary["boot"] = boot
    return primary, boot, notes


def _iso_entries(data: bytes, primary: dict[str, Any]) -> tuple[list[dict[str, Any]], bool]:
    logical = primary["logical"]
    queue: list[tuple[int, int, str, int]] = [(primary["root_extent"], primary["root_size"], "", 0)]
    seen: set[int] = set()
    entries: list[dict[str, Any]] = []
    truncated = False
    while queue and len(entries) < MAX_ISO_ENTRIES:
        extent, size, prefix, depth = queue.pop(0)
        if extent in seen or depth > 6:
            continue
        seen.add(extent)
        raw = data[extent * logical : extent * logical + min(size, 256 * 1024)]
        position = 0
        while position < len(raw) and len(entries) < MAX_ISO_ENTRIES:
            length = raw[position]
            if length == 0:
                position = (position // logical + 1) * logical
                continue
            record = raw[position : position + length]
            position += length
            if len(record) < 34:
                break
            name_length = record[32]
            name_raw = record[33 : 33 + name_length]
            if name_raw in (b"\0", b"\1"):
                continue
            if name_length > 1 and name_raw[:1] == b"\x00":
                # Joliet names are UTF-16BE; only needed to locate autorun.inf.
                name = name_raw.decode("utf-16-be", errors="replace")
            else:
                name = name_raw.decode("ascii", errors="replace")
            name = name.split(";", 1)[0].rstrip(".").strip()
            directory = bool(record[25] & 2)
            child_extent = _u32(record, 2)
            child_size = _u32(record, 10)
            path = f"{prefix}{name}" + ("/" if directory else "")
            entries.append({"path": _preview(path, 300), "extent": child_extent, "size": child_size, "directory": directory})
            if directory:
                queue.append((child_extent, child_size, path, depth + 1))
    if len(entries) >= MAX_ISO_ENTRIES:
        truncated = True
    return entries, truncated


def _autorun_directives(raw: bytes) -> list[dict[str, str]]:
    directives: list[dict[str, str]] = []
    section = ""
    for line in raw[:MAX_ISO_FILE_BYTES].decode("cp1252", errors="replace").splitlines():
        text = line.strip()
        if not text or text.startswith((";", "#")):
            continue
        header = re.fullmatch(r"\[([^\]]{1,80})\]", text)
        if header:
            section = header.group(1).strip()
            continue
        if "=" not in text:
            continue
        key, value = text.split("=", 1)
        key, value = key.strip().lower(), value.strip()
        if not key or not section.lower().startswith("autorun") and key not in {"useautoplay", "open", "shellexecute"}:
            continue
        if len(directives) >= MAX_RECORDS:
            break
        directives.append(
            {
                "section": _preview(section, 80),
                "key": _preview(key, 80),
                "value": _preview(value),
                "declares_execution": key in {"open", "shellexecute"} or key.endswith("\\command"),
            }
        )
    return directives


def iso_boot_autorun(data: object) -> dict[str, Any]:
    """G-0837: report boot descriptors and declared autorun files in an ISO.

    The image is parsed as bytes. Directives are declarations found in
    ``autorun.inf`` records; nothing is booted, mounted or opened.
    """

    raw = _bytes(data, "data")
    primary, _boot, notes = _iso_directories(raw)
    entries, truncated = _iso_entries(raw, primary)
    autorun_files = [item for item in entries if not item["directory"] and item["path"].upper().split("/")[-1].startswith(_AUTORUN_NAME)]
    directives: list[dict[str, str]] = []
    for item in autorun_files[:10]:
        start = item["extent"] * primary["logical"]
        directives.extend(_autorun_directives(raw[start : start + min(item["size"], MAX_ISO_FILE_BYTES)]))
    if truncated:
        notes.append("entry listing was capped; additional files may exist")
    return {
        "format": "iso",
        "boot": primary["boot"],
        "autorun_files": [item["path"] for item in autorun_files[:MAX_RECORDS]],
        "autorun_directives": directives[:MAX_RECORDS],
        "entry_count": len(entries),
        "truncated": truncated,
        "not_executed": True,
        "notes": notes + ["Autorun directives are text declarations; no file was opened or run."],
    }


# ---------------------------------------------------------------------------
# G-0838 — metadata of YARA scans with per-rule hash and declared version
# ---------------------------------------------------------------------------


def _compile(source: object) -> Any:
    if not isinstance(source, str):
        raise ValidationError("source must be a string")
    if len(source.encode("utf-8", errors="replace")) > MAX_YARA_SOURCE_BYTES:
        raise ValidationError(f"source exceeds the {MAX_YARA_SOURCE_BYTES} byte limit")
    try:
        return yara_engine.compile_rules(source)
    except yara_engine.YaraError as exc:
        raise ValidationError(f"YARA rule error: {exc}") from exc


def _rule_digest(rule: Any) -> str:
    canonical = {
        "name": rule.name,
        "tags": list(rule.tags),
        "meta": {str(key): str(value) for key, value in sorted(rule.meta.items(), key=lambda item: str(item[0]))},
        "strings": [
            {"identifier": item.identifier, "kind": item.kind, "pattern": (item.literal.hex() if item.literal is not None else str(item.pattern.pattern))}
            for item in rule.strings
        ],
        "private": bool(rule.private),
        "global": bool(rule.is_global),
    }
    return _sha256(json.dumps(canonical, sort_keys=True, ensure_ascii=False).encode("utf-8"))


def yara_rule_metadata(source: object, *, scan: object = None) -> dict[str, Any]:
    """G-0838: normalize scan metadata, preserving each rule's hash/version.

    The original source is never modified and no file is scanned here unless a
    caller-supplied ``scan`` result is attached. Rules come from the local
    stdlib-compatible engine; no external YARA binary is invoked.
    """

    ruleset = _compile(source)
    rules = []
    for rule in ruleset.rules:
        version = next((str(value) for key, value in rule.meta.items() if str(key).lower() == "version"), None)
        rules.append(
            {
                "name": rule.name[:200],
                "tags": [str(tag)[:80] for tag in rule.tags][:20],
                "version": _preview(version, 80) if version else None,
                "sha256": _rule_digest(rule),
                "string_count": len(rule.strings),
                "private": bool(rule.private),
                "global": bool(rule.is_global),
            }
        )
    payload: dict[str, Any] = {
        "source_sha256": _sha256(source.encode("utf-8")),
        "rule_count": len(rules),
        "rules": rules,
        "notes": ["Hashes identify the declared rule content; they are not reputation or a verdict."],
    }
    if scan is not None:
        if not isinstance(scan, Mapping):
            raise ValidationError("scan must be a mapping")
        payload["scan"] = {
            "match_count": scan.get("match_count", len(scan.get("matches") or [])),
            "timed_out": bool(scan.get("timed_out", False)),
            "engine": _preview(scan.get("engine", ""), 80),
        }
    return payload


# ---------------------------------------------------------------------------
# G-0839 — only approved rules, over a bounded local evidence copy
# ---------------------------------------------------------------------------


def approved_yara_scan(
    source: object,
    *,
    approved: Iterable[object],
    data: object,
    max_bytes: int = MAX_SCAN_BYTES,
) -> dict[str, Any]:
    """G-0839: scan a bounded copy of local bytes with approved rules only.

    ``approved`` names select rules from ``source``; every other rule is
    excluded. Only the first ``max_bytes`` bytes are copied into the scan. The
    bytes are never executed and no external process is started.
    """

    ruleset = _compile(source)
    if not isinstance(approved, Iterable) or isinstance(approved, (str, bytes)):
        raise ValidationError("approved must be an iterable of rule names")
    names = sorted({_text(name, "approved name", limit=200) for name in approved})
    if not isinstance(max_bytes, int) or isinstance(max_bytes, bool) or not 1 <= max_bytes <= MAX_SCAN_BYTES:
        raise ValidationError(f"max_bytes must be between 1 and {MAX_SCAN_BYTES}")
    raw = _bytes(data, "data", limit=MAX_INPUT_BYTES)
    selected = [rule for rule in ruleset.rules if rule.name in names]
    excluded = [rule.name[:200] for rule in ruleset.rules if rule.name not in names]
    unknown = [name for name in names if name not in {rule.name for rule in ruleset.rules}]
    sample = raw[:max_bytes]
    result = yara_engine.scan(yara_engine.RuleSet(rules=selected), sample)
    matches = [
        {"rule": str(match.get("rule", ""))[:200], "tags": [str(tag)[:80] for tag in match.get("tags", [])][:20]}
        for match in result.get("matches", [])
    ]
    notes = ["Only approved rules were used; a match is a pattern observation, not a verdict."]
    if unknown:
        notes.append("Unknown approved names were ignored: " + ", ".join(unknown[:10]))
    if len(raw) > max_bytes:
        notes.append(f"Evidence copy was capped at {max_bytes} bytes; later bytes were not scanned")
    return {
        "approved": names,
        "excluded": excluded[:MAX_RECORDS],
        "selected_count": len(selected),
        "scanned_bytes": len(sample),
        "source_bytes": len(raw),
        "truncated": len(raw) > max_bytes,
        "matches": matches[:MAX_RECORDS],
        "match_count": len(matches),
        "not_executed": True,
        "notes": notes,
    }


# ---------------------------------------------------------------------------
# G-0840 — benign corpus gate before bulk use
# ---------------------------------------------------------------------------


def validate_yara_for_bulk(source: object, *, benign: Mapping[str, object]) -> dict[str, Any]:
    """G-0840: check a rule set against benign bytes before allowing bulk use.

    ``benign`` maps a sample label to in-memory bytes. Nothing is written to
    disk or executed. ``allowed`` is false when any rule matches a benign
    sample or when the corpus is empty.
    """

    ruleset = _compile(source)
    if not isinstance(benign, Mapping) or not benign:
        raise ValidationError("benign must be a non-empty mapping of label to bytes")
    false_positives: list[dict[str, Any]] = []
    checked = 0
    for label, value in benign.items():
        name = _text(label, "benign label", limit=120)
        raw = _bytes(value, f"benign[{name}]", limit=MAX_BENIGN_BYTES)
        checked += 1
        result = yara_engine.scan(ruleset, raw)
        matched = sorted({str(match.get("rule", ""))[:200] for match in result.get("matches", [])})
        if matched:
            false_positives.append({"sample": name, "rules": matched[:20]})
    return {
        "valid": True,
        "allowed": not false_positives,
        "sample_count": checked,
        "false_positives": false_positives[:MAX_RECORDS],
        "notes": [
            "A clean result on a synthetic corpus is not proof of a low false-positive rate on real files.",
            "Bulk use remains gated by the explicit 'allowed' flag; no rule was auto-enabled.",
        ],
    }


# ---------------------------------------------------------------------------
# G-0841 — separate YARA, heuristic and antivirus signals
# ---------------------------------------------------------------------------

_HEURISTIC_WEIGHTS = {
    "high-entropy": 2,
    "extension-mismatch": 2,
    "lnk-command": 3,
    "lnk-padded-arguments": 2,
    "pdf-active-content": 2,
    "iso-executable-content": 2,
    "msi-custom-actions": 2,
    "embedded-executable": 3,
    "embedded-private-key": 3,
    "truncated-structure": 1,
    "structural-note": 1,
    "rtf-active-content": 2,
    "ole-embedded-objects": 1,
}


def separate_signals(analysis: object) -> dict[str, Any]:
    """G-0841: keep YARA matches, heuristic score and AV verdict in distinct fields."""

    if not isinstance(analysis, Mapping):
        raise ValidationError("analysis must be a mapping")
    yara = analysis.get("yara") if isinstance(analysis.get("yara"), Mapping) else {}
    yara_matches: list[str] = []
    for item in yara.get("rulesets") or []:
        if isinstance(item, Mapping):
            for match in item.get("matches") or []:
                if isinstance(match, Mapping):
                    yara_matches.append(f"{item.get('ruleset', '')}:{match.get('rule', '')}")
    findings = [item for item in analysis.get("findings") or [] if isinstance(item, Mapping)]
    reasons = [
        {"code": _preview(item.get("code", ""), 80), "level": _preview(item.get("level", ""), 20)}
        for item in findings
        if item.get("code") in _HEURISTIC_WEIGHTS
    ][:MAX_RECORDS]
    score = sum(_HEURISTIC_WEIGHTS.get(item.get("code"), 0) for item in findings)
    antivirus = analysis.get("antivirus") if isinstance(analysis.get("antivirus"), Mapping) else {}
    return {
        "yara": {
            "matches": yara_matches[:MAX_RECORDS],
            "match_count": len(yara_matches),
        },
        "heuristic": {
            "score": min(score, 100),
            "scale_max": 100,
            "reasons": reasons,
        },
        "antivirus": {
            "status": _preview(antivirus.get("status", "not-run"), 40),
            "signature": _preview(antivirus.get("signature", ""), 120),
            "engine": _preview(antivirus.get("engine", ""), 120),
            "error": _preview(antivirus.get("error", ""), 120),
        },
        "notes": ["Signals are independent observations; this module does not combine them into a verdict."],
    }


# ---------------------------------------------------------------------------
# G-0842 — structured import of ClamAV results, with signature version
# ---------------------------------------------------------------------------


def _signature_version(text: str) -> str:
    match = _SIG_VERSION.search(text)
    return match.group(1) if match else ""


def import_clamav_result(scan: object, *, engine: object = None) -> dict[str, Any]:
    """G-0842: normalize a ClamAV result, preserving engine/signature versions."""

    if not isinstance(scan, Mapping):
        raise ValidationError("scan must be a mapping")
    status = str(scan.get("status", ""))
    if status not in {"clean", "infected", "error", "unavailable"}:
        raise ValidationError("scan.status must be clean, infected, error or unavailable")
    engine_map = engine if isinstance(engine, Mapping) else {}
    version_text = str(engine_map.get("version", scan.get("engine", "")))
    return {
        "scanner": "ClamAV",
        "status": status,
        "signature": _preview(scan.get("signature", ""), 200) if status == "infected" else "",
        "error": _preview(scan.get("error", ""), 200) if status == "error" else "",
        "engine_version": _preview(version_text, 200),
        "signature_version": _signature_version(version_text),
        "mode": _preview(scan.get("mode", ""), 40),
        "elapsed_ms": scan.get("elapsed_ms") if isinstance(scan.get("elapsed_ms"), int) else None,
        "notes": ["Engine and signature versions identify the database used; they are not a verdict."],
    }


# ---------------------------------------------------------------------------
# G-0843 — compare independent scanners without choosing a winner
# ---------------------------------------------------------------------------


def compare_scanner_results(results: Sequence[object]) -> dict[str, Any]:
    """G-0843: align diagnoses from independent scanners, no automatic winner."""

    if not isinstance(results, Sequence) or isinstance(results, (str, bytes)) or not results:
        raise ValidationError("results must be a non-empty sequence")
    scanners: list[dict[str, Any]] = []
    for item in results:
        if not isinstance(item, Mapping):
            raise ValidationError("each result must be a mapping")
        name = _text(item.get("scanner", item.get("engine", "unknown")), "scanner", limit=120)
        verdict = str(item.get("verdict", item.get("status", "unknown"))).lower()
        if verdict not in {"clean", "infected", "error", "unknown", "unavailable"}:
            verdict = "unknown"
        scanners.append(
            {
                "scanner": name,
                "verdict": verdict,
                "detail": _preview(item.get("signature", item.get("detail", "")), 200),
                "version": _preview(item.get("version", ""), 200),
            }
        )
    positions: dict[str, list[str]] = {"infected": [], "clean": [], "other": []}
    for item in scanners:
        bucket = "other" if item["verdict"] not in ("infected", "clean") else item["verdict"]
        positions[bucket].append(item["scanner"])
    decisive = [item for item in scanners if item["verdict"] in {"infected", "clean"}]
    agreement = bool(decisive) and len({item["verdict"] for item in decisive}) == 1
    return {
        "scanners": scanners,
        "verdicts": {item["scanner"]: item["verdict"] for item in scanners},
        "positions": positions,
        "agreement": agreement,
        "conflicting": not agreement and len(decisive) > 1,
        "winner": None,
        "notes": [
            "No scanner is chosen automatically; disagreements stay visible for contextual review.",
            "Different signatures, engines or scopes can legitimately disagree.",
        ],
    }


# ---------------------------------------------------------------------------
# G-0844 — catalog of static behavioural indicators by format family
# ---------------------------------------------------------------------------


STATIC_INDICATOR_CATALOG: dict[str, tuple[dict[str, str], ...]] = {
    "html": (
        {"code": "html-event-handler", "meaning": "Inline on* attribute declared in markup", "signal": "scripting lead", "not": "execution proof"},
        {"code": "html-js-url", "meaning": "javascript: URI in a navigation attribute", "signal": "scripting lead", "not": "reputation"},
        {"code": "html-remote-script", "meaning": "External script reference", "signal": "fetch lead (not fetched)", "not": "content of the script"},
    ),
    "lnk": (
        {"code": "lnk-command", "meaning": "Target/arguments reference a script host or remote path", "signal": "execution lead", "not": "confirmation the target exists"},
        {"code": "lnk-padded-arguments", "meaning": "Long whitespace hides the command in a dialog", "signal": "obfuscation lead", "not": "maliciousness"},
        {"code": "lnk-tracker", "meaning": "Tracker extra block with machine identifier", "signal": "provenance lead", "not": "attribution"},
    ),
    "iso": (
        {"code": "iso-el-torito", "meaning": "El Torito boot descriptor declared", "signal": "boot capability", "not": "boot code inspection"},
        {"code": "iso-autorun", "meaning": "autorun.inf declares an action", "signal": "auto-play lead", "not": "policy state of a host"},
        {"code": "iso-executable-content", "meaning": "Executable/script file listed in the image", "signal": "delivery lead", "not": "file behaviour"},
    ),
    "pdf": (
        {"code": "pdf-active-content", "meaning": "JavaScript, open action or launch action declared", "signal": "active-content lead", "not": "execution"},
        {"code": "pdf-encrypted", "meaning": "Encryption declared", "signal": "coverage gap", "not": "maliciousness"},
    ),
    "ole": (
        {"code": "ole-embedded-objects", "meaning": "Embedded OLE objects listed", "signal": "nested-content lead", "not": "object content"},
        {"code": "msi-custom-actions", "meaning": "CustomAction table declared", "signal": "install-time action lead", "not": "action outcome"},
    ),
    "rtf": (
        {"code": "rtf-remote-template", "meaning": "Remote template reference", "signal": "fetch lead", "not": "retrieved content"},
        {"code": "rtf-active-content", "meaning": "Active control or object declaration", "signal": "active-content lead", "not": "execution"},
    ),
    "executable": (
        {"code": "embedded-executable", "meaning": "Another executable header appears inside the file", "signal": "packing/nesting lead", "not": "carved payload"},
        {"code": "executable-static-only", "meaning": "Headers and sections parsed statically", "signal": "structure", "not": "runtime behaviour"},
    ),
    "archive": (
        {"code": "archive-many-entries", "meaning": "Large member count", "signal": "bulk lead", "not": "extracted content"},
        {"code": "archive-nested", "meaning": "Archive nested inside an archive", "signal": "layering lead", "not": "member behaviour"},
    ),
    "image": (
        {"code": "exif-gps", "meaning": "GPS coordinates in metadata", "signal": "provenance lead", "not": "origin proof"},
        {"code": "appended-data", "meaning": "Bytes appended after image markers", "signal": "staging lead", "not": "decoded payload"},
    ),
    "text": (
        {"code": "high-entropy", "meaning": "High byte entropy", "signal": "compression/encryption lead", "not": "maliciousness"},
        {"code": "embedded-indicator", "meaning": "Syntactic URL/IP/hash-like string", "signal": "pivot lead", "not": "reputation"},
    ),
}


def static_indicator_catalog(kind: object = None) -> dict[str, Any]:
    """G-0844: return the static-indicator catalog, optionally for one family."""

    if kind is not None:
        family = _text(kind, "kind", limit=80).lower()
        if family not in STATIC_INDICATOR_CATALOG:
            raise ValidationError("unknown format family: " + family)
        families = {family: STATIC_INDICATOR_CATALOG[family]}
    else:
        families = dict(STATIC_INDICATOR_CATALOG)
    return {
        "families": {name: [dict(item) for item in items] for name, items in families.items()},
        "family_count": len(families),
        "note": "Indicators are static observations with explicit 'not' limits; none is a verdict.",
    }


# ---------------------------------------------------------------------------
# G-0845 — regions that justify review with a specialized tool
# ---------------------------------------------------------------------------

_REVIEW_TOOLS = {
    "high-entropy": "entropy/hex inspection",
    "extension-mismatch": "header and hex inspection",
    "lnk-command": "shortcut property/hex inspection",
    "lnk-padded-arguments": "shortcut property/hex inspection",
    "pdf-active-content": "PDF structure inspector",
    "iso-executable-content": "disc-image browser",
    "iso-autorun": "disc-image browser",
    "msi-custom-actions": "MSI table viewer",
    "embedded-executable": "carving/hex editor",
    "embedded-private-key": "credential-handling tool",
    "truncated-structure": "original untruncated file",
    "structural-note": "binary structure viewer",
    "ole-embedded-objects": "OLE object viewer",
    "rtf-active-content": "RTF structure inspector",
    "yara-match": "rule source and matched-byte viewer",
    "antivirus-detection": "isolated analysis environment",
}


def manual_review_regions(analysis: object) -> dict[str, Any]:
    """G-0845: list regions worth a specialist tool, with explicit reasons."""

    if not isinstance(analysis, Mapping):
        raise ValidationError("analysis must be a mapping")
    regions: list[dict[str, Any]] = []
    for finding in analysis.get("findings") or []:
        if not isinstance(finding, Mapping):
            continue
        code = str(finding.get("code", ""))
        if len(regions) >= MAX_RECORDS:
            break
        regions.append(
            {
                "area": _preview(code, 80),
                "reason": _preview(finding.get("message", ""), 240),
                "tool": _REVIEW_TOOLS.get(code, "structure/hex inspection"),
                "priority": "high" if finding.get("level") == "warning" else "review",
            }
        )
    embedded = analysis.get("embedded")
    if isinstance(embedded, Mapping):
        for item in embedded.get("items") or []:
            if not isinstance(item, Mapping) or len(regions) >= MAX_RECORDS:
                continue
            regions.append(
                {
                    "area": "embedded-signature",
                    "offset": f"0x{item.get('offset', 0):x}" if isinstance(item.get("offset"), int) else "",
                    "reason": _preview(item.get("label", "signature appears at an offset"), 240),
                    "tool": "carving/hex editor",
                    "priority": "review",
                }
            )
    return {
        "regions": regions[:MAX_RECORDS],
        "count": len(regions),
        "truncated": len(regions) >= MAX_RECORDS,
        "note": "Regions are leads for review with a specialized tool; no tool was run and no conclusion is drawn.",
    }


# ---------------------------------------------------------------------------
# G-0846 — explicit static coverage report (what was not examined)
# ---------------------------------------------------------------------------


def static_coverage_report(analysis: object) -> dict[str, Any]:
    """G-0846: highlight explicitly everything a static pass did not examine."""

    if not isinstance(analysis, Mapping):
        raise ValidationError("analysis must be a mapping")
    examined = [key for key in ("format", "hashes", "structure", "metadata", "strings", "indicators", "text") if key in analysis]
    limitations = [str(item)[:400] for item in analysis.get("limitations") or [] if isinstance(item, str)]
    not_examined = [
        "Sample bytes were not executed, emulated, detonated or opened by an application.",
        "No network request, reputation lookup or remote content fetch was made.",
        "Archive members were listed but not extracted to disk.",
        "Embedded signatures were located but not carved or validated.",
        "Encrypted or compressed inner content was not decrypted or decompressed past bounded headers.",
        "Runtime behaviour, persistence and memory-resident activity were not observed.",
        "OCR and specialized parsers were not forced when unavailable or inconclusive.",
        "No malware verdict, attribution or intent inference was produced.",
    ]
    for item in limitations:
        if item not in not_examined:
            not_examined.append(item)
    return {
        "examined": examined,
        "not_examined": not_examined,
        "limitations": limitations,
        "explicit": True,
        "note": "Coverage is stated explicitly: absence of a finding is not evidence of safety.",
    }


# ---------------------------------------------------------------------------
# G-0847 — storing a sample only with an explicit directory and local limits
# ---------------------------------------------------------------------------


def store_sample(
    data: object,
    *,
    directory: object,
    filename: object = "",
    max_bytes: int = MAX_SAMPLE_STORE_BYTES,
) -> dict[str, Any]:
    """G-0847: write bytes to an explicitly chosen directory, with a hard cap.

    There is deliberately no default directory. An existing target is never
    overwritten (``O_EXCL``) and the file is created with mode 0600.
    """

    raw = _bytes(data, "data", limit=MAX_SAMPLE_STORE_BYTES)
    if not isinstance(max_bytes, int) or isinstance(max_bytes, bool) or not 1 <= max_bytes <= MAX_SAMPLE_STORE_BYTES:
        raise ValidationError(f"max_bytes must be between 1 and {MAX_SAMPLE_STORE_BYTES}")
    if len(raw) > max_bytes:
        raise ValidationError(f"sample exceeds the {max_bytes} byte limit")
    folder = _text(directory, "directory", limit=4096)
    if not folder:
        raise ValidationError("directory must be chosen explicitly")
    resolved = os.path.realpath(folder)
    if not os.path.isdir(resolved):
        raise ValidationError("directory does not exist")
    digest = _sha256(raw)
    name = _text(filename, "filename", limit=160) if filename is not None else ""
    if name:
        if not _FILENAME.fullmatch(name):
            raise ValidationError("filename must be a simple name without separators")
        if name.startswith("."):
            raise ValidationError("filename must not be hidden")
    else:
        name = "sample-" + digest[:16] + ".bin"
    path = os.path.join(resolved, name)
    try:
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError as exc:
        raise ValidationError("target file already exists; it was not overwritten") from exc
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(raw)
    except BaseException:
        try:
            os.unlink(path)
        except OSError:
            pass
        raise
    return {
        "stored": True,
        "path": path,
        "filename": name,
        "size_bytes": len(raw),
        "sha256": digest,
        "mode": "0600",
        "notes": ["Stored only because the caller chose this directory explicitly; the sample was not opened or executed."],
    }


# ---------------------------------------------------------------------------
# G-0848 — hash-only reference mode
# ---------------------------------------------------------------------------


def hash_reference(data: object = None, *, sha256: object = None) -> dict[str, Any]:
    """G-0848: reference a sample by hash without keeping any of its bytes."""

    has_data = data is not None
    has_digest = sha256 is not None
    if has_data == has_digest:
        raise ValidationError("provide either data or sha256, not both")
    if has_data:
        raw = _bytes(data, "data")
        digest = _sha256(raw)
        fingerprints = {"sha1": hashlib.sha1(raw).hexdigest(), "md5": hashlib.md5(raw).hexdigest()}
    else:
        digest = _text(sha256, "sha256", limit=64).lower()
        if not _HEX.fullmatch(digest):
            raise ValidationError("sha256 must be 64 hexadecimal characters")
        fingerprints = {"sha1": None, "md5": None}
    return {
        "mode": "hash-only",
        "sha256": digest,
        **fingerprints,
        "bytes_stored": False,
        "note": "Only the digest is retained; sample bytes are neither written nor kept in the result.",
    }


# ---------------------------------------------------------------------------
# G-0849 — benign in-memory corpus for parser false-positive checks
# ---------------------------------------------------------------------------


def benign_corpus() -> dict[str, bytes]:
    """G-0849: return small synthetic benign samples, generated in memory."""

    return {
        "plain.txt": b"Hello world. This is ordinary text with no active content.\n",
        "page.html": b"<!doctype html><html><head><title>Notes</title></head><body><p>Plain notes.</p></body></html>",
        "data.json": b'{"title":"notes","items":[1,2,3],"active":false}',
        "data.xml": b"<?xml version='1.0'?><catalog><item id='1'>book</item></catalog>",
        "table.csv": b"name,value\nalpha,1\nbeta,2\n",
        "readme.md": b"# Notes\n\nA short, harmless document.\n",
    }


def check_parser_false_positives(
    parser: Callable[[bytes], object],
    *,
    corpus: object = None,
) -> dict[str, Any]:
    """G-0849: run a parser over benign bytes and report false positives.

    A crash or a non-empty ``findings``/``flags`` result on benign input is
    reported as a possible false positive; it is not a verdict on the parser.
    """

    if not callable(parser):
        raise ValidationError("parser must be callable")
    samples = benign_corpus() if corpus is None else corpus
    if not isinstance(samples, Mapping) or not samples:
        raise ValidationError("corpus must be a non-empty mapping of label to bytes")
    failures: list[dict[str, str]] = []
    flagged: list[dict[str, Any]] = []
    checked = 0
    for label, value in samples.items():
        name = _text(label, "corpus label", limit=120)
        raw = _bytes(value, f"corpus[{name}]", limit=MAX_BENIGN_BYTES)
        checked += 1
        try:
            result = parser(raw)
        except Exception as exc:  # a parser crash on benign input is the signal
            failures.append({"sample": name, "error": _preview(str(exc), 200)})
            continue
        if isinstance(result, Mapping):
            hits = list(result.get("findings") or []) + list(result.get("flags") or [])
            if hits:
                flagged.append({"sample": name, "count": min(len(hits), 3)})
    return {
        "sample_count": checked,
        "failures": failures[:MAX_RECORDS],
        "flagged": flagged[:MAX_RECORDS],
        "clean": checked - len(failures) - len(flagged),
        "notes": ["Benign inputs are synthetic; results are triage leads for parser review, not proof of a defect."],
    }


# ---------------------------------------------------------------------------
# G-0850 — warnings against opening suspicious files in common applications
# ---------------------------------------------------------------------------

_OPEN_RISK_EXTENSIONS = frozenset(
    {"exe", "dll", "scr", "com", "pif", "lnk", "js", "jse", "vbs", "vbe", "wsf", "hta", "bat", "cmd", "ps1", "msi", "cpl", "iso", "img", "vhd", "jar", "docm", "xlsm", "pptm"}
)
_APP_BY_EXTENSION = {
    "iso": ("disc/image mounter or burner", "file manager double-click"),
    "img": ("disc/image mounter or burner", "file manager double-click"),
    "lnk": ("shortcut property viewer", "file manager double-click"),
    "js": ("text editor", "script host"),
    "vbs": ("text editor", "script host"),
    "ps1": ("text editor", "script host"),
    "hta": ("text editor", "web browser"),
    "docm": ("office suite in protected view", "office suite with macros enabled"),
    "xlsm": ("office suite in protected view", "office suite with macros enabled"),
    "pptm": ("office suite in protected view", "office suite with macros enabled"),
    "exe": ("isolated analysis environment", "double-click from a file manager"),
    "scr": ("isolated analysis environment", "file manager double-click"),
    "msi": ("isolated analysis environment", "installer double-click"),
}


def open_warnings(filename: object = "", *, analysis: object = None) -> dict[str, Any]:
    """G-0850: advisory warnings to avoid opening a suspicious file normally.

    Nothing is opened, previewed or launched by this function; the result is
    purely advisory text derived from the declared name and prior findings.
    """

    name = _text(filename, "filename", limit=300)
    extension = name.rsplit(".", 1)[-1].lower() if "." in name else ""
    report = analysis if isinstance(analysis, Mapping) else {}
    codes = [str(item.get("code", "")) for item in report.get("findings") or [] if isinstance(item, Mapping)]
    av = report.get("antivirus") if isinstance(report.get("antivirus"), Mapping) else {}
    yara = report.get("yara") if isinstance(report.get("yara"), Mapping) else {}
    signals = [code for code in codes if code in _REVIEW_TOOLS]
    infected = av.get("status") == "infected"
    yara_hits = bool(yara.get("match_count"))
    if infected or extension in {"exe", "scr", "com", "pif", "dll"}:
        level = "high"
    elif extension in _OPEN_RISK_EXTENSIONS or signals or yara_hits:
        level = "medium"
    elif name:
        level = "low"
    else:
        level = "unknown"
    warnings: list[str] = []
    if extension in _OPEN_RISK_EXTENSIONS:
        warnings.append(f"The extension '{extension}' is associated with executable or active content.")
    if infected:
        warnings.append("An antivirus engine reported a signature; treat the file as suspicious.")
    if yara_hits:
        warnings.append("Local YARA rules matched the bytes; a match is a pattern observation, not a verdict.")
    for code in signals[:5]:
        warnings.append(f"Static signal '{code}' was recorded; see the structured finding.")
    if not warnings:
        warnings.append("No specific static signal was supplied; the file was not inspected by this advisory.")
    apps = _APP_BY_EXTENSION.get(extension, ("structure/hex inspection", "default application double-click"))
    return {
        "filename": name,
        "risk_level": level,
        "warnings": warnings[:MAX_RECORDS],
        "do_not_open_with": [apps[1]],
        "open_only_with": [apps[0]],
        "guidance": [
            "Keep the original bytes unchanged and work on a copy in an isolated environment.",
            "Inspect structure and metadata with a read-only tool before any application opens the file.",
        ],
        "not_opened": True,
        "note": "Advisory only: nothing was opened, previewed or executed, and no verdict is issued.",
    }


__all__ = [
    "MAX_INPUT_BYTES",
    "MAX_SAMPLE_STORE_BYTES",
    "STATIC_INDICATOR_CATALOG",
    "approved_yara_scan",
    "benign_corpus",
    "check_parser_false_positives",
    "compare_scanner_results",
    "hash_reference",
    "html_event_handlers",
    "import_clamav_result",
    "iso_boot_autorun",
    "manual_review_regions",
    "open_warnings",
    "separate_signals",
    "static_coverage_report",
    "static_indicator_catalog",
    "store_sample",
    "validate_yara_for_bulk",
    "yara_rule_metadata",
]
