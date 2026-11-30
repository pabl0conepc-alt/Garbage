"""Local privacy and sharing governance for catalogue area 21.

This module covers the area-21 ideas that are not implemented elsewhere:
G-1038 (export of the application's own egress log), G-1042 (field-level
sharing policy for case packages), G-1043 (author-metadata check before a demo
document is published), G-1044 (fully synthetic demo dataset), G-1046 and
G-1047 (aggregate-only, opt-in local usage metrics and report), G-1048 (plugin
privacy risk assessment), G-1049 (explicit human review of plugin permissions) and
G-1050 (operator-configured jurisdiction notes, never legal advice).

G-1035/1036/1037 are in :mod:`garbage_intel.offline_guard`, G-1039/1040/1041
in :mod:`garbage_intel.cti_export` and G-1045 in
:mod:`garbage_intel.fixture_audit`. Nothing here changes those modules or any
other public API: these are additional, opt-in helpers for callers.

Everything is standard library only and entirely local. No function in this
module opens a socket, resolves a name, starts a process, queries a service or
identifies a person. Reports carry fixed labels and bounded text only; values
such as author names, e-mail addresses and case content are never copied into
a finding. The usage counters, review decisions and jurisdiction notes live in
memory and are never transmitted.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import math
import re
import threading
import time
import zipfile
from collections import Counter, deque
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Mapping

from .errors import ConflictError, PayloadTooLargeError, ValidationError
from .redaction import sanitize_log

# Shared bounds. Every externally supplied string is collapsed and capped
# before it is kept in a report, and collections are bounded so a crafted
# input cannot turn a local review into an unbounded allocation.
MAX_EXPORT_BYTES = 4 * 1024 * 1024
MAX_DOCUMENT_BYTES = 2 * 1024 * 1024
MAX_TEXT = 400
MAX_DEPTH = 8
MAX_ITEMS = 200
MAX_EGRESS_ENTRIES = 2_000
MAX_HOSTS = 10
MAX_USAGE_EVENTS = 1_024
MAX_REVIEW_RECORDS = 100
MAX_LEGAL_TEXT = 1_500

_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]+")
_WHITESPACE = re.compile(r"\s{2,}")
_FIELD_SEPARATORS = re.compile(r"[^a-z0-9]+")


def _text(value: object, limit: int = MAX_TEXT) -> str:
    """Single-line, bounded text. Never preserves control characters."""
    result = value if isinstance(value, str) else ("" if value is None else str(value))
    return _WHITESPACE.sub(" ", _CONTROL.sub(" ", result)).strip()[:limit]


def _field_key(value: object) -> str:
    """Normalise a field name for a policy lookup (case/separator insensitive)."""
    return _FIELD_SEPARATORS.sub("_", _text(value, 80).lower()).strip("_")


def _integer(value: object) -> int:
    try:
        return int(value)  # type: ignore[arg-type]
    except (TypeError, ValueError, OverflowError) as exc:
        raise ValidationError("expected an integer value") from exc


def _number(value: object) -> float:
    try:
        return float(value)  # type: ignore[arg-type]
    except (TypeError, ValueError, OverflowError) as exc:
        raise ValidationError("expected a numeric value") from exc


# ---------------------------------------------------------------------------
# G-1038: operator-facing export of the application's own egress log


EGRESS_FORMATS = ("json", "csv")
_CSV_HEADER = ("seq", "at", "label", "host", "purpose", "allowed")
_FORMULA_PREFIX = ("=", "+", "-", "@")


def _csv_cell(value: object) -> str:
    """Keep a cell inert when opened in a spreadsheet."""
    text = str(value)
    return "'" + text if text.startswith(_FORMULA_PREFIX) else text


def _host_only(value: object) -> str:
    """Reduce a reported target to a bare host name (no URL, user or query)."""
    text = _text(value, 253).lower()
    if "://" in text:
        text = text.split("://", 1)[1]
    if "@" in text:
        text = text.rsplit("@", 1)[1]
    for marker in ("/", "?", "#", ":"):
        text = text.split(marker, 1)[0]
    return text[:253] or "unknown"


def _egress_entry(raw: object) -> dict[str, Any]:
    if not isinstance(raw, Mapping):
        raise ValidationError("egress entries must be objects")
    return {
        "seq": _integer(raw.get("seq", 0)),
        "at": _number(raw.get("at", 0.0)),
        "label": sanitize_log(_text(raw.get("label"), 120))[:120],
        "host": _host_only(raw.get("host")),
        "purpose": sanitize_log(_text(raw.get("purpose"), 160))[:160],
        "allowed": bool(raw.get("allowed", True)),
    }


def format_egress_report(report: Mapping[str, Any], fmt: str = "json") -> str:
    """Render an egress report (see ``offline_guard.egress_report``) as text.

    Only the six fixed columns are exported. Every value is re-sanitised here,
    so a hand-built report cannot smuggle a URL, a credential or a spreadsheet
    formula into the operator's audit file. Nothing is sent anywhere.
    """
    choice = _text(fmt, 20).lower()
    if choice not in EGRESS_FORMATS:
        raise ValidationError("format must be json or csv")
    if not isinstance(report, Mapping):
        raise ValidationError("report must be a mapping")
    raw_entries = report.get("entries")
    if raw_entries is None:
        raw_entries = []
    if not isinstance(raw_entries, (list, tuple)):
        raise ValidationError("report entries must be a list")
    if len(raw_entries) > MAX_EGRESS_ENTRIES:
        raise PayloadTooLargeError(f"egress report exceeds {MAX_EGRESS_ENTRIES} entries")
    entries = [_egress_entry(item) for item in raw_entries]
    if choice == "json":
        payload = {
            "schema": "garbage-egress-audit/1",
            "offline_mode": bool(report.get("offline_mode", False)),
            "generated_at": _number(report.get("generated_at", 0.0)),
            "recorded": _integer(report.get("recorded", len(entries))),
            "dropped": _integer(report.get("dropped", 0)),
            "blocked_attempts": _integer(report.get("blocked_attempts", 0)),
            "entries": entries,
        }
        result = json.dumps(payload, ensure_ascii=False, sort_keys=True, indent=2)
    else:
        buffer = io.StringIO(newline="")
        writer = csv.writer(buffer, lineterminator="\n")
        writer.writerow(_CSV_HEADER)
        for item in entries:
            writer.writerow(
                (
                    item["seq"],
                    item["at"],
                    _csv_cell(item["label"]),
                    _csv_cell(item["host"]),
                    _csv_cell(item["purpose"]),
                    item["allowed"],
                )
            )
        result = buffer.getvalue()
    if len(result.encode("utf-8")) > MAX_EXPORT_BYTES:
        raise PayloadTooLargeError(f"egress export exceeds {MAX_EXPORT_BYTES} bytes")
    return result


def export_egress_log(destination: str | Path, *, fmt: str = "json", overwrite: bool = False) -> dict[str, Any]:
    """Write the current in-memory egress log to a local file and describe it.

    The export is a snapshot of what callers reported to ``offline_guard``; it
    is not a packet capture and it performs no network I/O. An existing file is
    never replaced unless ``overwrite=True``, and a symlink is refused so an
    export cannot be redirected outside its directory.
    """
    from .offline_guard import egress_report  # local import: no import-time coupling

    snapshot = egress_report()
    result = format_egress_report(snapshot, fmt)
    choice = _text(fmt, 20).lower()
    path = Path(destination).expanduser()
    if path.is_symlink():
        raise ValidationError("refusing to write an egress export through a symlink")
    if path.exists() and not overwrite:
        raise ConflictError("the egress export already exists; pass overwrite=True")
    data = result.encode("utf-8")
    try:
        with open(path, "x" if not overwrite else "w", encoding="utf-8", newline="") as handle:
            handle.write(result)
    except OSError as exc:
        raise ValidationError(f"cannot write egress export: {exc.strerror or exc}") from exc
    raw_entries = snapshot.get("entries")
    return {
        "path": str(path),
        "format": choice,
        "entries": len(raw_entries) if isinstance(raw_entries, (list, tuple)) else 0,
        "bytes": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "transmitted": False,
    }


# ---------------------------------------------------------------------------
# G-1042: field-level sharing policy for case packages


AUDIENCES = ("none", "organization", "community", "public")
# Field -> widest audience allowed to receive it. Unknown fields fail closed.
FIELD_AUDIENCES: dict[str, str] = {
    "schema": "public",
    "type": "public",
    "entity_type": "public",
    "value": "public",
    "identifier": "public",
    "verification_status": "public",
    "confidence": "public",
    "created_at": "public",
    "recorded_at": "public",
    "status": "public",
    "result_type": "public",
    "count": "public",
    "tlp": "public",
    # Structural keys used by case packages; the records they contain are
    # still filtered field by field (and personal entities are dropped).
    "cases": "public",
    "entities": "public",
    "records": "public",
    "items": "public",
    "results": "public",
    "events": "public",
    "title": "community",
    "summary": "community",
    "description": "community",
    "severity": "community",
    "context": "community",
    "notes": "community",
    "tags": "community",
    "source": "organization",
    "raw": "organization",
    "payload": "organization",
    "evidence": "organization",
    "attachments": "organization",
    "coordinates": "organization",
    "location": "organization",
    "metadata": "organization",
    "author": "none",
    "authors": "none",
    "creator": "none",
    "created_by": "none",
    "last_modified_by": "none",
    "owner": "none",
    "operator": "none",
    "email": "none",
    "phone": "none",
    "username": "none",
    "person": "none",
    "profile": "none",
    "classification": "none",
    "classificacao": "none",
    "sensitivity": "none",
}
# G-1042: contact/document entities are people too.  Their records fail closed
# even when the caller labels them with a generic ``type`` and the field names
# (``value``/``identifier``) are in the public policy.
#
# ``_share`` compares entity types after ``_field_key`` normalisation (lower
# case, separators -> ``_``).  Keep the policy in the same namespace: every
# alias is normalised here, so ``mobile-phone`` -> ``mobile_phone`` and
# ``full name`` -> ``full_name`` are covered together with the compact spellings.
# This is a local lookup only: no data is resolved or sent anywhere.
_CONTACT_ENTITY_ALIASES = (
    # e-mail
    "email", "e-mail", "e mail", "e_mail", "email address", "e-mail address",
    "email_address", "mail", "correo", "correio",
    # telefonia
    "phone", "telephone", "telefone", "celular", "cel", "cell", "cellphone",
    "mobile", "mobile phone", "mobile-phone", "mobile_phone", "phone number",
    "phone_number", "numero de telefone", "numero_telefone", "fone",
    # documentos de identificacao
    "cpf", "cnpj", "rg", "passport", "passport number", "document",
    "documento", "document number", "document_number", "id number",
    "id_number", "ssn", "nis",
    # contato / identidade pessoal
    "contact", "contato", "person", "person name", "person_name", "fullname",
    "full name", "nome completo", "nome_completo", "name", "nome",
    "first name", "last name", "given name", "family name", "surname",
    "sobrenome", "username", "usuario", "profile", "perfil", "address",
    "endereco", "birthdate", "data de nascimento", "data_nascimento",
)
CONTACT_ENTITY_TYPES = frozenset(
    key for key in (_field_key(item) for item in _CONTACT_ENTITY_ALIASES) if key
)
_PERSONAL_ENTITY_ALIASES = ("person", "username", "profile")
PERSONAL_ENTITY_TYPES = frozenset(
    _field_key(item) for item in _PERSONAL_ENTITY_ALIASES
) | CONTACT_ENTITY_TYPES

# Categories that must never be copied into a shared package.  Detection is a
# local shape/field-name heuristic (mirrors data_governance.detect_category
# without importing that module): no lookup, resolution or external service.
_PERSONAL_CATEGORIES = frozenset({
    "email", "phone", "document", "account-identifier", "person-name",
})
_PERSONAL_KEY_SHAPES = frozenset({
    "email", "emailaddress", "phone", "telefone", "celular", "cpf", "cnpj",
    "rg", "passport", "name", "fullname", "nome", "username", "usuario",
    "birthdate", "datanascimento",
})
_LOCAL_PHONE = re.compile(r"(?<!\d)(?:\+?55[\s.-]*)?\(?\d{2}\)?[\s.-]*\d{4,5}[\s.-]*\d{4}(?!\d)")
_LOCAL_CPF = re.compile(r"(?<!\d)\d{3}\.\d{3}\.\d{3}-\d{2}(?!\d)")
_LOCAL_CNPJ = re.compile(r"(?<!\d)\d{2}\.\d{3}\.\d{3}/\d{4}-\d{2}(?!\d)")


def _personal_content(key: str, value: object) -> bool:
    """Whether a leaf looks like a person's contact/identity data (G-1042)."""
    if not isinstance(value, str):
        return False
    shape = re.sub(r"[^a-z0-9]", "", str(key).lower())
    if shape in _PERSONAL_KEY_SHAPES:
        return True
    return bool(
        _EMAIL.search(value)
        or _LOCAL_CPF.search(value)
        or _LOCAL_CNPJ.search(value)
        or _LOCAL_PHONE.search(value)
    )

# Fields classified ``none`` by the default policy are never shareable, even
# if a caller supplies a custom policy: author, contact and classification
# labels must keep failing closed (G-1042).
NEVER_SHARE_FIELDS = frozenset(
    key for key, level in FIELD_AUDIENCES.items() if level == "none"
)


def _audience(value: object) -> str:
    level = _text(value, 40).lower().replace("-", "_")
    if level not in AUDIENCES:
        raise ValidationError("audience must be none, organization, community or public")
    return level


def field_policy() -> dict[str, str]:
    """Return a detached copy of the default field -> audience rules."""
    return dict(FIELD_AUDIENCES)


def sharing_policy_snapshot() -> dict[str, Any]:
    """Describe the active policy without exposing any case content."""
    return {
        "schema": "garbage-field-sharing/1",
        "audiences": list(AUDIENCES),
        "default": "none",
        "fields": field_policy(),
        "personal_entity_types": sorted(PERSONAL_ENTITY_TYPES),
    }


def _count_fields(value: object) -> int:
    if isinstance(value, Mapping):
        return sum(1 + _count_fields(item) for item in value.values())
    if isinstance(value, (list, tuple)):
        return sum(1 + _count_fields(item) for item in value)
    return 0


def _share(
    value: object,
    audience: str,
    policy: Mapping[str, str],
    depth: int,
    path: str,
    dropped: list[str],
) -> object | None:
    if depth > MAX_DEPTH:
        dropped.append(f"{path}depth-limit")
        return None
    if isinstance(value, Mapping):
        kind = _field_key(value.get("entity_type") or value.get("type") or "")
        if kind in PERSONAL_ENTITY_TYPES:
            dropped.append(f"{path or '/'}personal-entity")
            return None
        shared: dict[str, Any] = {}
        for raw_key in sorted(value, key=str):
            key = _field_key(raw_key)
            if not key:
                dropped.append(f"{path}unknown-field")
                continue
            if AUDIENCES.index(audience) > AUDIENCES.index(policy.get(key, "none")):
                dropped.append(f"{path}{key}:audience")
                continue
            if _personal_content(key, value[raw_key]):
                dropped.append(f"{path}{key}:personal-content")
                continue
            child = _share(value[raw_key], audience, policy, depth + 1, f"{path}{key}.", dropped)
            if child is not None:
                shared[key] = child
        return shared
    if isinstance(value, (list, tuple)):
        items = []
        for index, item in enumerate(value[:MAX_ITEMS]):
            child = _share(item, audience, policy, depth + 1, f"{path}[{index}].", dropped)
            if child is not None:
                items.append(child)
        if len(value) > MAX_ITEMS:
            dropped.append(f"{path}item-limit")
        return items
    if value is None or isinstance(value, (bool, int)):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if isinstance(value, str):
        return _text(value, MAX_TEXT)
    dropped.append(f"{path}unsupported-value")
    return None


def share_case_fields(
    record: object, audience: str, *, policy: Mapping[str, str] | None = None
) -> dict[str, Any]:
    """Return a detached copy of ``record`` restricted to one audience.

    Fields absent from the policy, fields wider than ``audience``, records
    about people and unsupported values are dropped and reported by fixed
    reason labels. A custom ``policy`` may add fields or lower their audience,
    but it cannot widen the ``none`` fields (author, contact, classification).
    The original object is never modified.
    """
    level = _audience(audience)
    rules = FIELD_AUDIENCES if policy is None else policy
    if not isinstance(rules, Mapping):
        raise ValidationError("policy must be a mapping of field names to audiences")
    cleaned = {_field_key(key): _audience(value) for key, value in rules.items()}
    for key in cleaned:
        if key in NEVER_SHARE_FIELDS or _is_author_key(key):
            cleaned[key] = "none"
    dropped: list[str] = []
    shared = _share(record, level, cleaned, 0, "", dropped)
    return {
        "audience": level,
        "shared": shared if shared is not None else {},
        "dropped": dropped,
        "fields_kept": _count_fields(shared),
    }


# ---------------------------------------------------------------------------
# G-1043: author metadata validation before publishing a demo document


AUTHOR_KEYS = frozenset(
    {
        "author", "authors", "creator", "created_by", "last_modified_by", "modified_by",
        "owner", "operator", "autor", "criado_por", "responsavel", "email", "e_mail",
        "phone", "telefone", "username", "usuario", "profile", "contact", "contato",
        "address", "endereco", "company", "organization", "organizacao", "copyright",
    }
)
# Normalised field names such as ``author_name``, ``contact_email`` or
# ``created_by_id`` are author/contact metadata too: match the known tokens
# at a word boundary without catching unrelated names like ``authorization``.
_AUTHOR_KEY = re.compile(
    r"(?:^|_)(?:"
    + "|".join(re.escape(token) for token in sorted(AUTHOR_KEYS, key=len, reverse=True))
    + r")(?:_|$)"
)
_AUTHOR_ASSIGNMENT = re.compile(
    r"(?i)(?<![\w-])(author|authors|creator|created[-_ ]by|last[-_ ]modified[-_ ]by|"
    r"autor|criado[-_ ]por|operator|operador)(?![\w-])\s*[:=]\s*\S"
)
_AUTHOR_TAG = re.compile(
    r"(?i)<(?:dc:creator|dc:contributor|cp:lastmodifiedby|meta\s+name\s*=\s*[\"']author[\"'])[^>]*>"
)
_EMAIL = re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.-]+\b")
_ZIP_METADATA_MARKERS = ("docprops/core", "docprops/app", "docprops/custom", "meta.xml")


def _is_author_key(key: str) -> bool:
    """True for author/contact keys, including qualified variants (G-1043)."""
    return bool(_AUTHOR_KEY.search(key))


def _strip_author(value: object, depth: int, path: str, removed: list[dict[str, str]]) -> object:
    if depth > MAX_DEPTH:
        return value
    if isinstance(value, Mapping):
        result = {}
        for raw_key in sorted(value, key=str):
            key = _field_key(raw_key)
            if _is_author_key(key):
                removed.append({"kind": "author-field", "where": f"{path}{key}"})
                continue
            result[raw_key] = _strip_author(value[raw_key], depth + 1, f"{path}{key}.", removed)
        return result
    if isinstance(value, (list, tuple)):
        return [
            _strip_author(item, depth + 1, f"{path}[{index}].", removed)
            for index, item in enumerate(value[:MAX_ITEMS])
        ]
    if isinstance(value, str):
        clean = _AUTHOR_TAG.sub("", _AUTHOR_ASSIGNMENT.sub("", value))
        if clean != value:
            removed.append({"kind": "author-text", "where": path.rstrip(".") or "/"})
        return clean
    return value


def strip_author_metadata(value: object) -> tuple[object, list[dict[str, str]]]:
    """Return a detached copy with author fields removed and a label-only list."""
    if not isinstance(value, (Mapping, list, tuple)):
        raise ValidationError("expected a document mapping or list")
    removed: list[dict[str, str]] = []
    return _strip_author(value, 0, "", removed), removed


def _scan_text(text: str, where: str) -> list[dict[str, str]]:
    """Find author traces and e-mail addresses; report labels, never values."""
    location = where or "/"
    findings: list[dict[str, str]] = []
    for pattern, kind in (
        (_AUTHOR_ASSIGNMENT, "author-text"),
        (_AUTHOR_TAG, "author-metadata-tag"),
        (_EMAIL, "email-address"),
    ):
        if pattern.search(text):
            findings.append({"kind": kind, "where": location})
    return findings


def _collect_strings(value: object, path: str, depth: int, out: list[tuple[str, str]]) -> None:
    if depth > MAX_DEPTH or len(out) >= MAX_ITEMS:
        return
    if isinstance(value, Mapping):
        for key, item in value.items():
            _collect_strings(item, f"{path}{_field_key(key)}.", depth + 1, out)
    elif isinstance(value, (list, tuple)):
        for index, item in enumerate(value[:MAX_ITEMS]):
            _collect_strings(item, f"{path}[{index}].", depth + 1, out)
    elif isinstance(value, str):
        out.append((path.rstrip(".") or "/", value[:MAX_DOCUMENT_BYTES]))


def _validate_zip(data: bytes) -> list[dict[str, str]]:
    findings: list[dict[str, str]] = []
    try:
        with zipfile.ZipFile(io.BytesIO(data[:MAX_DOCUMENT_BYTES])) as archive:
            for info in archive.infolist():
                name = _text(info.filename, 120)
                if not any(marker in name.lower() for marker in _ZIP_METADATA_MARKERS):
                    continue
                if info.file_size > MAX_DOCUMENT_BYTES:
                    findings.append({"kind": "oversized-metadata", "where": name})
                    continue
                try:
                    member = archive.read(info)
                except (RuntimeError, OSError, zipfile.BadZipFile, ValueError):
                    findings.append({"kind": "unreadable-metadata", "where": name})
                    continue
                findings.extend(_scan_text(member.decode("utf-8", "replace"), name))
    except (zipfile.BadZipFile, OSError, ValueError):
        findings.append({"kind": "invalid-archive", "where": "/"})
    return findings


def validate_demo_document(source: object, *, fmt: str = "auto") -> dict[str, Any]:
    """Check that a demo document carries no author metadata or e-mail.

    Accepts a mapping/list, JSON text or the bytes of a Office/OpenDocument
    archive (only its standard metadata members are inspected, with bounded
    reads). Findings contain a fixed category and a field path or member name,
    never the suspicious value. No file outside ``source`` is opened.
    """
    findings: list[dict[str, str]] = []
    detected = fmt
    if isinstance(source, (Mapping, list, tuple)):
        detected = "object"
        clean, removed = strip_author_metadata(source)
        findings.extend(removed)
        strings: list[tuple[str, str]] = []
        _collect_strings(clean, "", 0, strings)
        for path, text in strings:
            findings.extend(_scan_text(text, path))
    elif isinstance(source, str):
        detected = "json" if source.lstrip()[:1] in ("{", "[") else "text"
        if detected == "json":
            try:
                parsed = json.loads(source)
            except ValueError:
                detected = "text"
            else:
                return validate_demo_document(parsed, fmt="json")
        if detected == "text":
            findings.extend(_scan_text(source[:MAX_DOCUMENT_BYTES], "/"))
    elif isinstance(source, (bytes, bytearray)):
        data = bytes(source[:MAX_DOCUMENT_BYTES])
        if data.startswith(b"PK"):
            detected = "archive"
            findings.extend(_validate_zip(data))
        else:
            detected = "text"
            findings.extend(_scan_text(data.decode("utf-8", "replace"), "/"))
    else:
        raise ValidationError("unsupported demo document source")
    unique = {(item["kind"], item["where"]): item for item in findings}
    result = sorted(unique.values(), key=lambda item: (item["where"], item["kind"]))
    return {
        "schema": "garbage-demo-metadata-check/1",
        "ok": not result,
        "findings": result,
        "format": detected,
    }


# ---------------------------------------------------------------------------
# G-1044: fully synthetic demo dataset for screenshots and tutorials


def synthetic_demo_dataset(seed: int = 20261129, *, cases: int = 2) -> dict[str, Any]:
    """Build a deterministic dataset made only of reserved, inert examples.

    Domains use ``.example``, addresses use the RFC 5737 documentation ranges
    and every other value is derived from a SHA-256 of ``seed``. There are no
    names, e-mail addresses, phone numbers, real documents or live credentials,
    and the result is checked with :func:`validate_demo_document` before it is
    returned. Nothing is read from disk or fetched from a service.
    """
    if isinstance(seed, bool) or not isinstance(seed, int) or not 0 <= seed < 2**32:
        raise ValidationError("seed must be an integer between 0 and 2**32 - 1")
    if isinstance(cases, bool) or not isinstance(cases, int) or not 1 <= cases <= 5:
        raise ValidationError("cases must be an integer between 1 and 5")
    root = hashlib.sha256(f"garbage-demo:{seed}".encode("utf-8")).hexdigest()
    prefixes = ("192.0.2.", "198.51.100.", "203.0.113.")
    items: list[dict[str, Any]] = []
    entities: list[dict[str, str]] = []
    observations: list[dict[str, str]] = []
    timeline: list[dict[str, str]] = []
    lines = ["# Relatório demonstrativo (dados sintéticos)", "", "Nenhum dado real foi usado neste exemplo.", ""]
    for index in range(cases):
        digest = hashlib.sha256(f"garbage-demo:{seed}:hash:{index}".encode("utf-8")).hexdigest()
        domain = f"demo-{index + 1:02d}-{root[index * 4 : index * 4 + 4]}.example"
        address = prefixes[index % len(prefixes)] + str(10 + index)
        item = {
            "id": f"demo-case-{index + 1:02d}",
            "entity_type": "domain",
            "value": domain,
            "identifier": address,
            "sha256": digest,
            "verification_status": "not-verified",
            "confidence": "unconfirmed",
            "created_at": "2026-01-01T00:00:00Z",
        }
        items.append(item)
        entities.append({"entity_type": "domain", "value": domain})
        entities.append({"entity_type": "ipv4", "value": address})
        observation = {
            "title": f"Exemplo sintético {index + 1}",
            "content": "Texto demonstrativo gerado localmente; nenhum dado real.",
            "recorded_at": "2026-01-01T00:00:00Z",
            "tags": "synthetic-demo",
        }
        observations.append(observation)
        timeline.append(
            {
                "at": "2026-01-01T00:00:00Z",
                "event": f"Exemplo {index + 1} registrado localmente",
            }
        )
        lines.extend((f"## Caso {index + 1}", "", f"- Domínio: {domain}", f"- Endereço: {address}", f"- SHA-256: {digest}", ""))
    dataset: dict[str, Any] = {
        "schema": "garbage-synthetic-demo/1",
        "synthetic": True,
        "seed": seed,
        "source": "synthetic-demo",
        "notice": "Dados inteiramente sintéticos, gerados localmente para demonstração.",
        "cases": items,
        "entities": entities,
        "observations": observations,
        "timeline": timeline,
        "report_markdown": "\n".join(lines),
    }
    check = validate_demo_document(dataset)
    if not check["ok"]:
        raise RuntimeError("the synthetic demo dataset failed its own metadata check")
    dataset["document_check"] = check
    return dataset


def render_demo_markdown(dataset: Mapping[str, Any]) -> str:
    """Return the validated Markdown report of a synthetic demo dataset."""
    if not isinstance(dataset, Mapping) or dataset.get("synthetic") is not True:
        raise ValidationError("expected a synthetic demo dataset")
    check = validate_demo_document(dataset)
    if not check["ok"]:
        raise ValidationError("demo dataset contains author metadata or an e-mail address")
    return str(dataset.get("report_markdown", ""))


# ---------------------------------------------------------------------------
# G-1046 / G-1047: aggregate-only, opt-in local usage metrics


TELEMETRY_FEATURES = ("connector-run", "parser-run", "export", "plugin-run", "ui-action")
TELEMETRY_OUTCOMES = ("ok", "error", "blocked", "skipped")


@dataclass(frozen=True)
class UsageEvent:
    """A count-only event: feature, outcome and time, nothing from a case."""

    seq: int
    at: float
    feature: str
    outcome: str

    def as_dict(self) -> dict[str, Any]:
        return {"seq": self.seq, "at": self.at, "feature": self.feature, "outcome": self.outcome}


def _choice(value: object, allowed: Iterable[str], name: str) -> str:
    result = _text(value, 60).lower()
    if result not in allowed:
        raise ValidationError(f"unknown {name}")
    return result


def _day(value: object) -> str:
    try:
        moment = datetime.fromtimestamp(_number(value), tz=timezone.utc)
    except (ValidationError, ValueError, OverflowError, OSError):
        try:
            text = _text(value, 40)
            parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
            moment = parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
        except (ValueError, TypeError):
            return "unknown"
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%d")


def aggregate_usage(events: Iterable[Mapping[str, Any]]) -> dict[str, Any]:
    """Aggregate arbitrary event mappings into counters only.

    Only ``feature``, ``outcome`` and ``at`` are read; any other key (a query,
    a case value, a payload, a host) is ignored and never appears in the
    result. Invalid events are counted as dropped, not echoed.
    """
    if isinstance(events, (str, bytes, Mapping)) or not isinstance(events, Iterable):
        raise ValidationError("events must be an iterable of mappings")
    by_feature: Counter[str] = Counter()
    by_outcome: Counter[str] = Counter()
    by_day: Counter[str] = Counter()
    total = 0
    dropped = 0
    for raw in events:
        if not isinstance(raw, Mapping):
            dropped += 1
            continue
        try:
            feature = _choice(raw.get("feature"), TELEMETRY_FEATURES, "feature")
            outcome = _choice(raw.get("outcome"), TELEMETRY_OUTCOMES, "outcome")
        except ValidationError:
            dropped += 1
            continue
        total += 1
        by_feature[feature] += 1
        by_outcome[outcome] += 1
        by_day[_day(raw.get("at"))] += 1
    return {
        "schema": "garbage-aggregated-usage/1",
        "total": total,
        "dropped": dropped,
        "by_feature": dict(sorted(by_feature.items())),
        "by_outcome": dict(sorted(by_outcome.items())),
        "by_day": dict(sorted(by_day.items())),
        "content_fields_stored": [],
        "transmitted": False,
    }


class LocalUsage:
    """In-memory, process-wide counters. Disabled by default, never sent."""

    _instance: "LocalUsage | None" = None
    _creation_lock = threading.Lock()

    def __new__(cls) -> "LocalUsage":
        with cls._creation_lock:
            if cls._instance is None:
                instance = super().__new__(cls)
                instance._lock = threading.RLock()
                instance._enabled = False
                instance._events: deque[UsageEvent] = deque(maxlen=MAX_USAGE_EVENTS)
                instance._count = 0
                instance._dropped = 0
                cls._instance = instance
        return cls._instance

    def set_enabled(self, enabled: bool) -> None:
        """Opt in or out of *local counting only*; no sender exists."""
        with self._lock:
            self._enabled = bool(enabled)

    def is_enabled(self) -> bool:
        with self._lock:
            return self._enabled

    def record(self, feature: object, outcome: object, *, at: object = None) -> None:
        with self._lock:
            if not self._enabled:
                # Disabled by default: a no-op, not a validation oracle for
                # arbitrary caller data (G-1047).
                return
            name = _choice(feature, TELEMETRY_FEATURES, "feature")
            result = _choice(outcome, TELEMETRY_OUTCOMES, "outcome")
            self._count += 1
            if len(self._events) == MAX_USAGE_EVENTS:
                self._dropped += 1
            self._events.append(
                UsageEvent(self._count, _number(at) if at is not None else time.time(), name, result)
            )

    def record_event(self, event: Mapping[str, Any]) -> None:
        """Count only the known keys of an event; all content keys are ignored."""
        if not isinstance(event, Mapping):
            raise ValidationError("event must be a mapping")
        self.record(event.get("feature"), event.get("outcome"), at=event.get("at"))

    def report(self) -> dict[str, Any]:
        with self._lock:
            events = [item.as_dict() for item in self._events]
            result = aggregate_usage(events)
            result.update(
                {
                    "enabled": self._enabled,
                    "recorded": self._count,
                    "retained": len(events),
                    "dropped_total": self._dropped,
                    "notice": "Contadores locais; nenhum dado é transmitido.",
                }
            )
            return result

    def reset(self) -> None:
        """Restore the default state (disabled, empty log)."""
        with self._lock:
            self._enabled = False
            self._events = deque(maxlen=MAX_USAGE_EVENTS)
            self._count = 0
            self._dropped = 0


def get_usage() -> LocalUsage:
    return LocalUsage()


def enable_local_telemetry() -> None:
    get_usage().set_enabled(True)


def disable_local_telemetry() -> None:
    get_usage().set_enabled(False)


def local_telemetry_enabled() -> bool:
    return get_usage().is_enabled()


def record_usage(feature: object, outcome: object) -> None:
    get_usage().record(feature, outcome)


def record_usage_event(event: Mapping[str, Any]) -> None:
    """Count only the known keys of an event; content keys are ignored."""
    get_usage().record_event(event)


def usage_report() -> dict[str, Any]:
    return get_usage().report()


def reset_usage() -> None:
    get_usage().reset()


# ---------------------------------------------------------------------------
# G-1048: privacy risk assessment before a plugin is activated


def _plugin_id(manifest: Mapping[str, Any]) -> str:
    value = _text(manifest.get("id"), 41)
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{1,40}", value):
        raise ValidationError("plugin id must be lowercase letters, digits or hyphens")
    return value


def _permissions(manifest: Mapping[str, Any]) -> dict[str, Any]:
    raw = manifest.get("permissions")
    if raw is None:
        return {}
    if not isinstance(raw, Mapping):
        raise ValidationError("plugin permissions must be a mapping")
    return dict(raw)


def _declared_hosts(permissions: Mapping[str, Any]) -> list[str]:
    hosts = permissions.get("network")
    if hosts is None:
        return []
    if not isinstance(hosts, (list, tuple)):
        raise ValidationError("permissions.network must be a list")
    return sorted({_text(host, 253).lower() for host in hosts[:MAX_HOSTS] if _text(host, 253)})


def _declared_outputs(manifest: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    """Return declared outputs, failing closed on a malformed manifest.

    A dict or string here would be iterated as keys/characters by a naive loop
    and could hide a personal output behind a low score (G-1048).
    """
    raw = manifest.get("outputs") or []
    if not isinstance(raw, (list, tuple)):
        raise ValidationError("outputs must be a list")
    result: list[Mapping[str, Any]] = []
    for item in raw:
        if not isinstance(item, Mapping):
            raise ValidationError("outputs entries must be objects")
        result.append(item)
    return result


def assess_plugin_privacy(manifest: Mapping[str, Any]) -> dict[str, Any]:
    """Score a plugin manifest's *declared* privacy reach, without running it.

    The score is a deterministic review aid, not a verdict about the code:
    only the manifest is inspected. Findings are fixed reason labels; the
    optional author string in a manifest is never read or reported.
    """
    if not isinstance(manifest, Mapping):
        raise ValidationError("manifest must be a mapping")
    plugin_id = _plugin_id(manifest)
    permissions = _permissions(manifest)
    hosts = _declared_hosts(permissions)
    reasons: list[str] = []
    score = 0
    if hosts:
        reasons.append("network-hosts")
        score += 2
        if len(hosts) > 3:
            reasons.append("many-network-hosts")
            score += 1
    if bool(permissions.get("contacts_target", False)):
        reasons.append("contacts-target")
        score += 2
    if permissions.get("files") not in (None, {}, []):
        reasons.append("file-permissions")
        score += 2
    accepts = manifest.get("accepts") or []
    if not isinstance(accepts, (list, tuple)):
        raise ValidationError("accepts must be a list")
    if any(_field_key(item) in PERSONAL_ENTITY_TYPES for item in accepts):
        reasons.append("personal-inputs")
        score += 3
    for item in _declared_outputs(manifest):
        if _field_key(item.get("entity_type")) in PERSONAL_ENTITY_TYPES:
            reasons.append("personal-outputs")
            score += 3
            break
    for key, ceiling, reason in (
        ("max_requests", 20, "high-request-budget"),
        ("timeout_seconds", 30, "long-run"),
        ("max_output_kb", 512, "large-output"),
    ):
        value = permissions.get(key)
        if isinstance(value, int) and not isinstance(value, bool) and value > ceiling:
            reasons.append(reason)
            score += 1
    risk = "high" if score >= 5 else "medium" if score >= 2 else "low"
    return {
        "schema": "garbage-plugin-privacy/1",
        "plugin_id": plugin_id,
        "risk": risk,
        "score": score,
        "reasons": reasons,
        "declared_hosts": hosts,
        "needs_network_review": bool(hosts or permissions.get("contacts_target")),
        "requires_human_review": score > 0,
        "summary": f"risco {risk}: " + (", ".join(reasons) if reasons else "sem alcance externo declarado"),
    }


def _scope_digest(manifest: Mapping[str, Any]) -> str:
    """Hash only the fields that determine a plugin's privacy reach."""
    permissions = _permissions(manifest)
    outputs = []
    for item in _declared_outputs(manifest):
        outputs.append(
            {
                "result_type": _text(item.get("result_type"), 80),
                "entity_type": _text(item.get("entity_type"), 80),
            }
        )
    scope = {
        "id": _plugin_id(manifest),
        "accepts": sorted(_text(item, 80) for item in (manifest.get("accepts") or [])),
        "outputs": outputs,
        "network": _declared_hosts(permissions),
        "contacts_target": bool(permissions.get("contacts_target", False)),
        "files": _text(permissions.get("files"), 200) if permissions.get("files") else "",
        "max_requests": _text(permissions.get("max_requests"), 20),
        "timeout_seconds": _text(permissions.get("timeout_seconds"), 20),
        "max_output_kb": _text(permissions.get("max_output_kb"), 20),
    }
    blob = json.dumps(scope, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------------
# G-1049: explicit human review of network and file permissions


class PrivacyReviewError(RuntimeError):
    """Activation was attempted without the required human acknowledgement."""

    code = "PRIVACY_REVIEW_REQUIRED"

    def __init__(self, missing: Iterable[str]) -> None:
        self.missing = sorted(set(missing))
        super().__init__("revisão humana de privacidade pendente: " + ", ".join(self.missing))


@dataclass(frozen=True)
class ReviewRecord:
    plugin_id: str
    scope_digest: str
    risk: str
    reasons: tuple[str, ...]
    network_approved: bool
    files_approved: bool
    reviewer_token: str
    at: float

    def as_dict(self) -> dict[str, Any]:
        return {
            "plugin_id": self.plugin_id,
            "scope_digest": self.scope_digest,
            "risk": self.risk,
            "reasons": list(self.reasons),
            "network_approved": self.network_approved,
            "files_approved": self.files_approved,
            "reviewer_token": self.reviewer_token,
            "reviewed_at": self.at,
        }


class PluginReviewRegistry:
    """Bounded, in-memory record of permission reviews for plugin activation."""

    _instance: "PluginReviewRegistry | None" = None
    _creation_lock = threading.Lock()

    def __new__(cls) -> "PluginReviewRegistry":
        with cls._creation_lock:
            if cls._instance is None:
                instance = super().__new__(cls)
                instance._lock = threading.RLock()
                instance._records: dict[str, ReviewRecord] = {}
                cls._instance = instance
        return cls._instance

    def review(
        self,
        manifest: Mapping[str, Any],
        *,
        network_approved: bool = False,
        files_approved: bool = False,
        reviewer_token: str = "operador-local",
    ) -> dict[str, Any]:
        """Record an explicit acknowledgement; this does not enable a plugin.

        Both flags default to False (fail closed). Network approval is required
        when the manifest declares hosts or target contact; file approval is
        required for every plugin, because a child process can read files the
        operator can read. ``reviewer_token`` is an opaque local label, not an
        identity that is looked up or stored as personal data.
        """
        assessment = assess_plugin_privacy(manifest)
        missing: list[str] = []
        if assessment["needs_network_review"] and not bool(network_approved):
            missing.append("network-permissions")
        if not bool(files_approved):
            missing.append("file-permissions")
        if missing:
            raise PrivacyReviewError(missing)
        record = ReviewRecord(
            plugin_id=assessment["plugin_id"],
            scope_digest=_scope_digest(manifest),
            risk=assessment["risk"],
            reasons=tuple(assessment["reasons"]),
            network_approved=bool(network_approved),
            files_approved=bool(files_approved),
            reviewer_token=_text(reviewer_token, 80) or "operador-local",
            at=time.time(),
        )
        with self._lock:
            self._records[record.plugin_id] = record
            while len(self._records) > MAX_REVIEW_RECORDS:
                self._records.pop(next(iter(self._records)))
        return {"approved": True, **record.as_dict(), "assessment": assessment}

    def activation_gate(self, manifest: Mapping[str, Any]) -> dict[str, Any]:
        """Check that the exact reviewed permission scope is still the current one."""
        assessment = assess_plugin_privacy(manifest)
        scope = _scope_digest(manifest)
        with self._lock:
            record = self._records.get(assessment["plugin_id"])
        missing: list[str] = []
        if record is None:
            missing.append("human-review")
        else:
            if record.scope_digest != scope:
                missing.append("permissions-changed")
            if record.risk != assessment["risk"] or record.reasons != tuple(assessment["reasons"]):
                missing.append("risk-changed")
        return {
            "allowed": not missing,
            "plugin_id": assessment["plugin_id"],
            "missing": missing,
            "scope_digest": scope,
            "risk": assessment["risk"],
        }

    def assert_activation_allowed(self, manifest: Mapping[str, Any]) -> dict[str, Any]:
        gate = self.activation_gate(manifest)
        if not gate["allowed"]:
            raise PrivacyReviewError(gate["missing"])
        return gate

    def reset(self) -> None:
        with self._lock:
            self._records.clear()


def get_review_registry() -> PluginReviewRegistry:
    return PluginReviewRegistry()


def review_plugin(manifest: Mapping[str, Any], **kwargs: Any) -> dict[str, Any]:
    return get_review_registry().review(manifest, **kwargs)


def activation_gate(manifest: Mapping[str, Any]) -> dict[str, Any]:
    return get_review_registry().activation_gate(manifest)


def assert_activation_allowed(manifest: Mapping[str, Any]) -> dict[str, Any]:
    return get_review_registry().assert_activation_allowed(manifest)


def reset_reviews() -> None:
    get_review_registry().reset()


# ---------------------------------------------------------------------------
# G-1050: operator-configured jurisdiction notes (never legal advice)


LEGAL_DISCLAIMER = (
    "Informação inserida pelo operador para sua própria governança. "
    "Não é aconselhamento jurídico e não substitui a orientação de profissional habilitado."
)
LEGAL_TOPICS = ("retention", "cross_border_transfer", "notification", "disclosure", "personal_data")
_JURISDICTION = re.compile(r"^[a-z]{2}(?:-[a-z0-9]{2,8})?$")


def _jurisdiction(value: object) -> str:
    code = _text(value, 20).lower()
    if not _JURISDICTION.fullmatch(code):
        raise ValidationError("jurisdiction must be a code such as br, pt-br or eu")
    return code


class JurisdictionNotes:
    """In-memory notes supplied by the operator; never fetched or interpreted."""

    _instance: "JurisdictionNotes | None" = None
    _creation_lock = threading.Lock()

    def __new__(cls) -> "JurisdictionNotes":
        with cls._creation_lock:
            if cls._instance is None:
                instance = super().__new__(cls)
                instance._lock = threading.RLock()
                instance._notes: dict[str, dict[str, str]] = {}
                cls._instance = instance
        return cls._instance

    def configure(self, jurisdiction: object, **topics: object) -> dict[str, Any]:
        code = _jurisdiction(jurisdiction)
        unknown = set(topics) - set(LEGAL_TOPICS)
        if unknown:
            raise ValidationError("unknown legal topics: " + ", ".join(sorted(unknown)))
        cleaned = {topic: _text(value, MAX_LEGAL_TEXT) for topic, value in topics.items()}
        with self._lock:
            current = self._notes.setdefault(code, {})
            for topic, value in cleaned.items():
                if value:
                    current[topic] = value
                else:
                    current.pop(topic, None)
        return self.report(code)

    def report(self, jurisdiction: object) -> dict[str, Any]:
        code = _jurisdiction(jurisdiction)
        with self._lock:
            values = dict(self._notes.get(code, {}))
        configured = sorted(topic for topic, value in values.items() if value)
        return {
            "schema": "garbage-operator-legal-notes/1",
            "jurisdiction": code,
            "limits": {topic: values[topic] for topic in configured},
            "topics": list(LEGAL_TOPICS),
            "configured": configured,
            "is_legal_advice": False,
            "disclaimer": LEGAL_DISCLAIMER,
        }

    def configured_jurisdictions(self) -> list[str]:
        with self._lock:
            return sorted(code for code, values in self._notes.items() if any(values.values()))

    def reset(self) -> None:
        with self._lock:
            self._notes.clear()


def get_jurisdiction_notes() -> JurisdictionNotes:
    return JurisdictionNotes()


def configure_jurisdiction_limits(jurisdiction: object, **topics: object) -> dict[str, Any]:
    return get_jurisdiction_notes().configure(jurisdiction, **topics)


def jurisdiction_limits(jurisdiction: object) -> dict[str, Any]:
    return get_jurisdiction_notes().report(jurisdiction)


def configured_jurisdictions() -> list[str]:
    return get_jurisdiction_notes().configured_jurisdictions()


def legal_disclaimer() -> str:
    return LEGAL_DISCLAIMER


def reset_jurisdictions() -> None:
    get_jurisdiction_notes().reset()
