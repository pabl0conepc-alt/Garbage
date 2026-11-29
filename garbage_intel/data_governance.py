"""Local data-governance controls for catalogue area 21 (G-1018..G-1034).

This module is deliberately additive and self-contained: standard library only,
no sockets, no database, no HTTP/UI changes and no modification of existing
public APIs. Each helper covers one privacy/governance idea and can be used by
a caller that opts in. Nothing here enriches, transmits or looks up data about
people; the "sensitive" checks are conservative local heuristics.

Covered ideas:

* G-1018 - justification before importing potentially sensitive datasets;
* G-1019 - cache expiry by data type and purpose;
* G-1022 - inventory of data held for one case;
* G-1023 - distinct retention periods for logs, evidence and derivatives;
* G-1024 - alerts for data past its retention deadline;
* G-1025 - best-effort secure cleanup of parser temporary files;
* G-1028 - local scanner for possible tokens in imported configuration;
* G-1029 - show only type/position of a finding until viewing is authorised;
* G-1030 - local encrypted key vault with optional system-keyring integration;
* G-1031 - session unlock without persisting the master password;
* G-1032 - assisted rotation of locally stored API keys;
* G-1033 - creation/change dates for each stored credential;
* G-1034 - remove every external credential from a workspace.

G-1020, G-1021, G-1026, G-1027 and G-1035..G-1037 already live in
``deletion_audit``, ``redaction`` and ``offline_guard`` and are not duplicated.

Security limits: the vault is a symmetric-encrypted local JSON file, not a
hardware keystore. Its HMAC-SHA256 stream cipher and PBKDF2 derivation use only
the standard library; integrity is authenticated, but no secret-sharing,
revocation or remote synchronisation is attempted. Secure deletion is best
effort: journaling filesystems, SSD wear levelling and backups may retain
copies. See ``docs/W3_21B.md``.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import importlib.util
import json
import math
import os
import re
import secrets
import tempfile
import threading
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from .errors import ValidationError

# ---------------------------------------------------------------------------
# Shared helpers (all local, all bounded)
# ---------------------------------------------------------------------------

MAX_TEXT = 2_000
MAX_LABELS = 64
MAX_TTL_SECONDS = 10 * 365 * 24 * 3600
MAX_RETENTION_DAYS = 36_500
MAX_FILE_BYTES = 2 * 1024 * 1024
MAX_FINDINGS = 200
MAX_CLEANUP_FILES = 1_000
MAX_KEY_CHARS = 4_096
MAX_PROVIDER_ID = 64
MIN_PASSWORD_LENGTH = 8
PBKDF2_ITERATIONS = 120_000
VAULT_SCHEMA = "garbage-local-vault/1"


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _stamp(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _text(value: object, field_name: str, *, limit: int = MAX_TEXT, required: bool = True) -> str:
    if not isinstance(value, str):
        raise ValidationError(f"{field_name} deve ser uma string", field=field_name)
    text = value.strip()
    if required and not text:
        raise ValidationError(f"{field_name} não deve ficar vazio", field=field_name)
    if any(ord(char) < 32 and char not in "\t\n\r" for char in text):
        raise ValidationError(f"{field_name} contém caracteres de controle", field=field_name)
    if len(text) > limit:
        raise ValidationError(f"{field_name} excede {limit} caracteres", field=field_name)
    return text


def _path_text(value: object, field_name: str) -> str:
    if isinstance(value, Path):
        value = str(value)
    return _text(value, field_name, limit=4_096)


def _moment(value: object, field_name: str) -> datetime:
    if isinstance(value, datetime):
        moment = value
    elif isinstance(value, str) and value.strip():
        try:
            moment = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
        except ValueError as exc:
            raise ValidationError(f"{field_name} não é uma data ISO válida", field=field_name) from exc
    else:
        raise ValidationError(f"{field_name} deve ser uma data ISO", field=field_name)
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc)


def _canonical(value: object) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def _digest(value: object) -> str:
    return hashlib.sha256(_canonical(value).encode("utf-8")).hexdigest()


def _positive_int(value: object, field_name: str, *, minimum: int, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= maximum:
        raise ValidationError(
            f"{field_name} deve estar entre {minimum} e {maximum}", field=field_name
        )
    return value


# ---------------------------------------------------------------------------
# G-1018 - justification before importing sensitive datasets
# ---------------------------------------------------------------------------

_SENSITIVE_FIELD = re.compile(
    r"(?:^|[_.\-])(?:cpf|cnpj|rg|passaporte|passport|email|e-mail|telefone|phone|celular|"
    r"mobile|ip|ipv4|ipv6|endereco|address|full_name|nome_completo|data_nasc|birth|"
    r"token|secret|senha|password|passwd|chave|api[_-]?key|apikey|auth|cookie|cartao|"
    r"card|banco|bank|saude|health|biometr\w*|credential)(?:$|[_.\-])",
    re.IGNORECASE,
)
_VALUE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("cpf", re.compile(r"\b\d{3}\.\d{3}\.\d{3}-\d{2}\b")),
    ("cnpj", re.compile(r"\b\d{2}\.\d{3}\.\d{3}/\d{4}-\d{2}\b")),
    ("email", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    ("ipv4", re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")),
    ("api_token", re.compile(r"\b(?:sk|ghp|gho|glpat|xoxb|glpat)[-_][A-Za-z0-9_-]{12,}\b")),
)

DEFAULT_MIN_JUSTIFICATION = 20
MAX_JUSTIFICATION = 1_000


def find_sensitive_fields(dataset: object, *, max_depth: int = 3) -> tuple[str, ...]:
    """Names/labels of fields that look sensitive. Never reads external data.

    Both column names and a bounded sample of string values are inspected.
    The result is a sorted, de-duplicated and capped list of *labels*, not of
    values, so callers can display what triggered the check safely.
    """
    if not isinstance(dataset, Mapping):
        raise ValidationError("dataset deve ser um mapeamento", field="dataset")
    if isinstance(max_depth, bool) or not isinstance(max_depth, int) or not 0 <= max_depth <= 8:
        raise ValidationError("max_depth deve estar entre 0 e 8", field="max_depth")

    labels: set[str] = set()

    def add(label: str) -> None:
        if len(labels) < MAX_LABELS:
            labels.add(label[:MAX_TEXT])

    def walk(node: object, prefix: str, depth: int) -> None:
        if isinstance(node, Mapping):
            for raw_key, value in node.items():
                name = str(raw_key)[:200]
                label = f"{prefix}.{name}" if prefix else name
                if _SENSITIVE_FIELD.search(name):
                    add(label)
                if depth < max_depth:
                    walk(value, label, depth + 1)
        elif isinstance(node, (list, tuple)):
            for item in node[:5]:
                walk(item, prefix, depth + 1)
        elif isinstance(node, str):
            for kind, pattern in _VALUE_PATTERNS:
                if pattern.search(node):
                    add(f"{prefix} [{kind}]" if prefix else f"valor [{kind}]")

    walk(dataset, "", 0)
    return tuple(sorted(labels))


@dataclass(frozen=True)
class ImportDecision:
    """Outcome of a G-1018 check. Contains no dataset values."""

    sensitive_fields: tuple[str, ...]
    justification: str
    justified_at: str
    min_length: int
    allowed: bool
    reason: str

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


def justification_required(dataset: object) -> bool:
    """Whether ``require_import_justification`` will demand a reason."""
    return bool(find_sensitive_fields(dataset))


def require_import_justification(
    dataset: object,
    justification: object = None,
    *,
    min_length: int = DEFAULT_MIN_JUSTIFICATION,
    now: datetime | None = None,
) -> ImportDecision:
    """G-1018: refuse a sensitive import that has no adequate justification.

    A short/blank justification raises :class:`ValidationError` with
    ``field="justification"``. Datasets with no sensitive indicator are allowed
    without one. The decision records only labels, the reason text, a timestamp
    and the minimum length - never dataset contents.
    """
    min_length = _positive_int(min_length, "min_length", minimum=1, maximum=MAX_JUSTIFICATION)
    fields = find_sensitive_fields(dataset)
    moment = now or _now()
    if fields:
        text = _text(justification, "justification", limit=MAX_JUSTIFICATION)
        if len(text) < min_length:
            raise ValidationError(
                f"justificativa deve ter pelo menos {min_length} caracteres", field="justification"
            )
        return ImportDecision(
            sensitive_fields=fields,
            justification=text,
            justified_at=_stamp(moment),
            min_length=min_length,
            allowed=True,
            reason="sensitive_fields_justified",
        )
    text = "" if justification is None else _text(
        justification, "justification", limit=MAX_JUSTIFICATION, required=False
    )
    return ImportDecision(
        sensitive_fields=(),
        justification=text,
        justified_at=_stamp(moment),
        min_length=min_length,
        allowed=True,
        reason="no_sensitive_fields",
    )


# ---------------------------------------------------------------------------
# G-1019 - cache expiry by type and purpose
# ---------------------------------------------------------------------------

DEFAULT_CACHE_TTL: dict[str, int] = {
    "intel": 24 * 3600,
    "parser": 7 * 24 * 3600,
    "analysis": 3 * 24 * 3600,
    "export": 3600,
    "config": 3600,
}
DEFAULT_PURPOSE_TTL: dict[str, int] = {
    "sensitivity_scan": 900,
    "credential_scan": 900,
    "pii_detection": 900,
}


@dataclass(frozen=True)
class CacheExpiryPolicy:
    """TTL defaults, per-type overrides and per-purpose overrides (seconds)."""

    default_ttl: int = 3600
    by_type: Mapping[str, int] = field(default_factory=lambda: dict(DEFAULT_CACHE_TTL))
    by_purpose: Mapping[str, int] = field(default_factory=lambda: dict(DEFAULT_PURPOSE_TTL))

    def __post_init__(self) -> None:
        default = _positive_int(self.default_ttl, "default_ttl", minimum=1, maximum=MAX_TTL_SECONDS)
        object.__setattr__(self, "default_ttl", default)
        for name in ("by_type", "by_purpose"):
            value = getattr(self, name)
            if not isinstance(value, Mapping):
                raise ValidationError(f"{name} deve ser um mapeamento", field=name)
            clean: dict[str, int] = {}
            for key, ttl in value.items():
                label = _text(key, name, limit=80).lower()
                clean[label] = _positive_int(ttl, name, minimum=1, maximum=MAX_TTL_SECONDS)
            object.__setattr__(self, name, clean)

    def ttl_for(self, data_type: object, purpose: object = None) -> int:
        kind = _text(data_type, "data_type", limit=80).lower()
        if purpose is not None:
            label = _text(purpose, "purpose", limit=80).lower()
            if label in self.by_purpose:
                return self.by_purpose[label]
        return self.by_type.get(kind, self.default_ttl)

    def deadline(self, created_at: object, data_type: object, purpose: object = None) -> datetime:
        return _moment(created_at, "created_at") + timedelta(seconds=self.ttl_for(data_type, purpose))

    def is_expired(
        self,
        created_at: object,
        data_type: object,
        purpose: object = None,
        *,
        now: datetime | None = None,
    ) -> bool:
        return self.deadline(created_at, data_type, purpose) <= (now or _now())


@dataclass(frozen=True)
class CachePruneResult:
    """Which cache keys expired. Payloads are only hashed, never returned."""

    evaluated: int
    kept: tuple[str, ...]
    expired: tuple[str, ...]
    expired_digest: str
    truncated: bool
    generated_at: str

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


def prune_expired_cache(
    entries: Mapping[str, Mapping[str, Any]],
    policy: CacheExpiryPolicy | None = None,
    *,
    now: datetime | None = None,
    limit: int = 10_000,
) -> CachePruneResult:
    """G-1019: separate expired cache keys from live ones.

    ``entries`` maps an opaque cache key to a small mapping containing at least
    ``data_type`` and ``created_at`` and optionally ``purpose``. The function
    never mutates the mapping; the caller decides how to delete the keys.
    """
    policy = policy or CacheExpiryPolicy()
    limit = _positive_int(limit, "limit", minimum=1, maximum=100_000)
    if not isinstance(entries, Mapping):
        raise ValidationError("entries deve ser um mapeamento", field="entries")
    moment = now or _now()
    kept: list[str] = []
    expired: dict[str, Mapping[str, Any]] = {}
    truncated = False
    for key, entry in entries.items():
        label = _text(key, "cache key", limit=200)
        if not isinstance(entry, Mapping) or "data_type" not in entry or "created_at" not in entry:
            raise ValidationError(f"entrada de cache inválida: {label}", field="entries")
        if policy.is_expired(
            entry["created_at"], entry["data_type"], entry.get("purpose"), now=moment
        ):
            if len(expired) < limit:
                expired[label] = entry
            else:
                truncated = True
        else:
            kept.append(label)
    return CachePruneResult(
        evaluated=len(entries),
        kept=tuple(sorted(kept)),
        expired=tuple(sorted(expired)),
        expired_digest=_digest(expired),
        truncated=truncated,
        generated_at=_stamp(moment),
    )


# ---------------------------------------------------------------------------
# G-1022 - inventory of the data held for one case
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class InventorySection:
    """One category of locally held case data (counts and hashes only)."""

    name: str
    records: int
    bytes: int
    sha256: str

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class InventoryReport:
    """Verifiable-by-hash inventory of local data belonging to one case."""

    case_id: str
    generated_at: str
    sections: tuple[InventorySection, ...]
    records_total: int
    bytes_total: int
    digest: str

    def as_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        payload["sections"] = [section.as_dict() for section in self.sections]
        return payload


def build_case_inventory(
    case_id: object,
    sections: Mapping[str, Sequence[Mapping[str, Any]]],
    *,
    now: datetime | None = None,
    max_sections: int = 100,
    max_records: int = 10_000,
) -> InventoryReport:
    """G-1022: export an inventory of data kept for a case.

    The caller supplies the local sections (for example evidence, notes or
    analyses) as plain mappings; this module neither opens the database nor
    reads files. Only counts, byte estimates and SHA-256 digests are returned.
    """
    identifier = _text(case_id, "case_id", limit=200)
    max_sections = _positive_int(max_sections, "max_sections", minimum=1, maximum=1_000)
    max_records = _positive_int(max_records, "max_records", minimum=1, maximum=100_000)
    if not isinstance(sections, Mapping):
        raise ValidationError("sections deve ser um mapeamento", field="sections")
    if len(sections) > max_sections:
        raise ValidationError(f"sections excede {max_sections} categorias", field="sections")

    built: list[InventorySection] = []
    total_records = 0
    total_bytes = 0
    for raw_name, rows in sections.items():
        name = _text(raw_name, "section name", limit=120)
        if isinstance(rows, (str, bytes)) or not isinstance(rows, Sequence):
            raise ValidationError(f"registros de {name} devem ser uma sequência", field="sections")
        if len(rows) + total_records > max_records:
            raise ValidationError(f"sections excede {max_records} registros", field="sections")
        canonical = []
        for row in rows:
            if not isinstance(row, Mapping):
                raise ValidationError(f"registro de {name} deve ser um mapeamento", field="sections")
            canonical.append(_canonical(row))
        joined = "\n".join(canonical)
        size = len(joined.encode("utf-8"))
        built.append(
            InventorySection(
                name=name,
                records=len(rows),
                bytes=size,
                sha256=hashlib.sha256(joined.encode("utf-8")).hexdigest(),
            )
        )
        total_records += len(rows)
        total_bytes += size

    built.sort(key=lambda item: item.name)
    moment = _now() if now is None else now
    summary = {
        "case_id": identifier,
        "sections": [asdict(item) for item in built],
        "records_total": total_records,
        "bytes_total": total_bytes,
    }
    return InventoryReport(
        case_id=identifier,
        generated_at=_stamp(moment),
        sections=tuple(built),
        records_total=total_records,
        bytes_total=total_bytes,
        digest=_digest(summary),
    )


# ---------------------------------------------------------------------------
# G-1023 / G-1024 - retention periods and overdue alerts
# ---------------------------------------------------------------------------

RETENTION_KINDS: tuple[str, ...] = ("logs", "evidence", "derived")


@dataclass(frozen=True)
class RetentionPolicy:
    """Distinct retention deadlines for logs, evidence and derived data."""

    logs_days: int = 90
    evidence_days: int = 1_825
    derived_days: int = 365

    def __post_init__(self) -> None:
        for name in ("logs_days", "evidence_days", "derived_days"):
            value = _positive_int(
                getattr(self, name), name, minimum=1, maximum=MAX_RETENTION_DAYS
            )
            object.__setattr__(self, name, value)

    def days_for(self, kind: object) -> int:
        label = _text(kind, "kind", limit=40).lower()
        if label not in RETENTION_KINDS:
            raise ValidationError(
                f"kind deve ser um de: {', '.join(RETENTION_KINDS)}", field="kind"
            )
        return getattr(self, f"{label}_days")

    def deadline_for(self, kind: object, created_at: object) -> datetime:
        return _moment(created_at, "created_at") + timedelta(days=self.days_for(kind))

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class RetentionRecord:
    """A local item subject to a retention deadline."""

    id: str
    kind: str
    created_at: str

    def __post_init__(self) -> None:
        object.__setattr__(self, "id", _text(self.id, "id", limit=200))
        kind = _text(self.kind, "kind", limit=40).lower()
        if kind not in RETENTION_KINDS:
            raise ValidationError(
                f"kind deve ser um de: {', '.join(RETENTION_KINDS)}", field="kind"
            )
        object.__setattr__(self, "kind", kind)
        object.__setattr__(self, "created_at", _stamp(_moment(self.created_at, "created_at")))


def _retention_record(value: object) -> RetentionRecord:
    if isinstance(value, RetentionRecord):
        return value
    if isinstance(value, Mapping):
        return RetentionRecord(
            id=value.get("id"), kind=value.get("kind"), created_at=value.get("created_at")
        )
    raise ValidationError("registro de retenção inválido", field="records")


@dataclass(frozen=True)
class RetentionAlert:
    """One item past its configured retention deadline."""

    id: str
    kind: str
    created_at: str
    deadline: str
    overdue_days: int
    severity: str

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


def retention_alerts(
    records: Iterable[object],
    policy: RetentionPolicy | None = None,
    *,
    now: datetime | None = None,
    limit: int = 500,
) -> list[RetentionAlert]:
    """G-1024: report records whose retention deadline has already passed."""
    policy = policy or RetentionPolicy()
    limit = _positive_int(limit, "limit", minimum=1, maximum=10_000)
    moment = now or _now()
    alerts: list[RetentionAlert] = []
    for raw in records:
        record = _retention_record(raw)
        deadline = policy.deadline_for(record.kind, record.created_at)
        if moment < deadline:
            continue
        days = max(0, int((moment - deadline).total_seconds() // 86_400))
        severity = "critical" if days >= max(1, policy.days_for(record.kind)) else "overdue"
        alerts.append(
            RetentionAlert(
                id=record.id,
                kind=record.kind,
                created_at=record.created_at,
                deadline=_stamp(deadline),
                overdue_days=days,
                severity=severity,
            )
        )
    alerts.sort(key=lambda item: (-item.overdue_days, item.id))
    return alerts[:limit]


def retention_summary(
    records: Iterable[object],
    policy: RetentionPolicy | None = None,
    *,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Counts by kind plus overdue/critical totals (G-1023/G-1024)."""
    policy = policy or RetentionPolicy()
    moment = now or _now()
    records = list(records)
    result: dict[str, Any] = {
        "kinds": {kind: 0 for kind in RETENTION_KINDS},
        "total": 0,
        "overdue": 0,
        "critical": 0,
        "policy": policy.as_dict(),
    }
    for raw in records:
        record = _retention_record(raw)
        result["kinds"][record.kind] += 1
        result["total"] += 1
        if moment >= policy.deadline_for(record.kind, record.created_at):
            result["overdue"] += 1
    result["critical"] = sum(
        1 for alert in retention_alerts(records, policy, now=moment) if alert.severity == "critical"
    )
    return result


# ---------------------------------------------------------------------------
# G-1025 - best-effort secure cleanup of parser temporary files
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class CleanupReport:
    """Result of a local temporary-file cleanup (no file contents retained)."""

    removed: tuple[str, ...]
    skipped: tuple[tuple[str, str], ...]
    errors: tuple[tuple[str, str], ...]
    passes: int
    generated_at: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "removed": list(self.removed),
            "skipped": [{"path": path, "reason": reason} for path, reason in self.skipped],
            "errors": [{"path": path, "error": error} for path, error in self.errors],
            "passes": self.passes,
            "generated_at": self.generated_at,
        }


def find_temp_files(
    directory: object,
    *,
    suffixes: Sequence[str] = (".tmp", ".part", ".cache", ".partial"),
    older_than_seconds: int = 0,
    limit: int = 500,
) -> tuple[Path, ...]:
    """List candidate parser temporary files below a local directory."""
    root = Path(_path_text(directory, "directory")).resolve()
    if not root.is_dir():
        raise ValidationError("directory não é um diretório existente", field="directory")
    limit = _positive_int(limit, "limit", minimum=1, maximum=10_000)
    older_than_seconds = _positive_int(
        older_than_seconds, "older_than_seconds", minimum=0, maximum=MAX_TTL_SECONDS
    )
    wanted = tuple(_text(suffix, "suffix", limit=40).lower() for suffix in suffixes)
    cutoff = _now().timestamp() - older_than_seconds
    found: list[Path] = []
    for path in sorted(root.rglob("*")):
        if len(found) >= limit:
            break
        try:
            if path.is_symlink() or not path.is_file():
                continue
            if wanted and path.suffix.lower() not in wanted:
                continue
            if path.stat().st_mtime > cutoff:
                continue
        except OSError:
            continue
        found.append(path)
    return tuple(found)


def secure_cleanup(
    paths: Iterable[object],
    *,
    root: object = None,
    passes: int = 1,
    max_files: int = MAX_CLEANUP_FILES,
) -> CleanupReport:
    """G-1025: overwrite then unlink disposable local files.

    Symlinks and paths outside ``root`` (when supplied) are skipped. Overwrite
    failures are recorded and the unlink is still attempted. This is best
    effort by design: it cannot erase copies held by snapshots, backups or the
    filesystem journal.
    """
    passes = _positive_int(passes, "passes", minimum=1, maximum=8)
    max_files = _positive_int(max_files, "max_files", minimum=1, maximum=10_000)
    root_path = Path(_path_text(root, "root")).resolve() if root is not None else None
    removed: list[str] = []
    skipped: list[tuple[str, str]] = []
    errors: list[tuple[str, str]] = []

    for raw in paths:
        if len(removed) + len(skipped) + len(errors) >= max_files:
            break
        try:
            text = _path_text(raw, "path")
        except ValidationError as exc:
            skipped.append((str(raw)[:200], str(exc)))
            continue
        path = Path(text)
        if root_path is not None and not path.is_absolute():
            path = root_path / path
        try:
            if path.is_symlink():
                skipped.append((text, "symlink"))
                continue
            resolved = path.resolve()
            if root_path is not None and not resolved.is_relative_to(root_path):
                skipped.append((text, "outside_root"))
                continue
            if not resolved.is_file():
                skipped.append((text, "not_a_file"))
                continue
            flags = os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0)
            try:
                fd = os.open(str(resolved), flags)
                try:
                    length = os.fstat(fd).st_size
                    for _ in range(passes):
                        os.lseek(fd, 0, os.SEEK_SET)
                        remaining = length
                        while remaining > 0:
                            chunk = min(remaining, 8_192)
                            os.write(fd, b"\x00" * chunk)
                            remaining -= chunk
                        os.fsync(fd)
                finally:
                    os.close(fd)
            except OSError as exc:
                errors.append((text, f"overwrite_failed: {type(exc).__name__}: {exc}"))
            try:
                os.unlink(resolved)
                removed.append(text)
            except OSError as exc:
                errors.append((text, f"unlink_failed: {type(exc).__name__}: {exc}"))
        except OSError as exc:
            errors.append((text, f"{type(exc).__name__}: {exc}"))

    return CleanupReport(
        removed=tuple(removed),
        skipped=tuple(skipped),
        errors=tuple(errors),
        passes=passes,
        generated_at=_stamp(_now()),
    )


# ---------------------------------------------------------------------------
# G-1028 / G-1029 - local secret scanner and protected preview
# ---------------------------------------------------------------------------

_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str], str | None], ...] = (
    (
        "private_key",
        re.compile(
            r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----[\s\S]*?"
            r"-----END (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"
        ),
        None,
    ),
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), None),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"), None),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"), None),
    (
        "vendor_token",
        re.compile(r"\b(?:sk|ghp|gho|glpat|xoxb|xoxp)-[A-Za-z0-9_-]{16,}\b"),
        None,
    ),
    (
        "credential_assignment",
        re.compile(
            r"(?<![\w-])(?P<label>api[_-]?key|apikey|token|secret|password|passwd|senha|"
            r"chave|auth[_-]?key|access[_-]?key|client[_-]?secret)\b[\"']?\s*[:=]\s*"
            r"[\"']?(?P<value>[^\s\"'#,;}\]]+)",
            re.IGNORECASE,
        ),
        "value",
    ),
    (
        "url_password",
        re.compile(r"[a-z][a-z0-9+.-]*://[^\s:/@]+:(?P<value>[^\s@/]+)@", re.IGNORECASE),
        "value",
    ),
)
_PLACEHOLDER = re.compile(
    r"^(?:\$\{?[A-Za-z_][A-Za-z0-9_]*\}?|%[^%]+%|<[^>]+>|your[-_ ]?\w+|"
    r"changeme|change_me|example|placeholder|xxx+|dummy|teste?|none|null|true|false)$",
    re.IGNORECASE,
)
_MAX_STORED_SECRET = 512


def _entropy(value: str) -> float:
    counts: dict[str, int] = {}
    for char in value:
        counts[char] = counts.get(char, 0) + 1
    total = len(value)
    return -sum((count / total) * math.log2(count / total) for count in counts.values())


def _looks_like_secret(value: str) -> bool:
    if not 8 <= len(value) <= 512 or _PLACEHOLDER.match(value):
        return False
    if "$" in value or "{" in value or "<" in value:
        return False
    classes = sum(
        bool(re.search(pattern, value))
        for pattern in (r"[a-z]", r"[A-Z]", r"\d", r"[^\w\s]")
    )
    needed = 1.7 if len(value) >= 16 else 2.4
    return _entropy(value) >= needed and (classes >= 2 or len(value) >= 24)


@dataclass(frozen=True)
class SecretFinding:
    """Position/type of a possible token; the raw value is not printable."""

    kind: str
    label: str
    offset: int
    length: int
    line: int
    column: int
    fingerprint: str
    truncated: bool
    value: str = field(repr=False, compare=False)

    def __repr__(self) -> str:
        return (
            f"SecretFinding(kind={self.kind!r}, label={self.label!r}, "
            f"line={self.line}, column={self.column}, offset={self.offset}, "
            f"length={self.length}, value=<oculto>)"
        )

    __str__ = __repr__

    def masked(self) -> str:
        """G-1029: type and position only, no part of the value."""
        return f"<{self.kind}@{self.line}:{self.column} len={self.length}>"

    def as_dict(self, *, authorized: bool = False) -> dict[str, Any]:
        """Serialize a finding; the value is hidden until explicitly authorised."""
        return {
            "kind": self.kind,
            "label": self.label,
            "offset": self.offset,
            "length": self.length,
            "line": self.line,
            "column": self.column,
            "fingerprint": self.fingerprint,
            "truncated": self.truncated,
            "value": self.value if authorized else self.masked(),
            "authorized": bool(authorized),
        }


def _config_text(source: object, max_bytes: int) -> str:
    if isinstance(source, Mapping):
        return _canonical(source)
    if isinstance(source, (Path, str)):
        try:
            path = Path(source)
            is_file = path.is_file()
        except (OSError, ValueError):
            is_file = False
        if is_file:
            try:
                size = path.stat().st_size
                if size > max_bytes:
                    raise ValidationError(f"source excede {max_bytes} bytes", field="source")
                return path.read_bytes().decode("utf-8", errors="replace")
            except OSError as exc:
                raise ValidationError(f"não foi possível ler a origem: {exc}", field="source") from exc
        if isinstance(source, Path):
            raise ValidationError("arquivo de configuração não encontrado", field="source")
        return source
    raise ValidationError("source deve ser texto, caminho ou mapeamento", field="source")


def scan_config_for_secrets(
    source: object,
    *,
    max_bytes: int = MAX_FILE_BYTES,
    max_findings: int = MAX_FINDINGS,
) -> tuple[SecretFinding, ...]:
    """G-1028: find possible tokens in an imported local configuration.

    Accepts text, a local file path or a mapping serialized as JSON. No network
    call, de-anonymisation or external service is involved. Findings are
    position-only by default (G-1029).
    """
    max_bytes = _positive_int(max_bytes, "max_bytes", minimum=1, maximum=16 * 1024 * 1024)
    max_findings = _positive_int(max_findings, "max_findings", minimum=1, maximum=5_000)
    text = _config_text(source, max_bytes)
    if len(text.encode("utf-8")) > max_bytes:
        raise ValidationError(f"source excede {max_bytes} bytes", field="source")

    findings: list[SecretFinding] = []
    seen: set[tuple[str, int]] = set()
    for kind, pattern, group in _SECRET_PATTERNS:
        for match in pattern.finditer(text):
            if len(findings) >= max_findings:
                break
            raw = match.group(group) if group else match.group(0)
            if not raw:
                continue
            if kind == "credential_assignment" and not _looks_like_secret(raw):
                continue
            if kind == "url_password" and not _looks_like_secret(raw):
                continue
            offset = match.start(group) if group else match.start(0)
            key = (kind, offset)
            if key in seen:
                continue
            seen.add(key)
            line = text.count("\n", 0, offset) + 1
            last_break = text.rfind("\n", 0, offset)
            column = offset - last_break if last_break >= 0 else offset + 1
            truncated = len(raw) > _MAX_STORED_SECRET
            stored = raw[:_MAX_STORED_SECRET]
            findings.append(
                SecretFinding(
                    kind=kind,
                    label=(match.group("label").lower().replace("-", "_") if group == "value" and "label" in pattern.groupindex else ""),
                    offset=offset,
                    length=len(raw),
                    line=line,
                    column=column,
                    fingerprint=hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16],
                    truncated=truncated,
                    value=stored,
                )
            )
    findings.sort(key=lambda item: (item.offset, item.kind))
    return tuple(findings[:max_findings])


def preview_secret_findings(
    findings: Iterable[SecretFinding], *, authorized: bool = False
) -> list[dict[str, Any]]:
    """G-1029: position-only preview of scanner results unless authorised."""
    return [item.as_dict(authorized=authorized) for item in findings]


# ---------------------------------------------------------------------------
# G-1030..G-1034 - local encrypted key vault
# ---------------------------------------------------------------------------


class VaultError(RuntimeError):
    """Base class for local vault failures."""

    code = "VAULT_ERROR"


class VaultLockedError(VaultError):
    """An operation needs the vault unlocked for this session."""

    code = "VAULT_LOCKED"


class VaultAuthError(VaultError):
    """The master password did not unlock this vault."""

    code = "VAULT_AUTH"


class VaultIntegrityError(VaultError):
    """The vault file is malformed or its authentication tag failed."""

    code = "VAULT_INTEGRITY"


@dataclass(frozen=True)
class CredentialMetadata:
    """Everything listed about a credential - never the secret itself."""

    provider: str
    created_at: str
    updated_at: str
    fingerprint: str
    rotation_count: int
    rotated_at: str | None
    previous_fingerprint: str | None
    note: str

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class RotationResult:
    """Outcome of an assisted local rotation, with operator guidance."""

    provider: str
    previous_fingerprint: str
    fingerprint: str
    updated_at: str
    rotation_count: int
    guidance: str

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class ClearCredentialsResult:
    """Proof that every credential was removed from the workspace."""

    removed: tuple[str, ...]
    count: int
    cleared_at: str
    digest: str

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


def _provider_id(value: object) -> str:
    provider = _text(value, "provider", limit=MAX_PROVIDER_ID)
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]*", provider):
        raise ValidationError("provider contém caracteres inválidos", field="provider")
    return provider.lower()


def _secret_value(value: object) -> str:
    secret = _text(value, "value", limit=MAX_KEY_CHARS, required=False)
    if not secret:
        raise ValidationError("value não deve ficar vazio", field="value")
    return secret


def keyring_available() -> bool:
    """Whether an optional system keyring module can be found (no import)."""
    try:
        return importlib.util.find_spec("keyring") is not None
    except (ImportError, ValueError):
        return False


def _keyring_service(path: Path) -> str:
    return f"garbage-intel-vault:{path.resolve()}"


def _keyring_store(path: Path, password: str) -> bool:
    if not keyring_available():
        return False
    try:
        import keyring  # type: ignore[import-not-found]

        keyring.set_password(_keyring_service(path), "master", password)
        return True
    except Exception:
        return False


def _keyring_read(path: Path) -> str | None:
    if not keyring_available():
        return None
    try:
        import keyring  # type: ignore[import-not-found]

        value = keyring.get_password(_keyring_service(path), "master")
        return value if isinstance(value, str) and value else None
    except Exception:
        return None


def _derive(password: str, salt: bytes, iterations: int) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations, dklen=32)


def _xor(data: bytes, key: bytes, nonce: bytes) -> bytes:
    blocks = bytearray()
    counter = 0
    while len(blocks) < len(data):
        blocks.extend(
            hmac.new(key, b"enc" + nonce + counter.to_bytes(4, "big"), hashlib.sha256).digest()
        )
        counter += 1
    return bytes(a ^ b for a, b in zip(data, blocks))


def _seal(key: bytes, nonce: bytes, provider: str, plaintext: str) -> tuple[str, str]:
    raw = plaintext.encode("utf-8")
    ciphertext = _xor(raw, key, nonce)
    tag = hmac.new(key, b"mac" + nonce + provider.encode("utf-8") + ciphertext, hashlib.sha256).digest()
    return base64.b64encode(ciphertext).decode("ascii"), base64.b64encode(tag).decode("ascii")


def _unseal(key: bytes, nonce: bytes, provider: str, ciphertext: str, tag: str) -> str:
    try:
        raw = base64.b64decode(ciphertext, validate=True)
        expected = base64.b64decode(tag, validate=True)
    except (ValueError, TypeError) as exc:
        raise VaultIntegrityError("credencial corrompida no cofre") from exc
    computed = hmac.new(key, b"mac" + nonce + provider.encode("utf-8") + raw, hashlib.sha256).digest()
    if not hmac.compare_digest(expected, computed):
        raise VaultIntegrityError("falha de integridade da credencial")
    return _xor(raw, key, nonce).decode("utf-8")


def _metadata(provider: str, entry: Mapping[str, Any]) -> CredentialMetadata:
    return CredentialMetadata(
        provider=provider,
        created_at=str(entry["created_at"]),
        updated_at=str(entry["updated_at"]),
        fingerprint=str(entry["fingerprint"]),
        rotation_count=int(entry.get("rotation_count", 0)),
        rotated_at=entry.get("rotated_at"),
        previous_fingerprint=entry.get("previous_fingerprint"),
        note=str(entry.get("note", "")),
    )


class LocalKeyVault:
    """Encrypted, file-backed, session-unlocked store for API keys.

    The master password is never written to the vault file. ``unlock`` keeps
    only the derived key in memory until ``lock`` (G-1031). An optional system
    keyring can hold the password, but the vault works without one (G-1030).
    """

    def __init__(self, path: object) -> None:
        self.path = Path(_path_text(path, "path"))
        self._key: bytes | None = None
        self._data: dict[str, Any] | None = None
        self._lock = threading.RLock()

    # -- session / lifecycle ------------------------------------------------

    def exists(self) -> bool:
        return self.path.is_file()

    def is_unlocked(self) -> bool:
        return self._key is not None and self._data is not None

    def _require_unlocked(self) -> tuple[bytes, dict[str, Any]]:
        if not self.is_unlocked():
            raise VaultLockedError("cofre bloqueado: desbloqueie nesta sessão")
        assert self._key is not None and self._data is not None
        return self._key, self._data

    def initialize(
        self, password: object, *, use_keyring: bool = False, iterations: int = PBKDF2_ITERATIONS
    ) -> bool:
        """Create a fresh empty vault and unlock it for this session."""
        secret = _text(password, "password", limit=256)
        if len(secret) < MIN_PASSWORD_LENGTH:
            raise ValidationError(
                f"password deve ter pelo menos {MIN_PASSWORD_LENGTH} caracteres", field="password"
            )
        iterations = _positive_int(
            iterations, "iterations", minimum=50_000, maximum=1_000_000
        )
        with self._lock:
            if self.exists():
                raise VaultError("o cofre já existe neste workspace")
            salt = secrets.token_bytes(16)
            key = _derive(secret, salt, iterations)
            verifier = base64.b64encode(
                hmac.new(key, b"vault-verifier" + salt, hashlib.sha256).digest()
            ).decode("ascii")
            data = {
                "schema": VAULT_SCHEMA,
                "iterations": iterations,
                "salt": base64.b64encode(salt).decode("ascii"),
                "verifier": verifier,
                "entries": {},
            }
            self._save(data)
            self._key = key
            self._data = data
            stored = _keyring_store(self.path, secret) if use_keyring else False
            return stored

    def unlock(self, password: object = None, *, use_keyring: bool = False) -> bool:
        """G-1031: derive a session key; the password is never persisted here."""
        secret: str | None = None
        if password is not None:
            secret = _text(password, "password", limit=256)
        elif use_keyring:
            secret = _keyring_read(self.path)
        if not secret:
            raise ValidationError("informe a senha mestre ou habilite o keyring", field="password")
        with self._lock:
            if not self.exists():
                raise VaultError("o cofre ainda não foi criado neste workspace")
            data = self._read()
            iterations = _positive_int(
                data["iterations"], "iterations", minimum=50_000, maximum=1_000_000
            )
            salt = self._decode(data["salt"], "salt")
            key = _derive(secret, salt, iterations)
            expected = self._decode(data["verifier"], "verifier")
            computed = hmac.new(key, b"vault-verifier" + salt, hashlib.sha256).digest()
            if not hmac.compare_digest(expected, computed):
                raise VaultAuthError("senha mestre incorreta")
            self._key = key
            self._data = data
            stored = _keyring_store(self.path, secret) if use_keyring else False
            return stored

    def lock(self) -> None:
        """Discard the in-memory session key (G-1031)."""
        with self._lock:
            self._key = None
            self._data = None

    # -- file handling ------------------------------------------------------

    @staticmethod
    def _decode(value: object, field_name: str) -> bytes:
        try:
            return base64.b64decode(value, validate=True)  # type: ignore[arg-type]
        except (ValueError, TypeError) as exc:
            raise VaultIntegrityError(f"campo {field_name} inválido no cofre") from exc

    def _read(self) -> dict[str, Any]:
        try:
            raw = self.path.read_bytes()
        except OSError as exc:
            raise VaultIntegrityError(f"não foi possível ler o cofre: {exc}") from exc
        if len(raw) > MAX_FILE_BYTES:
            raise VaultIntegrityError("arquivo do cofre excede o tamanho permitido")
        try:
            data = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as exc:
            raise VaultIntegrityError("arquivo do cofre não é JSON válido") from exc
        if not isinstance(data, dict) or data.get("schema") != VAULT_SCHEMA:
            raise VaultIntegrityError("formato de cofre desconhecido")
        if not isinstance(data.get("entries"), dict):
            raise VaultIntegrityError("entradas do cofre inválidas")
        return data

    def _save(self, data: dict[str, Any]) -> None:
        parent = self.path.parent
        try:
            parent.mkdir(parents=True, exist_ok=True)
            fd, temp_name = tempfile.mkstemp(prefix=".vault-", suffix=".tmp", dir=str(parent))
            try:
                os.fchmod(fd, 0o600)
                with os.fdopen(fd, "wb") as handle:
                    handle.write(_canonical(data).encode("utf-8"))
                    handle.flush()
                    os.fsync(handle.fileno())
                os.replace(temp_name, self.path)
            except BaseException:
                secure_cleanup([temp_name])
                raise
        except OSError as exc:
            raise VaultError(f"não foi possível gravar o cofre: {exc}") from exc
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass

    # -- credential operations ---------------------------------------------

    def set_key(self, provider: object, value: object, *, note: object = "") -> CredentialMetadata:
        """Store or replace a key. The returned metadata never includes it."""
        target = _provider_id(provider)
        secret = _secret_value(value)
        safe_note = _text(note, "note", limit=240, required=False)
        key, data = self._require_unlocked()
        with self._lock:
            stamp = _stamp(_now())
            nonce = secrets.token_bytes(12)
            ciphertext, tag = _seal(key, nonce, target, secret)
            previous = data["entries"].get(target, {})
            data["entries"][target] = {
                "ciphertext": ciphertext,
                "tag": tag,
                "nonce": base64.b64encode(nonce).decode("ascii"),
                "created_at": previous.get("created_at", stamp),
                "updated_at": stamp,
                "fingerprint": hashlib.sha256(secret.encode("utf-8")).hexdigest()[:16],
                "rotation_count": 0,
                "rotated_at": None,
                "previous_fingerprint": None,
                "note": safe_note,
            }
            self._save(data)
            return _metadata(target, data["entries"][target])

    def get_key(self, provider: object) -> str:
        """Decrypt a key for a local caller. Callers must scrub it from errors."""
        target = _provider_id(provider)
        key, data = self._require_unlocked()
        entry = data["entries"].get(target)
        if entry is None:
            raise VaultError(f"credencial não configurada: {target}")
        return _unseal(
            key,
            self._decode(entry["nonce"], "nonce"),
            target,
            entry["ciphertext"],
            entry["tag"],
        )

    def list_credentials(self) -> tuple[CredentialMetadata, ...]:
        """G-1033: creation/change dates and fingerprints, never raw keys."""
        _, data = self._require_unlocked()
        with self._lock:
            return tuple(
                _metadata(provider, entry)
                for provider, entry in sorted(data["entries"].items())
            )

    def rotate_key(self, provider: object, value: object, *, note: object = "") -> RotationResult:
        """G-1032: assisted local rotation with guidance, no provider calls."""
        target = _provider_id(provider)
        secret = _secret_value(value)
        safe_note = _text(note, "note", limit=240, required=False)
        key, data = self._require_unlocked()
        with self._lock:
            entry = data["entries"].get(target)
            if entry is None:
                raise VaultError(f"credencial não configurada: {target}")
            old_fingerprint = str(entry["fingerprint"])
            if hashlib.sha256(secret.encode("utf-8")).hexdigest()[:16] == old_fingerprint:
                raise ValidationError("a nova chave deve ser diferente da atual", field="value")
            stamp = _stamp(_now())
            nonce = secrets.token_bytes(12)
            ciphertext, tag = _seal(key, nonce, target, secret)
            count = int(entry.get("rotation_count", 0)) + 1
            data["entries"][target] = {
                "ciphertext": ciphertext,
                "tag": tag,
                "nonce": base64.b64encode(nonce).decode("ascii"),
                "created_at": entry["created_at"],
                "updated_at": stamp,
                "fingerprint": hashlib.sha256(secret.encode("utf-8")).hexdigest()[:16],
                "rotation_count": count,
                "rotated_at": stamp,
                "previous_fingerprint": old_fingerprint,
                "note": safe_note,
            }
            self._save(data)
            return RotationResult(
                provider=target,
                previous_fingerprint=old_fingerprint,
                fingerprint=str(data["entries"][target]["fingerprint"]),
                updated_at=stamp,
                rotation_count=count,
                guidance=(
                    "Chave atualizada localmente. Revogue a chave anterior no provedor "
                    "e confirme os conectores antes de reutilizar a credencial."
                ),
            )

    def delete_key(self, provider: object) -> bool:
        """Remove one credential; returns False when it was not configured."""
        target = _provider_id(provider)
        _, data = self._require_unlocked()
        with self._lock:
            if target not in data["entries"]:
                return False
            del data["entries"][target]
            self._save(data)
            return True

    def delete_all_credentials(self) -> ClearCredentialsResult:
        """G-1034: remove every external credential from this workspace."""
        _, data = self._require_unlocked()
        with self._lock:
            providers = tuple(sorted(data["entries"]))
            proof = {
                "providers": providers,
                "fingerprints": [
                    data["entries"][provider]["fingerprint"] for provider in providers
                ],
            }
            stamp = _stamp(_now())
            data["entries"] = {}
            self._save(data)
            return ClearCredentialsResult(
                removed=providers,
                count=len(providers),
                cleared_at=stamp,
                digest=_digest(proof),
            )


__all__ = [
    "CacheExpiryPolicy",
    "CachePruneResult",
    "CleanupReport",
    "ClearCredentialsResult",
    "CredentialMetadata",
    "ImportDecision",
    "InventoryReport",
    "InventorySection",
    "LocalKeyVault",
    "RotationResult",
    "SecretFinding",
    "VaultAuthError",
    "VaultError",
    "VaultIntegrityError",
    "VaultLockedError",
    "build_case_inventory",
    "find_sensitive_fields",
    "find_temp_files",
    "justification_required",
    "keyring_available",
    "preview_secret_findings",
    "prune_expired_cache",
    "require_import_justification",
    "retention_alerts",
    "retention_summary",
    "scan_config_for_secrets",
    "secure_cleanup",
]
