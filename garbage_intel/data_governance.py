"""Local data-governance controls for privacy-safe investigations.

Catalogue area 21, G-1001 through G-1017.  Everything here is in-memory,
offline and standard-library only: no socket is opened, nothing is enriched,
no person is identified and no CPF (or any other identifier) is resolved to an
identity.  The helpers are policy hooks for callers, not an operating-system
firewall: a caller that ignores them can still leak data.

The pieces fit together as follows:

* :class:`ClassificationRegistry` and :class:`LabelRegistry` hold owner-defined
  categories and labels for individual evidence/attachments (G-1008, G-1009).
* :func:`derive_classification` / :func:`apply_report_classification` propagate
  the strictest label into a derived report (G-1010).
* :class:`ExportPolicy`, the masking helpers and :class:`CaseTokenizer` decide
  which fields may leave the machine and in what form (G-1001..G-1005).
* :func:`scan_personal_data` and :func:`personal_data_report` inspect a package
  locally before an export; :class:`ReviewRegistry` gates sensitive exports
  behind an explicit approval (G-1004, G-1006, G-1007).
* :class:`DomainAllowlist`, :class:`ConnectorControl`,
  :func:`build_payload_preview`, :class:`PrivacyPolicyLedger`,
  :func:`assess_connector_impact` and :class:`PurposeLedger` govern external
  connectors and record the context in which data was collected or queried
  (G-1011..G-1017).

No existing public API is changed and no module, database or web route is
patched.  Callers opt in explicitly.

Unified offline implementations from:
- w3_21b
Local data-governance controls for catalogue area 21 (G-1018..G-1034).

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
copies. See ``docs/W3_21B.md``."""

from __future__ import annotations

import base64
import fnmatch
import hashlib
import hmac
import importlib.util
import ipaddress
import json
import math
import os
import re
import secrets
import tempfile
import threading
import time

from .errors import ValidationError
from collections import OrderedDict
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence
from urllib.parse import urlsplit

CATALOGUE_IDS: tuple[str, ...] = tuple(f"G-{number}" for number in range(1001, 1018))

MAX_TEXT_CHARS = 2000

MAX_ID_CHARS = 200

MAX_DEPTH = 12

MAX_NODES = 2000

MAX_STRING_CHARS = 4096

MAX_RULES = 500

MAX_CASES = 256

MAX_APPROVALS = 500

MAX_LABELS_PER_TARGET = 100

MAX_REPORT_PATHS = 50

PREVIEW_VALUE_CHARS = 120

CANONICAL_LIMIT = 4 * 1024 * 1024

INTERNAL_IP_MASK = "<ip-interno>"

DEVICE_ID_MASK = "<id-dispositivo>"

SECRET_MASK = "<segredo-oculto>"

VALUE_MASK = "<mascarado>"

REMOVED_MASK = "<removido>"

TOKEN_PREFIX = "tok"

ACTIONS = ("allow", "deny", "mask", "tokenize")

_ACTION_RANK = {"deny": 4, "mask": 3, "tokenize": 2, "allow": 1}

DEFAULT_CATEGORIES: tuple[tuple[str, int, str], ...] = (
    ("public", 0, "May be shared without restriction."),
    ("internal", 1, "For this organisation only."),
    ("confidential", 2, "Need-to-know inside the investigation."),
    ("restricted", 3, "Never leaves the workspace without explicit review."),
)

CLASSIFICATION_KEYS: tuple[str, ...] = (
    "classification", "classificacao", "tlp", "sensitivity", "sensibilidade",
    "handling", "label",
)

TARGET_KEYS: tuple[str, ...] = (
    "evidence_id", "id", "attachment_id", "attachment", "filename", "name",
    "target_id",
)

class GovernanceError(RuntimeError):
    """Base class for local policy refusals (never a network error)."""

    code = "GOVERNANCE_ERROR"

class ReviewRequiredError(GovernanceError):
    """A sensitive package was exported without an explicit approval (G-1007)."""

    code = "REVIEW_REQUIRED"

class DomainNotAllowedError(GovernanceError):
    """The destination host is not on the workspace allowlist (G-1012)."""

    code = "DOMAIN_NOT_ALLOWED"

class RestrictedDataError(GovernanceError):
    """Restricted data would be handed to an external connector (G-1011)."""

    code = "RESTRICTED_DATA"

class ConnectorDisabledError(GovernanceError):
    """The connector is disabled for this investigation (G-1014)."""

    code = "CONNECTOR_DISABLED"



# ---------------------------------------------------------------------------
# Small, dependency-free helpers
# ---------------------------------------------------------------------------

def _text(value: object, name: str, *, limit: int = MAX_TEXT_CHARS,
          required: bool = True) -> str:
    """Collapse whitespace and bound a caller-supplied string."""
    if value is None and not required:
        return ""
    if not isinstance(value, str):
        raise ValidationError(f"{name} must be a string")
    cleaned = " ".join(value.split())
    if required and not cleaned:
        raise ValidationError(f"{name} must not be empty")
    return cleaned[:limit]

def _identifier(value: object, name: str) -> str:
    """A short, safe identifier (case, workspace, connector, evidence)."""
    text = _text(value, name, limit=MAX_ID_CHARS)
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:/-]*", text):
        raise ValidationError(f"{name} contains unsupported characters")
    return text

def _walk(data: Any, *, prefix: str = "", depth: int = 0,
          counter: list[int] | None = None) -> Iterable[tuple[str, str, Any]]:
    """Yield ``(path, field_name, leaf_value)`` triples without following links.

    Depth and node limits keep a hostile import from exhausting memory.  List
    indices are written as ``[n]`` so a field rule can address a single item.
    """
    if counter is None:
        counter = [0]
    counter[0] += 1
    if counter[0] > MAX_NODES or depth > MAX_DEPTH:
        return
    if isinstance(data, Mapping):
        for key, value in data.items():
            name = str(key)
            path = f"{prefix}.{name}" if prefix else name
            if isinstance(value, (Mapping, list, tuple)):
                yield from _walk(value, prefix=path, depth=depth + 1, counter=counter)
            else:
                yield path, name, value
    elif isinstance(data, (list, tuple)):
        for index, value in enumerate(data):
            path = f"{prefix}[{index}]"
            if isinstance(value, (Mapping, list, tuple)):
                yield from _walk(value, prefix=path, depth=depth + 1, counter=counter)
            else:
                yield path, prefix, value
    else:
        yield prefix or "value", "", data

def _path_segments(path: str) -> list[str]:
    return [part for part in re.sub(r"\[\d+\]", "", path).split(".") if part]

def _canonical(value: Any) -> str:
    """A deterministic JSON form, safe for mixed key types and odd leaves."""
    def convert(item: Any) -> Any:
        if isinstance(item, Mapping):
            return {str(key): convert(sub) for key, sub in item.items()}
        if isinstance(item, (list, tuple)):
            return [convert(sub) for sub in item]
        if item is None or isinstance(item, (str, int, float, bool)):
            return item
        return str(item)

    try:
        result = json.dumps(convert(value), sort_keys=True, separators=(",", ":"),
                            ensure_ascii=False)
    except (TypeError, ValueError, RecursionError) as exc:
        raise ValidationError("package cannot be fingerprinted") from exc
    if len(result.encode("utf-8")) > CANONICAL_LIMIT:
        raise ValidationError("package is too large to fingerprint")
    return result

def package_fingerprint(package: Any) -> str:
    """SHA-256 of the canonical package; approvals are tied to this digest."""
    return hashlib.sha256(_canonical(package).encode("utf-8")).hexdigest()



# ---------------------------------------------------------------------------
# G-1008, G-1009, G-1010 -- classification categories, labels, propagation
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class ClassificationCategory:
    name: str
    rank: int
    description: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {"name": self.name, "rank": self.rank, "description": self.description}

class ClassificationRegistry:
    """Ordered, owner-configurable categories; unknown labels fail closed.

    The default vocabulary mirrors the sensitivity levels already used by
    exports, but the owner may add, replace or remove categories and choose
    which one is the restricted threshold.
    """

    def __init__(self, categories: Sequence[tuple[str, int, str]] | None = None,
                 *, restricted_category: str = "restricted") -> None:
        self._lock = threading.RLock()
        self._categories: dict[str, ClassificationCategory] = {}
        self._restricted = ""
        with self._lock:
            for name, rank, description in (categories if categories is not None
                                            else DEFAULT_CATEGORIES):
                self._register(name, rank, description, replace=False)
            self.set_restricted_category(restricted_category)

    @staticmethod
    def normalize(value: object) -> str:
        text = _text(value, "classification", limit=120).lower()
        text = re.sub(r"[\s_]+", "-", text)
        if text.startswith("tlp:"):
            text = text[4:]
        elif text.startswith("tlp-"):
            text = text[4:]
        return text.strip("-")

    def _register(self, name: object, rank: object, description: object,
                  *, replace: bool) -> ClassificationCategory:
        label = self.normalize(name)
        if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,39}", label):
            raise ValidationError("invalid classification category name")
        if isinstance(rank, bool) or not isinstance(rank, int) or not 0 <= rank <= 1000:
            raise ValidationError("classification rank must be an integer from 0 to 1000")
        detail = _text(description, "description", limit=MAX_TEXT_CHARS, required=False)
        if label in self._categories and not replace:
            raise ValidationError(f"classification '{label}' already exists")
        if any(category.rank == rank and name != label
               for name, category in self._categories.items()):
            raise ValidationError("classification ranks must be unique")
        category = ClassificationCategory(label, rank, detail)
        self._categories[label] = category
        return category

    def register(self, name: object, rank: int, description: object = "",
                 *, replace: bool = False) -> ClassificationCategory:
        """Add (or replace) a category.  Ranks define the ordering."""
        with self._lock:
            return self._register(name, rank, description, replace=replace)

    def remove(self, name: object) -> None:
        label = self.normalize(name)
        with self._lock:
            if label not in self._categories:
                raise ValidationError(f"unknown classification '{label}'")
            if label == self._restricted:
                raise ValidationError("cannot remove the restricted threshold category")
            if len(self._categories) <= 1:
                raise ValidationError("at least one classification is required")
            del self._categories[label]

    def has(self, name: object) -> bool:
        return self.normalize(name) in self._categories

    def rank(self, name: object, *, default: int | None = None) -> int:
        label = self.normalize(name)
        with self._lock:
            category = self._categories.get(label)
        if category is not None:
            return category.rank
        if default is not None:
            return default
        raise ValidationError(f"unknown classification '{label}'")

    def set_restricted_category(self, name: object) -> None:
        label = self.normalize(name)
        with self._lock:
            if label not in self._categories:
                raise ValidationError(f"unknown classification '{label}'")
            self._restricted = label

    def restricted_category(self) -> str:
        with self._lock:
            return self._restricted

    def is_restricted(self, name: object) -> bool:
        """Unknown explicit labels are restricted; blank values are not."""
        if name is None or (isinstance(name, str) and not name.strip()):
            return False
        label = self.normalize(name)
        with self._lock:
            category = self._categories.get(label)
            return category is None or category.rank >= self._categories[self._restricted].rank

    def strongest(self, labels: Iterable[object], *, default: str | None = None) -> str:
        """Return the strictest label, treating unknown ones as restricted."""
        with self._lock:
            fallback = default if default and default in self._categories else (
                min(self._categories.values(), key=lambda item: item.rank).name
            )
            base_rank = self._categories[fallback].rank
            best, best_rank = fallback, base_rank
            restricted_rank = self._categories[self._restricted].rank
            for value in labels:
                if value is None or isinstance(value, str) and not value.strip():
                    continue
                label = self.normalize(value)
                category = self._categories.get(label)
                if category is None:
                    rank = restricted_rank + 1
                    label = self._restricted
                else:
                    rank = category.rank
                if rank > best_rank:
                    best, best_rank = label, rank
            return best

    def as_dict(self) -> dict[str, Any]:
        with self._lock:
            categories = [item.as_dict() for item in
                          sorted(self._categories.values(), key=lambda item: item.rank)]
        return {"restricted": self._restricted, "categories": categories}

@dataclass(frozen=True)
class ClassificationLabel:
    target_id: str
    category: str
    applied_by: str
    at: float
    reason: str
    source: str = "manual"

    def as_dict(self) -> dict[str, Any]:
        return {
            "target_id": self.target_id, "category": self.category,
            "applied_by": self.applied_by, "at": self.at,
            "reason": self.reason, "source": self.source,
        }

class LabelRegistry:
    """Classification labels attached to individual evidence or attachments."""

    def __init__(self, classifications: ClassificationRegistry | None = None) -> None:
        self.classifications = classifications or ClassificationRegistry()
        self._labels: dict[str, list[ClassificationLabel]] = {}
        self._lock = threading.RLock()

    def apply(self, target_id: object, category: object, *, applied_by: object = "operator",
              reason: object = "", source: object = "manual",
              at: float | None = None) -> ClassificationLabel:
        target = _identifier(target_id, "target_id")
        label = self.classifications.normalize(category)
        if not self.classifications.has(label):
            raise ValidationError(f"unknown classification '{label}'")
        record = ClassificationLabel(
            target_id=target,
            category=label,
            applied_by=_text(applied_by, "applied_by", limit=120),
            at=float(at) if at is not None else time.time(),
            reason=_text(reason, "reason", limit=MAX_TEXT_CHARS, required=False),
            source=_text(source, "source", limit=120),
        )
        with self._lock:
            history = self._labels.setdefault(target, [])
            history.append(record)
            del history[:-MAX_LABELS_PER_TARGET]
        return record

    def current(self, target_id: object) -> ClassificationLabel | None:
        with self._lock:
            history = self._labels.get(_identifier(target_id, "target_id"))
            return history[-1] if history else None

    def category_for(self, target_id: object) -> str | None:
        label = self.current(target_id)
        return label.category if label else None

    def history(self, target_id: object) -> list[dict[str, Any]]:
        with self._lock:
            return [item.as_dict() for item in
                    self._labels.get(_identifier(target_id, "target_id"), [])]

    def clear(self, target_id: object) -> None:
        with self._lock:
            self._labels.pop(_identifier(target_id, "target_id"), None)

    def snapshot(self) -> dict[str, str]:
        with self._lock:
            return {target: history[-1].category for target, history in self._labels.items()
                    if history}

def classify_item(item: Any, *, labels: LabelRegistry | None = None,
                  classifications: ClassificationRegistry | None = None) -> str:
    """Classify one record from its own fields and any attached label.

    A record cannot lower its classification with a self-declared flag: only
    recognised classification keys and the operator's label registry count.
    """
    registry = classifications or (labels.classifications if labels else ClassificationRegistry())
    found: list[object] = []
    if isinstance(item, Mapping):
        for key in CLASSIFICATION_KEYS:
            if key in item and item[key] not in (None, ""):
                found.append(item[key])
        metadata = item.get("metadata")
        if isinstance(metadata, Mapping):
            for key in CLASSIFICATION_KEYS:
                if key in metadata and metadata[key] not in (None, ""):
                    found.append(metadata[key])
        if labels is not None:
            for key in TARGET_KEYS:
                target = item.get(key)
                if isinstance(target, str):
                    label = labels.current(target)
                    if label is not None:
                        found.append(label.category)
    elif isinstance(item, str) and labels is not None:
        label = labels.current(item)
        if label is not None:
            found.append(label.category)
    return registry.strongest(found, default="internal")

def derive_classification(items: Iterable[Any], *, labels: LabelRegistry | None = None,
                          classifications: ClassificationRegistry | None = None) -> str:
    """G-1010: the strictest classification among all source items."""
    registry = classifications or (labels.classifications if labels else ClassificationRegistry())
    sources = list(items)
    return registry.strongest(
        [classify_item(item, labels=labels, classifications=registry) for item in sources],
        default="internal",
    )

def apply_report_classification(report: Mapping[str, Any], items: Iterable[Any], *,
                                labels: LabelRegistry | None = None,
                                classifications: ClassificationRegistry | None = None) -> dict[str, Any]:
    """Return a copy of ``report`` labelled with the derived classification."""
    result = dict(report)
    sources = list(items)
    result["classification"] = derive_classification(sources, labels=labels,
                                                     classifications=classifications)
    result["classification_source"] = "derived"
    result["classified_items"] = len(sources)
    return result



# ---------------------------------------------------------------------------
# G-1002, G-1003 -- masking of internal addresses and device identifiers
# ---------------------------------------------------------------------------

_IP_CANDIDATE = re.compile(r"(?<![0-9A-Za-z:])([0-9A-Fa-f:.]+)(?![0-9A-Za-z:])")

_MAC = re.compile(
    r"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b"
    r"|\b(?:[0-9A-Fa-f]{4}\.){3}[0-9A-Fa-f]{4}\b"
)

_UUID = re.compile(
    r"\b[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\b"
)

_DEVICE_NUMBER = re.compile(r"(?<!\d)(?:\d[ -]?){14}\d(?!\d)")

_DEVICE_WORDS = frozenset({
    "imei", "imsi", "iccid", "meid", "mac", "macaddr", "macaddress", "deviceid",
    "serial", "serialnumber", "uuid", "udid", "androidid", "advertisingid",
    "hardwareid", "serie", "dispositivo", "android", "advertising", "hardware",
})

def _is_internal_address(address: Any) -> bool:
    return bool(
        address.is_private or address.is_loopback or address.is_link_local
        or address.is_unspecified or address.is_reserved
    )

def mask_internal_ips(value: object) -> str:
    """G-1002: mask private/loopback/link-local IPs, keep public ones readable."""
    text = value if isinstance(value, str) else str(value)

    def replace(match: re.Match[str]) -> str:
        candidate = match.group(0)
        if "." not in candidate and ":" in candidate and candidate.count(":") < 2:
            # A clock time such as "12:30", not an address.
            return candidate
        if "." not in candidate and ":" not in candidate:
            return candidate
        for end in range(len(candidate), 1, -1):
            core = candidate[:end]
            try:
                address = ipaddress.ip_address(core)
            except ValueError:
                continue
            if _is_internal_address(address):
                return INTERNAL_IP_MASK + candidate[end:]
            return candidate
        return candidate

    return _IP_CANDIDATE.sub(replace, text)

def mask_internal_ips_in(data: Any) -> Any:
    """Recursively mask internal IPs in text leaves of a report."""
    if isinstance(data, Mapping):
        return {key: mask_internal_ips_in(value) for key, value in data.items()}
    if isinstance(data, list):
        return [mask_internal_ips_in(value) for value in data]
    if isinstance(data, tuple):
        return tuple(mask_internal_ips_in(value) for value in data)
    if isinstance(data, str):
        return mask_internal_ips(data)
    return data

def is_device_field(name: object) -> bool:
    """Whether a field name denotes a hardware/device identifier."""
    tokens = set(re.split(r"[^a-z0-9]+", str(name).lower()))
    if tokens & _DEVICE_WORDS:
        return True
    return "device" in tokens and "id" in tokens

def mask_device_identifiers(value: object) -> str:
    """G-1003: mask MAC, UUID and IMEI/IMSI-shaped numbers in text."""
    text = value if isinstance(value, str) else str(value)
    text = _UUID.sub(DEVICE_ID_MASK, text)
    text = _MAC.sub(DEVICE_ID_MASK, text)
    return _DEVICE_NUMBER.sub(DEVICE_ID_MASK, text)

def mask_sensitive_text(value: object) -> str:
    """Apply internal-IP and device-identifier masking to one text value."""
    return mask_device_identifiers(mask_internal_ips(value))



# ---------------------------------------------------------------------------
# G-1005 -- case-scoped, one-way pseudonyms
# ---------------------------------------------------------------------------

class CaseTokenizer:
    """Stable pseudonyms inside one case, unrelated across cases.

    A fresh random key is created per case and is never persisted.  Tokens are
    HMAC-SHA256 based: they cannot be reversed and two cases never share a
    token for the same value.  Evicting a case (or restarting the process)
    makes its old tokens irreproducible, which is intentional.
    """

    def __init__(self, *, max_cases: int = MAX_CASES) -> None:
        if isinstance(max_cases, bool) or not isinstance(max_cases, int) or not 1 <= max_cases <= 4096:
            raise ValidationError("max_cases must be an integer from 1 to 4096")
        self._max_cases = max_cases
        self._keys: OrderedDict[str, bytes] = OrderedDict()
        self._lock = threading.RLock()

    def _key(self, case_id: str) -> bytes:
        with self._lock:
            if case_id in self._keys:
                self._keys.move_to_end(case_id)
                return self._keys[case_id]
            key = secrets.token_bytes(32)
            self._keys[case_id] = key
            while len(self._keys) > self._max_cases:
                self._keys.popitem(last=False)
            return key

    def token(self, case_id: object, value: object, *, domain: object = "") -> str:
        """A deterministic token for ``value`` within ``case_id`` only."""
        case = _identifier(case_id, "case_id")
        text = value if isinstance(value, str) else str(value)
        if not text:
            return ""
        scope = _text(domain, "domain", limit=120, required=False)
        message = f"{scope}\x00{text}".encode("utf-8")
        digest = hmac.new(self._key(case), message, hashlib.sha256).hexdigest()
        case_tag = hashlib.sha256(case.encode("utf-8")).hexdigest()[:8]
        return f"{TOKEN_PREFIX}-{case_tag}-{digest[:20]}"

    def forget_case(self, case_id: object) -> None:
        with self._lock:
            self._keys.pop(_identifier(case_id, "case_id"), None)

    def reset(self) -> None:
        with self._lock:
            self._keys.clear()

    def case_count(self) -> int:
        with self._lock:
            return len(self._keys)



# ---------------------------------------------------------------------------
# G-1001, G-1004, G-1005 -- field policy, personal-data detection, pseudonymise
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class FieldRule:
    pattern: str
    action: str
    reason: str = ""
    priority: int = 0
    sequence: int = 0

    def as_dict(self) -> dict[str, Any]:
        return {"pattern": self.pattern, "action": self.action,
                "reason": self.reason, "priority": self.priority}

@dataclass(frozen=True)
class FieldDecision:
    action: str
    pattern: str = ""
    reason: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {"action": self.action, "pattern": self.pattern, "reason": self.reason}

class ExportPolicy:
    """Per-field rules deciding whether a value may leave the machine.

    Patterns match an exact path, a glob (``*``/``?``) or a bare field name at
    any depth.  Deny wins over mask, mask over tokenize, tokenize over allow
    when equally specific rules collide.
    """

    def __init__(self, *, default_action: str = "allow") -> None:
        if default_action not in ACTIONS:
            raise ValidationError("default_action must be allow, deny, mask or tokenize")
        self.default_action = default_action
        self._rules: list[FieldRule] = []
        self._sequence = 0
        self._lock = threading.RLock()

    def add_rule(self, pattern: object, action: str, *, reason: object = "",
                 priority: int = 0) -> FieldRule:
        text = _text(pattern, "pattern", limit=200).lstrip("$")
        if not re.fullmatch(r"[A-Za-z0-9_.?*\[\]\-]+", text):
            raise ValidationError("field pattern contains unsupported characters")
        if action not in ACTIONS:
            raise ValidationError("action must be allow, deny, mask or tokenize")
        if isinstance(priority, bool) or not isinstance(priority, int) or not -100 <= priority <= 100:
            raise ValidationError("priority must be an integer from -100 to 100")
        with self._lock:
            if len(self._rules) >= MAX_RULES:
                raise ValidationError("too many field rules")
            self._sequence += 1
            rule = FieldRule(text, action,
                             _text(reason, "reason", limit=MAX_TEXT_CHARS, required=False),
                             priority, self._sequence)
            self._rules.append(rule)
            return rule

    def remove_rule(self, pattern: object) -> None:
        text = _text(pattern, "pattern", limit=200)
        with self._lock:
            self._rules = [rule for rule in self._rules if rule.pattern != text]

    def rules(self) -> list[dict[str, Any]]:
        with self._lock:
            return [rule.as_dict() for rule in sorted(self._rules, key=lambda r: r.sequence)]

    def decision(self, path: object) -> FieldDecision:
        text = str(path)
        segments = set(_path_segments(text))
        best: tuple[tuple[int, int, int, int], FieldRule] | None = None
        with self._lock:
            rules = list(self._rules)
        for rule in rules:
            if rule.pattern == text:
                specificity = 1000
            elif "*" in rule.pattern or "?" in rule.pattern:
                if not fnmatch.fnmatchcase(text, rule.pattern):
                    continue
                specificity = 800
            elif "." not in rule.pattern and rule.pattern in segments:
                specificity = 600
            else:
                continue
            score = (specificity, rule.priority, _ACTION_RANK[rule.action], rule.sequence)
            if best is None or score > best[0]:
                best = (score, rule)
        if best is None:
            return FieldDecision(self.default_action)
        rule = best[1]
        return FieldDecision(rule.action, rule.pattern, rule.reason)

    def apply(self, data: Any, *, case_id: object | None = None,
              tokenizer: CaseTokenizer | None = None,
              mask_internal_ip: bool = True, mask_device_id: bool = True
              ) -> tuple[Any, list[dict[str, Any]]]:
        """Return ``(filtered_copy, decisions)``; never mutate ``data``."""
        decisions: list[dict[str, Any]] = []
        # Internal marker: a whole subtree was denied by a rule on its path.
        drop = object()

        def leaf(value: Any, path: str, name: str, decision: FieldDecision) -> Any:
            entry = decision.as_dict()
            entry["field"] = path
            decisions.append(entry)
            if decision.action == "deny":
                return REMOVED_MASK
            if decision.action == "mask":
                return VALUE_MASK
            if decision.action == "tokenize":
                if tokenizer is None or case_id is None:
                    raise ValidationError("tokenize requires a case_id and a tokenizer")
                return tokenizer.token(case_id, value, domain=name or path)
            if case_id is not None and not decision.pattern and isinstance(value, str):
                # G-1005: unknown identifier-shaped values are pseudonymised
                # only when the caller supplied a case and no explicit rule.
                category, _ = detect_category(name, value) or (None, False)
                # G-1005: names are identity data too.  detect_category marks
                # ``name``/``fullname`` as sensitive person-name by field name,
                # so they must be tokenised like the identifier shapes above.
                if category in ("email", "phone", "document", "account-identifier",
                                "person-name"):
                    return tokenizer.token(case_id, value, domain=name or path) if tokenizer else VALUE_MASK
            if decision.pattern:
                return value
            if is_device_field(name):
                return DEVICE_ID_MASK
            if not isinstance(value, str):
                return value
            result = value
            if mask_internal_ip:
                result = mask_internal_ips(result)
            if mask_device_id:
                result = mask_device_identifiers(result)
            return result

        def transform(node: Any, path: str, name: str = "") -> Any:
            # G-1001: a rule may address a container (object or array) by its
            # exact path or bare field name.  Skipping the decision for
            # containers let a deny/mask rule be bypassed by wrapping the data
            # in one more level, so children were emitted unfiltered.
            decision = self.decision(path) if path else None
            if decision is not None and decision.action == "deny":
                leaf(node, path, name, decision)  # audit the refusal
                return drop
            if (decision is not None and decision.action != "allow"
                    and isinstance(node, (Mapping, list, tuple))):
                return leaf(node, path, name or path, decision)
            if isinstance(node, Mapping):
                output: dict[str, Any] = {}
                for key, value in node.items():
                    child_name = str(key)
                    child = f"{path}.{child_name}" if path else child_name
                    result = transform(value, child, child_name)
                    if result is not drop:
                        output[key] = result
                return output
            if isinstance(node, (list, tuple)):
                output_list: list[Any] = []
                for index, value in enumerate(node):
                    child = f"{path}[{index}]"
                    result = transform(value, child, name)
                    output_list.append(REMOVED_MASK if result is drop else result)
                return output_list
            return leaf(node, path or "value", name,
                        decision if decision is not None else self.decision(path or "value"))

        return transform(data, ""), decisions

@dataclass(frozen=True)
class PersonalDataFinding:
    field_path: str
    category: str
    sensitive: bool
    length: int

    def as_dict(self) -> dict[str, Any]:
        return {
            "field": self.field_path, "category": self.category,
            "sensitive": self.sensitive, "length": self.length,
        }

_PERSONAL_KEYS: dict[str, tuple[str, bool]] = {
    "email": ("email", True), "emailaddress": ("email", True),
    "phone": ("phone", True), "telefone": ("phone", True), "celular": ("phone", True),
    "cpf": ("document", True), "cnpj": ("document", True), "rg": ("document", True),
    "passport": ("document", True), "name": ("person-name", True),
    "fullname": ("person-name", True), "nome": ("person-name", True),
    "address": ("location", True), "endereco": ("location", True),
    "birthdate": ("person-name", True), "datanascimento": ("person-name", True),
    "username": ("account-identifier", True), "usuario": ("account-identifier", True),
    "ip": ("network-identifier", False), "ipaddress": ("network-identifier", False),
    "srcip": ("network-identifier", False), "dstip": ("network-identifier", False),
    "device": ("device-identifier", True), "dispositivo": ("device-identifier", True),
}

_EMAIL = re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.-]+\b")

_PHONE = re.compile(r"(?<!\d)(?:\+?55[\s.-]*)?\(?\d{2}\)?[\s.-]*\d{4,5}[\s.-]*\d{4}(?!\d)")

_CPF = re.compile(r"(?<!\d)\d{3}\.\d{3}\.\d{3}-\d{2}(?!\d)")

_CNPJ = re.compile(r"(?<!\d)\d{2}\.\d{3}\.\d{3}/\d{4}-\d{2}(?!\d)")

_SECRET_WORDS = frozenset({
    "apikey", "apikeyid", "authorization", "token", "accesstoken", "refreshtoken",
    "clientsecret", "password", "passwd", "secret", "cookie", "sessionid",
})

def detect_category(field_name: object, value: object) -> tuple[str, bool] | None:
    """Detect *shapes* locally; no validation, lookup or enrichment is done."""
    key = re.sub(r"[^a-z0-9]", "", str(field_name).lower())
    if key in _PERSONAL_KEYS:
        return _PERSONAL_KEYS[key]
    if is_device_field(field_name):
        return "device-identifier", True
    if not isinstance(value, str) or len(value) > MAX_STRING_CHARS:
        return None
    if _EMAIL.search(value):
        return "email", True
    if _CPF.search(value) or _CNPJ.search(value):
        return "document", True
    if _PHONE.search(value):
        return "phone", True
    if _UUID.search(value) or _MAC.search(value) or _DEVICE_NUMBER.search(value):
        return "device-identifier", True
    for candidate in _IP_CANDIDATE.findall(value):
        try:
            ipaddress.ip_address(candidate)
        except ValueError:
            continue
        return "network-identifier", False
    return None

def is_secret_field(name: object) -> bool:
    """Whether a field name denotes a credential that must never be previewed."""
    return re.sub(r"[^a-z0-9]", "", str(name).lower()) in _SECRET_WORDS

def scan_personal_data(data: Any) -> list[PersonalDataFinding]:
    """G-1004: list possibly personal fields without exposing their values."""
    findings: dict[tuple[str, str], PersonalDataFinding] = {}
    for path, name, value in _walk(data):
        if len(path) > MAX_TEXT_CHARS:
            continue
        detected = detect_category(name, value)
        if detected is None:
            continue
        category, sensitive = detected
        finding = PersonalDataFinding(path, category, sensitive, len(str(value)))
        findings.setdefault((path, category), finding)
    return [findings[key] for key in sorted(findings)]

def personal_data_report(data: Any, *, case_id: object = "",
                         classification: str = "internal",
                         restricted_classification: bool = False,
                         findings: Sequence[PersonalDataFinding] | None = None) -> dict[str, Any]:
    """G-1006: a pre-export inventory of personal data; contains no raw values."""
    items = list(findings) if findings is not None else scan_personal_data(data)
    by_category: dict[str, int] = {}
    for finding in items:
        by_category[finding.category] = by_category.get(finding.category, 0) + 1
    sensitive = sum(1 for finding in items if finding.sensitive)
    needs_review = sensitive > 0 or bool(restricted_classification)
    return {
        "generated_at": time.time(),
        "fingerprint": package_fingerprint(data),
        "case_id": _text(case_id, "case_id", limit=MAX_ID_CHARS, required=False),
        "classification": classification,
        "finding_count": len(items),
        "sensitive_count": sensitive,
        "by_category": dict(sorted(by_category.items())),
        "paths": [finding.field_path for finding in items[:MAX_REPORT_PATHS]],
        "review_required": needs_review,
        "recommendation": "review" if needs_review else "allow",
        "contains_raw_values": False,
    }

def pseudonymize(data: Any, case_id: object, tokenizer: CaseTokenizer) -> Any:
    """G-1005: replace identifier-shaped leaves with case-local tokens."""
    _identifier(case_id, "case_id")

    def transform(node: Any, prefix: str = "") -> Any:
        if isinstance(node, Mapping):
            result: dict[str, Any] = {}
            for key, value in node.items():
                name = str(key)
                path = f"{prefix}.{name}" if prefix else name
                if isinstance(value, (Mapping, list, tuple)):
                    result[key] = transform(value, path)
                else:
                    detected = detect_category(name, value)
                    result[key] = (tokenizer.token(case_id, value, domain=name or path)
                                   if detected and detected[1] else value)
            return result
        if isinstance(node, list):
            return [transform(value, f"{prefix}[{index}]") for index, value in enumerate(node)]
        if isinstance(node, tuple):
            return tuple(transform(value, f"{prefix}[{index}]") for index, value in enumerate(node))
        detected = detect_category("", node)
        return tokenizer.token(case_id, node, domain=prefix or "value") if detected and detected[1] else node

    return transform(data)



# ---------------------------------------------------------------------------
# G-1007 -- mandatory review for sensitive exports
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class ReviewRecord:
    fingerprint: str
    case_id: str
    reviewer: str
    decision: str
    note: str
    at: float

    def as_dict(self) -> dict[str, Any]:
        return {
            "fingerprint": self.fingerprint, "case_id": self.case_id,
            "reviewer": self.reviewer, "decision": self.decision,
            "note": self.note, "at": self.at,
        }

class ReviewRegistry:
    """Approvals are bound to the exact package fingerprint and case."""

    def __init__(self, *, max_records: int = MAX_APPROVALS) -> None:
        if isinstance(max_records, bool) or not isinstance(max_records, int) or not 1 <= max_records <= 10000:
            raise ValidationError("max_records must be an integer from 1 to 10000")
        self._max_records = max_records
        self._records: list[ReviewRecord] = []
        self._lock = threading.RLock()

    def approve(self, package: Any, *, reviewer: object, case_id: object = "",
                note: object = "", decision: str = "approved",
                at: float | None = None) -> ReviewRecord:
        if decision not in ("approved", "rejected"):
            raise ValidationError("decision must be approved or rejected")
        record = ReviewRecord(
            fingerprint=package_fingerprint(package),
            case_id=_text(case_id, "case_id", limit=MAX_ID_CHARS, required=False),
            reviewer=_text(reviewer, "reviewer", limit=120),
            decision=decision,
            note=_text(note, "note", limit=MAX_TEXT_CHARS, required=False),
            at=float(at) if at is not None else time.time(),
        )
        with self._lock:
            self._records.append(record)
            del self._records[:-self._max_records]
        return record

    def reject(self, package: Any, *, reviewer: object, case_id: object = "",
               note: object = "") -> ReviewRecord:
        return self.approve(package, reviewer=reviewer, case_id=case_id, note=note,
                            decision="rejected")

    def assert_export_allowed(self, package: Any, *, case_id: object = "",
                              report: Mapping[str, Any] | None = None) -> None:
        """Raise :class:`ReviewRequiredError` if a sensitive export is unsigned.

        G-1007: a caller-supplied report is advisory only.  Its fingerprint
        must match the package at hand, and neither it nor its
        ``review_required`` flag may silence a review that the package itself
        requires.  Otherwise a stale or hand-written report would bypass the
        approval gate.
        """
        computed = personal_data_report(package, case_id=case_id)
        if report is not None:
            supplied = str(report.get("fingerprint") or "")
            if supplied and supplied != computed["fingerprint"]:
                raise ReviewRequiredError("relatório não corresponde ao pacote apresentado")
            needs_review = (bool(computed["review_required"])
                            or bool(report.get("review_required", False)))
        else:
            needs_review = bool(computed["review_required"])
        if not needs_review:
            return
        fingerprint = computed["fingerprint"]
        case = _text(case_id, "case_id", limit=MAX_ID_CHARS, required=False)
        with self._lock:
            allowed = any(record.fingerprint == fingerprint and record.case_id == case
                          and record.decision == "approved"
                          for record in reversed(self._records))
        if not allowed:
            raise ReviewRequiredError(
                "exportação de dados sensíveis exige revisão explícita e aprovada"
            )

    def approvals(self) -> list[dict[str, Any]]:
        with self._lock:
            return [record.as_dict() for record in self._records]

    def revoke(self, package: Any, *, case_id: object = "") -> None:
        fingerprint = package_fingerprint(package)
        case = _text(case_id, "case_id", limit=MAX_ID_CHARS, required=False)
        with self._lock:
            self._records = [record for record in self._records
                             if not (record.fingerprint == fingerprint and record.case_id == case)]

    def reset(self) -> None:
        with self._lock:
            self._records.clear()



# ---------------------------------------------------------------------------
# G-1012 -- workspace-scoped API domain allowlist
# ---------------------------------------------------------------------------

_HOST_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")

def normalize_host(target: object) -> str:
    """Extract a comparable host name from a URL or host, never a payload."""
    text = _text(target, "target", limit=MAX_TEXT_CHARS).lower()
    if "://" in text:
        text = urlsplit(text).hostname or ""
    if "@" in text:
        text = text.rsplit("@", 1)[1]
    if text.startswith("[") and "]" in text:  # bracketed IPv6
        text = text[1:text.index("]")]
    elif text.count(":") == 1:  # host:port
        text = text.split(":", 1)[0]
    text = text.strip(".").strip()
    wildcard = text.startswith("*.")
    if wildcard:
        text = text[2:]
    if not text or len(text) > 253:
        raise ValidationError("invalid destination host")
    if ":" not in text:  # an IPv6 literal is already valid text
        try:
            text = text.encode("idna").decode("ascii")
        except UnicodeError as exc:
            raise ValidationError("invalid destination host") from exc
        if not all(_HOST_LABEL.fullmatch(part) for part in text.split(".")):
            raise ValidationError("invalid destination host")
    return ("*." + text) if wildcard else text

class DomainAllowlist:
    """Fail-closed domain allowlist, one independent set per workspace."""

    def __init__(self, *, default_allow: bool = False) -> None:
        self._default_allow = bool(default_allow)
        self._workspaces: dict[str, frozenset[str]] = {}
        self._lock = threading.RLock()

    def set(self, workspace_id: object, domains: Iterable[object]) -> frozenset[str]:
        workspace = _identifier(workspace_id, "workspace_id")
        hosts = frozenset(normalize_host(item) for item in domains)
        with self._lock:
            self._workspaces[workspace] = hosts
            return hosts

    def add(self, workspace_id: object, domain: object) -> None:
        workspace = _identifier(workspace_id, "workspace_id")
        host = normalize_host(domain)
        with self._lock:
            current = set(self._workspaces.get(workspace, ())) if self._workspaces.get(workspace) is not None else set()
            current.add(host)
            self._workspaces[workspace] = frozenset(current)

    def remove(self, workspace_id: object, domain: object) -> None:
        workspace = _identifier(workspace_id, "workspace_id")
        host = normalize_host(domain)
        with self._lock:
            current = set(self._workspaces.get(workspace, ()))
            current.discard(host)
            self._workspaces[workspace] = frozenset(current)

    def clear(self, workspace_id: object) -> None:
        self._workspaces.pop(_identifier(workspace_id, "workspace_id"), None)

    def get(self, workspace_id: object) -> tuple[str, ...]:
        with self._lock:
            hosts = self._workspaces.get(_identifier(workspace_id, "workspace_id"))
            return tuple(sorted(hosts)) if hosts is not None else ()

    def configured(self, workspace_id: object) -> bool:
        with self._lock:
            return _identifier(workspace_id, "workspace_id") in self._workspaces

    def allows(self, workspace_id: object, target: object) -> bool:
        workspace = _identifier(workspace_id, "workspace_id")
        host = normalize_host(target)
        with self._lock:
            hosts = self._workspaces.get(workspace)
            if hosts is None:
                return self._default_allow
        for entry in hosts:
            if entry.startswith("*."):
                suffix = entry[1:]  # includes the dot: ".example.com"
                if host.endswith(suffix) and host != suffix[1:]:
                    return True
            elif host == entry:
                return True
        return False

    def assert_allowed(self, workspace_id: object, target: object) -> None:
        if not self.allows(workspace_id, target):
            raise DomainNotAllowedError(
                f"domínio não autorizado para este workspace: {normalize_host(target)}"
            )

    def snapshot(self) -> dict[str, list[str]]:
        with self._lock:
            return {workspace: sorted(hosts)
                    for workspace, hosts in sorted(self._workspaces.items())}



# ---------------------------------------------------------------------------
# G-1011, G-1014, G-1013 -- connector guards and payload preview
# ---------------------------------------------------------------------------

def _connector_id(value: object) -> str:
    """A connector name, with ``*`` reserved for the wildcard switch."""
    text = _text(value, "connector_id", limit=MAX_ID_CHARS)
    return text if text == "*" else _identifier(text, "connector_id")

class ConnectorControl:
    """Per-investigation connector switches and restricted-data blocking."""

    def __init__(self, classifications: ClassificationRegistry | None = None,
                 labels: LabelRegistry | None = None) -> None:
        self.classifications = classifications or (labels.classifications if labels else ClassificationRegistry())
        self.labels = labels or LabelRegistry(self.classifications)
        self._switches: dict[tuple[str, str], bool] = {}
        self._off: set[str] = set()
        # G-1014: a connector explicitly re-enabled after disable_all() is an
        # exception to that wildcard switch.  Per-connector enable wins.
        self._on: dict[str, set[str]] = {}
        self._lock = threading.RLock()

    def disable(self, investigation_id: object, connector_id: object = "*") -> None:
        case = _identifier(investigation_id, "investigation_id")
        connector = _connector_id(connector_id)
        with self._lock:
            self._switches[(case, connector)] = False
            if connector != "*":
                self._on.get(case, set()).discard(connector)

    def enable(self, investigation_id: object, connector_id: object = "*") -> None:
        case = _identifier(investigation_id, "investigation_id")
        connector = _connector_id(connector_id)
        with self._lock:
            self._switches[(case, connector)] = True
            if connector != "*" and case in self._off:
                self._on.setdefault(case, set()).add(connector)

    def disable_all(self, investigation_id: object) -> None:
        case = _identifier(investigation_id, "investigation_id")
        with self._lock:
            self._off.add(case)
            self._on.pop(case, None)

    def enable_all(self, investigation_id: object) -> None:
        case = _identifier(investigation_id, "investigation_id")
        with self._lock:
            self._off.discard(case)
            self._on.pop(case, None)
            for key in [key for key in self._switches if key[0] == case]:
                del self._switches[key]

    def is_enabled(self, investigation_id: object, connector_id: object) -> bool:
        case = _identifier(investigation_id, "investigation_id")
        connector = _connector_id(connector_id)
        with self._lock:
            if case in self._off and connector not in self._on.get(case, ()):
                return False
            if (case, connector) in self._switches:
                return self._switches[(case, connector)]
            if (case, "*") in self._switches:
                return self._switches[(case, "*")]
            return True

    def assert_enabled(self, investigation_id: object, connector_id: object) -> None:
        if not self.is_enabled(investigation_id, connector_id):
            raise ConnectorDisabledError(
                f"conector {connector_id} desativado para a investigação {investigation_id}"
            )

    def restricted_targets(self, items: Iterable[Any]) -> list[tuple[int, str]]:
        restricted: list[tuple[int, str]] = []
        for index, item in enumerate(items):
            category = classify_item(item, labels=self.labels,
                                     classifications=self.classifications)
            if self.classifications.is_restricted(category):
                restricted.append((index, category))
        return restricted

    def assert_no_restricted(self, items: Iterable[Any]) -> None:
        """G-1011: never hand restricted records to an external connector."""
        found = self.restricted_targets(items)
        if found:
            raise RestrictedDataError(
                f"{len(found)} registro(s) restrito(s) não podem ser enviados a conectores externos"
            )

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {
                "disabled_investigations": sorted(self._off),
                "re_enabled_connectors": {
                    case: sorted(connectors) for case, connectors in sorted(self._on.items())
                    if connectors
                },
                "switches": [
                    {"investigation_id": case, "connector_id": connector, "enabled": enabled}
                    for (case, connector), enabled in sorted(self._switches.items())
                ],
            }

@dataclass(frozen=True)
class PreviewField:
    field: str
    type: str
    shown: str
    sensitive: bool
    action: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "field": self.field, "type": self.type, "shown": self.shown,
            "sensitive": self.sensitive, "action": self.action,
        }

def _preview_value(value: object) -> str:
    if value is None:
        return "null"
    text = value if isinstance(value, str) else str(value)
    if len(text) > PREVIEW_VALUE_CHARS:
        return f"{text[:PREVIEW_VALUE_CHARS]}… ({len(text)} chars)"
    return text

def build_payload_preview(
    connector: object,
    fields: Mapping[str, Any],
    *,
    workspace_id: object = "",
    target_host: object = "",
    purpose: object = "",
    policy: ExportPolicy | None = None,
    tokenizer: CaseTokenizer | None = None,
    case_id: object = "",
    allowlist: DomainAllowlist | None = None,
    control: ConnectorControl | None = None,
    investigation_id: object = "",
) -> dict[str, Any]:
    """G-1013: describe every field a connector would receive, sending nothing."""
    connector_id = _identifier(connector, "connector")
    case_text = _text(case_id, "case_id", limit=MAX_ID_CHARS, required=False)
    investigation = _text(investigation_id, "investigation_id", limit=MAX_ID_CHARS,
                          required=False)
    entries: list[dict[str, Any]] = []
    restricted = control.restricted_targets([fields]) if control is not None else []
    for path, name, value in _walk(fields):
        detected = detect_category(name, value)
        sensitive = bool(detected and detected[1])
        if is_secret_field(name):
            entry = PreviewField(path, type(value).__name__, SECRET_MASK, True, "hidden")
        else:
            decision = policy.decision(path) if policy is not None else FieldDecision("allow")
            if decision.action == "deny":
                entry = PreviewField(path, type(value).__name__, REMOVED_MASK,
                                     sensitive, "withhold")
            elif decision.action == "mask":
                entry = PreviewField(path, type(value).__name__, VALUE_MASK,
                                     sensitive, "masked")
            elif decision.action == "tokenize":
                shown = (tokenizer.token(case_text, value, domain=name or path)
                         if tokenizer is not None and case_text else VALUE_MASK)
                entry = PreviewField(path, type(value).__name__, shown, sensitive, "tokenized")
            elif sensitive:
                entry = PreviewField(path, type(value).__name__, VALUE_MASK, True, "masked")
            else:
                entry = PreviewField(path, type(value).__name__, _preview_value(value),
                                     False, "send")
        entries.append(entry.as_dict())
    workspace = _text(workspace_id, "workspace_id", limit=MAX_ID_CHARS, required=False)
    host_text = _text(target_host, "target_host", limit=MAX_TEXT_CHARS, required=False)
    domain_allowed = (allowlist.allows(workspace, host_text)
                      if allowlist is not None and host_text and workspace else None)
    enabled = (control.is_enabled(investigation, connector_id)
               if control is not None and investigation else None)
    return {
        "connector": connector_id,
        "destination": normalize_host(host_text) if host_text else "",
        "domain_allowed": domain_allowed,
        "connector_enabled": enabled,
        "purpose": _text(purpose, "purpose", limit=MAX_TEXT_CHARS, required=False),
        "fields": entries,
        "field_count": len(entries),
        "contains_restricted_data": bool(restricted),
        "review_required": any(item["sensitive"] for item in entries),
        "preview_sent_nothing": True,
    }



# ---------------------------------------------------------------------------
# G-1015 -- the privacy policy in force at collection time
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class PrivacyPolicySnapshot:
    collection_id: str
    investigation_id: str
    version: str
    digest: str
    recorded_at: float
    source: str
    note: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "collection_id": self.collection_id,
            "investigation_id": self.investigation_id,
            "version": self.version, "digest": self.digest,
            "recorded_at": self.recorded_at, "source": self.source,
            "note": self.note,
        }

class PrivacyPolicyLedger:
    """Immutable snapshots; the policy text itself is not retained."""

    def __init__(self) -> None:
        self._records: dict[str, PrivacyPolicySnapshot] = {}
        self._lock = threading.RLock()

    def record(self, collection_id: object, *, version: object, text: object,
               investigation_id: object = "", source: object = "operator",
               note: object = "", at: float | None = None) -> PrivacyPolicySnapshot:
        collection = _identifier(collection_id, "collection_id")
        version_text = _text(version, "version", limit=120)
        policy_text = _text(text, "text", limit=MAX_TEXT_CHARS)
        snapshot = PrivacyPolicySnapshot(
            collection_id=collection,
            investigation_id=_text(investigation_id, "investigation_id",
                                   limit=MAX_ID_CHARS, required=False),
            version=version_text,
            digest=hashlib.sha256(policy_text.encode("utf-8")).hexdigest(),
            recorded_at=float(at) if at is not None else time.time(),
            source=_text(source, "source", limit=120),
            note=_text(note, "note", limit=MAX_TEXT_CHARS, required=False),
        )
        with self._lock:
            self._records[collection] = snapshot
        return snapshot

    def snapshot(self, collection_id: object) -> PrivacyPolicySnapshot | None:
        with self._lock:
            return self._records.get(_identifier(collection_id, "collection_id"))

    def verify(self, collection_id: object, text: object) -> bool:
        snapshot = self.snapshot(collection_id)
        if snapshot is None:
            return False
        candidate = _text(text, "text", limit=MAX_TEXT_CHARS)
        return hmac.compare_digest(
            snapshot.digest, hashlib.sha256(candidate.encode("utf-8")).hexdigest()
        )

    def for_investigation(self, investigation_id: object) -> list[dict[str, Any]]:
        case = _text(investigation_id, "investigation_id", limit=MAX_ID_CHARS, required=False)
        with self._lock:
            records = [item for item in self._records.values()
                       if item.investigation_id == case]
        return [item.as_dict() for item in sorted(records, key=lambda item: (item.recorded_at,
                                                                             item.collection_id))]

    def snapshot_all(self) -> list[dict[str, Any]]:
        with self._lock:
            records = sorted(self._records.values(), key=lambda item: item.collection_id)
        return [item.as_dict() for item in records]



# ---------------------------------------------------------------------------
# G-1016 -- data protection impact assessment for a new connector
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class ImpactAssessment:
    connector: str
    purpose: str
    categories: tuple[str, ...]
    destinations: tuple[str, ...]
    risks: tuple[str, ...]
    mitigations: tuple[str, ...]
    score: int
    recommendation: str
    generated_at: float

    def as_dict(self) -> dict[str, Any]:
        return {
            "connector": self.connector, "purpose": self.purpose,
            "categories": list(self.categories), "destinations": list(self.destinations),
            "risks": list(self.risks), "mitigations": list(self.mitigations),
            "score": self.score, "recommendation": self.recommendation,
            "generated_at": self.generated_at,
        }

_BASE_MITIGATIONS = (
    "Documentar a finalidade de tratamento separadamente da consulta técnica.",
    "Aplicar política por campo antes de qualquer envio.",
    "Registrar a política de privacidade vigente no momento da coleta.",
    "Revisar explicitamente exportações que contenham dados sensíveis.",
)

def assess_connector_impact(
    connector: object,
    *,
    purpose: object,
    data_categories: Iterable[object] = (),
    destinations: Iterable[object] = (),
    restricted_data: bool = False,
    retention_days: int | None = None,
    allowlist: DomainAllowlist | None = None,
    workspace_id: object = "",
    at: float | None = None,
) -> ImpactAssessment:
    """G-1016: a local, deterministic assessment; performs no research."""
    name = _identifier(connector, "connector")
    reason = _text(purpose, "purpose", limit=MAX_TEXT_CHARS)
    categories = tuple(sorted({_text(item, "data_category", limit=120)
                               for item in data_categories}))
    hosts = tuple(sorted({normalize_host(item) for item in destinations}))
    if retention_days is not None and (
        isinstance(retention_days, bool) or not isinstance(retention_days, int)
        or not 0 <= retention_days <= 36500
    ):
        raise ValidationError("retention_days must be an integer from 0 to 36500")

    risks: list[str] = []
    mitigations: list[str] = list(_BASE_MITIGATIONS)
    score = 0
    blocked = False
    if restricted_data:
        risks.append("Dados restritos foram declarados como entrada do conector.")
        mitigations.append("Bloquear dados restritos antes de qualquer chamada externa.")
        score += 50
        blocked = True
    if not hosts:
        risks.append("Nenhum destino externo foi declarado.")
        score += 20
    if allowlist is not None:
        workspace = _text(workspace_id, "workspace_id", limit=MAX_ID_CHARS, required=False)
        for host in hosts:
            if not allowlist.allows(workspace, host):
                risks.append(f"Destino fora da allowlist: {host}")
                score += 30
                blocked = True
    sensitive_categories = {item.lower() for item in categories} & {
        "email", "phone", "document", "person", "personal", "location", "device"
    }
    if sensitive_categories:
        risks.append("Categorias potencialmente pessoais foram declaradas.")
        mitigations.append("Mascarar ou tokenizar identificadores antes do envio.")
        score += 45
    if retention_days is None:
        risks.append("Prazo de retenção não foi definido.")
        mitigations.append("Definir prazo de retenção para este conector.")
        score += 15
    elif retention_days > 365:
        risks.append("Prazo de retenção superior a um ano.")
        score += 10
    if not categories:
        risks.append("Não foi declarado quais categorias de dados serão enviadas.")
        mitigations.append("Listar explicitamente as categorias enviadas.")
        score += 10
    if blocked:
        recommendation = "block"
    elif score >= 40:
        recommendation = "review"
    else:
        recommendation = "approve"
    return ImpactAssessment(
        connector=name, purpose=reason, categories=categories, destinations=hosts,
        risks=tuple(risks), mitigations=tuple(dict.fromkeys(mitigations)),
        score=min(score, 100), recommendation=recommendation,
        generated_at=float(at) if at is not None else time.time(),
    )

class ImpactLedger:
    """Stored impact assessments, newest last, per connector."""

    def __init__(self) -> None:
        self._records: dict[str, list[ImpactAssessment]] = {}
        self._lock = threading.RLock()

    def record(self, assessment: ImpactAssessment) -> ImpactAssessment:
        if not isinstance(assessment, ImpactAssessment):
            raise ValidationError("assessment must be an ImpactAssessment")
        with self._lock:
            self._records.setdefault(assessment.connector, []).append(assessment)
        return assessment

    def latest(self, connector: object) -> ImpactAssessment | None:
        with self._lock:
            history = self._records.get(_identifier(connector, "connector"), [])
            return history[-1] if history else None

    def history(self, connector: object) -> list[dict[str, Any]]:
        with self._lock:
            return [item.as_dict() for item in
                    self._records.get(_identifier(connector, "connector"), [])]

    def snapshot(self) -> dict[str, list[dict[str, Any]]]:
        with self._lock:
            return {connector: [item.as_dict() for item in history]
                    for connector, history in sorted(self._records.items())}



# ---------------------------------------------------------------------------
# G-1017 -- processing purpose documented apart from the technical query
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class ProcessingPurpose:
    query_id: str
    purpose: str
    technical_description: str
    investigation_id: str
    legal_basis: str
    operator: str
    created_at: float

    def as_dict(self) -> dict[str, Any]:
        return {
            "query_id": self.query_id, "purpose": self.purpose,
            "technical_description": self.technical_description,
            "investigation_id": self.investigation_id, "legal_basis": self.legal_basis,
            "operator": self.operator, "created_at": self.created_at,
        }

class PurposeLedger:
    """Require a stated purpose distinct from the query's technical recipe."""

    def __init__(self) -> None:
        self._records: dict[str, ProcessingPurpose] = {}
        self._lock = threading.RLock()

    def document(self, query_id: object, *, purpose: object,
                 technical_description: object, investigation_id: object = "",
                 legal_basis: object = "", operator: object = "operator",
                 at: float | None = None) -> ProcessingPurpose:
        identifier = _identifier(query_id, "query_id")
        reason = _text(purpose, "purpose", limit=MAX_TEXT_CHARS)
        technique = _text(technical_description, "technical_description",
                          limit=MAX_TEXT_CHARS)
        if len(reason) < 8:
            raise ValidationError("purpose must describe why the data is processed")
        if len(technique) < 4:
            raise ValidationError("technical_description must describe how the query works")
        if reason.lower() == technique.lower():
            raise ValidationError("purpose and technical_description must be different")
        record = ProcessingPurpose(
            query_id=identifier, purpose=reason, technical_description=technique,
            investigation_id=_text(investigation_id, "investigation_id",
                                   limit=MAX_ID_CHARS, required=False),
            legal_basis=_text(legal_basis, "legal_basis", limit=MAX_TEXT_CHARS, required=False),
            operator=_text(operator, "operator", limit=120),
            created_at=float(at) if at is not None else time.time(),
        )
        with self._lock:
            self._records[identifier] = record
        return record

    def get(self, query_id: object) -> ProcessingPurpose | None:
        with self._lock:
            return self._records.get(_identifier(query_id, "query_id"))

    def for_investigation(self, investigation_id: object) -> list[dict[str, Any]]:
        case = _text(investigation_id, "investigation_id", limit=MAX_ID_CHARS, required=False)
        with self._lock:
            records = [item for item in self._records.values()
                       if item.investigation_id == case]
        return [item.as_dict() for item in sorted(records, key=lambda item: (item.created_at,
                                                                             item.query_id))]

    def snapshot(self) -> list[dict[str, Any]]:
        with self._lock:
            records = sorted(self._records.values(), key=lambda item: item.query_id)
        return [item.as_dict() for item in records]



# ---------------------------------------------------------------------------
# Convenience aggregate
# ---------------------------------------------------------------------------

class GovernanceEngine:
    """All independent components together, with no implicit side effects."""

    def __init__(self) -> None:
        self.classifications = ClassificationRegistry()
        self.labels = LabelRegistry(self.classifications)
        self.export_policy = ExportPolicy()
        self.tokenizer = CaseTokenizer()
        self.allowlist = DomainAllowlist()
        self.connectors = ConnectorControl(self.classifications, self.labels)
        self.reviews = ReviewRegistry()
        self.policies = PrivacyPolicyLedger()
        self.impacts = ImpactLedger()
        self.purposes = PurposeLedger()

    def reset(self) -> None:
        self.__init__()

    def personal_data_report(self, data: Any, *, case_id: object = "") -> dict[str, Any]:
        classification = derive_classification(
            [data], labels=self.labels, classifications=self.classifications)
        return personal_data_report(
            data, case_id=case_id, classification=classification,
            restricted_classification=self.classifications.is_restricted(classification),
        )

    def assert_export_allowed(self, data: Any, *, case_id: object = "") -> None:
        self.reviews.assert_export_allowed(data, case_id=case_id,
                                           report=self.personal_data_report(data, case_id=case_id))

    def preview(self, connector: object, fields: Mapping[str, Any], **kwargs: Any) -> dict[str, Any]:
        options: dict[str, Any] = {
            "policy": self.export_policy, "tokenizer": self.tokenizer,
            "allowlist": self.allowlist, "control": self.connectors,
        }
        options.update(kwargs)
        return build_payload_preview(connector, fields, **options)

    def summary(self) -> dict[str, int]:
        return {
            "categories": len(self.classifications.as_dict()["categories"]),
            "labels": len(self.labels.snapshot()),
            "field_rules": len(self.export_policy.rules()),
            "cases": self.tokenizer.case_count(),
            "workspaces": len(self.allowlist.snapshot()),
            "reviews": len(self.reviews.approvals()),
            "policy_snapshots": len(self.policies.snapshot_all()),
            "impact_assessments": sum(len(items) for items in self.impacts.snapshot().values()),
            "purposes": len(self.purposes.snapshot()),
        }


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

def _text__w3_21b(value: object, field_name: str, *, limit: int = MAX_TEXT, required: bool = True) -> str:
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
    return _text__w3_21b(value, field_name, limit=4_096)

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

def _canonical__w3_21b(value: object) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)

def _digest(value: object) -> str:
    return hashlib.sha256(_canonical__w3_21b(value).encode("utf-8")).hexdigest()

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
        text = _text__w3_21b(justification, "justification", limit=MAX_JUSTIFICATION)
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
    text = "" if justification is None else _text__w3_21b(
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
                label = _text__w3_21b(key, name, limit=80).lower()
                clean[label] = _positive_int(ttl, name, minimum=1, maximum=MAX_TTL_SECONDS)
            object.__setattr__(self, name, clean)

    def ttl_for(self, data_type: object, purpose: object = None) -> int:
        kind = _text__w3_21b(data_type, "data_type", limit=80).lower()
        if purpose is not None:
            label = _text__w3_21b(purpose, "purpose", limit=80).lower()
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
    When ``limit`` truncates the returned keys, ``truncated`` is set and
    ``expired_digest`` still covers every expired entry, not just the subset.
    """
    policy = policy or CacheExpiryPolicy()
    limit = _positive_int(limit, "limit", minimum=1, maximum=100_000)
    if not isinstance(entries, Mapping):
        raise ValidationError("entries deve ser um mapeamento", field="entries")
    moment = now or _now()
    kept: list[str] = []
    expired: dict[str, Mapping[str, Any]] = {}
    for key, entry in entries.items():
        label = _text__w3_21b(key, "cache key", limit=200)
        if not isinstance(entry, Mapping) or "data_type" not in entry or "created_at" not in entry:
            raise ValidationError(f"entrada de cache inválida: {label}", field="entries")
        if policy.is_expired(
            entry["created_at"], entry["data_type"], entry.get("purpose"), now=moment
        ):
            expired[label] = entry
        else:
            kept.append(label)
    truncated = len(expired) > limit
    return CachePruneResult(
        evaluated=len(entries),
        kept=tuple(sorted(kept)),
        expired=tuple(sorted(expired)[:limit]),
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
    identifier = _text__w3_21b(case_id, "case_id", limit=200)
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
        name = _text__w3_21b(raw_name, "section name", limit=120)
        if isinstance(rows, (str, bytes)) or not isinstance(rows, Sequence):
            raise ValidationError(f"registros de {name} devem ser uma sequência", field="sections")
        if len(rows) + total_records > max_records:
            raise ValidationError(f"sections excede {max_records} registros", field="sections")
        canonical = []
        for row in rows:
            if not isinstance(row, Mapping):
                raise ValidationError(f"registro de {name} deve ser um mapeamento", field="sections")
            canonical.append(_canonical__w3_21b(row))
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
class DataRetentionPolicy:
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
        label = _text__w3_21b(kind, "kind", limit=40).lower()
        if label not in RETENTION_KINDS:
            raise ValidationError(
                f"kind deve ser um de: {', '.join(RETENTION_KINDS)}", field="kind"
            )
        return getattr(self, f"{label}_days")

    def deadline_for(self, kind: object, created_at: object) -> datetime:
        return _moment(created_at, "created_at") + timedelta(days=self.days_for(kind))

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)
RetentionPolicy = DataRetentionPolicy  # W8-FIX-01: compat alias for the pre-disambiguation name

@dataclass(frozen=True)
class RetentionRecord:
    """A local item subject to a retention deadline."""

    id: str
    kind: str
    created_at: str

    def __post_init__(self) -> None:
        object.__setattr__(self, "id", _text__w3_21b(self.id, "id", limit=200))
        kind = _text__w3_21b(self.kind, "kind", limit=40).lower()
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
    policy: DataRetentionPolicy | None = None,
    *,
    now: datetime | None = None,
    limit: int = 500,
) -> list[RetentionAlert]:
    """G-1024: report records whose retention deadline has already passed."""
    policy = policy or DataRetentionPolicy()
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
    policy: DataRetentionPolicy | None = None,
    *,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Counts by kind plus overdue/critical totals (G-1023/G-1024).

    The totals cover every record; they are not capped by the ``limit`` of
    :func:`retention_alerts`, which only bounds the returned alert list.
    """
    policy = policy or DataRetentionPolicy()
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
        deadline = policy.deadline_for(record.kind, record.created_at)
        if moment < deadline:
            continue
        result["overdue"] += 1
        days = max(0, int((moment - deadline).total_seconds() // 86_400))
        if days >= max(1, policy.days_for(record.kind)):
            result["critical"] += 1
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
    wanted = tuple(_text__w3_21b(suffix, "suffix", limit=40).lower() for suffix in suffixes)
    # ``older_than_seconds=0`` means "any age", not "older than this instant":
    # Windows resolves ``time.time()`` coarser than the file mtime, so a file
    # written a moment ago can look newer than the current tick.
    cutoff = _now().timestamp() - older_than_seconds if older_than_seconds else None
    found: list[Path] = []
    for path in sorted(root.rglob("*")):
        if len(found) >= limit:
            break
        try:
            if path.is_symlink() or not path.is_file():
                continue
            if wanted and path.suffix.lower() not in wanted:
                continue
            if cutoff is not None and path.stat().st_mtime > cutoff:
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
        re.compile(r"\b(?:sk|ghp|gho|glpat|xoxb|xoxp)[-_][A-Za-z0-9_-]{16,}\b"),
        None,
    ),
    (
        "credential_assignment",
        re.compile(
            r"(?<![\w-])(?P<label>api[_-]?key|apikey|token|secret|password|passwd|senha|"
            r"chave|auth[_-]?key|access[_-]?key|client[_-]?secret)\b[\"']?\s*[:=]\s*"
            # ``&`` separates URL parameters: a bare ``password=x&y=z`` must not
            # fold the following parameter into the secret value. ``=`` is kept
            # because base64 padding legitimately ends in ``==``.
            r"[\"']?(?P<value>[^\s\"'#,;}&]+)",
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

class _SecretValueHolder:
    """Private slot holding the raw value, outside the dataclass field set."""

    __slots__ = ("_value",)


@dataclass(frozen=True, slots=True)
class SecretFinding(_SecretValueHolder):
    """Position/type of a possible token; the raw value is not printable.

    G-1029: the value lives in a private slot of a non-dataclass base. Generic
    ``dataclasses.asdict()`` only sees the declared fields and ``vars()`` has no
    ``__dict__`` to read, so neither can disclose it. Only the explicit
    ``as_dict(authorized=True)`` reveals the value on purpose.
    """

    kind: str
    label: str
    offset: int
    length: int
    line: int
    column: int
    fingerprint: str
    truncated: bool

    def __init__(self, kind: str, label: str, offset: int, length: int, line: int,
                 column: int, fingerprint: str, truncated: bool, value: str) -> None:
        object.__setattr__(self, "kind", kind)
        object.__setattr__(self, "label", label)
        object.__setattr__(self, "offset", offset)
        object.__setattr__(self, "length", length)
        object.__setattr__(self, "line", line)
        object.__setattr__(self, "column", column)
        object.__setattr__(self, "fingerprint", fingerprint)
        object.__setattr__(self, "truncated", truncated)
        object.__setattr__(self, "_value", value)

    @property
    def value(self) -> str:
        """Only available to callers that deliberately ask for the finding.

        A generic copy/pickle of a slots dataclass drops the private base slot;
        fail closed to the masked label instead of raising or inventing data.
        """
        return getattr(self, "_value", self.masked())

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
        return _canonical__w3_21b(source)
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
    provider = _text__w3_21b(value, "provider", limit=MAX_PROVIDER_ID)
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]*", provider):
        raise ValidationError("provider contém caracteres inválidos", field="provider")
    return provider.lower()

def _secret_value(value: object) -> str:
    secret = _text__w3_21b(value, "value", limit=MAX_KEY_CHARS, required=False)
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
        secret = _text__w3_21b(password, "password", limit=256)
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
            secret = _text__w3_21b(password, "password", limit=256)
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
                # ``os.fchmod`` is POSIX-only; on Windows the descriptor must
                # still be closed before the file can be replaced or removed.
                try:
                    os.fchmod(fd, 0o600)
                except (AttributeError, OSError):
                    pass
                with os.fdopen(fd, "wb") as handle:
                    handle.write(_canonical__w3_21b(data).encode("utf-8"))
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
        """Store or replace a key. The returned metadata never includes it.

        Replacing a value keeps the creation date and the rotation history
        (G-1033); use :meth:`rotate_key` to record an assisted rotation.
        """
        target = _provider_id(provider)
        secret = _secret_value(value)
        safe_note = _text__w3_21b(note, "note", limit=240, required=False)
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
                "rotation_count": int(previous.get("rotation_count", 0)),
                "rotated_at": previous.get("rotated_at"),
                "previous_fingerprint": previous.get("previous_fingerprint"),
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
        safe_note = _text__w3_21b(note, "note", limit=240, required=False)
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
    'DataRetentionPolicy',
    'RetentionPolicy',
    'ACTIONS',
    'CATALOGUE_IDS',
    'CaseTokenizer',
    'ClassificationCategory',
    'ClassificationLabel',
    'ClassificationRegistry',
    'ConnectorControl',
    'ConnectorDisabledError',
    'DEVICE_ID_MASK',
    'DomainAllowlist',
    'DomainNotAllowedError',
    'ExportPolicy',
    'FieldDecision',
    'FieldRule',
    'GovernanceEngine',
    'GovernanceError',
    'ImpactAssessment',
    'ImpactLedger',
    'INTERNAL_IP_MASK',
    'LabelRegistry',
    'PersonalDataFinding',
    'PreviewField',
    'PrivacyPolicyLedger',
    'PrivacyPolicySnapshot',
    'ProcessingPurpose',
    'PurposeLedger',
    'REMOVED_MASK',
    'RestrictedDataError',
    'ReviewRecord',
    'ReviewRegistry',
    'ReviewRequiredError',
    'SECRET_MASK',
    'TOKEN_PREFIX',
    'VALUE_MASK',
    'apply_report_classification',
    'assess_connector_impact',
    'build_payload_preview',
    'classify_item',
    'derive_classification',
    'detect_category',
    'is_device_field',
    'is_secret_field',
    'mask_device_identifiers',
    'mask_internal_ips',
    'mask_internal_ips_in',
    'mask_sensitive_text',
    'normalize_host',
    'package_fingerprint',
    'personal_data_report',
    'pseudonymize',
    'scan_personal_data',
    'CacheExpiryPolicy',
    'CachePruneResult',
    'CleanupReport',
    'ClearCredentialsResult',
    'CredentialMetadata',
    'ImportDecision',
    'InventoryReport',
    'InventorySection',
    'LocalKeyVault',
    'RotationResult',
    'SecretFinding',
    'VaultAuthError',
    'VaultError',
    'VaultIntegrityError',
    'VaultLockedError',
    'build_case_inventory',
    'find_sensitive_fields',
    'find_temp_files',
    'justification_required',
    'keyring_available',
    'preview_secret_findings',
    'prune_expired_cache',
    'require_import_justification',
    'retention_alerts',
    'retention_summary',
    'scan_config_for_secrets',
    'secure_cleanup',
]
