"""Local response operations for catalogue area 20 (G-0976..G-1000).

This module is a *documentation workspace*, not a response engine.  Every
record is declared by the operator, validated, and serialised to JSON.  It
never opens a socket, resolves a host, sends a message, reads or writes an
evidence file, runs a command, changes a case, or touches an account or a
system.  Even "verification" and "preconditions" are operator declarations:
the module compares text and booleans that were supplied to it, it does not
measure the outside world.

The module completes the earlier ``incident_model`` (G-0951..G-0975) with
backup integrity, communications, dependency ordering, closure gates,
retrospectives, lessons/controls, provider status and source outages, tabletop
exercises, versioned informational playbooks, organisation-controlled links
and contacts, requirement sections and a closure report.

No public API, database schema, CLI surface or web route is modified.  Use the
functions here directly; nothing is registered automatically.
"""

from __future__ import annotations

import copy
import hashlib
import json
import re
from dataclasses import asdict, dataclass, field, fields
from itertools import zip_longest
from typing import Any
from urllib.parse import urlparse

from .errors import ValidationError
from .validation import (
    JsonRecordMixin,
    bounded_int,
    choice,
    clean_text,
    identifier,
    reject_unknown_fields,
    safe_reference,
)

FORMAT = "garbage-incident-ops"
VERSION = 1

CLASSIFICATIONS = ("confirmed", "suspected", "exercise")
STATUSES = ("open", "closed")
BACKUP_STATUSES = ("pending", "verified", "mismatch", "unknown")
HASH_LENGTHS = {"md5": 32, "sha1": 40, "sha256": 64, "sha512": 128}
CHANNELS = ("note", "ticket", "meeting", "email-draft", "other")
HYPOTHESIS_STATUSES = ("unvalidated", "validated", "discarded")
CONTROL_STATUSES = ("pending", "passed", "failed")
PLAYBOOK_STATUSES = ("draft", "approved", "published")
PROVIDER_STATUSES = (
    "operational",
    "degraded",
    "partial-outage",
    "major-outage",
    "maintenance",
    "unknown",
)
CONTACT_CHANNELS = ("phone", "email", "ticket", "radio", "other")
REQUIREMENT_SECTIONS = (
    "notification",
    "retention",
    "confidentiality",
    "evidence-handling",
)

# G-0995/G-0996: the only actions a playbook may ever declare.
INFORMATIONAL_ACTION_KINDS = ("checklist", "report", "note", "reference")
FORBIDDEN_ACTION_KINDS = (
    "command",
    "block",
    "account-change",
    "lock",
    "shutdown",
    "delete",
    "network",
)
ALL_ACTION_KINDS = INFORMATIONAL_ACTION_KINDS + FORBIDDEN_ACTION_KINDS

# Conservative markers: explicit operational commands, operational intent or
# shell syntax.  Plain documentary prose (e.g. "decisão de contenção") is fine.
_OPERATIONAL_MARKERS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(
            r"(?i)\b(?:sudo|rm|kill|killall|taskkill|shutdown|reboot|halt|"
            r"systemctl|iptables|ufw|netsh|chmod|chown|curl|wget|ssh|scp|"
            r"powershell|cmd\.exe)\b"
        ),
        "explicit command",
    ),
    (
        re.compile(
            r"(?i)\b(?:bloquear|desabilitar|desativar|excluir|apagar|"
            r"desligar|redefinir senha|alterar conta|encerrar processo)\b"
        ),
        "operational change",
    ),
    (re.compile(r"[|&`$><\r\n]|;[^\s]"), "shell syntax"),
)


# ---------------------------------------------------------------------------
# Small shared primitives (all validation, no I/O)
# ---------------------------------------------------------------------------


def _text(
    value: object,
    name: str,
    *,
    max_length: int = 2_000,
    required: bool = False,
) -> str:
    return clean_text(value, name, max_length=max_length, required=required)


def _ref(value: object, name: str) -> str:
    return safe_reference(value, name, max_length=2_000)


def _list(value: object, name: str) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, (str, bytes, bytearray, dict)) or not isinstance(
        value, (list, tuple)
    ):
        raise ValidationError(f"{name} must be a list")
    return list(value)


def _refs(value: object, name: str) -> list[str]:
    return [
        _ref(item, f"{name}[{index}]")
        for index, item in enumerate(_list(value, name))
    ]


def _texts(value: object, name: str) -> list[str]:
    """Plain local labels (evidence ids, hashes, pending items), not URLs."""
    return [
        _text(item, f"{name}[{index}]", max_length=2_000, required=True)
        for index, item in enumerate(_list(value, name))
    ]


def _bool(value: object, name: str, default: bool) -> bool:
    if value is None:
        return default
    if not isinstance(value, bool):
        raise ValidationError(f"{name} must be a boolean")
    return value


def _load(cls: type, value: object, name: str) -> Any:
    """Accept an instance of ``cls`` or a strict JSON mapping for it."""
    if isinstance(value, cls):
        return value
    if not isinstance(value, dict):
        raise ValidationError(f"{name} must be a {cls.__name__} object")
    reject_unknown_fields(value, tuple(f.name for f in fields(cls)), f"{name} fields")
    try:
        return cls(**value)
    except TypeError as exc:  # defensive: reject_unknown_fields should catch it
        raise ValidationError(f"{name} has invalid fields for {cls.__name__}") from exc


def _loads(cls: type, value: object, name: str) -> list[Any]:
    return [
        _load(cls, item, f"{name}[{index}]")
        for index, item in enumerate(_list(value, name))
    ]


def _auto_id(prefix: str, value: object) -> str:
    """Stable generated id (never Python's process-randomised ``hash``)."""
    digest = hashlib.sha256(str(value).encode("utf-8")).hexdigest()[:10]
    return f"{prefix}-{digest}"


def _find(items: list[Any], item_id: str, name: str) -> Any:
    for item in items:
        if getattr(item, "id", None) == item_id:
            return item
    raise ValidationError(f"unknown {name}: {item_id}")


def classify_playbook_action(text: object, name: str = "action") -> str:
    """Classify declared playbook text as ``informational`` or ``operational``.

    This is a text-only guard: it never inspects a host or executes anything.
    """
    value = _text(text, name, max_length=4_000, required=True)
    for pattern, _label in _OPERATIONAL_MARKERS:
        if pattern.search(value):
            return "operational"
    return "informational"


def assert_informational(text: object, name: str = "action") -> str:
    """Return declared text, refusing explicit commands or operational changes."""
    value = _text(text, name, max_length=4_000, required=True)
    if classify_playbook_action(value, name) == "operational":
        raise ValidationError(
            f"{name} must be informational only; commands, blocks and account "
            "changes are not supported by playbooks"
        )
    return value


def reject_operational_action(action_kind: object) -> str:
    """G-0996: refuse any declared kind outside the informational allow-list."""
    if action_kind in FORBIDDEN_ACTION_KINDS:
        raise ValidationError(
            f"action kind {action_kind!r} is not allowed; playbooks only support "
            f"{', '.join(INFORMATIONAL_ACTION_KINDS)}"
        )
    return choice(action_kind, INFORMATIONAL_ACTION_KINDS, "action_kind")


# ---------------------------------------------------------------------------
# G-0976/G-0977 - backup integrity checklist and declared hashes
# ---------------------------------------------------------------------------

BACKUP_INTEGRITY_STEPS: tuple[tuple[str, str], ...] = (
    ("origin", "Registrar a origem declarada do backup e a referência da evidência"),
    ("hash", "Registrar o hash e o algoritmo fornecidos pelo administrador"),
    ("algorithm", "Confirmar que algoritmo e tamanho declarados são compatíveis"),
    ("scope", "Confirmar que o destino da restauração está no escopo autorizado"),
    ("validation", "Registrar a validação de integridade antes da restauração externa"),
)


def build_backup_integrity_checklist() -> list[dict[str, Any]]:
    """G-0976: fresh, local reminders to check integrity before restore."""
    return [
        {"id": step_id, "title": title, "done": False, "note": ""}
        for step_id, title in BACKUP_INTEGRITY_STEPS
    ]


def _normalize_checklist(value: object, name: str) -> list[dict[str, Any]]:
    result: list[dict[str, Any]] = []
    for index, item in enumerate(_list(value, name)):
        if isinstance(item, str):
            result.append(
                {
                    "id": identifier(f"step-{index + 1}", f"{name}[{index}].id"),
                    "title": _text(item, f"{name}[{index}]", max_length=300, required=True),
                    "done": False,
                    "note": "",
                }
            )
            continue
        if not isinstance(item, dict):
            raise ValidationError(f"{name}[{index}] must be a dict or a string")
        reject_unknown_fields(
            item, ("id", "title", "done", "note"), f"{name}[{index}] fields"
        )
        result.append(
            {
                "id": identifier(item.get("id"), f"{name}[{index}].id", max_length=100),
                "title": _text(
                    item.get("title"), f"{name}[{index}].title", max_length=300, required=True
                ),
                "done": _bool(item.get("done"), f"{name}[{index}].done", False),
                "note": _text(item.get("note"), f"{name}[{index}].note", max_length=4_000),
            }
        )
    return result


def _checklist_step(record: Any, step_id: str) -> dict[str, Any]:
    for step in record.checklist:
        if step["id"] == step_id:
            return step
    raise ValidationError(f"unknown checklist step: {step_id}")


def update_backup_check(
    record: "BackupRecord", step_id: str, done: bool, note: object = None
) -> dict[str, Any]:
    """Mark one local backup-integrity reminder done; no system is inspected."""
    if not isinstance(record, BackupRecord):
        raise ValidationError("record must be a BackupRecord")
    if not isinstance(done, bool):
        raise ValidationError("done must be a boolean")
    step = _checklist_step(record, identifier(step_id, "step_id", max_length=100))
    step["done"] = done
    if note is not None:
        step["note"] = _text(note, "note", max_length=4_000)
    return step


@dataclass
class BackupRecord:
    """A backup whose hash and verification status were declared by the operator."""

    id: str
    artifact: str
    algorithm: str = "sha256"
    hash_value: str = ""
    status: str = "pending"
    note: str = ""
    evidence_refs: list[str] = field(default_factory=list)
    checklist: list[dict[str, Any]] = field(default_factory=build_backup_integrity_checklist)
    verified_at: str = ""

    def __post_init__(self) -> None:
        self.id = identifier(self.id, "backup id", max_length=100)
        self.artifact = _text(self.artifact, "artifact", max_length=500, required=True)
        self.algorithm = choice(self.algorithm, tuple(HASH_LENGTHS), "algorithm")
        self.hash_value = _text(self.hash_value, "hash_value", max_length=200).replace(" ", "")
        if self.hash_value and (
            len(self.hash_value) != HASH_LENGTHS[self.algorithm]
            or not re.fullmatch(r"[0-9A-Fa-f]+", self.hash_value)
        ):
            raise ValidationError(
                f"hash_value must be {HASH_LENGTHS[self.algorithm]} hex digits "
                f"for {self.algorithm}"
            )
        self.status = choice(self.status, BACKUP_STATUSES, "backup status")
        self.note = _text(self.note, "note", max_length=4_000)
        self.evidence_refs = _refs(self.evidence_refs, "evidence_refs")
        self.checklist = _normalize_checklist(self.checklist, "checklist")
        self.verified_at = _text(self.verified_at, "verified_at", max_length=100)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def add_backup_record(
    ops: "IncidentOperations",
    id: str,
    artifact: str,
    *,
    algorithm: str = "sha256",
    hash_value: str = "",
    note: str = "",
    evidence_refs: object = None,
) -> BackupRecord:
    """G-0977: register a declared backup hash with a verification status."""
    record = BackupRecord(
        id=id,
        artifact=artifact,
        algorithm=algorithm,
        hash_value=hash_value,
        note=note,
        evidence_refs=evidence_refs,
    )
    ops.backup_records.append(record)
    return record


def mark_backup_verification(
    ops: "IncidentOperations",
    backup_id: str,
    status: str,
    *,
    at: str = "",
    note: object = None,
) -> BackupRecord:
    """Record a declared verification result (never compute or read a file)."""
    record = _find(ops.backup_records, identifier(backup_id, "backup_id", max_length=100), "backup")
    status = choice(status, BACKUP_STATUSES, "backup status")
    if status == "verified":
        validation_step = _checklist_step(record, "validation")
        if not validation_step["done"]:
            raise ValidationError(
                "the integrity checklist step 'validation' must be marked done "
                "before a backup can be declared verified"
            )
    record.status = status
    record.verified_at = _text(at, "at", max_length=100)
    if note is not None:
        record.note = _text(note, "note", max_length=4_000)
    return record


# ---------------------------------------------------------------------------
# G-0978/G-0979 - communications and approved statements (no recipients)
# ---------------------------------------------------------------------------

STATEMENT_FORBIDDEN_FIELDS = (
    "recipients",
    "destinatarios",
    "contacts",
    "contatos",
    "emails",
    "addresses",
)


@dataclass
class Communication:
    """A technical communication *recorded locally*; nothing is sent."""

    id: str
    at: str
    channel: str
    audience_role: str
    subject: str
    body: str
    evidence_refs: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.id = identifier(self.id, "communication id", max_length=100)
        self.at = _text(self.at, "at", max_length=100, required=True)
        self.channel = choice(self.channel, CHANNELS, "channel")
        self.audience_role = _text(
            self.audience_role, "audience_role", max_length=200, required=True
        )
        self.subject = _text(self.subject, "subject", max_length=300, required=True)
        self.body = _text(self.body, "body", max_length=10_000, required=True)
        self.evidence_refs = _refs(self.evidence_refs, "evidence_refs")

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ApprovedStatement:
    """An approved institutional text; recipient data is deliberately absent."""

    id: str
    title: str
    body: str
    approved_by_role: str
    approved_at: str
    evidence_refs: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.id = identifier(self.id, "statement id", max_length=100)
        self.title = _text(self.title, "title", max_length=300, required=True)
        self.body = _text(self.body, "body", max_length=10_000, required=True)
        self.approved_by_role = _text(
            self.approved_by_role, "approved_by_role", max_length=200, required=True
        )
        self.approved_at = _text(self.approved_at, "approved_at", max_length=100, required=True)
        self.evidence_refs = _refs(self.evidence_refs, "evidence_refs")

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def add_communication(
    ops: "IncidentOperations",
    id: str,
    at: str,
    channel: str,
    audience_role: str,
    subject: str,
    body: str,
    *,
    evidence_refs: object = None,
) -> Communication:
    """G-0978: log a communication issued during the incident (no delivery)."""
    record = Communication(
        id=id,
        at=at,
        channel=channel,
        audience_role=audience_role,
        subject=subject,
        body=body,
        evidence_refs=evidence_refs,
    )
    ops.communications.append(record)
    return record


def attach_statement(
    ops: "IncidentOperations",
    id: str,
    title: str,
    body: str,
    approved_by_role: str,
    approved_at: str,
    *,
    evidence_refs: object = None,
    payload: object = None,
) -> ApprovedStatement:
    """G-0979: attach an already-approved text, without recipient discovery.

    Passing ``payload`` allows strict validation of the original mapping so an
    accidental ``recipients`` field is rejected instead of silently ignored.
    """
    if payload is not None:
        if not isinstance(payload, dict):
            raise ValidationError("statement payload must be a dict")
        forbidden = sorted(
            set(payload) & set(STATEMENT_FORBIDDEN_FIELDS), key=str
        )
        if forbidden:
            raise ValidationError(
                "statements must not carry recipient data: " + ", ".join(forbidden)
            )
    record = ApprovedStatement(
        id=id,
        title=title,
        body=body,
        approved_by_role=approved_by_role,
        approved_at=approved_at,
        evidence_refs=evidence_refs,
    )
    ops.statements.append(record)
    return record


# ---------------------------------------------------------------------------
# G-0980 - dependency matrix and deterministic recovery ordering
# ---------------------------------------------------------------------------


@dataclass
class ServiceDependency:
    service: str
    depends_on: list[str] = field(default_factory=list)
    criticality: int = 3

    def __post_init__(self) -> None:
        self.service = identifier(self.service, "service", max_length=100)
        self.depends_on = sorted(
            {
                identifier(item, "depends_on[]", max_length=100)
                for item in _list(self.depends_on, "depends_on")
            }
        )
        if self.service in self.depends_on:
            self.depends_on.remove(self.service)
        self.criticality = bounded_int(
            self.criticality, "criticality", 1, 5, 3
        )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def set_dependency_matrix(ops: "IncidentOperations", entries: object) -> list[ServiceDependency]:
    """G-0980: replace the declared service dependency matrix."""
    matrix = _loads(ServiceDependency, entries, "entries")
    services: dict[str, ServiceDependency] = {}
    for entry in matrix:
        if entry.service in services:
            existing = services[entry.service]
            existing.depends_on = sorted(set(existing.depends_on) | set(entry.depends_on))
            existing.criticality = max(existing.criticality, entry.criticality)
        else:
            services[entry.service] = copy.deepcopy(entry)
    ops.dependency_matrix = [services[key] for key in sorted(services)]
    return ops.dependency_matrix


def build_recovery_order(entries: object) -> dict[str, Any]:
    """Order services by dependencies, then criticality, then name.

    Pure computation on declared entries.  Services that remain blocked (a
    cycle or a dependency that was not declared) are reported, never acted on.
    """
    matrix = _loads(ServiceDependency, entries, "entries")
    services = {entry.service: entry for entry in matrix}
    # Count every declared dependency, including ones with no declared service:
    # an undeclared dependency can never be satisfied, so its dependent must
    # stay in ``blocked`` instead of entering the recovery order.
    indegree = {
        name: len(entry.depends_on)
        for name, entry in services.items()
    }
    dependents: dict[str, list[str]] = {name: [] for name in services}
    for name, entry in services.items():
        for dep in entry.depends_on:
            if dep in dependents:
                dependents[dep].append(name)
    ready = [name for name, degree in indegree.items() if degree == 0]
    order: list[str] = []
    while ready:
        ready.sort(
            key=lambda name: (-services[name].criticality, name)
        )
        current = ready.pop(0)
        order.append(current)
        for name in dependents[current]:
            indegree[name] -= 1
            if indegree[name] == 0:
                ready.append(name)
    blocked = sorted(set(services) - set(order))
    return {"order": order, "blocked": blocked, "cyclic": bool(blocked)}


# ---------------------------------------------------------------------------
# G-0981/G-0982 - closure criteria and the post-incident gate
# ---------------------------------------------------------------------------


@dataclass
class ClosureCriterion:
    id: str
    description: str
    met: bool = False

    def __post_init__(self) -> None:
        self.id = identifier(self.id, "criterion id", max_length=100)
        self.description = _text(
            self.description, "description", max_length=2_000, required=True
        )
        self.met = _bool(self.met, "met", False)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class PostIncidentReview:
    id: str
    summary: str
    gaps: list[str] = field(default_factory=list)
    follow_up_ids: list[str] = field(default_factory=list)
    reviewed_by_role: str = ""
    reviewed_at: str = ""

    def __post_init__(self) -> None:
        self.id = identifier(self.id, "review id", max_length=100)
        self.summary = _text(self.summary, "summary", max_length=10_000, required=True)
        self.gaps = _refs(self.gaps, "gaps")
        self.follow_up_ids = [
            identifier(item, "follow_up_ids[]", max_length=100)
            for item in _list(self.follow_up_ids, "follow_up_ids")
        ]
        self.reviewed_by_role = _text(
            self.reviewed_by_role, "reviewed_by_role", max_length=200
        )
        self.reviewed_at = _text(self.reviewed_at, "reviewed_at", max_length=100)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def set_closure_criteria(ops: "IncidentOperations", entries: object) -> list[ClosureCriterion]:
    """G-0981: record the closure criteria at the beginning of the incident."""
    if ops.status != "open":
        raise ValidationError("closure criteria cannot be changed after closure")
    criteria = _loads(ClosureCriterion, entries, "entries")
    seen: set[str] = set()
    for criterion in criteria:
        if criterion.id in seen:
            raise ValidationError(f"duplicate closure criterion: {criterion.id}")
        seen.add(criterion.id)
    ops.closure_criteria = criteria
    return criteria


def record_post_incident_review(
    ops: "IncidentOperations",
    id: str,
    summary: str,
    *,
    gaps: object = None,
    follow_up_ids: object = None,
    reviewed_by_role: str = "",
    reviewed_at: str = "",
) -> PostIncidentReview:
    """Store a declared evaluation; it never changes the case state by itself."""
    review = PostIncidentReview(
        id=id,
        summary=summary,
        gaps=gaps,
        follow_up_ids=follow_up_ids,
        reviewed_by_role=reviewed_by_role,
        reviewed_at=reviewed_at,
    )
    ops.post_incident_review = review
    return review


def close_incident(
    ops: "IncidentOperations",
    *,
    closed_at: str,
    review: object = None,
) -> dict[str, Any]:
    """G-0982: close only with a review and all declared criteria satisfied."""
    if ops.status == "closed":
        raise ValidationError("incident is already closed")
    if review is not None:
        if isinstance(review, PostIncidentReview):
            ops.post_incident_review = review
        elif isinstance(review, dict):
            for forbidden in sorted(set(review) - {f.name for f in fields(PostIncidentReview)}):
                raise ValidationError(f"unsupported review field: {forbidden}")
            try:
                ops.post_incident_review = PostIncidentReview(**review)
            except TypeError as exc:
                raise ValidationError("review is missing required fields") from exc
        else:
            raise ValidationError("review must be a PostIncidentReview or a dict")
    if ops.post_incident_review is None:
        raise ValidationError("a post-incident review is required before closure")
    missing = [item.id for item in ops.closure_criteria if not item.met]
    if not ops.closure_criteria:
        raise ValidationError("at least one closure criterion must be declared")
    if missing:
        raise ValidationError(
            "closure criteria not met: " + ", ".join(sorted(missing))
        )
    ops.closed_at = _text(closed_at, "closed_at", max_length=100, required=True)
    ops.status = "closed"
    return {
        "id": ops.id,
        "status": ops.status,
        "closed_at": ops.closed_at,
        "review_id": ops.post_incident_review.id,
        "criteria": sorted(item.id for item in ops.closure_criteria),
    }


# ---------------------------------------------------------------------------
# G-0983/G-0984 - retrospective, confirmed cause vs unvalidated hypotheses
# ---------------------------------------------------------------------------


@dataclass
class Retrospective:
    technical_cause: str
    contributing_factors: list[str] = field(default_factory=list)
    telemetry_gaps: list[str] = field(default_factory=list)
    evidence_refs: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.technical_cause = _text(
            self.technical_cause, "technical_cause", max_length=10_000, required=True
        )
        self.contributing_factors = _refs(self.contributing_factors, "contributing_factors")
        self.telemetry_gaps = _refs(self.telemetry_gaps, "telemetry_gaps")
        self.evidence_refs = _refs(self.evidence_refs, "evidence_refs")

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Hypothesis:
    id: str
    description: str
    status: str = "unvalidated"
    evidence_refs: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.id = identifier(self.id, "hypothesis id", max_length=100)
        self.description = _text(
            self.description, "description", max_length=4_000, required=True
        )
        self.status = choice(self.status, HYPOTHESIS_STATUSES, "hypothesis status")
        self.evidence_refs = _refs(self.evidence_refs, "evidence_refs")

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def record_retrospective(
    ops: "IncidentOperations",
    *,
    technical_cause: str,
    contributing_factors: object = None,
    telemetry_gaps: object = None,
    evidence_refs: object = None,
) -> Retrospective:
    """G-0983: technical cause, contributing factors and telemetry gaps."""
    retrospective = Retrospective(
        technical_cause=technical_cause,
        contributing_factors=contributing_factors,
        telemetry_gaps=telemetry_gaps,
        evidence_refs=evidence_refs,
    )
    ops.retrospective = retrospective
    return retrospective


def add_hypothesis(
    ops: "IncidentOperations",
    id: str,
    description: str,
    *,
    evidence_refs: object = None,
) -> Hypothesis:
    """G-0984: hypotheses start unvalidated and never become facts implicitly."""
    hypothesis = Hypothesis(
        id=id, description=description, evidence_refs=evidence_refs
    )
    if any(item.id == hypothesis.id for item in ops.hypotheses):
        raise ValidationError(f"duplicate hypothesis: {hypothesis.id}")
    ops.hypotheses.append(hypothesis)
    return hypothesis


def set_hypothesis_status(
    ops: "IncidentOperations", hypothesis_id: str, status: str
) -> Hypothesis:
    hypothesis = _find(
        ops.hypotheses, identifier(hypothesis_id, "hypothesis_id", max_length=100), "hypothesis"
    )
    hypothesis.status = choice(status, HYPOTHESIS_STATUSES, "hypothesis status")
    return hypothesis


def confirm_root_cause(
    ops: "IncidentOperations", description: str, evidence_ref: str
) -> str:
    """G-0984: a confirmed cause requires a retrospective and an evidence ref."""
    if ops.retrospective is None:
        raise ValidationError("record a retrospective before confirming a root cause")
    description = _text(description, "description", max_length=4_000, required=True)
    evidence_ref = _ref(evidence_ref, "evidence_ref")
    if not evidence_ref:
        raise ValidationError("a confirmed root cause requires an evidence reference")
    matching = [
        item for item in ops.hypotheses if item.description == description
    ]
    if not matching:
        raise ValidationError(
            "a confirmed root cause requires a matching validated hypothesis"
        )
    unvalidated = [item for item in matching if item.status != "validated"]
    if unvalidated:
        raise ValidationError(
            f"hypothesis {unvalidated[0].id} is not validated; it cannot be a "
            "confirmed root cause"
        )
    ops.confirmed_root_cause = description
    ops.root_cause_evidence_ref = evidence_ref
    return description


# ---------------------------------------------------------------------------
# G-0985/G-0986 - lessons linked to tasks and verifiable controls
# ---------------------------------------------------------------------------


@dataclass
class Lesson:
    id: str
    text: str
    future_task_id: str = ""
    owner_role: str = ""
    due: str = ""

    def __post_init__(self) -> None:
        self.id = identifier(self.id, "lesson id", max_length=100)
        self.text = _text(self.text, "text", max_length=4_000, required=True)
        self.future_task_id = _text(
            self.future_task_id, "future_task_id", max_length=100
        )
        self.owner_role = _text(self.owner_role, "owner_role", max_length=200)
        self.due = _text(self.due, "due", max_length=100)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class PreventionControl:
    id: str
    lesson_id: str
    description: str
    verification: str
    status: str = "pending"
    checked_by_role: str = ""
    checked_at: str = ""

    def __post_init__(self) -> None:
        self.id = identifier(self.id, "control id", max_length=100)
        self.lesson_id = identifier(self.lesson_id, "lesson_id", max_length=100)
        self.description = _text(
            self.description, "description", max_length=4_000, required=True
        )
        self.verification = _text(
            self.verification, "verification", max_length=4_000, required=True
        )
        self.status = choice(self.status, CONTROL_STATUSES, "control status")
        self.checked_by_role = _text(
            self.checked_by_role, "checked_by_role", max_length=200
        )
        self.checked_at = _text(self.checked_at, "checked_at", max_length=100)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def add_lesson(
    ops: "IncidentOperations",
    id: str,
    text: str,
    *,
    future_task_id: str = "",
    owner_role: str = "",
    due: str = "",
) -> Lesson:
    """G-0985: lessons are linked to future task ids, never to people."""
    lesson = Lesson(
        id=id, text=text, future_task_id=future_task_id, owner_role=owner_role, due=due
    )
    if any(item.id == lesson.id for item in ops.lessons):
        raise ValidationError(f"duplicate lesson: {lesson.id}")
    ops.lessons.append(lesson)
    return lesson


def add_prevention_control(
    ops: "IncidentOperations",
    id: str,
    lesson_id: str,
    description: str,
    verification: str,
) -> PreventionControl:
    """G-0986: each control names a verification method that can be checked."""
    lesson_id = identifier(lesson_id, "lesson_id", max_length=100)
    _find(ops.lessons, lesson_id, "lesson")
    control = PreventionControl(
        id=id,
        lesson_id=lesson_id,
        description=description,
        verification=verification,
    )
    if any(item.id == control.id for item in ops.controls):
        raise ValidationError(f"duplicate control: {control.id}")
    ops.controls.append(control)
    return control


def verify_control(
    ops: "IncidentOperations",
    control_id: str,
    status: str,
    *,
    checked_by_role: str = "",
    checked_at: str = "",
) -> PreventionControl:
    """Record an operator-declared verification result; nothing is executed."""
    control = _find(
        ops.controls, identifier(control_id, "control_id", max_length=100), "control"
    )
    control.status = choice(status, CONTROL_STATUSES, "control status")
    control.checked_by_role = _text(checked_by_role, "checked_by_role", max_length=200)
    control.checked_at = _text(checked_at, "checked_at", max_length=100)
    return control


# ---------------------------------------------------------------------------
# G-0987/G-0988 - provider status and source unavailability
# ---------------------------------------------------------------------------


@dataclass
class ProviderStatusEvent:
    at: str
    provider: str
    component: str
    status: str
    source_ref: str = ""

    def __post_init__(self) -> None:
        self.at = _text(self.at, "at", max_length=100, required=True)
        self.provider = _text(self.provider, "provider", max_length=200, required=True)
        self.component = _text(self.component, "component", max_length=200)
        self.status = choice(self.status, PROVIDER_STATUSES, "provider status")
        self.source_ref = _ref(self.source_ref, "source_ref")

    def key(self) -> tuple[str, ...]:
        return (self.at, self.provider, self.component, self.status, self.source_ref)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class SourceOutage:
    source: str
    from_at: str
    reason: str
    impact_on_response: str
    until_at: str = ""

    def __post_init__(self) -> None:
        self.source = _text(self.source, "source", max_length=200, required=True)
        self.from_at = _text(self.from_at, "from_at", max_length=100, required=True)
        self.until_at = _text(self.until_at, "until_at", max_length=100)
        self.reason = _text(self.reason, "reason", max_length=2_000, required=True)
        self.impact_on_response = _text(
            self.impact_on_response, "impact_on_response", max_length=2_000, required=True
        )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def import_provider_status(ops: "IncidentOperations", payload: object) -> list[ProviderStatusEvent]:
    """G-0987: import a *local* status chronology (JSON text or mapping/list).

    The word "import" means reading operator-supplied data only: this function
    has no network code and never queries a provider.
    """
    if isinstance(payload, (str, bytes, bytearray)):
        try:
            payload = json.loads(payload)
        except (ValueError, UnicodeDecodeError) as exc:
            raise ValidationError("invalid provider status JSON") from exc
    if isinstance(payload, dict):
        payload = payload.get("events", [])
    events = _loads(ProviderStatusEvent, payload, "events")
    known = {event.key() for event in ops.provider_status_events}
    for event in events:
        if event.key() not in known:
            ops.provider_status_events.append(event)
            known.add(event.key())
    return ops.provider_status_events


def record_source_outage(
    ops: "IncidentOperations",
    source: str,
    from_at: str,
    reason: str,
    impact_on_response: str,
    *,
    until_at: str = "",
) -> SourceOutage:
    """G-0988: explain a delay without contacting the unavailable source."""
    outage = SourceOutage(
        source=source,
        from_at=from_at,
        reason=reason,
        impact_on_response=impact_on_response,
        until_at=until_at,
    )
    ops.source_outages.append(outage)
    return outage


# ---------------------------------------------------------------------------
# G-0989/G-0990/G-0991 - fictional tabletop exercises and timing
# ---------------------------------------------------------------------------


@dataclass
class InjectionCard:
    id: str
    at_minute: int
    title: str
    content: str
    expected_role: str
    fictional: bool = True
    source: str = "fictional"

    def __post_init__(self) -> None:
        self.id = identifier(self.id, "card id", max_length=100)
        self.at_minute = bounded_int(self.at_minute, "at_minute", 0, 10_080, 0)
        self.title = _text(self.title, "title", max_length=300, required=True)
        self.content = _text(self.content, "content", max_length=4_000, required=True)
        self.expected_role = _text(
            self.expected_role, "expected_role", max_length=200, required=True
        )
        self.fictional = _bool(self.fictional, "fictional", True)
        if not self.fictional:
            raise ValidationError("tabletop injection cards must use fictional data")
        self.source = choice(self.source, ("fictional",), "source")
        assert_informational(self.content, "content")

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class TabletopExercise:
    id: str
    scenario: str
    participants_roles: list[str] = field(default_factory=list)
    injections: list[InjectionCard] = field(default_factory=list)
    detection_minute: int | None = None
    decision_minute: int | None = None
    source_mode: str = "fictional-local"

    def __post_init__(self) -> None:
        self.id = identifier(self.id, "exercise id", max_length=100)
        self.scenario = _text(self.scenario, "scenario", max_length=4_000, required=True)
        self.participants_roles = [
            _text(item, "participants_roles[]", max_length=200, required=True)
            for item in _list(self.participants_roles, "participants_roles")
        ]
        self.injections = _loads(InjectionCard, self.injections, "injections")
        for name in ("detection_minute", "decision_minute"):
            value = getattr(self, name)
            if value is not None:
                setattr(self, name, bounded_int(value, name, 0, 10_080, 0))
        if self.source_mode != "fictional-local":
            raise ValidationError(
                "tabletop exercises use fictional local data only; external "
                "sources are not consulted"
            )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def create_tabletop(
    ops: "IncidentOperations",
    id: str,
    scenario: str,
    *,
    participants_roles: object = None,
) -> TabletopExercise:
    """G-0989: simulate an incident with no external source consultation."""
    exercise = TabletopExercise(
        id=id, scenario=scenario, participants_roles=participants_roles
    )
    if any(item.id == exercise.id for item in ops.exercises):
        raise ValidationError(f"duplicate exercise: {exercise.id}")
    ops.exercises.append(exercise)
    return exercise


def build_injection_cards(
    prefix: str, count: int, scenario_label: str = "sistema fictício"
) -> list[dict[str, Any]]:
    """G-0990: generate fictional injection cards (no real people or hosts)."""
    prefix = identifier(prefix, "prefix", max_length=60)
    count = bounded_int(count, "count", 1, 50, 1)
    return [
        {
            "id": f"{prefix}-inj-{index + 1:02d}",
            "at_minute": (index + 1) * 5,
            "title": f"Injeção fictícia {index + 1}",
            "content": (
                f"Cenário {scenario_label}: sinal simulado {index + 1} relatado "
                "por papel operacional fictício; nenhum sistema real consultado"
            ),
            "expected_role": "operador de plantão (fictício)",
            "fictional": True,
            "source": "fictional",
        }
        for index in range(count)
    ]


def add_injection_card(
    ops: "IncidentOperations", exercise_id: str, card: object
) -> InjectionCard:
    exercise = _find(
        ops.exercises, identifier(exercise_id, "exercise_id", max_length=100), "exercise"
    )
    entry = _load(InjectionCard, card, "card")
    if any(item.id == entry.id for item in exercise.injections):
        raise ValidationError(f"duplicate injection card: {entry.id}")
    exercise.injections.append(entry)
    return entry


def record_exercise_timing(
    ops: "IncidentOperations",
    exercise_id: str,
    detection_minute: int,
    decision_minute: int,
) -> dict[str, Any]:
    """G-0991: derive detection and decision times from declared minutes."""
    exercise = _find(
        ops.exercises, identifier(exercise_id, "exercise_id", max_length=100), "exercise"
    )
    exercise.detection_minute = bounded_int(
        detection_minute, "detection_minute", 0, 10_080, 0
    )
    exercise.decision_minute = bounded_int(
        decision_minute, "decision_minute", 0, 10_080, 0
    )
    return {
        "exercise_id": exercise.id,
        "time_to_detect_minutes": exercise.detection_minute,
        "time_to_decide_minutes": exercise.decision_minute,
        "detection_before_decision": exercise.detection_minute <= exercise.decision_minute,
        "mode": exercise.source_mode,
    }


# ---------------------------------------------------------------------------
# G-0992/G-0993/G-0994/G-0995/G-0996 - informational playbooks
# ---------------------------------------------------------------------------


def normalize_precondition(value: object, name: str = "precondition") -> dict[str, Any]:
    """Preconditions are operator declarations, never system evaluations."""
    if isinstance(value, str):
        return {
            "id": identifier(_auto_id("pre", value), f"{name}.id", max_length=100),
            "description": assert_informational(value, name),
            "declared_met": False,
        }
    if not isinstance(value, dict):
        raise ValidationError(f"{name} must be a dict or a string")
    reject_unknown_fields(
        value, ("id", "description", "declared_met"), f"{name} fields"
    )
    raw_id = value.get("id")
    description = assert_informational(value.get("description"), f"{name}.description")
    return {
        "id": identifier(
            raw_id if raw_id is not None else _auto_id("pre", description),
            f"{name}.id",
            max_length=100,
        ),
        "description": description,
        "declared_met": _bool(value.get("declared_met"), f"{name}.declared_met", False),
    }


def normalize_playbook_step(value: object, name: str = "step") -> dict[str, Any]:
    """G-0994/G-0995/G-0996: validate a step without ever executing it."""
    if isinstance(value, str):
        value = {"id": "step", "title": value}
    if not isinstance(value, dict):
        raise ValidationError(f"{name} must be a dict or a string")
    reject_unknown_fields(
        value, ("id", "title", "action_kind", "detail", "preconditions", "note"),
        f"{name} fields",
    )
    raw_id = value.get("id")
    step_id = identifier(
        raw_id if raw_id is not None else _auto_id("step", json.dumps(value, sort_keys=True, default=str)),
        f"{name}.id",
        max_length=100,
    )
    action_kind = reject_operational_action(value.get("action_kind", "checklist"))
    title = assert_informational(value.get("title"), f"{name}.title")
    detail = value.get("detail", "")
    note = value.get("note", "")
    if detail:
        detail = assert_informational(detail, f"{name}.detail",)
    if note:
        note = assert_informational(note, f"{name}.note")
    preconditions = [
        normalize_precondition(item, f"{name}.preconditions[{index}]")
        for index, item in enumerate(_list(value.get("preconditions"), f"{name}.preconditions"))
    ]
    seen: set[str] = set()
    for precondition in preconditions:
        if precondition["id"] in seen:
            raise ValidationError(
                f"duplicate precondition {precondition['id']!r} in {name}"
            )
        seen.add(precondition["id"])
    return {
        "id": step_id,
        "title": title,
        "action_kind": action_kind,
        "detail": detail,
        "preconditions": preconditions,
        "note": note,
    }


def build_informational_checklist() -> list[dict[str, Any]]:
    """G-0995: ready-to-use steps that only produce local notes/reports."""
    return [
        normalize_playbook_step(item)
        for item in (
            {"id": "collect-notes", "title": "Reunir notas locais já registradas"},
            {"id": "build-checklist", "title": "Gerar checklist local de verificação"},
            {
                "id": "build-report",
                "title": "Gerar relatório local com fatos declarados",
                "action_kind": "report",
            },
        )
    ]


def validate_step_preconditions(step: object) -> list[dict[str, Any]]:
    """Return declared preconditions not yet marked met (no checks performed)."""
    normalized = normalize_playbook_step(step)
    return [item for item in normalized["preconditions"] if not item["declared_met"]]


def assert_step_ready(step: object) -> dict[str, Any]:
    """Fail when a step has unmet declared preconditions."""
    normalized = normalize_playbook_step(step)
    missing = [item["id"] for item in validate_step_preconditions(normalized)]
    if missing:
        raise ValidationError(
            "step preconditions not declared as met: " + ", ".join(missing)
        )
    return normalized


def _normalize_approval(value: object, name: str) -> dict[str, str]:
    if not isinstance(value, dict):
        raise ValidationError(f"{name} must be a dict")
    reject_unknown_fields(value, ("role", "at", "note"), f"{name} fields")
    return {
        "role": _text(value.get("role"), f"{name}.role", max_length=200, required=True),
        "at": _text(value.get("at"), f"{name}.at", max_length=100, required=True),
        "note": _text(value.get("note"), f"{name}.note", max_length=2_000),
    }


def _normalize_history(value: object, name: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ValidationError(f"{name} must be a dict")
    reject_unknown_fields(value, ("at", "action", "version", "note"), f"{name} fields")
    return {
        "at": _text(value.get("at"), f"{name}.at", max_length=100),
        "action": _text(value.get("action"), f"{name}.action", max_length=200, required=True),
        "version": bounded_int(value.get("version"), f"{name}.version", 1, 9999, 1),
        "note": _text(value.get("note"), f"{name}.note", max_length=2_000),
    }


@dataclass
class Playbook:
    id: str
    title: str
    version: int = 1
    status: str = "draft"
    steps: list[dict[str, Any]] = field(default_factory=list)
    approvals: list[dict[str, str]] = field(default_factory=list)
    history: list[dict[str, Any]] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.id = identifier(self.id, "playbook id", max_length=100)
        self.title = _text(self.title, "title", max_length=300, required=True)
        self.version = bounded_int(self.version, "version", 1, 9999, 1)
        self.status = choice(self.status, PLAYBOOK_STATUSES, "playbook status")
        self.steps = [
            normalize_playbook_step(step, f"steps[{index}]")
            for index, step in enumerate(_list(self.steps, "steps"))
        ]
        seen: set[str] = set()
        for step in self.steps:
            if step["id"] in seen:
                raise ValidationError(f"duplicate step id {step['id']!r} in playbook")
            seen.add(step["id"])
        self.approvals = [
            _normalize_approval(item, f"approvals[{index}]")
            for index, item in enumerate(_list(self.approvals, "approvals"))
        ]
        self.history = [
            _normalize_history(item, f"history[{index}]")
            for index, item in enumerate(_list(self.history, "history"))
        ]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _step_ids(source: object) -> list[str]:
    if isinstance(source, Playbook):
        return [step["id"] for step in source.steps]
    return [
        identifier(
            item if isinstance(item, str) else item.get("id"),
            "step id",
            max_length=100,
        )
        for item in _list(source, "steps")
    ]


def compare_playbook_execution(actual: object, approved: object) -> dict[str, Any]:
    """G-0992: compare a declared execution trace with the approved roadmap."""
    approved_ids = _step_ids(approved)
    actual_ids = _step_ids(actual)
    deviations = [
        {"index": index, "expected": expected, "observed": observed}
        for index, (expected, observed) in enumerate(
            zip_longest(approved_ids, actual_ids)
        )
        if expected != observed
    ]
    return {
        "approved": approved_ids,
        "actual": actual_ids,
        "matched": [item for item in actual_ids if item in approved_ids],
        "missing": [item for item in approved_ids if item not in actual_ids],
        "extra": [item for item in actual_ids if item not in approved_ids],
        "order_deviations": deviations,
        "deviated": bool(deviations),
    }


def _playbook(ops: "IncidentOperations", playbook_id: str, version: object = None) -> Playbook:
    """Resolve a playbook id to its latest edition (or an explicit version)."""
    playbook_id = identifier(playbook_id, "playbook_id", max_length=100)
    matches = [item for item in ops.playbooks if item.id == playbook_id]
    if not matches:
        raise ValidationError(f"unknown playbook: {playbook_id}")
    if version is None:
        return max(matches, key=lambda item: item.version)
    number = bounded_int(version, "version", 1, 9999, 1)
    for item in matches:
        if item.version == number:
            return item
    raise ValidationError(f"unknown playbook version: {playbook_id} v{number}")


def create_playbook(
    ops: "IncidentOperations",
    id: str,
    title: str,
    *,
    steps: object = None,
    version: object = None,
) -> Playbook:
    """Start a draft playbook; informational actions are the only allowed kind."""
    playbook_id = identifier(id, "playbook id", max_length=100)
    existing = [item for item in ops.playbooks if item.id == playbook_id]
    if existing:
        raise ValidationError(f"playbook already exists: {playbook_id}")
    if version is None:
        version = max((item.version for item in existing), default=0) + 1
    playbook = Playbook(
        id=playbook_id, title=title, version=version, steps=steps
    )
    ops.playbooks.append(playbook)
    return playbook


def new_playbook_version(
    ops: "IncidentOperations", playbook_id: str, *, steps: object = None
) -> Playbook:
    """G-0993: a new edition starts as a draft with copied, reviewable steps."""
    current = _playbook(ops, playbook_id)
    later = [item for item in ops.playbooks if item.id == current.id]
    version = max(item.version for item in later) + 1
    draft = Playbook(
        id=current.id,
        title=current.title,
        version=version,
        status="draft",
        steps=copy.deepcopy(current.steps) if steps is None else steps,
        history=[
            {
                "at": "",
                "action": f"new-version-from-{current.version}",
                "version": version,
                "note": "nova edição criada como rascunho",
            }
        ],
    )
    ops.playbooks.append(draft)
    return draft


def add_playbook_step(
    ops: "IncidentOperations", playbook_id: str, step: object
) -> dict[str, Any]:
    playbook = _playbook(ops, playbook_id)
    if playbook.status == "published":
        raise ValidationError("published playbooks are read-only; create a new version")
    normalized = normalize_playbook_step(step)
    if any(item["id"] == normalized["id"] for item in playbook.steps):
        raise ValidationError(f"duplicate step id {normalized['id']!r}")
    playbook.steps.append(normalized)
    return normalized


def mark_precondition_met(
    ops: "IncidentOperations",
    playbook_id: str,
    step_id: str,
    precondition_id: str,
    *,
    met: bool = True,
) -> dict[str, Any]:
    """G-0994: record an operator declaration, not a system evaluation."""
    playbook = _playbook(ops, playbook_id)
    for step in playbook.steps:
        if step["id"] == identifier(step_id, "step_id", max_length=100):
            for precondition in step["preconditions"]:
                if precondition["id"] == identifier(
                    precondition_id, "precondition_id", max_length=100
                ):
                    precondition["declared_met"] = _bool(met, "met", True)
                    return precondition
            raise ValidationError(f"unknown precondition: {precondition_id}")
    raise ValidationError(f"unknown step: {step_id}")


def approve_playbook(
    ops: "IncidentOperations",
    playbook_id: str,
    *,
    role: str,
    at: str,
    note: str = "",
) -> dict[str, str]:
    """G-0993: approval is a declared role/timestamp, not an external check."""
    playbook = _playbook(ops, playbook_id)
    if playbook.status == "published":
        raise ValidationError("a published playbook cannot be approved again")
    approval = _normalize_approval({"role": role, "at": at, "note": note}, "approval")
    if any(item["role"] == approval["role"] for item in playbook.approvals):
        raise ValidationError(f"duplicate approval role: {approval['role']}")
    playbook.approvals.append(approval)
    playbook.status = "approved"
    return approval


def publish_playbook(ops: "IncidentOperations", playbook_id: str, *, at: str) -> Playbook:
    """G-0993: publishing requires approval and a strictly newer version."""
    playbook = _playbook(ops, playbook_id)
    if playbook.status == "published":
        raise ValidationError("playbook edition is already published")
    if not playbook.approvals:
        raise ValidationError("a playbook needs approval before publication")
    published = [
        item.version
        for item in ops.playbooks
        if item.id == playbook.id and item.status == "published"
    ]
    if published and playbook.version <= max(published):
        raise ValidationError(
            "a new published edition must have a higher version number"
        )
    playbook.status = "published"
    playbook.history.append(
        _normalize_history(
            {"at": at, "action": "published", "version": playbook.version},
            "history[]",
        )
    )
    return playbook


# ---------------------------------------------------------------------------
# G-0997/G-0998 - organisation-controlled links and institutional contacts
# ---------------------------------------------------------------------------


@dataclass
class ProcedureLink:
    id: str
    title: str
    url: str
    owner_role: str
    controlled_by_org: bool = True

    def __post_init__(self) -> None:
        self.id = identifier(self.id, "procedure id", max_length=100)
        self.title = _text(self.title, "title", max_length=300, required=True)
        self.url = _ref(self.url, "url")
        parsed = urlparse(self.url)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            raise ValidationError("procedure url must be an http(s) link")
        self.owner_role = _text(
            self.owner_role, "owner_role", max_length=200, required=True
        )
        if _bool(self.controlled_by_org, "controlled_by_org", True) is not True:
            raise ValidationError(
                "only procedures controlled by the organisation may be recorded"
            )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class InstitutionalContact:
    id: str
    role: str
    channel: str
    value: str
    source: str = "administrator"

    def __post_init__(self) -> None:
        self.id = identifier(self.id, "contact id", max_length=100)
        self.role = _text(self.role, "role", max_length=200, required=True)
        self.channel = choice(self.channel, CONTACT_CHANNELS, "contact channel")
        self.value = _text(self.value, "value", max_length=300, required=True)
        self.source = choice(self.source, ("administrator",), "contact source")

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def add_procedure_link(
    ops: "IncidentOperations",
    id: str,
    title: str,
    url: str,
    *,
    owner_role: str,
) -> ProcedureLink:
    """G-0997: store a link reference only; the link is never fetched."""
    link = ProcedureLink(
        id=id, title=title, url=url, owner_role=owner_role, controlled_by_org=True
    )
    if any(item.id == link.id for item in ops.procedure_links):
        raise ValidationError(f"duplicate procedure link: {link.id}")
    ops.procedure_links.append(link)
    return link


def add_contact(
    ops: "IncidentOperations", id: str, role: str, channel: str, value: str
) -> InstitutionalContact:
    """G-0998: role-based escalation contacts supplied by the administrator."""
    contact = InstitutionalContact(
        id=id, role=role, channel=channel, value=value, source="administrator"
    )
    if any(item.id == contact.id for item in ops.contacts):
        raise ValidationError(f"duplicate contact: {contact.id}")
    ops.contacts.append(contact)
    return contact


# ---------------------------------------------------------------------------
# G-0999 - legal and internal requirement sections
# ---------------------------------------------------------------------------


@dataclass
class Requirement:
    id: str
    description: str = ""
    applicable: bool = False

    def __post_init__(self) -> None:
        self.id = choice(self.id, REQUIREMENT_SECTIONS, "requirement id")
        self.description = _text(
            self.description, "description", max_length=4_000
        )
        self.applicable = _bool(self.applicable, "applicable", False)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def set_requirements(
    ops: "IncidentOperations", incident_type: str, entries: object = None
) -> list[Requirement]:
    """G-0999: merge administrator declarations into the requirement section."""
    incident_type = _text(incident_type, "incident_type", max_length=200, required=True)
    existing = {item.id: item for item in ops.legal_requirements.get(incident_type, [])}
    for index, entry in enumerate(_list(entries, "entries")):
        if isinstance(entry, str):
            entry = {"id": entry}
        if not isinstance(entry, dict):
            raise ValidationError(f"entries[{index}] must be a dict or a string")
        reject_unknown_fields(
            entry, ("id", "description", "applicable"), f"entries[{index}] fields"
        )
        requirement = Requirement(**entry)
        existing[requirement.id] = requirement
    for section in REQUIREMENT_SECTIONS:
        existing.setdefault(section, Requirement(id=section))
    result = [existing[section] for section in REQUIREMENT_SECTIONS]
    ops.legal_requirements[incident_type] = result
    return result


def requirements_for(ops: "IncidentOperations", incident_type: str) -> list[Requirement]:
    return list(ops.legal_requirements.get(incident_type, []))


def pending_requirements(ops: "IncidentOperations") -> list[str]:
    pending: list[str] = []
    for incident_type, items in sorted(ops.legal_requirements.items()):
        for requirement in items:
            if requirement.applicable and not requirement.description:
                pending.append(f"{incident_type}/{requirement.id}")
    return pending


# ---------------------------------------------------------------------------
# G-1000 - closure report
# ---------------------------------------------------------------------------


@dataclass
class ClosureReport:
    incident_id: str
    status: str
    closed_at: str
    preserved_evidence: list[str] = field(default_factory=list)
    pending_items: list[str] = field(default_factory=list)
    summary: str = ""

    def __post_init__(self) -> None:
        self.incident_id = _text(self.incident_id, "incident_id", max_length=200, required=True)
        self.status = choice(self.status, STATUSES, "status")
        self.closed_at = _text(self.closed_at, "closed_at", max_length=100, required=True)
        self.preserved_evidence = sorted(set(_texts(self.preserved_evidence, "preserved_evidence")))
        self.pending_items = sorted(set(_texts(self.pending_items, "pending_items")))
        self.summary = _text(self.summary, "summary", max_length=10_000)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def to_json(self) -> str:
        return JsonRecordMixin.to_json(self)


def build_closure_report(ops: "IncidentOperations") -> ClosureReport:
    """G-1000: preserve declared evidence and list what is still open."""
    if ops.status != "closed":
        raise ValidationError("close the incident before building a closure report")
    evidence: set[str] = set()
    if ops.root_cause_evidence_ref:
        evidence.add(ops.root_cause_evidence_ref)
    if ops.retrospective is not None:
        evidence.update(ops.retrospective.evidence_refs)
    for record in ops.backup_records:
        evidence.update(record.evidence_refs)
        if record.hash_value:
            evidence.add(f"{record.algorithm}:{record.hash_value}")
    for communication in ops.communications:
        evidence.update(communication.evidence_refs)
    for statement in ops.statements:
        evidence.update(statement.evidence_refs)
    for hypothesis in ops.hypotheses:
        evidence.update(hypothesis.evidence_refs)

    pending: set[str] = set()
    for criterion in ops.closure_criteria:
        if not criterion.met:
            pending.add(f"critério {criterion.id} não atendido")
    for control in ops.controls:
        if control.status != "passed":
            pending.add(f"controle {control.id} com status {control.status}")
    for lesson in ops.lessons:
        if not lesson.future_task_id:
            pending.add(f"lição {lesson.id} sem tarefa futura vinculada")
    for outage in ops.source_outages:
        if not outage.until_at:
            pending.add(f"fonte {outage.source} ainda indisponível")
    pending.update(f"requisito {item} pendente" for item in pending_requirements(ops))
    for playbook in ops.playbooks:
        if playbook.status != "published":
            pending.add(f"playbook {playbook.id} v{playbook.version} não publicado")
    return ClosureReport(
        incident_id=ops.id,
        status=ops.status,
        closed_at=ops.closed_at,
        preserved_evidence=sorted(evidence),
        pending_items=sorted(pending),
        summary=(
            f"Incidente {ops.id} encerrado; "
            f"{len(evidence)} evidência(s) preservada(s); "
            f"{len(pending)} item(ns) pendente(s)"
        ),
    )


# ---------------------------------------------------------------------------
# Aggregate workspace and JSON
# ---------------------------------------------------------------------------


@dataclass
class IncidentOperations:
    """All declared response-operation records for one incident."""

    id: str
    category: str
    classification: str = "suspected"
    status: str = "open"
    closed_at: str = ""
    backup_records: list[BackupRecord] = field(default_factory=list)
    communications: list[Communication] = field(default_factory=list)
    statements: list[ApprovedStatement] = field(default_factory=list)
    dependency_matrix: list[ServiceDependency] = field(default_factory=list)
    closure_criteria: list[ClosureCriterion] = field(default_factory=list)
    post_incident_review: PostIncidentReview | None = None
    retrospective: Retrospective | None = None
    confirmed_root_cause: str = ""
    root_cause_evidence_ref: str = ""
    hypotheses: list[Hypothesis] = field(default_factory=list)
    lessons: list[Lesson] = field(default_factory=list)
    controls: list[PreventionControl] = field(default_factory=list)
    provider_status_events: list[ProviderStatusEvent] = field(default_factory=list)
    source_outages: list[SourceOutage] = field(default_factory=list)
    exercises: list[TabletopExercise] = field(default_factory=list)
    playbooks: list[Playbook] = field(default_factory=list)
    procedure_links: list[ProcedureLink] = field(default_factory=list)
    contacts: list[InstitutionalContact] = field(default_factory=list)
    legal_requirements: dict[str, list[Requirement]] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.id = identifier(self.id, "incident id", max_length=100)
        self.category = _text(self.category, "category", max_length=200, required=True)
        self.classification = choice(
            self.classification, CLASSIFICATIONS, "classification"
        )
        self.status = choice(self.status, STATUSES, "status")
        self.closed_at = _text(self.closed_at, "closed_at", max_length=100)
        self.backup_records = _loads(BackupRecord, self.backup_records, "backup_records")
        self.communications = _loads(
            Communication, self.communications, "communications"
        )
        self.statements = _loads(ApprovedStatement, self.statements, "statements")
        self.dependency_matrix = _loads(
            ServiceDependency, self.dependency_matrix, "dependency_matrix"
        )
        self.closure_criteria = _loads(
            ClosureCriterion, self.closure_criteria, "closure_criteria"
        )
        if self.post_incident_review is not None:
            self.post_incident_review = _load(
                PostIncidentReview, self.post_incident_review, "post_incident_review"
            )
        if self.retrospective is not None:
            self.retrospective = _load(
                Retrospective, self.retrospective, "retrospective"
            )
        self.confirmed_root_cause = _text(
            self.confirmed_root_cause, "confirmed_root_cause", max_length=4_000
        )
        self.root_cause_evidence_ref = _ref(
            self.root_cause_evidence_ref, "root_cause_evidence_ref"
        )
        self.hypotheses = _loads(Hypothesis, self.hypotheses, "hypotheses")
        self.lessons = _loads(Lesson, self.lessons, "lessons")
        self.controls = _loads(PreventionControl, self.controls, "controls")
        self.provider_status_events = _loads(
            ProviderStatusEvent, self.provider_status_events, "provider_status_events"
        )
        self.source_outages = _loads(SourceOutage, self.source_outages, "source_outages")
        self.exercises = _loads(TabletopExercise, self.exercises, "exercises")
        self.playbooks = _loads(Playbook, self.playbooks, "playbooks")
        self.procedure_links = _loads(
            ProcedureLink, self.procedure_links, "procedure_links"
        )
        self.contacts = _loads(
            InstitutionalContact, self.contacts, "contacts"
        )
        if not isinstance(self.legal_requirements, dict):
            raise ValidationError("legal_requirements must be a dict")
        requirements: dict[str, list[Requirement]] = {}
        for incident_type, items in self.legal_requirements.items():
            key = _text(incident_type, "incident_type", max_length=200, required=True)
            requirements[key] = _loads(Requirement, items, f"legal_requirements[{key!r}]")
        self.legal_requirements = requirements

    def to_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        payload = {"format": FORMAT, "version": VERSION, **payload}
        return payload

    def to_json(self) -> str:
        return JsonRecordMixin.to_json(self)

    @classmethod
    def from_json(cls, raw: str | bytes | dict[str, Any]) -> "IncidentOperations":
        if isinstance(raw, (str, bytes, bytearray)):
            try:
                data = json.loads(raw)
            except (ValueError, UnicodeDecodeError) as exc:
                raise ValidationError("invalid incident operations JSON") from exc
        elif isinstance(raw, dict):
            data = copy.deepcopy(raw)
        else:
            raise ValidationError("incident operations JSON must be text or a dict")
        if not isinstance(data, dict):
            raise ValidationError("incident operations JSON must contain an object")
        if data.get("format", FORMAT) != FORMAT:
            raise ValidationError(f"unsupported format: {data.get('format')}")
        if data.get("version", VERSION) != VERSION:
            raise ValidationError(f"unsupported version: {data.get('version')}")
        data.pop("format", None)
        data.pop("version", None)
        known = {f.name for f in fields(cls)}
        reject_unknown_fields(data, tuple(known), "incident operations fields")
        return cls(**data)

    def recovery_order(self) -> dict[str, Any]:
        return build_recovery_order(self.dependency_matrix)


__all__ = [
    "FORMAT",
    "VERSION",
    "INFORMATIONAL_ACTION_KINDS",
    "FORBIDDEN_ACTION_KINDS",
    "BACKUP_INTEGRITY_STEPS",
    "REQUIREMENT_SECTIONS",
    "IncidentOperations",
    "BackupRecord",
    "Communication",
    "ApprovedStatement",
    "ServiceDependency",
    "ClosureCriterion",
    "PostIncidentReview",
    "Retrospective",
    "Hypothesis",
    "Lesson",
    "PreventionControl",
    "ProviderStatusEvent",
    "SourceOutage",
    "InjectionCard",
    "TabletopExercise",
    "Playbook",
    "ProcedureLink",
    "InstitutionalContact",
    "Requirement",
    "ClosureReport",
    "build_backup_integrity_checklist",
    "update_backup_check",
    "add_backup_record",
    "mark_backup_verification",
    "add_communication",
    "attach_statement",
    "set_dependency_matrix",
    "build_recovery_order",
    "set_closure_criteria",
    "record_post_incident_review",
    "close_incident",
    "record_retrospective",
    "add_hypothesis",
    "set_hypothesis_status",
    "confirm_root_cause",
    "add_lesson",
    "add_prevention_control",
    "verify_control",
    "import_provider_status",
    "record_source_outage",
    "create_tabletop",
    "build_injection_cards",
    "add_injection_card",
    "record_exercise_timing",
    "classify_playbook_action",
    "assert_informational",
    "reject_operational_action",
    "normalize_playbook_step",
    "build_informational_checklist",
    "validate_step_preconditions",
    "assert_step_ready",
    "compare_playbook_execution",
    "create_playbook",
    "new_playbook_version",
    "add_playbook_step",
    "mark_precondition_met",
    "approve_playbook",
    "publish_playbook",
    "add_procedure_link",
    "add_contact",
    "set_requirements",
    "requirements_for",
    "pending_requirements",
    "build_closure_report",
]
