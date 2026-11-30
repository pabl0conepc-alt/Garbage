"""Declared incident-response dossier: evidence, decisions and tasks.

Catalogue area 20 (G-0954..G-0975).  This module is a *record keeper*: every
fact, authorisation, collection attempt, status change and restore event is
text supplied by the operator.  It never contacts a system, runs a command,
stops a service, isolates an account, reads a real log or restores a backup.
The only I/O is JSON serialisation to/from a string.

The dossier deliberately keeps roles (not people), references (not contact
lists) and declared timestamps (never ``datetime.now``), so two runs over the
same declarations produce the same output.  It does not touch the database,
the HTTP API, the web UI, ``incident_model`` or any other public API.
"""

from __future__ import annotations

import copy
import json
from dataclasses import asdict, dataclass, field, fields
from datetime import date, datetime
from typing import Any

from .errors import ValidationError
from .validation import (
    JsonRecordMixin,
    bounded_list,
    choice,
    clean_text,
    reject_unknown_fields,
)

FORMAT = "garbage-ir-dossier"
VERSION = 1

# Operational roles only.  No names, e-mail addresses or identifiers of people
# under investigation are accepted or stored anywhere in this module.
ROLES = (
    "incident_commander",
    "analyst",
    "operator",
    "evidence_custodian",
    "system_owner",
    "administrator",
    "communicator",
)
STATUSES = (
    "declared",
    "investigating",
    "contained",
    "eradicated",
    "recovering",
    "closed",
)
RATINGS = ("none", "low", "medium", "high", "unknown")
ACTION_OUTCOMES = ("declared_executed", "declared_not_executed", "unknown")
DECISION_OUTCOMES = ("selected", "rejected", "deferred")
DECISION_KINDS = ("containment", "preservation", "recovery", "communication", "other")
DISPOSITION_OUTCOMES = ("not_executed", "deferred", "accepted_documented")
SOURCE_KINDS = ("volatile", "non_volatile")
DEPENDENCY_KINDS = ("system", "database", "provider", "service", "network")
STATEMENT_KINDS = ("fact", "hypothesis", "risk", "decision")
RESTORE_OUTCOMES = ("declared_success", "declared_failure", "unknown")

COLLECTION_TEMPLATES: dict[str, tuple[tuple[str, str], ...]] = {
    "volatile": (
        ("memory", "Registrar imagem de memória"),
        ("processes", "Registrar lista de processos"),
        ("connections", "Registrar conexões e sockets"),
        ("sessions", "Registrar sessões e contas locais ativas"),
    ),
    "non_volatile": (
        ("disk_image", "Registrar imagem de disco"),
        ("logs", "Registrar logs persistentes"),
        ("configuration", "Registrar configurações relevantes"),
        ("artifacts", "Registrar artefatos de sistema de arquivos"),
    ),
}

_MISSING = object()


# ---------------------------------------------------------------------------
# Small, shared validation helpers
# ---------------------------------------------------------------------------


def _text(
    value: object,
    label: str,
    *,
    limit: int = 4000,
    required: bool = False,
    default: str = "",
) -> str:
    return clean_text(
        value, label, max_length=limit, required=required, default=default
    )


def _text_list(
    value: object,
    label: str,
    *,
    limit: int = 2000,
    max_items: int = 200,
    required: bool = False,
) -> list[str]:
    items = bounded_list(value, label, max_items=max_items, required=required)
    return [
        _text(item, f"{label}[{index}]", limit=limit, required=True)
        for index, item in enumerate(items)
    ]


def _role(value: object, label: str = "role") -> str:
    return choice(value, ROLES, label)


def _status(value: object, label: str, *, allow_empty: bool = False) -> str:
    text = _text(value, label, limit=60, required=not allow_empty)
    if not text and allow_empty:
        return text
    return choice(text, STATUSES, label)


def _at(value: object, label: str, *, required: bool = True) -> str:
    text = _text(value, label, limit=60, required=required)
    if text:
        try:
            datetime.fromisoformat(text.replace("Z", "+00:00"))
        except ValueError as exc:
            raise ValidationError(
                f"{label} must be an ISO-8601 timestamp"
            ) from exc
    return text


def _day(value: object, label: str, *, required: bool = True) -> str:
    text = _text(value, label, limit=10, required=required)
    if text:
        try:
            date.fromisoformat(text)
        except ValueError as exc:
            raise ValidationError(f"{label} must be an ISO date (YYYY-MM-DD)") from exc
    return text


def _flag(value: object, label: str, default: bool = False) -> bool:
    if value is _MISSING or value is None:
        return default
    if not isinstance(value, bool):
        raise ValidationError(f"{label} must be a boolean")
    return value


def _index(value: object, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ValidationError(f"{label} must be a positive integer")
    return value


def _mapping(value: object, label: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ValidationError(f"{label} must be a JSON object")
    return value


def _record(value: object, cls: type, label: str) -> Any:
    if isinstance(value, cls):
        return copy.deepcopy(value)
    if isinstance(value, dict):
        return cls.from_dict(value)
    raise ValidationError(f"{label} must be a {cls.__name__} object")


def _records(value: object, cls: type, label: str) -> list[Any]:
    items = bounded_list(value, label, max_items=500)
    return [_record(item, cls, f"{label}[{index}]") for index, item in enumerate(items)]


# ---------------------------------------------------------------------------
# Records (all inert, all operator-declared)
# ---------------------------------------------------------------------------


class Record:
    """G-0954..G-0975: common JSON helpers for the record dataclasses below. Common JSON helpers for the small record dataclasses below."""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)  # type: ignore[arg-type]

    @classmethod
    def from_dict(cls, raw: object) -> Any:
        data = _mapping(raw, cls.__name__)
        allowed = [item.name for item in fields(cls)]  # type: ignore[arg-type]
        reject_unknown_fields(data, allowed, f"{cls.__name__} fields")
        return cls(**{name: data.get(name) for name in allowed})  # type: ignore[call-arg]


@dataclass
class AuthorizedAction(Record):
    """G-0954: a containment action executed *outside* GARBAGE, with its authoriser. A containment action executed *outside* GARBAGE, with its authoriser."""

    id: str
    action: str
    authorizer_role: str
    executed_at: str
    executor_role: str = ""
    outcome: str = "declared_executed"
    reference: str = ""
    evidence_refs: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.id = _text(self.id, "id", limit=200, required=True)
        self.action = _text(self.action, "action", limit=2000, required=True)
        self.authorizer_role = _role(self.authorizer_role, "authorizer_role")
        self.executed_at = _at(self.executed_at, "executed_at")
        self.executor_role = (
            _role(self.executor_role, "executor_role") if self.executor_role else ""
        )
        self.outcome = choice(self.outcome, ACTION_OUTCOMES, "outcome")
        self.reference = _text(self.reference, "reference", limit=2000)
        self.evidence_refs = _text_list(self.evidence_refs, "evidence_refs", limit=2000)


@dataclass
class Decision(Record):
    """G-0963: a declared decision, the alternatives considered and its rationale. A declared decision, the alternatives considered and its rationale."""

    id: str
    decision: str
    alternatives: list[str]
    rationale: str
    at: str
    authorizer_role: str
    kind: str = "containment"
    outcome: str = "selected"

    def __post_init__(self) -> None:
        self.id = _text(self.id, "id", limit=200, required=True)
        self.decision = _text(self.decision, "decision", limit=2000, required=True)
        self.alternatives = _text_list(self.alternatives, "alternatives", limit=2000)
        self.rationale = _text(self.rationale, "rationale", limit=4000, required=True)
        self.at = _at(self.at, "at")
        self.authorizer_role = _role(self.authorizer_role, "authorizer_role")
        self.kind = choice(self.kind, DECISION_KINDS, "kind")
        self.outcome = choice(self.outcome, DECISION_OUTCOMES, "outcome")
        if self.kind == "containment" and not self.alternatives:
            raise ValidationError("a containment decision must list its alternatives")


@dataclass
class RecommendationDisposition(Record):
    """G-0964: why a recommendation was *not* executed (documentation only). Why a response recommendation was *not* executed (documentation only)."""

    id: str
    recommendation: str
    source: str
    justification: str
    decided_by_role: str
    at: str
    outcome: str = "not_executed"

    def __post_init__(self) -> None:
        self.id = _text(self.id, "id", limit=200, required=True)
        self.recommendation = _text(
            self.recommendation, "recommendation", limit=2000, required=True
        )
        self.source = _text(self.source, "source", limit=2000)
        self.justification = _text(
            self.justification, "justification", limit=4000, required=True
        )
        self.decided_by_role = _role(self.decided_by_role, "decided_by_role")
        self.at = _at(self.at, "at")
        self.outcome = choice(self.outcome, DISPOSITION_OUTCOMES, "outcome")


@dataclass
class EvidenceSource(Record):
    """G-0967: a planned source in the authorised scope; ``collected_at`` is empty until declared. A planned source in the authorised scope; ``collected_at`` is empty until declared."""

    id: str
    name: str
    kind: str
    authorization_ref: str = ""
    authorized: bool = True
    collected_at: str = ""
    collection_ref: str = ""
    note: str = ""

    def __post_init__(self) -> None:
        self.id = _text(self.id, "id", limit=200, required=True)
        self.name = _text(self.name, "name", limit=500, required=True)
        self.kind = choice(self.kind, SOURCE_KINDS, "kind")
        self.authorization_ref = _text(
            self.authorization_ref, "authorization_ref", limit=2000
        )
        self.authorized = _flag(self.authorized, "authorized", True)
        self.collected_at = _at(self.collected_at, "collected_at", required=False)
        self.collection_ref = _text(self.collection_ref, "collection_ref", limit=2000)
        self.note = _text(self.note, "note", limit=4000)

    @property
    def collected(self) -> bool:
        return bool(self.collected_at)


@dataclass
class FailedAttempt(Record):
    """G-0968: a collection attempt reported as failed, with the reason returned. A collection attempt reported as failed, with the reason returned."""

    source_id: str
    at: str
    tool: str
    reason: str
    note: str = ""

    def __post_init__(self) -> None:
        self.source_id = _text(self.source_id, "source_id", limit=200, required=True)
        self.at = _at(self.at, "at")
        self.tool = _text(self.tool, "tool", limit=500)
        self.reason = _text(self.reason, "reason", limit=2000, required=True)
        self.note = _text(self.note, "note", limit=4000)


@dataclass
class AcquisitionStep(Record):
    """G-0958: declared acquisition order and the collection side effect to explain. Declared acquisition order and the collection side effect to explain."""

    source_id: str
    position: int
    expected_change: str
    reason: str = ""

    def __post_init__(self) -> None:
        self.source_id = _text(self.source_id, "source_id", limit=200, required=True)
        self.position = _index(self.position, "position")
        self.expected_change = _text(
            self.expected_change, "expected_change", limit=2000, required=True
        )
        self.reason = _text(self.reason, "reason", limit=2000)


@dataclass
class ChecklistItem(Record):
    """G-0956/G-0957: a local collection reminder with operator tool and timestamp. A local reminder for collection: tool and timestamp are operator fields."""

    id: str
    title: str
    tool: str = ""
    at: str = ""
    done: bool = False
    note: str = ""
    ref: str = ""

    def __post_init__(self) -> None:
        self.id = _text(self.id, "id", limit=200, required=True)
        self.title = _text(self.title, "title", limit=500, required=True)
        self.tool = _text(self.tool, "tool", limit=500)
        self.at = _at(self.at, "at", required=False)
        self.done = _flag(self.done, "done", False)
        self.note = _text(self.note, "note", limit=4000)
        self.ref = _text(self.ref, "ref", limit=2000)


@dataclass
class LogSource(Record):
    """G-0965: a declared log source with its expiry and preservation reference. A declared log source with its expected expiry and preservation reference."""

    id: str
    name: str
    expires_at: str
    preserved_ref: str = ""
    done: bool = False
    note: str = ""

    def __post_init__(self) -> None:
        self.id = _text(self.id, "id", limit=200, required=True)
        self.name = _text(self.name, "name", limit=500, required=True)
        self.expires_at = _day(self.expires_at, "expires_at")
        self.preserved_ref = _text(self.preserved_ref, "preserved_ref", limit=2000)
        self.done = _flag(self.done, "done", False)
        self.note = _text(self.note, "note", limit=4000)


@dataclass
class RetentionWindow(Record):
    """G-0966: declared log-retention window; previous declarations stay in ``history``. Declared log-retention window; previous declarations stay in ``history``."""

    start: str = ""
    end: str = ""
    reason: str = ""
    declared_at: str = ""
    history: list[dict[str, Any]] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.start = _day(self.start, "start", required=False)
        self.end = _day(self.end, "end", required=False)
        if self.start and self.end and self.start > self.end:
            raise ValidationError("retention start must not be after end")
        self.reason = _text(self.reason, "reason", limit=2000)
        self.declared_at = _at(self.declared_at, "declared_at", required=False)
        self.history = [
            copy.deepcopy(_mapping(item, f"history[{index}]"))
            for index, item in enumerate(
                bounded_list(self.history, "history", max_items=100)
            )
        ]


@dataclass
class OperationalDependency(Record):
    """G-0960: an operational dependency declared by the administrator."""

    id: str
    name: str
    kind: str
    declared_by_role: str
    required_by: list[str] = field(default_factory=list)
    note: str = ""

    def __post_init__(self) -> None:
        self.id = _text(self.id, "id", limit=200, required=True)
        self.name = _text(self.name, "name", limit=500, required=True)
        self.kind = choice(self.kind, DEPENDENCY_KINDS, "kind")
        self.declared_by_role = _role(self.declared_by_role, "declared_by_role")
        self.required_by = _text_list(self.required_by, "required_by", limit=500)
        self.note = _text(self.note, "note", limit=4000)


@dataclass
class ServiceImpact(Record):
    """G-0959/G-0961: technical impact declared for one affected service. Technical impact declared for one affected service."""

    service: str
    observed_effect: str
    scope: str
    declared_by_role: str
    critical: bool = False
    systems: list[str] = field(default_factory=list)
    databases: list[str] = field(default_factory=list)
    providers: list[str] = field(default_factory=list)
    evidence_refs: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.service = _text(self.service, "service", limit=500, required=True)
        self.observed_effect = _text(
            self.observed_effect, "observed_effect", limit=2000, required=True
        )
        self.scope = _text(self.scope, "scope", limit=2000, required=True)
        self.declared_by_role = _role(self.declared_by_role, "declared_by_role")
        self.critical = _flag(self.critical, "critical", False)
        self.systems = _text_list(self.systems, "systems", limit=500)
        self.databases = _text_list(self.databases, "databases", limit=500)
        self.providers = _text_list(self.providers, "providers", limit=500)
        self.evidence_refs = _text_list(self.evidence_refs, "evidence_refs", limit=2000)


@dataclass
class StatusChange(Record):
    """G-0962: one appended entry of the audited status board. One appended entry of the audited status board."""

    at: str
    to_status: str
    reason: str
    actor_role: str
    from_status: str = "declared"

    def __post_init__(self) -> None:
        self.at = _at(self.at, "at")
        self.to_status = _status(self.to_status, "to_status")
        self.from_status = _status(
            self.from_status, "from_status", allow_empty=True
        ) or "declared"
        self.reason = _text(self.reason, "reason", limit=4000, required=True)
        self.actor_role = _role(self.actor_role, "actor_role")


@dataclass
class TaskNode(Record):
    """G-0969/G-0970: a task with dependencies, blockers and an operational role. A task with explicit dependencies, blockers and an operational role."""

    id: str
    title: str
    role: str
    depends_on: list[str] = field(default_factory=list)
    blocked_by: list[str] = field(default_factory=list)
    done: bool = False
    note: str = ""

    def __post_init__(self) -> None:
        self.id = _text(self.id, "id", limit=200, required=True)
        self.title = _text(self.title, "title", limit=500, required=True)
        self.role = _role(self.role, "role")
        self.depends_on = _text_list(self.depends_on, "depends_on", limit=200)
        self.blocked_by = _text_list(self.blocked_by, "blocked_by", limit=200)
        self.done = _flag(self.done, "done", False)
        self.note = _text(self.note, "note", limit=4000)


@dataclass
class DossierStatement(Record):
    """G-0972: a fact, hypothesis, risk or decision in its own report section."""

    id: str
    kind: str
    text: str
    at: str
    evidence_refs: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.id = _text(self.id, "id", limit=200, required=True)
        self.kind = choice(self.kind, STATEMENT_KINDS, "kind")
        self.text = _text(self.text, "text", limit=4000, required=True)
        self.at = _at(self.at, "at")
        self.evidence_refs = _text_list(self.evidence_refs, "evidence_refs", limit=2000)


@dataclass
class ImpactAssessment(Record):
    """G-0973: declared availability/integrity/confidentiality ratings for one service. Declared availability/integrity/confidentiality ratings for one service."""

    id: str
    service: str
    availability: str
    integrity: str
    confidentiality: str
    justification: str
    evidence_refs: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.id = _text(self.id, "id", limit=200, required=True)
        self.service = _text(self.service, "service", limit=500, required=True)
        for name in ("availability", "integrity", "confidentiality"):
            setattr(self, name, choice(getattr(self, name), RATINGS, name))
        self.justification = _text(
            self.justification, "justification", limit=4000, required=True
        )
        self.evidence_refs = _text_list(self.evidence_refs, "evidence_refs", limit=2000)


@dataclass
class Isolation(Record):
    """G-0974: a service isolated by administrator decision, recorded without acting. A service isolated by administrator decision, recorded without acting."""

    id: str
    service: str
    decided_by_role: str
    at: str
    reason: str
    reversal_criteria: str
    restored_at: str = ""

    def __post_init__(self) -> None:
        self.id = _text(self.id, "id", limit=200, required=True)
        self.service = _text(self.service, "service", limit=500, required=True)
        role = _role(self.decided_by_role, "decided_by_role")
        if role != "administrator":
            raise ValidationError("isolation must be declared by an administrator")
        self.decided_by_role = role
        self.at = _at(self.at, "at")
        self.reason = _text(self.reason, "reason", limit=2000, required=True)
        self.reversal_criteria = _text(
            self.reversal_criteria, "reversal_criteria", limit=2000, required=True
        )
        self.restored_at = _at(self.restored_at, "restored_at", required=False)


@dataclass
class RestoreEvent(Record):
    """G-0975: a backup restore event tied to the evidence that validated the backup. A backup restore event tied to the evidence that validated the backup."""

    id: str
    backup_ref: str
    validation_ref: str
    at: str
    performed_by_role: str
    outcome: str = "declared_success"
    note: str = ""

    def __post_init__(self) -> None:
        self.id = _text(self.id, "id", limit=200, required=True)
        self.backup_ref = _text(self.backup_ref, "backup_ref", limit=2000, required=True)
        self.validation_ref = _text(
            self.validation_ref, "validation_ref", limit=2000, required=True
        )
        self.at = _at(self.at, "at")
        self.performed_by_role = _role(self.performed_by_role, "performed_by_role")
        self.outcome = choice(self.outcome, RESTORE_OUTCOMES, "outcome")
        self.note = _text(self.note, "note", limit=4000)


# ---------------------------------------------------------------------------
# Dossier
# ---------------------------------------------------------------------------

_LIST_FIELDS: dict[str, type] = {
    "status_changes": StatusChange,
    "authorized_actions": AuthorizedAction,
    "decisions": Decision,
    "declined_recommendations": RecommendationDisposition,
    "evidence_sources": EvidenceSource,
    "failed_attempts": FailedAttempt,
    "acquisition_order": AcquisitionStep,
    "log_sources": LogSource,
    "dependencies": OperationalDependency,
    "service_impacts": ServiceImpact,
    "tasks": TaskNode,
    "statements": DossierStatement,
    "impact_assessments": ImpactAssessment,
    "isolations": Isolation,
    "restore_events": RestoreEvent,
}


@dataclass
class IRDossier(Record, JsonRecordMixin):
    """G-0954..G-0975: all declared response material for one incident, serialisable offline. All declared response material for one incident, serialisable offline."""

    incident_id: str
    title: str
    scope: str = ""
    status_changes: list[StatusChange] = field(default_factory=list)
    authorized_actions: list[AuthorizedAction] = field(default_factory=list)
    decisions: list[Decision] = field(default_factory=list)
    declined_recommendations: list[RecommendationDisposition] = field(
        default_factory=list
    )
    evidence_sources: list[EvidenceSource] = field(default_factory=list)
    failed_attempts: list[FailedAttempt] = field(default_factory=list)
    acquisition_order: list[AcquisitionStep] = field(default_factory=list)
    collection_checklist: dict[str, list[ChecklistItem]] = field(default_factory=dict)
    log_sources: list[LogSource] = field(default_factory=list)
    retention: RetentionWindow = field(default_factory=RetentionWindow)
    dependencies: list[OperationalDependency] = field(default_factory=list)
    service_impacts: list[ServiceImpact] = field(default_factory=list)
    tasks: list[TaskNode] = field(default_factory=list)
    statements: list[DossierStatement] = field(default_factory=list)
    impact_assessments: list[ImpactAssessment] = field(default_factory=list)
    isolations: list[Isolation] = field(default_factory=list)
    restore_events: list[RestoreEvent] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.incident_id = _text(self.incident_id, "incident_id", limit=200, required=True)
        self.title = _text(self.title, "title", limit=500, required=True)
        self.scope = _text(self.scope, "scope", limit=4000)
        for name, cls in _LIST_FIELDS.items():
            setattr(self, name, _records(getattr(self, name), cls, name))
        self.retention = _record(self.retention, RetentionWindow, "retention")
        self.collection_checklist = _checklists(self.collection_checklist)
        build_collection_checklist(self)

    @classmethod
    def from_dict(cls, raw: object) -> "IRDossier":
        data = _mapping(raw, "IRDossier")
        allowed = [item.name for item in fields(cls)]
        reject_unknown_fields(
            data, [name for name in allowed if name != "collection_checklist"]
            + ["collection_checklist", "format", "version"],
            "IRDossier fields",
        )
        if "format" in data and data["format"] != FORMAT:
            raise ValidationError(f"unsupported dossier format: {data['format']}")
        if "version" in data and data["version"] != VERSION:
            raise ValidationError(f"unsupported dossier version: {data['version']}")
        kwargs = {name: data.get(name) for name in allowed}
        for name, cls_item in _LIST_FIELDS.items():
            kwargs[name] = _records(kwargs.get(name), cls_item, name)
        kwargs["retention"] = _record(
            kwargs.get("retention"), RetentionWindow, "retention"
        )
        kwargs["collection_checklist"] = _checklists(kwargs.get("collection_checklist"))
        return cls(**kwargs)

    def to_json(self) -> str:
        return JsonRecordMixin.to_json(self)

    @classmethod
    def from_json(cls, raw: str | bytes | dict[str, Any]) -> "IRDossier":
        if isinstance(raw, dict):
            return cls.from_dict(raw)
        if isinstance(raw, (str, bytes, bytearray)):
            try:
                data = json.loads(raw)
            except (ValueError, UnicodeDecodeError) as exc:
                raise ValidationError("invalid dossier JSON") from exc
            return cls.from_dict(data)
        raise ValidationError("dossier JSON must be text or a dict")


def _checklists(value: object) -> dict[str, list[ChecklistItem]]:
    if value is None:
        return {}
    data = _mapping(value, "collection_checklist")
    reject_unknown_fields(data, list(COLLECTION_TEMPLATES), "collection_checklist")
    result: dict[str, list[ChecklistItem]] = {}
    for kind, items in data.items():
        result[kind] = _records(items, ChecklistItem, f"collection_checklist[{kind}]")
    return result


def build_collection_checklist(dossier: IRDossier) -> dict[str, list[ChecklistItem]]:
    """Return the live checklists, materialising missing steps (idempotent).

    ``volatile`` (G-0956) and ``non_volatile`` (G-0957) are separate lists.
    Existing ``tool``/``at``/``done``/``note`` values and operator-added steps
    are preserved; templates are deep-copied so dossiers never share state.
    """
    if not isinstance(dossier, IRDossier):
        raise ValidationError("dossier must be an IRDossier")
    checklists = dossier.collection_checklist
    for kind, templates in COLLECTION_TEMPLATES.items():
        items = checklists.get(kind)
        if items is None:
            items = []
            checklists[kind] = items
        if not isinstance(items, list):
            raise ValidationError(f"collection_checklist[{kind}] must be a list")
        seen: set[str] = set()
        for item in items:
            if not isinstance(item, ChecklistItem):
                raise ValidationError(f"{kind} checklist items must be ChecklistItem")
            if item.id in seen:
                raise ValidationError(f"duplicate checklist step {item.id!r} in {kind}")
            seen.add(item.id)
        for step_id, title in templates:
            if step_id not in seen:
                items.append(ChecklistItem(id=step_id, title=title))
    return checklists


def update_checklist_item(
    dossier: IRDossier,
    kind: str,
    step_id: str,
    *,
    done: bool | None = None,
    tool: object = _MISSING,
    at: object = _MISSING,
    note: object = _MISSING,
    ref: object = _MISSING,
) -> ChecklistItem:
    """G-0956/G-0957: update one collection reminder; omitted fields are kept. Update one collection reminder; omitted fields keep their old values."""
    if kind not in COLLECTION_TEMPLATES:
        raise ValidationError(f"kind must be one of: {', '.join(COLLECTION_TEMPLATES)}")
    step_id = _text(step_id, "step_id", limit=200, required=True)
    for item in build_collection_checklist(dossier)[kind]:
        if item.id == step_id:
            if done is not None:
                item.done = _flag(done, "done", False)
            if tool is not _MISSING:
                item.tool = _text(tool, "tool", limit=500)
            if at is not _MISSING:
                item.at = _at(at, "at", required=False)
            if note is not _MISSING:
                item.note = _text(note, "note", limit=4000)
            if ref is not _MISSING:
                item.ref = _text(ref, "ref", limit=2000)
            return item
    raise ValidationError(f"step {step_id!r} does not exist in {kind} checklist")


# ---------------------------------------------------------------------------
# Decision support (pure functions; no system action)
# ---------------------------------------------------------------------------


def preservation_gate(
    system: str,
    planned_action: str,
    *,
    evidence_present: bool,
    volatile_at_risk: bool,
    authorization_ref: str,
    preserved_ref: str = "",
) -> dict[str, Any]:
    """G-0955: a declared decision matrix for preserving evidence first.

    Inputs are operator declarations.  The result is a recommendation plus its
    reasons -- it never powers off, disconnects or otherwise touches ``system``.
    """
    system = _text(system, "system", limit=500, required=True)
    planned_action = _text(planned_action, "planned_action", limit=2000, required=True)
    # These are operator declarations, not truthy strings: "no" used to be
    # treated as evidence being present and downgraded the recommendation.
    if not isinstance(evidence_present, bool):
        raise ValidationError("evidence_present must be a boolean")
    if not isinstance(volatile_at_risk, bool):
        raise ValidationError("volatile_at_risk must be a boolean")
    authorization_ref = _text(
        authorization_ref, "authorization_ref", limit=2000
    )
    preserved_ref = _text(preserved_ref, "preserved_ref", limit=2000)
    reasons: list[str] = []
    recommendation = "record_only"
    if not authorization_ref:
        recommendation = "no_action_declared"
        reasons.append("escopo autorizado não declarado")
    elif volatile_at_risk and not evidence_present:
        recommendation = "preserve_before_action"
        reasons.append("dados voláteis em risco sem evidência preservada")
    elif not evidence_present:
        recommendation = "preserve_before_action"
        reasons.append("evidência de estado anterior ainda não registrada")
    elif volatile_at_risk and not preserved_ref:
        recommendation = "preserve_before_action"
        reasons.append("evidência volátil sem referência de preservação")
    else:
        reasons.append("evidência declarada preservada; apenas documentar")
    return {
        "system": system,
        "planned_action": planned_action,
        "recommendation": recommendation,
        "reasons": reasons,
        "authorization_ref": authorization_ref,
        "preserved_ref": preserved_ref,
    }


def _find(dossier: IRDossier, collection: str, item_id: str, label: str) -> Any:
    if not isinstance(dossier, IRDossier):
        raise ValidationError("dossier must be an IRDossier")
    item_id = _text(item_id, label, limit=200, required=True)
    for item in getattr(dossier, collection):
        if item.id == item_id:
            return item
    raise ValidationError(f"unknown {label}: {item_id}")


def add_action(
    dossier: IRDossier,
    *,
    id: str,
    action: str,
    authorizer_role: str,
    executed_at: str,
    executor_role: str = "",
    outcome: str = "declared_executed",
    reference: str = "",
    evidence_refs: object = None,
) -> AuthorizedAction:
    """G-0954: record who authorised an out-of-band containment action."""
    record = AuthorizedAction(
        id=id,
        action=action,
        authorizer_role=authorizer_role,
        executed_at=executed_at,
        executor_role=executor_role,
        outcome=outcome,
        reference=reference,
        evidence_refs=evidence_refs,
    )
    if any(item.id == record.id for item in dossier.authorized_actions):
        raise ValidationError(f"duplicate action id {record.id!r}")
    dossier.authorized_actions.append(record)
    return record


def add_decision(
    dossier: IRDossier,
    *,
    id: str,
    decision: str,
    alternatives: object,
    rationale: str,
    at: str,
    authorizer_role: str,
    kind: str = "containment",
    outcome: str = "selected",
) -> Decision:
    """G-0963: record a containment decision and the alternatives considered."""
    record = Decision(
        id=id,
        decision=decision,
        alternatives=alternatives,
        rationale=rationale,
        at=at,
        authorizer_role=authorizer_role,
        kind=kind,
        outcome=outcome,
    )
    if any(item.id == record.id for item in dossier.decisions):
        raise ValidationError(f"duplicate decision id {record.id!r}")
    dossier.decisions.append(record)
    return record


def decline_recommendation(
    dossier: IRDossier,
    *,
    id: str,
    recommendation: str,
    justification: str,
    decided_by_role: str,
    at: str,
    source: str = "",
) -> RecommendationDisposition:
    """G-0964: document why a response recommendation was not executed."""
    record = RecommendationDisposition(
        id=id,
        recommendation=recommendation,
        source=source,
        justification=justification,
        decided_by_role=decided_by_role,
        at=at,
    )
    if any(item.id == record.id for item in dossier.declined_recommendations):
        raise ValidationError(f"duplicate disposition id {record.id!r}")
    dossier.declined_recommendations.append(record)
    return record


def add_evidence_source(
    dossier: IRDossier,
    *,
    id: str,
    name: str,
    kind: str,
    authorization_ref: str = "",
    authorized: bool = True,
    note: str = "",
) -> EvidenceSource:
    """G-0967: register a planned source; registration is not collection. Register a planned source; registration is not collection."""
    record = EvidenceSource(
        id=id,
        name=name,
        kind=kind,
        authorization_ref=authorization_ref,
        authorized=authorized,
        note=note,
    )
    if any(item.id == record.id for item in dossier.evidence_sources):
        raise ValidationError(f"duplicate source id {record.id!r}")
    dossier.evidence_sources.append(record)
    return record


def mark_collected(
    dossier: IRDossier, source_id: str, *, at: str, collection_ref: str
) -> EvidenceSource:
    """G-0967: declare that a source was collected and where its local record lives. Declare that a source was collected and where its local record lives."""
    record = _find(dossier, "evidence_sources", source_id, "source_id")
    record.collected_at = _at(at, "at")
    record.collection_ref = _text(
        collection_ref, "collection_ref", limit=2000, required=True
    )
    return record


def record_failed_attempt(
    dossier: IRDossier,
    *,
    source_id: str,
    at: str,
    reason: str,
    tool: str = "",
    note: str = "",
) -> FailedAttempt:
    """G-0968: keep the reason returned by a failed collection attempt."""
    source = _find(dossier, "evidence_sources", source_id, "source_id")
    record = FailedAttempt(
        source_id=source.id, at=at, tool=tool, reason=reason, note=note
    )
    dossier.failed_attempts.append(record)
    return record


def uncollected_sources(dossier: IRDossier) -> list[EvidenceSource]:
    """G-0967: authorised sources still pending, in declaration order."""
    if not isinstance(dossier, IRDossier):
        raise ValidationError("dossier must be an IRDossier")
    return [
        item
        for item in dossier.evidence_sources
        if item.authorized and not item.collected
    ]


def plan_acquisition_order(
    dossier: IRDossier, source_ids: object, *, expected_changes: object = None
) -> list[AcquisitionStep]:
    """G-0958: declare the order used to acquire sources and its side effects.

    ``expected_changes`` maps source ids to a short explanation.  Nothing is
    acquired here; the plan only records the operator's declared sequence.
    """
    ids = _text_list(source_ids, "source_ids", limit=200, max_items=500, required=True)
    changes = _mapping(expected_changes or {}, "expected_changes")
    reject_unknown_fields(changes, ids, "expected_changes")
    known = {item.id for item in dossier.evidence_sources}
    for item_id in ids:
        if item_id not in known:
            raise ValidationError(f"unknown source id: {item_id}")
    steps = [
        AcquisitionStep(
            source_id=item_id,
            position=position,
            expected_change=_text(
                changes.get(item_id, ""),
                f"expected_changes[{item_id}]",
                limit=2000,
                default="alteração não declarada",
            ),
        )
        for position, item_id in enumerate(ids, 1)
    ]
    dossier.acquisition_order = steps
    return steps


def acquisition_summary(dossier: IRDossier) -> str:
    """G-0958: render the declared acquisition order as an explanatory local note. Render the declared acquisition order as an explanatory local note."""
    if not isinstance(dossier, IRDossier):
        raise ValidationError("dossier must be an IRDossier")
    lines = []
    for step in sorted(dossier.acquisition_order, key=lambda item: item.position):
        lines.append(
            f"{step.position}. {step.source_id}: {step.expected_change}"
            + (f" ({step.reason})" if step.reason else "")
        )
    return "\n".join(lines) if lines else "ordem de aquisição não declarada"


def add_log_source(
    dossier: IRDossier,
    *,
    id: str,
    name: str,
    expires_at: str,
    note: str = "",
) -> LogSource:
    """G-0965: register a log source and its declared automatic expiry date. Register a log source and its declared automatic expiry date."""
    record = LogSource(id=id, name=name, expires_at=expires_at, note=note)
    if any(item.id == record.id for item in dossier.log_sources):
        raise ValidationError(f"duplicate log source id {record.id!r}")
    dossier.log_sources.append(record)
    return record


def mark_log_preserved(
    dossier: IRDossier, source_id: str, *, preserved_ref: str
) -> LogSource:
    """G-0965: record the local preservation reference for a declared log source. Record the local preservation reference for a declared log source."""
    record = _find(dossier, "log_sources", source_id, "source_id")
    record.preserved_ref = _text(
        preserved_ref, "preserved_ref", limit=2000, required=True
    )
    record.done = True
    return record


def log_preservation_checklist(
    dossier: IRDossier, *, as_of: str = ""
) -> list[dict[str, Any]]:
    """G-0965: logs to preserve before expiry, within the declared window.

    ``as_of`` is a declared date, never the current clock.  Dates are ISO
    ``YYYY-MM-DD`` strings; the comparison is lexicographic and deterministic.
    """
    if not isinstance(dossier, IRDossier):
        raise ValidationError("dossier must be an IRDossier")
    reference = _day(as_of, "as_of", required=False)
    window_end = dossier.retention.end
    result: list[dict[str, Any]] = []
    for item in sorted(dossier.log_sources, key=lambda entry: (entry.expires_at, entry.id)):
        due = bool(window_end and item.expires_at <= window_end)
        result.append(
            {
                "id": item.id,
                "name": item.name,
                "expires_at": item.expires_at,
                "due_within_window": due,
                "expired_by_as_of": bool(reference and item.expires_at < reference),
                "preserved": bool(item.preserved_ref),
                "preserved_ref": item.preserved_ref,
                "note": item.note,
            }
        )
    return result


def _retention_snapshot(window: RetentionWindow) -> dict[str, Any]:
    """Snapshot the current declaration without its own ``history``.

    ``RetentionWindow.to_dict()`` uses ``asdict`` and therefore embeds the whole
    history.  Appending that dict to the history made every snapshot contain all
    previous ones (2^n growth).  Only the four declared fields belong in a
    history entry.
    """
    return {
        "start": window.start,
        "end": window.end,
        "reason": window.reason,
        "declared_at": window.declared_at,
    }


def set_retention_window(
    dossier: IRDossier,
    *,
    start: str,
    end: str,
    reason: str,
    declared_at: str,
) -> RetentionWindow:
    """G-0966: declare/extend the response retention window, keeping history."""
    if not isinstance(dossier, IRDossier):
        raise ValidationError("dossier must be an IRDossier")
    window = RetentionWindow(
        start=start,
        end=end,
        reason=reason,
        declared_at=declared_at,
        history=dossier.retention.history,
    )
    if _retention_snapshot(dossier.retention) != _retention_snapshot(RetentionWindow()):
        window.history = [
            *dossier.retention.history,
            _retention_snapshot(dossier.retention),
        ]
    if len(window.history) > 100:
        raise ValidationError("retention history exceeds the 100-change limit")
    dossier.retention = window
    return window


def within_retention(window: RetentionWindow, day: str) -> bool:
    """G-0966: True when a declared ISO date falls inside the declared window. True when a declared ISO date falls inside the declared window."""
    if not isinstance(window, RetentionWindow):
        raise ValidationError("window must be a RetentionWindow")
    value = _day(day, "day")
    return bool(window.start and window.end and window.start <= value <= window.end)


def add_dependency(
    dossier: IRDossier,
    *,
    id: str,
    name: str,
    kind: str,
    declared_by_role: str,
    required_by: object = None,
    note: str = "",
) -> OperationalDependency:
    """G-0960: inventory of operational dependencies declared by an admin."""
    record = OperationalDependency(
        id=id,
        name=name,
        kind=kind,
        declared_by_role=declared_by_role,
        required_by=required_by,
        note=note,
    )
    if any(item.id == record.id for item in dossier.dependencies):
        raise ValidationError(f"duplicate dependency id {record.id!r}")
    dossier.dependencies.append(record)
    return record


def add_service_impact(
    dossier: IRDossier,
    *,
    service: str,
    observed_effect: str,
    scope: str,
    declared_by_role: str,
    critical: bool = False,
    systems: object = None,
    databases: object = None,
    providers: object = None,
    evidence_refs: object = None,
) -> ServiceImpact:
    """G-0959/G-0961: impact form and declared critical-service mapping."""
    record = ServiceImpact(
        service=service,
        observed_effect=observed_effect,
        scope=scope,
        declared_by_role=declared_by_role,
        critical=critical,
        systems=systems,
        databases=databases,
        providers=providers,
        evidence_refs=evidence_refs,
    )
    if any(item.service == record.service for item in dossier.service_impacts):
        raise ValidationError(f"duplicate service impact: {record.service!r}")
    dossier.service_impacts.append(record)
    return record


def critical_services(dossier: IRDossier) -> list[ServiceImpact]:
    """G-0961: declared critical services, in insertion order. Declared critical services, in insertion order."""
    if not isinstance(dossier, IRDossier):
        raise ValidationError("dossier must be an IRDossier")
    return [item for item in dossier.service_impacts if item.critical]


def service_dependency_map(dossier: IRDossier) -> dict[str, dict[str, list[str]]]:
    """G-0961: map critical services to systems, databases and providers."""
    return {
        item.service: {
            "systems": list(item.systems),
            "databases": list(item.databases),
            "providers": list(item.providers),
        }
        for item in critical_services(dossier)
    }


def current_status(dossier: IRDossier) -> str:
    """G-0962: the last status appended to the audited board (default: ``declared``). The last status appended to the audited board (default: ``declared``)."""
    if not isinstance(dossier, IRDossier):
        raise ValidationError("dossier must be an IRDossier")
    return dossier.status_changes[-1].to_status if dossier.status_changes else "declared"


def change_status(
    dossier: IRDossier,
    *,
    to_status: str,
    reason: str,
    actor_role: str,
    at: str,
) -> StatusChange:
    """G-0962: append a status change; previous entries are never rewritten."""
    record = StatusChange(
        at=at,
        to_status=to_status,
        from_status=current_status(dossier),
        reason=reason,
        actor_role=actor_role,
    )
    dossier.status_changes.append(record)
    return record


def status_board(dossier: IRDossier) -> list[dict[str, Any]]:
    """G-0962: return an append-only, numbered view of the audited status board. Return an append-only, numbered view of the audited status board."""
    if not isinstance(dossier, IRDossier):
        raise ValidationError("dossier must be an IRDossier")
    return [
        {"sequence": index + 1, **item.to_dict()}
        for index, item in enumerate(dossier.status_changes)
    ]


def add_task(
    dossier: IRDossier,
    *,
    id: str,
    title: str,
    role: str,
    depends_on: object = None,
    blocked_by: object = None,
    note: str = "",
) -> TaskNode:
    """G-0969/G-0970: a task with explicit dependencies and a role, not a person."""
    record = TaskNode(
        id=id,
        title=title,
        role=role,
        depends_on=depends_on,
        blocked_by=blocked_by,
        note=note,
    )
    if any(item.id == record.id for item in dossier.tasks):
        raise ValidationError(f"duplicate task id {record.id!r}")
    dossier.tasks.append(record)
    return record


def assign_role(dossier: IRDossier, task_id: str, role: str) -> TaskNode:
    """G-0970: assign an operational role label to a task; people are never stored. Assign an operational role label to a task; people are never stored."""
    record = _find(dossier, "tasks", task_id, "task_id")
    record.role = _role(role, "role")
    return record


def task_order(dossier: IRDossier) -> list[str]:
    """G-0969: deterministic topological order; cycles and unknown refs fail."""
    if not isinstance(dossier, IRDossier):
        raise ValidationError("dossier must be an IRDossier")
    by_id = {item.id: item for item in dossier.tasks}
    for item in dossier.tasks:
        for name in ("depends_on", "blocked_by"):
            for ref in getattr(item, name):
                if ref not in by_id:
                    raise ValidationError(
                        f"task {item.id!r} {name} references unknown task {ref!r}"
                    )
    order: list[str] = []
    mark: dict[str, int] = {}

    def visit(task_id: str) -> None:
        state = mark.get(task_id, 0)
        if state == 2:
            return
        if state == 1:
            raise ValidationError(f"task dependency cycle at {task_id!r}")
        mark[task_id] = 1
        item = by_id[task_id]
        for ref in (*item.depends_on, *item.blocked_by):
            visit(ref)
        mark[task_id] = 2
        order.append(task_id)

    for item in dossier.tasks:
        visit(item.id)
    return order


def mark_task_done(dossier: IRDossier, task_id: str, done: bool) -> TaskNode:
    """G-0969: record task progress; dependencies are never auto-completed. Record task progress; dependencies are never auto-completed."""
    record = _find(dossier, "tasks", task_id, "task_id")
    record.done = _flag(done, "done", False)
    return record


def ready_tasks(dossier: IRDossier) -> list[TaskNode]:
    """G-0969: tasks whose dependencies and blockers are all declared done. Tasks whose dependencies and blockers are all declared done."""
    if not isinstance(dossier, IRDossier):
        raise ValidationError("dossier must be an IRDossier")
    by_id = {item.id: item for item in dossier.tasks}
    ready = []
    for item in dossier.tasks:
        refs = (*item.depends_on, *item.blocked_by)
        if not item.done and all(
            ref in by_id and by_id[ref].done for ref in refs
        ):
            ready.append(item)
    return ready


def add_statement(
    dossier: IRDossier,
    *,
    id: str,
    kind: str,
    text: str,
    at: str,
    evidence_refs: object = None,
) -> DossierStatement:
    """G-0972: add a fact, hypothesis, risk or decision to its own section."""
    record = DossierStatement(
        id=id,
        kind=kind,
        text=text,
        at=at,
        evidence_refs=evidence_refs,
    )
    if any(item.id == record.id for item in dossier.statements):
        raise ValidationError(f"duplicate statement id {record.id!r}")
    dossier.statements.append(record)
    return record


def add_impact_assessment(
    dossier: IRDossier,
    *,
    id: str,
    service: str,
    availability: str,
    integrity: str,
    confidentiality: str,
    justification: str,
    evidence_refs: object = None,
) -> ImpactAssessment:
    """G-0973: declared CIA ratings with a mandatory written justification."""
    record = ImpactAssessment(
        id=id,
        service=service,
        availability=availability,
        integrity=integrity,
        confidentiality=confidentiality,
        justification=justification,
        evidence_refs=evidence_refs,
    )
    if any(item.id == record.id for item in dossier.impact_assessments):
        raise ValidationError(f"duplicate assessment id {record.id!r}")
    dossier.impact_assessments.append(record)
    return record


def isolate_service(
    dossier: IRDossier,
    *,
    id: str,
    service: str,
    at: str,
    reason: str,
    reversal_criteria: str,
) -> Isolation:
    """G-0974: record an administrator's isolation decision; never isolate."""
    record = Isolation(
        id=id,
        service=service,
        decided_by_role="administrator",
        at=at,
        reason=reason,
        reversal_criteria=reversal_criteria,
    )
    if any(item.id == record.id for item in dossier.isolations):
        raise ValidationError(f"duplicate isolation id {record.id!r}")
    dossier.isolations.append(record)
    return record


def restore_isolation(dossier: IRDossier, isolation_id: str, *, at: str) -> Isolation:
    """G-0974: record that a previously isolated service was declared restored. Record that a previously isolated service was declared restored."""
    record = _find(dossier, "isolations", isolation_id, "isolation_id")
    restored = _at(at, "restored_at")
    if restored < record.at:
        raise ValidationError("restored_at must not precede the isolation declaration")
    if record.restored_at and restored < record.restored_at:
        raise ValidationError("restored_at must not precede the previous declaration")
    record.restored_at = restored
    return record


def active_isolations(dossier: IRDossier) -> list[Isolation]:
    """G-0974: isolations without a declared restoration timestamp. Isolations without a declared restoration timestamp."""
    if not isinstance(dossier, IRDossier):
        raise ValidationError("dossier must be an IRDossier")
    return [item for item in dossier.isolations if not item.restored_at]


def record_restore(
    dossier: IRDossier,
    *,
    id: str,
    backup_ref: str,
    validation_ref: str,
    at: str,
    performed_by_role: str,
    outcome: str = "declared_success",
    note: str = "",
) -> RestoreEvent:
    """G-0975: register a restore event tied to validation evidence."""
    record = RestoreEvent(
        id=id,
        backup_ref=backup_ref,
        validation_ref=validation_ref,
        at=at,
        performed_by_role=performed_by_role,
        outcome=outcome,
        note=note,
    )
    if any(item.id == record.id for item in dossier.restore_events):
        raise ValidationError(f"duplicate restore event id {record.id!r}")
    dossier.restore_events.append(record)
    return record


def verify_restore_event(event: RestoreEvent) -> bool:
    """G-0975: check that a restore event has both a backup and a validation reference. Check that a restore event has both a backup and a validation reference."""
    if not isinstance(event, RestoreEvent):
        raise ValidationError("event must be a RestoreEvent")
    return bool(event.backup_ref and event.validation_ref and event.outcome != "unknown")


def situation_update(dossier: IRDossier) -> str:
    """G-0971: a status note built only from facts and completed tasks.

    Lines are deterministic: no clock, no inference, no external lookup.
    Hypotheses, risks and pending tasks never appear as confirmed facts.
    """
    if not isinstance(dossier, IRDossier):
        raise ValidationError("dossier must be an IRDossier")
    facts = [item for item in dossier.statements if item.kind == "fact"]
    done = [item for item in dossier.tasks if item.done]
    by_id = {item.id: item for item in dossier.tasks}
    blocked = [
        item
        for item in dossier.tasks
        if not item.done
        and any(
            ref not in by_id or not by_id[ref].done
            for ref in (*item.depends_on, *item.blocked_by)
        )
    ]
    lines = [
        f"Incidente {dossier.incident_id}: {dossier.title}",
        f"Status declarado: {current_status(dossier)}",
        "Fatos confirmados (declarados):",
    ]
    if facts:
        lines.extend(f"- {item.text}" for item in facts)
    else:
        lines.append("- nenhum fato confirmado declarado")
    lines.append("Tarefas concluídas:")
    if done:
        lines.extend(f"- {item.id}: {item.title}" for item in done)
    else:
        lines.append("- nenhuma tarefa concluída")
    lines.append("Tarefas com dependências ou bloqueios em aberto:")
    if blocked:
        for item in blocked:
            refs = [*item.depends_on, *item.blocked_by]
            lines.append(f"- {item.id}: depende de/está bloqueada por {', '.join(refs)}")
    else:
        lines.append("- nenhuma")
    return "\n".join(lines)


def render_report(dossier: IRDossier) -> str:
    """G-0972: render facts, hypotheses, risks and decisions in separate blocks."""
    if not isinstance(dossier, IRDossier):
        raise ValidationError("dossier must be an IRDossier")
    labels = {
        "fact": "Fatos",
        "hypothesis": "Hipóteses",
        "risk": "Riscos",
        "decision": "Decisões",
    }
    lines = [f"Relatório de incidente — {dossier.incident_id}: {dossier.title}"]
    for kind, label in labels.items():
        lines.append(f"## {label}")
        items = [item for item in dossier.statements if item.kind == kind]
        if items:
            for item in items:
                suffix = (
                    f" [referências: {', '.join(item.evidence_refs)}]"
                    if item.evidence_refs
                    else ""
                )
                lines.append(f"- {item.text}{suffix}")
        else:
            lines.append("- nada declarado")
    return "\n".join(lines)


Dependency = OperationalDependency  # compat alias for the pre-disambiguation name
Statement = DossierStatement  # compat alias for the pre-disambiguation name

__all__ = [
    "ACTION_OUTCOMES",
    "COLLECTION_TEMPLATES",
    "DECISION_KINDS",
    "DECISION_OUTCOMES",
    "DEPENDENCY_KINDS",
    "DISPOSITION_OUTCOMES",
    "FORMAT",
    "RATINGS",
    "RESTORE_OUTCOMES",
    "ROLES",
    "SOURCE_KINDS",
    "STATEMENT_KINDS",
    "STATUSES",
    "VERSION",
    "AcquisitionStep",
    "AuthorizedAction",
    "ChecklistItem",
    "Decision",
    "OperationalDependency", "Dependency",
    "EvidenceSource",
    "FailedAttempt",
    "IRDossier",
    "ImpactAssessment",
    "Isolation",
    "LogSource",
    "RecommendationDisposition",
    "Record",
    "RestoreEvent",
    "RetentionWindow",
    "ServiceImpact",
    "DossierStatement", "Statement",
    "StatusChange",
    "TaskNode",
    "acquisition_summary",
    "active_isolations",
    "add_action",
    "add_dependency",
    "add_decision",
    "add_evidence_source",
    "add_impact_assessment",
    "add_log_source",
    "add_service_impact",
    "add_statement",
    "add_task",
    "assign_role",
    "build_collection_checklist",
    "change_status",
    "critical_services",
    "current_status",
    "decline_recommendation",
    "isolate_service",
    "log_preservation_checklist",
    "mark_collected",
    "mark_log_preserved",
    "mark_task_done",
    "plan_acquisition_order",
    "preservation_gate",
    "ready_tasks",
    "record_failed_attempt",
    "record_restore",
    "render_report",
    "restore_isolation",
    "service_dependency_map",
    "set_retention_window",
    "situation_update",
    "status_board",
    "task_order",
    "uncollected_sources",
    "update_checklist_item",
    "verify_restore_event",
    "within_retention",
]
