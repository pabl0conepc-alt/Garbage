"""G-0951..G-0953: declared incident records and a local IR checklist (area 20).

This is a data model only. It never contacts a system, runs a command, changes
a case or starts a response: the incident records what the operator declared
(category, scope, impact) and how confident the declaration is (confirmed,
suspected or exercise), and the checklist is a local working document with six
phases. ``build_checklist`` materialises the steps and ``update_step`` records
progress and operator notes. Nothing in this module performs an action against
a host, account or network.
"""

from __future__ import annotations

import copy
import json
from dataclasses import dataclass, field
from typing import Any

from .errors import ValidationError
from .validation import JsonRecordMixin, choice, clean_text

FORMAT = "garbage-incident"
VERSION = 1

CLASSIFICATIONS = ("confirmed", "suspected", "exercise")
IR_PHASES = (
    "preparation",
    "detection",
    "analysis",
    "containment",
    "eradication",
    "recovery",
)
PHASE_LABELS = {
    "preparation": "Preparação",
    "detection": "Detecção",
    "analysis": "Análise",
    "containment": "Contenção",
    "eradication": "Erradicação",
    "recovery": "Recuperação",
}

# Local reminders for the operator, not instructions executed by the software.
_STEP_TEMPLATES: dict[str, tuple[tuple[str, str], ...]] = {
    "preparation": (
        ("scope", "Registrar o escopo declarado e os limites da análise"),
        ("contacts", "Listar contatos internos e critérios de escalonamento"),
        ("evidence-plan", "Definir o que será registrado como evidência"),
    ),
    "detection": (
        ("signals", "Registrar os sinais que motivaram a abertura do incidente"),
        ("sources", "Listar as fontes consultadas e o horário de cada uma"),
        ("first-seen", "Registrar a primeira observação conhecida"),
    ),
    "analysis": (
        ("timeline", "Revisar a linha do tempo e horários inconsistentes"),
        ("hypotheses", "Registrar hipóteses e o que não foi confirmado"),
        ("impact", "Revisar o impacto declarado"),
    ),
    "containment": (
        ("options", "Documentar as opções de contenção consideradas"),
        ("decision", "Registrar a decisão tomada e por quem"),
    ),
    "eradication": (
        ("root-cause", "Registrar a causa raiz identificada"),
        ("verification", "Registrar como a remoção foi verificada"),
    ),
    "recovery": (
        ("restore", "Registrar o que foi restaurado e quando"),
        ("follow-up", "Registrar o que será acompanhado após o retorno"),
        ("lessons", "Registrar lições aprendidas e pendências"),
    ),
}

_KEEP = object()


def _normalize_timeline(value: object) -> list[dict[str, Any]]:
    if value is None:
        return []
    if not isinstance(value, (list, tuple)):
        raise ValidationError("timeline must be a list")
    entries: list[dict[str, Any]] = []
    for index, item in enumerate(value):
        if isinstance(item, str):
            entries.append(
                {
                    "at": "",
                    "summary": clean_text(
                        item, f"timeline[{index}]", max_length=4000, required=True
                    ),
                }
            )
        elif isinstance(item, dict):
            entry = copy.deepcopy(item)
            for key, limit in (("at", 100), ("summary", 4000), ("source", 1000)):
                if key in entry:
                    entry[key] = clean_text(
                        entry[key], f"timeline[{index}].{key}", max_length=limit
                    )
            entries.append(entry)
        else:
            raise ValidationError(f"timeline[{index}] must be a dict or a string")
    return entries


def _normalize_refs(value: object) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, (list, tuple)):
        raise ValidationError("evidence_refs must be a list")
    return [
        clean_text(ref, f"evidence_refs[{index}]", max_length=2000, required=True)
        for index, ref in enumerate(value)
    ]


def _normalize_step(value: object) -> dict[str, Any]:
    """Validate a step and update it in place, keeping caller references live."""
    if not isinstance(value, dict):
        raise ValidationError("checklist steps must be dicts")
    value["id"] = clean_text(value.get("id"), "step id", max_length=100, required=True)
    value["title"] = clean_text(
        value.get("title", ""), "step title", max_length=300
    )
    done = value.get("done", False)
    if not isinstance(done, bool):
        raise ValidationError("step done must be a boolean")
    value["done"] = done
    value["note"] = clean_text(value.get("note", ""), "step note", max_length=4000)
    return value


@dataclass
class Incident(JsonRecordMixin):
    """G-0951/G-0952: a declared incident. All text comes from the operator.

    ``category``, ``scope`` and ``impact`` (G-0951) are declarations, not
    measurements. ``classification`` (G-0952) separates a confirmed incident
    from a suspected one and from a simulated exercise. ``timeline`` holds
    JSON-friendly entries, ``evidence_refs`` holds local references and
    ``checklist`` is built on demand. A declared incident. All text is operator-supplied; nothing is inferred.

    ``category``, ``scope`` and ``impact`` are declarations, not measurements.
    ``classification`` separates a confirmed incident from a suspected one and
    from a simulated exercise. ``timeline`` holds JSON-friendly entries and
    ``evidence_refs`` holds local references; ``checklist`` is built on demand."""

    id: str
    title: str
    category: str
    scope: str
    impact: str
    classification: str = "suspected"
    timeline: list[dict[str, Any]] = field(default_factory=list)
    evidence_refs: list[str] = field(default_factory=list)
    checklist: dict[str, list[dict[str, Any]]] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.id = clean_text(self.id, "id", max_length=200, required=True)
        self.title = clean_text(self.title, "title", max_length=300, required=True)
        self.category = clean_text(
            self.category, "category", max_length=200, required=True
        )
        self.scope = clean_text(self.scope, "scope", max_length=2000, required=True)
        self.impact = clean_text(self.impact, "impact", max_length=2000, required=True)
        self.classification = choice(
            self.classification, CLASSIFICATIONS, "classification"
        )
        self.timeline = _normalize_timeline(self.timeline)
        self.evidence_refs = _normalize_refs(self.evidence_refs)
        build_checklist(self)

    def to_dict(self) -> dict[str, Any]:
        """A plain, JSON-friendly snapshot of every declared field."""
        return {
            "format": FORMAT,
            "version": VERSION,
            "id": self.id,
            "title": self.title,
            "category": self.category,
            "scope": self.scope,
            "impact": self.impact,
            "classification": self.classification,
            "timeline": copy.deepcopy(self.timeline),
            "evidence_refs": list(self.evidence_refs),
            "checklist": copy.deepcopy(self.checklist),
        }

    def to_json(self) -> str:
        """Serialise the incident, including checklist progress and notes."""
        return super().to_json()

    @classmethod
    def from_json(cls, raw: str | bytes | dict[str, Any]) -> Incident:
        """Load an incident from JSON text (or an already-decoded mapping)."""
        if isinstance(raw, (str, bytes, bytearray)):
            try:
                data = json.loads(raw)
            except (ValueError, UnicodeDecodeError) as exc:
                raise ValidationError("invalid incident JSON") from exc
        elif isinstance(raw, dict):
            data = raw
        else:
            raise ValidationError("incident JSON must be text or a dict")
        if not isinstance(data, dict):
            raise ValidationError("incident JSON must contain an object")
        if data.get("format", FORMAT) != FORMAT:
            raise ValidationError(f"unsupported incident format: {data.get('format')}")
        if data.get("version", VERSION) != VERSION:
            raise ValidationError(f"unsupported incident version: {data.get('version')}")
        return cls(
            id=data.get("id"),
            title=data.get("title"),
            category=data.get("category"),
            scope=data.get("scope"),
            impact=data.get("impact"),
            classification=data.get("classification", "suspected"),
            timeline=data.get("timeline", []),
            evidence_refs=data.get("evidence_refs", []),
            checklist=copy.deepcopy(data.get("checklist", {})),
        )


def build_checklist(incident: Incident) -> dict[str, list[dict[str, Any]]]:
    """G-0953: return the incident's live checklist, materialising missing steps.

    Calling it repeatedly is safe: existing ``done`` flags and operator notes
    are kept, and templates are deep-copied so two incidents never share
    mutable state. Extra steps added by the operator are kept as well. Return the incident's live checklist, materialising missing steps.

    Calling it repeatedly is safe: existing ``done`` flags and operator notes
    are kept, and templates are deep-copied so two incidents never share
    mutable state. Extra steps added by the operator are kept as well."""
    if not isinstance(incident, Incident):
        raise ValidationError("incident must be an Incident")
    checklist = incident.checklist
    if checklist is None:
        checklist = {}
        incident.checklist = checklist
    if not isinstance(checklist, dict):
        raise ValidationError("checklist must be a dict")
    for phase in list(checklist):
        if phase not in IR_PHASES:
            del checklist[phase]
    for phase in IR_PHASES:
        raw_steps = checklist.get(phase)
        if raw_steps is None:
            raw_steps = []
            checklist[phase] = raw_steps
        elif isinstance(raw_steps, tuple):
            raw_steps = list(raw_steps)
            checklist[phase] = raw_steps
        if not isinstance(raw_steps, list):
            raise ValidationError(f"checklist[{phase}] must be a list")
        seen: set[str] = set()
        for step in raw_steps:
            _normalize_step(step)
            if step["id"] in seen:
                raise ValidationError(f"duplicate step id {step['id']!r} in {phase}")
            seen.add(step["id"])
        for step_id, title in _STEP_TEMPLATES[phase]:
            if step_id not in seen:
                raw_steps.append(
                    {"id": step_id, "title": title, "done": False, "note": ""}
                )
    return checklist


def update_step(
    incident: Incident,
    phase: str,
    step_id: str,
    done: bool,
    note: object = _KEEP,
) -> dict[str, Any]:
    """G-0953: mark a checklist step done/not done and write an operator note.

    ``note`` is optional: omitting it (or passing ``None``) keeps the existing
    note. An explicit string replaces it, and ``""`` clears it. The returned
    step is the same object stored in ``incident.checklist``. Mark a checklist step done/not done and write an operator note.

    ``note`` is optional: omitting it (or passing ``None``) keeps the existing
    note. An explicit string replaces it, and ``""`` clears it. The returned
    step is the same object stored in ``incident.checklist``."""
    if phase not in IR_PHASES:
        raise ValidationError(
            f"phase must be one of: {', '.join(IR_PHASES)}"
        )
    if not isinstance(done, bool):
        raise ValidationError("done must be a boolean")
    step_id = clean_text(step_id, "step_id", max_length=100, required=True)
    checklist = build_checklist(incident)
    for step in checklist[phase]:
        if step["id"] == step_id:
            step["done"] = done
            if note is not _KEEP and note is not None:
                step["note"] = clean_text(note, "note", max_length=4000)
            return step
    raise ValidationError(f"step {step_id!r} does not exist in phase {phase}")
