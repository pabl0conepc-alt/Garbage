"""Headless operator workbench: analysis productivity primitives.

Covers catalog area 23, range G-1118..G-1133, at the *logic* layer:

* G-1118 - analysis snippets with variables and required fields
* G-1119 - report templates keyed by technical exam type
* G-1120 - resizable result panes with saved dimensions
* G-1121 - focus mode that hides secondary navigation without losing context
* G-1127 - font scale independent from interface density
* G-1128 - operator-configurable result columns
* G-1129 - filters and sorts saved per table/artifact type
* G-1130 - comparison of active filters across two screens
* G-1131 - multi-row selection with common-field summary
* G-1132 - cell copy with configurable format and source indication
* G-1133 - table export restricted to visible columns

The ideas G-1122..G-1126 and G-1134 are already implemented in the frontend
(``web/app.js``, ``web/keyboard.js``, ``web/a11y.js``/``a11y.css``,
``web/print.css``) and are deliberately not duplicated here.

This module is a pure, offline, standard-library-only layer. It opens no
network connection, starts no process, imports no application module, reads no
case database and contains no personal data. Persistence is an explicit JSON
file chosen by the caller; nothing is written implicitly. It does not render
UI, define colors or change any public API: callers may use the returned
values to drive an interface, but the module itself is inert data processing.

Non-goals: evaluating operator-supplied expressions (snippet variables are
substituted as text, never executed), inferring identities, contacting
services, rewriting the existing frontend, and drawing or styling controls.
"""

from __future__ import annotations

import csv
import hashlib
import json
import os
import re
import tempfile
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from io import StringIO
from pathlib import Path
from typing import Any, Sequence

VERSION = "1.0.0"
STATE_VERSION = 1
MAX_TEXT = 20_000
MAX_CELL = 4_000
MAX_LABEL = 200
MAX_ROWS = 5_000
MAX_COLUMNS = 100
MAX_FILE_BYTES = 1_000_000
MIN_PANE_SHARE = 50  # 50 thousandths = 5% of the available width
FONT_SCALES = (85, 100, 115, 130, 150)
DENSITIES = ("comfortable", "compact")

_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_VARIABLE = re.compile(r"\{\{\s*([A-Za-z_][A-Za-z0-9_.-]*)\s*\}\}")
_FILTER_OPS = (
    "eq", "ne", "contains", "startswith", "endswith", "gt", "gte", "lt", "lte", "in",
)
_ROLES = ("navigation", "content", "context", "status")
_COPY_FORMATS = ("raw", "json", "tsv", "quoted", "markdown")


# ---------------------------------------------------------------------------
# Small shared primitives (validation, canonical digests, local JSON files)
# ---------------------------------------------------------------------------

def _text(value: Any, label: str, *, limit: int = MAX_TEXT, required: bool = False) -> str:
    if not isinstance(value, str):
        raise TypeError(f"{label} must be a string")
    result = _CONTROL.sub(" ", value).strip()
    if required and not result:
        raise ValueError(f"{label} is required")
    if len(result) > limit:
        raise ValueError(f"{label} exceeds {limit} characters")
    return result


def _identifier(value: Any, label: str) -> str:
    if not isinstance(value, str):
        raise TypeError(f"{label} must be a string")
    result = value.strip()
    if not _ID.fullmatch(result):
        raise ValueError(f"{label} must be a short identifier (letters, digits, . _ -)")
    return result


def _canonical(payload: Any) -> str:
    return json.dumps(
        payload, sort_keys=True, ensure_ascii=False, separators=(",", ":"), default=str
    )


def _digest(payload: Any) -> str:
    return hashlib.sha256(_canonical(payload).encode("utf-8")).hexdigest()


def _as_text(value: Any) -> str:
    """Render a scalar as inert text; containers become canonical JSON."""
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    return _canonical(value)


def _integer(value: Any, label: str, *, minimum: int, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{label} must be an integer")
    if not minimum <= value <= maximum:
        raise ValueError(f"{label} must be between {minimum} and {maximum}")
    return value


def _tuple_of(value: Any, label: str, convert: Any) -> tuple[Any, ...]:
    if isinstance(value, (str, bytes)) or not isinstance(value, Iterable):
        raise TypeError(f"{label} must be a sequence")
    return tuple(convert(item) for item in value)


def _write_state(path: str | Path, kind: str, body: dict[str, Any]) -> None:
    """Atomically write a versioned, digest-sealed local JSON state file."""
    target = Path(path)
    if target.is_dir():
        raise ValueError("state path must name a file")
    parent = target.parent
    parent.mkdir(parents=True, exist_ok=True)
    payload: dict[str, Any] = {"version": STATE_VERSION, "kind": kind, **body}
    payload["digest"] = _digest(payload)
    text = json.dumps(payload, sort_keys=True, ensure_ascii=False, indent=2) + "\n"
    handle_fd, temporary = tempfile.mkstemp(
        prefix=target.name + ".", suffix=".tmp", dir=str(parent)
    )
    try:
        with os.fdopen(handle_fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, target)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def _read_state(path: str | Path, kind: str) -> dict[str, Any] | None:
    """Read a state file; corrupt/foreign/oversized files are treated as absent."""
    target = Path(path)
    try:
        if not target.is_file() or target.stat().st_size > MAX_FILE_BYTES:
            return None
        payload = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, ValueError, UnicodeError):
        return None
    if not isinstance(payload, dict):
        return None
    if payload.get("version") != STATE_VERSION or payload.get("kind") != kind:
        return None
    unsigned = {key: value for key, value in payload.items() if key != "digest"}
    if _digest(unsigned) != payload.get("digest"):
        return None
    return payload


# ---------------------------------------------------------------------------
# G-1118 - analysis snippets with variables and required fields
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class SnippetVariable:
    """One declared ``{{name}}`` placeholder of an analysis snippet."""

    name: str
    label: str = ""
    required: bool = True
    default: str = ""
    allowed: tuple[str, ...] = ()
    max_chars: int = MAX_CELL

    def __post_init__(self) -> None:
        object.__setattr__(self, "name", _identifier(self.name, "variable name"))
        label = _text(self.label, "label", limit=MAX_LABEL) or self.name
        object.__setattr__(self, "label", label)
        if not isinstance(self.required, bool):
            raise TypeError("required must be a boolean")
        limit = _integer(self.max_chars, "max_chars", minimum=1, maximum=MAX_TEXT)
        object.__setattr__(self, "max_chars", limit)
        default = _text(self.default, "default", limit=limit)
        if self.required and default:
            raise ValueError("a required variable cannot have a default value")
        object.__setattr__(self, "default", default)
        allowed = _tuple_of(self.allowed, "allowed", lambda item: _text(item, "allowed value", limit=limit, required=True))
        if len(set(allowed)) != len(allowed):
            raise ValueError("allowed values must be unique")
        object.__setattr__(self, "allowed", allowed)
        if allowed and default and default not in allowed:
            raise ValueError("default must be one of the allowed values")


@dataclass(frozen=True)
class AnalysisSnippet:
    """Inert text template; ``{{name}}`` placeholders are declared variables."""

    id: str
    title: str
    body: str
    variables: tuple[SnippetVariable, ...] = ()
    exam_types: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "id", _identifier(self.id, "snippet id"))
        object.__setattr__(self, "title", _text(self.title, "title", limit=MAX_LABEL, required=True))
        object.__setattr__(self, "body", _text(self.body, "body", required=True))
        variables = _tuple_of(self.variables, "variables", lambda item: item)
        if any(not isinstance(item, SnippetVariable) for item in variables):
            raise TypeError("variables must contain SnippetVariable instances")
        names = [variable.name for variable in variables]
        if len(set(names)) != len(names):
            raise ValueError("variable names must be unique")
        object.__setattr__(self, "variables", variables)
        exam_types = _tuple_of(self.exam_types, "exam_types", lambda item: _identifier(item, "exam type"))
        object.__setattr__(self, "exam_types", tuple(dict.fromkeys(exam_types)))


def snippet_placeholders(snippet: AnalysisSnippet) -> tuple[str, ...]:
    """Return placeholder names in order of first appearance."""
    return tuple(dict.fromkeys(_VARIABLE.findall(snippet.body)))


def validate_snippet(snippet: AnalysisSnippet) -> tuple[str, ...]:
    """Report cross-reference problems that construction alone cannot see."""
    if not isinstance(snippet, AnalysisSnippet):
        raise TypeError("snippet must be an AnalysisSnippet")
    issues: list[str] = []
    placeholders = set(snippet_placeholders(snippet))
    declared = {variable.name for variable in snippet.variables}
    for name in sorted(placeholders - declared):
        issues.append(f"undeclared variable: {name}")
    for name in sorted(declared - placeholders):
        issues.append(f"unused variable: {name}")
    for variable in snippet.variables:
        if variable.allowed and variable.default and variable.default not in variable.allowed:
            issues.append(f"invalid default for {variable.name}")
    return tuple(issues)


@dataclass(frozen=True)
class RenderedSnippet:
    snippet_id: str
    text: str
    used: dict[str, str] = field(default_factory=dict)
    missing: tuple[str, ...] = ()
    unknown: tuple[str, ...] = ()
    digest: str = ""

    def annotated(self) -> str:
        return f"[source: snippet:{self.snippet_id}] {self.text}"


def render_snippet(
    snippet: AnalysisSnippet,
    values: Mapping[str, Any],
    *,
    strict: bool = False,
) -> RenderedSnippet:
    """Substitute declared variables as text; never evaluate their content."""
    if not isinstance(snippet, AnalysisSnippet):
        raise TypeError("snippet must be an AnalysisSnippet")
    if not isinstance(values, Mapping):
        raise TypeError("values must be a mapping")
    declared = {variable.name for variable in snippet.variables}
    unknown = tuple(sorted(str(key) for key in values if key not in declared))
    used: dict[str, str] = {}
    missing: list[str] = []
    for variable in snippet.variables:
        raw = _as_text(values.get(variable.name))
        value = _text(raw, variable.name, limit=variable.max_chars) or variable.default
        if variable.allowed and value and value not in variable.allowed:
            raise ValueError(f"{variable.name} must be one of {', '.join(variable.allowed)}")
        if not value and variable.required:
            missing.append(variable.name)
            continue
        used[variable.name] = value
    if strict and missing:
        raise ValueError("missing required fields: " + ", ".join(missing))
    text = _VARIABLE.sub(lambda match: used.get(match.group(1), match.group(0)), snippet.body)
    return RenderedSnippet(
        snippet_id=snippet.id,
        text=text,
        used=used,
        missing=tuple(missing),
        unknown=unknown,
        digest=_digest({"snippet": snippet.id, "used": used, "text": text}),
    )


class SnippetLibrary:
    """In-memory registry of snippets; no file or network access."""

    def __init__(self, snippets: Sequence[AnalysisSnippet] = ()) -> None:
        self._items: dict[str, AnalysisSnippet] = {}
        for snippet in snippets:
            self.add(snippet)

    def add(self, snippet: AnalysisSnippet) -> None:
        issues = validate_snippet(snippet)
        if issues:
            raise ValueError("; ".join(issues))
        if snippet.id in self._items:
            raise ValueError(f"duplicate snippet id: {snippet.id}")
        self._items[snippet.id] = snippet

    def get(self, snippet_id: str) -> AnalysisSnippet | None:
        return self._items.get(snippet_id)

    def list(self) -> tuple[AnalysisSnippet, ...]:
        return tuple(sorted(self._items.values(), key=lambda item: item.id))

    def for_exam(self, exam_type: str) -> tuple[AnalysisSnippet, ...]:
        wanted = _identifier(exam_type, "exam type")
        return tuple(
            snippet for snippet in self.list()
            if not snippet.exam_types or wanted in snippet.exam_types
        )

    def render(self, snippet_id: str, values: Mapping[str, Any], *, strict: bool = False) -> RenderedSnippet:
        snippet = self.get(snippet_id)
        if snippet is None:
            raise KeyError(f"unknown snippet: {snippet_id}")
        return render_snippet(snippet, values, strict=strict)

    def validate_all(self) -> dict[str, tuple[str, ...]]:
        return {key: validate_snippet(value) for key, value in sorted(self._items.items())}


BUILTIN_SNIPPETS = (
    AnalysisSnippet(
        id="hash-summary",
        title="Resumo de hash",
        body=(
            "Artefato: {{artifact}}\n"
            "SHA-256: {{sha256}}\n"
            "Tamanho: {{size}} bytes\n"
            "Origem: {{source}}"
        ),
        variables=(
            SnippetVariable("artifact", "Artefato"),
            SnippetVariable("sha256", "SHA-256"),
            SnippetVariable("size", "Tamanho"),
            SnippetVariable("source", "Origem"),
        ),
        exam_types=("file-hash", "memory-image", "mobile-backup", "document-metadata"),
    ),
    AnalysisSnippet(
        id="timeline-note",
        title="Nota de intervalo",
        body=(
            "Intervalo: {{window}}\n"
            "Fonte: {{source}}\n"
            "Achado: {{finding}}\n"
            "Limitacao: {{limitation}}"
        ),
        variables=(
            SnippetVariable("window", "Intervalo"),
            SnippetVariable("source", "Fonte"),
            SnippetVariable("finding", "Achado"),
            SnippetVariable("limitation", "Limitação", required=False, default="nao declarada"),
        ),
        exam_types=("windows-event-log", "network-capture"),
    ),
    AnalysisSnippet(
        id="exam-conclusion",
        title="Conclusão de exame",
        body=(
            "Exame {{exam_type}} sobre {{artifact}}.\n"
            "Resultado: {{result}}.\n"
            "Limitacoes: {{limitations}}."
        ),
        variables=(
            SnippetVariable("exam_type", "Tipo de exame"),
            SnippetVariable("artifact", "Artefato"),
            SnippetVariable("result", "Resultado"),
            SnippetVariable("limitations", "Limitações", required=False, default="ver secao propria"),
        ),
    ),
)


# ---------------------------------------------------------------------------
# G-1119 - report templates by technical exam type
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class ReportSectionSpec:
    id: str
    heading: str
    fields: tuple[str, ...] = ()
    snippet_id: str | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "id", _identifier(self.id, "section id"))
        object.__setattr__(self, "heading", _text(self.heading, "heading", limit=MAX_LABEL, required=True))
        fields = _tuple_of(self.fields, "fields", lambda item: _identifier(item, "field"))
        if len(set(fields)) != len(fields):
            raise ValueError("section fields must be unique")
        object.__setattr__(self, "fields", fields)
        snippet_id = self.snippet_id
        if snippet_id is not None:
            snippet_id = _identifier(snippet_id, "snippet id")
        object.__setattr__(self, "snippet_id", snippet_id)


@dataclass(frozen=True)
class ExamTemplate:
    id: str
    exam_type: str
    title: str
    sections: tuple[ReportSectionSpec, ...]
    required_fields: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "id", _identifier(self.id, "template id"))
        object.__setattr__(self, "exam_type", _identifier(self.exam_type, "exam type"))
        object.__setattr__(self, "title", _text(self.title, "title", limit=MAX_LABEL, required=True))
        sections = _tuple_of(self.sections, "sections", lambda item: item)
        if not sections:
            raise ValueError("a template needs at least one section")
        if any(not isinstance(item, ReportSectionSpec) for item in sections):
            raise TypeError("sections must contain ReportSectionSpec instances")
        ids = [section.id for section in sections]
        if len(set(ids)) != len(ids):
            raise ValueError("section ids must be unique")
        object.__setattr__(self, "sections", sections)
        required = _tuple_of(self.required_fields, "required_fields", lambda item: _identifier(item, "required field"))
        object.__setattr__(self, "required_fields", tuple(dict.fromkeys(required)))


def validate_template(template: ExamTemplate, snippets: SnippetLibrary | None = None) -> tuple[str, ...]:
    if not isinstance(template, ExamTemplate):
        raise TypeError("template must be an ExamTemplate")
    issues: list[str] = []
    known = {name for section in template.sections for name in section.fields}
    if snippets is not None:
        for section in template.sections:
            if section.snippet_id and snippets.get(section.snippet_id) is None:
                issues.append(f"unknown snippet: {section.snippet_id}")
            if section.snippet_id and snippets.get(section.snippet_id) is not None:
                known.update(variable.name for variable in snippets.get(section.snippet_id).variables)
    for name in template.required_fields:
        if name not in known:
            issues.append(f"required field never rendered: {name}")
    return tuple(issues)


def _inline(value: Any) -> str:
    return _as_text(value).replace("\r", " ").replace("\n", " ").replace("|", "\\|").strip()


@dataclass(frozen=True)
class ExamReport:
    template_id: str
    exam_type: str
    title: str
    lines: tuple[str, ...]
    markdown: str
    missing: tuple[str, ...]
    digest: str = ""


def render_exam_report(
    template: ExamTemplate,
    values: Mapping[str, Any],
    *,
    snippets: SnippetLibrary | None = None,
    strict: bool = False,
) -> ExamReport:
    """Render one deterministic Markdown report for a technical exam type."""
    if not isinstance(template, ExamTemplate):
        raise TypeError("template must be an ExamTemplate")
    if not isinstance(values, Mapping):
        raise TypeError("values must be a mapping")
    missing = [
        name for name in template.required_fields
        if not _text(_as_text(values.get(name)), name, limit=MAX_CELL)
    ]
    if strict and missing:
        raise ValueError("missing required fields: " + ", ".join(missing))
    lines: list[str] = [f"# {template.title}", ""]
    for section in template.sections:
        lines.append(f"## {section.heading}")
        for name in section.fields:
            raw = _text(_as_text(values.get(name)), name, limit=MAX_CELL)
            lines.append(f"- {name}: {_inline(raw) if raw else '(not recorded)'}")
        if section.snippet_id and snippets is not None:
            snippet = snippets.get(section.snippet_id)
            if snippet is not None:
                # Snippet values are report text: flatten newlines and escape
                # pipes before substitution so a value cannot add Markdown
                # structure that the section fields already refuse.
                snippet_values = {key: _inline(_as_text(value)) for key, value in values.items()}
                rendered = render_snippet(snippet, snippet_values)
                if rendered.text:
                    lines.extend(("", rendered.text))
                for name in rendered.missing:
                    if name not in missing:
                        missing.append(name)
        lines.append("")
    markdown = "\n".join(lines).rstrip() + "\n"
    return ExamReport(
        template_id=template.id,
        exam_type=template.exam_type,
        title=template.title,
        lines=tuple(lines),
        markdown=markdown,
        missing=tuple(missing),
        digest=_digest({"template": template.id, "values": _canonical(values), "markdown": markdown}),
    )


BUILTIN_EXAM_TEMPLATES = (
    ExamTemplate(
        id="exam-file-hash", exam_type="file-hash", title="Exame de hash de arquivo",
        required_fields=("artifact", "sha256"),
        sections=(
            ReportSectionSpec("scope", "Escopo", ("artifact", "source", "method")),
            ReportSectionSpec("result", "Resultado", ("sha256", "size")),
            ReportSectionSpec("limits", "Limitações", ("limitations",), "hash-summary"),
        ),
    ),
    ExamTemplate(
        id="exam-windows-event", exam_type="windows-event-log", title="Exame de eventos do Windows",
        required_fields=("source", "finding"),
        sections=(
            ReportSectionSpec("scope", "Escopo", ("source", "window", "channel")),
            ReportSectionSpec("result", "Resultado", ("finding", "count")),
            ReportSectionSpec("limits", "Limitações", ("limitation",), "timeline-note"),
        ),
    ),
    ExamTemplate(
        id="exam-network-capture", exam_type="network-capture", title="Exame de captura de rede",
        required_fields=("source", "finding"),
        sections=(
            ReportSectionSpec("scope", "Escopo", ("source", "window", "protocol")),
            ReportSectionSpec("result", "Resultado", ("finding", "count")),
            ReportSectionSpec("limits", "Limitações", ("limitation",), "timeline-note"),
        ),
    ),
    ExamTemplate(
        id="exam-memory-image", exam_type="memory-image", title="Exame de imagem de memória",
        required_fields=("artifact", "finding"),
        sections=(
            ReportSectionSpec("scope", "Escopo", ("artifact", "source", "method")),
            ReportSectionSpec("result", "Resultado", ("finding", "count")),
            ReportSectionSpec("limits", "Limitações", ("result",), "exam-conclusion"),
        ),
    ),
    ExamTemplate(
        id="exam-mobile-backup", exam_type="mobile-backup", title="Exame de backup móvel",
        required_fields=("artifact", "finding"),
        sections=(
            ReportSectionSpec("scope", "Escopo", ("artifact", "source")),
            ReportSectionSpec("result", "Resultado", ("finding", "count")),
            ReportSectionSpec("limits", "Limitações", ("result",), "exam-conclusion"),
        ),
    ),
    ExamTemplate(
        id="exam-document-metadata", exam_type="document-metadata", title="Exame de metadados de documento",
        required_fields=("artifact", "finding"),
        sections=(
            ReportSectionSpec("scope", "Escopo", ("artifact", "source")),
            ReportSectionSpec("result", "Resultado", ("finding", "count")),
            ReportSectionSpec("limits", "Limitações", ("result",), "exam-conclusion"),
        ),
    ),
)

DEFAULT_SNIPPETS = SnippetLibrary(BUILTIN_SNIPPETS)


def list_exam_templates() -> tuple[ExamTemplate, ...]:
    return tuple(sorted(BUILTIN_EXAM_TEMPLATES, key=lambda item: item.exam_type))


def template_for_exam(exam_type: str) -> ExamTemplate | None:
    wanted = _identifier(exam_type, "exam type").casefold()
    for template in BUILTIN_EXAM_TEMPLATES:
        if template.exam_type.casefold() == wanted:
            return template
    return None


# ---------------------------------------------------------------------------
# G-1120 - resizable panes with saved dimensions
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class PaneSpec:
    id: str
    share: int
    min_share: int = MIN_PANE_SHARE

    def __post_init__(self) -> None:
        object.__setattr__(self, "id", _identifier(self.id, "pane id"))
        minimum = _integer(self.min_share, "min_share", minimum=1, maximum=500)
        share = _integer(self.share, "share", minimum=minimum, maximum=1000)
        object.__setattr__(self, "min_share", minimum)
        object.__setattr__(self, "share", share)


def _normalize_shares(shares: Sequence[int], minimums: Sequence[int]) -> list[int]:
    total = sum(shares)
    if total <= 0:
        raise ValueError("pane shares must sum to a positive number")
    if sum(minimums) > 1000:
        raise ValueError("minimum shares exceed the available space")
    result = [max(minimums[index], 1000 * share // total) for index, share in enumerate(shares)]
    difference = 1000 - sum(result)
    while difference > 0:
        candidates = [index for index in range(len(result)) if result[index] > minimums[index]]
        if not candidates:
            break
        index = max(candidates, key=lambda item: (shares[item], -item))
        result[index] += 1
        difference -= 1
    while difference < 0:
        candidates = [index for index in range(len(result)) if result[index] > minimums[index]]
        if not candidates:
            break
        index = max(candidates, key=lambda item: (result[item], shares[item], -item))
        result[index] -= 1
        difference += 1
    return result


@dataclass(frozen=True)
class PaneLayout:
    panes: tuple[PaneSpec, ...]
    gap_px: int = 4

    def __post_init__(self) -> None:
        panes = _tuple_of(self.panes, "panes", lambda item: item)
        if not 2 <= len(panes) <= 8:
            raise ValueError("a pane layout needs between 2 and 8 panes")
        if any(not isinstance(item, PaneSpec) for item in panes):
            raise TypeError("panes must contain PaneSpec instances")
        ids = [pane.id for pane in panes]
        if len(set(ids)) != len(ids):
            raise ValueError("pane ids must be unique")
        gap = _integer(self.gap_px, "gap_px", minimum=0, maximum=64)
        shares = _normalize_shares([pane.share for pane in panes], [pane.min_share for pane in panes])
        panes = tuple(
            PaneSpec(pane.id, share, pane.min_share)
            for pane, share in zip(panes, shares)
        )
        object.__setattr__(self, "panes", panes)
        object.__setattr__(self, "gap_px", gap)

    def as_dict(self) -> dict[str, Any]:
        return {
            "gap_px": self.gap_px,
            "panes": [
                {"id": pane.id, "share": pane.share, "min_share": pane.min_share}
                for pane in self.panes
            ],
        }


def new_pane_layout(
    pane_ids: Sequence[str],
    *,
    shares: Sequence[int] | None = None,
    min_share: int = MIN_PANE_SHARE,
    gap_px: int = 4,
) -> PaneLayout:
    ids = _tuple_of(pane_ids, "pane_ids", lambda item: _identifier(item, "pane id"))
    if not ids:
        raise ValueError("pane_ids cannot be empty")
    values = list(shares) if shares is not None else [1000 // len(ids)] * len(ids)
    if len(values) != len(ids):
        raise ValueError("shares must have the same length as pane_ids")
    return PaneLayout(
        tuple(PaneSpec(identifier, share, min_share) for identifier, share in zip(ids, values)),
        gap_px=gap_px,
    )


def resize_pane(
    layout: PaneLayout,
    pane_id: str,
    share: int,
    *,
    neighbor_id: str | None = None,
) -> PaneLayout:
    """Resize one pane against a neighbor, conserving the 1000-share total."""
    if not isinstance(layout, PaneLayout):
        raise TypeError("layout must be a PaneLayout")
    ids = [pane.id for pane in layout.panes]
    if pane_id not in ids:
        raise KeyError(f"unknown pane: {pane_id}")
    index = ids.index(pane_id)
    if neighbor_id is None:
        neighbor_index = index + 1 if index + 1 < len(ids) else index - 1
    else:
        if neighbor_id not in ids or neighbor_id == pane_id:
            raise ValueError("neighbor_id must name a different existing pane")
        neighbor_index = ids.index(neighbor_id)
    target = layout.panes[index]
    neighbor = layout.panes[neighbor_index]
    upper = 1000 - sum(
        pane.min_share for pane in layout.panes if pane.id not in (target.id, neighbor.id)
    ) - neighbor.min_share
    requested = _integer(share, "share", minimum=0, maximum=10_000)
    desired = min(max(requested, target.min_share), upper)
    new_shares = [pane.share for pane in layout.panes]
    new_shares[index] = desired
    new_shares[neighbor_index] = max(neighbor.min_share, neighbor.share - (desired - target.share))
    return PaneLayout(
        tuple(
            PaneSpec(pane.id, new_shares[position], pane.min_share)
            for position, pane in enumerate(layout.panes)
        ),
        gap_px=layout.gap_px,
    )


def pane_pixels(layout: PaneLayout, total_px: int) -> dict[str, int]:
    """Distribute an available width deterministically, gaps included."""
    if not isinstance(layout, PaneLayout):
        raise TypeError("layout must be a PaneLayout")
    total = _integer(total_px, "total_px", minimum=0, maximum=100_000)
    count = len(layout.panes)
    usable = max(0, total - layout.gap_px * (count - 1))
    pixels = [usable * pane.share // 1000 for pane in layout.panes]
    for index in range(usable - sum(pixels)):
        pixels[index % count] += 1
    return {pane.id: pixels[index] for index, pane in enumerate(layout.panes)}


def save_pane_layout(path: str | Path, layout: PaneLayout) -> None:
    if not isinstance(layout, PaneLayout):
        raise TypeError("layout must be a PaneLayout")
    _write_state(path, "pane-layout", layout.as_dict())


def load_pane_layout(path: str | Path) -> PaneLayout | None:
    payload = _read_state(path, "pane-layout")
    if payload is None:
        return None
    try:
        panes = _tuple_of(payload.get("panes", ()), "panes", lambda item: item)
        specs = tuple(
            PaneSpec(item["id"], item["share"], item["min_share"]) for item in panes
        )
        return PaneLayout(specs, gap_px=payload.get("gap_px", 4))
    except (KeyError, TypeError, ValueError):
        return None


# ---------------------------------------------------------------------------
# G-1121 - focus mode without loss of context
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class FocusRegion:
    id: str
    label: str
    role: str = "content"
    essential: bool = False
    parent: str | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "id", _identifier(self.id, "region id"))
        object.__setattr__(self, "label", _text(self.label, "label", limit=MAX_LABEL, required=True))
        if self.role not in _ROLES:
            raise ValueError(f"role must be one of {', '.join(_ROLES)}")
        if not isinstance(self.essential, bool):
            raise TypeError("essential must be a boolean")
        parent = self.parent
        if parent is not None:
            parent = _identifier(parent, "parent")
        object.__setattr__(self, "parent", parent)


@dataclass(frozen=True)
class FocusPlan:
    active: str
    enabled: bool
    visible: tuple[str, ...]
    hidden: tuple[str, ...]
    context: tuple[str, ...]
    announcement: str


def focus_plan(
    regions: Sequence[FocusRegion],
    active_id: str,
    *,
    enabled: bool = True,
) -> FocusPlan:
    """Hide secondary regions but keep ancestors, status and essential context."""
    items = _tuple_of(regions, "regions", lambda item: item)
    if any(not isinstance(item, FocusRegion) for item in items):
        raise TypeError("regions must contain FocusRegion instances")
    by_id = {item.id: item for item in items}
    if len(by_id) != len(items):
        raise ValueError("region ids must be unique")
    active = _identifier(active_id, "active_id")
    if active not in by_id:
        raise KeyError(f"unknown region: {active}")
    if not isinstance(enabled, bool):
        raise TypeError("enabled must be a boolean")
    if not enabled:
        return FocusPlan(
            active=active, enabled=False,
            visible=tuple(item.id for item in items), hidden=(),
            context=(), announcement="Focus mode off. All regions visible.",
        )
    chain: list[str] = []
    cursor: FocusRegion | None = by_id[active]
    seen: set[str] = set()
    while cursor is not None and cursor.id not in seen:
        seen.add(cursor.id)
        chain.append(cursor.id)
        cursor = by_id.get(cursor.parent) if cursor.parent else None
    chain.reverse()
    chain_set = set(chain)
    visible = [
        item.id for item in items
        if item.id in chain_set or item.essential or item.role in ("context", "status")
    ]
    hidden = tuple(item.id for item in items if item.id not in visible)
    context = tuple(
        dict.fromkeys(
            [by_id[name].label for name in chain if by_id[name].role != "navigation"]
            + [item.label for item in items if item.essential and item.role in ("context", "status")]
        )
    )
    announcement = "Focus mode on. Active: " + by_id[active].label + "."
    if context:
        announcement += " Context kept: " + ", ".join(context) + "."
    return FocusPlan(active=active, enabled=True, visible=tuple(visible), hidden=hidden,
                     context=context, announcement=announcement)


# ---------------------------------------------------------------------------
# G-1127 - font scale independent from interface density
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Typography:
    scale: int
    density: str
    body_px: float
    small_px: float
    mono_px: float
    line_height: float
    spacing_px: int


def resolve_typography(scale: int, density: str, *, base_px: float = 14.0) -> Typography:
    """Scale changes glyph sizes only; density changes spacing only."""
    if isinstance(scale, bool) or scale not in FONT_SCALES:
        raise ValueError(f"scale must be one of {', '.join(str(item) for item in FONT_SCALES)}")
    if density not in DENSITIES:
        raise ValueError(f"density must be one of {', '.join(DENSITIES)}")
    if isinstance(base_px, bool) or not isinstance(base_px, (int, float)):
        raise TypeError("base_px must be a number")
    if not 8 <= base_px <= 32:
        raise ValueError("base_px must be between 8 and 32")
    factor = scale / 100
    return Typography(
        scale=scale,
        density=density,
        body_px=round(base_px * factor, 2),
        small_px=round(base_px * factor * 0.85, 2),
        mono_px=round(base_px * factor * 0.95, 2),
        line_height=1.5,
        spacing_px=8 if density == "comfortable" else 4,
    )


def typography_css(typography: Typography) -> dict[str, str]:
    """Monochrome, unit-only custom properties; no colors and no theme values."""
    if not isinstance(typography, Typography):
        raise TypeError("typography must be a Typography")
    return {
        "--g-font-scale": f"{typography.scale / 100:.2f}",
        "--g-font-body": f"{typography.body_px:g}px",
        "--g-font-small": f"{typography.small_px:g}px",
        "--g-font-mono": f"{typography.mono_px:g}px",
        "--g-line-height": f"{typography.line_height:g}",
        "--g-space-unit": f"{typography.spacing_px}px",
    }


def cycle_font_scale(current: int, direction: int) -> int:
    if isinstance(direction, bool) or not isinstance(direction, int):
        raise TypeError("direction must be -1 or 1")
    if direction not in (-1, 1):
        raise ValueError("direction must be -1 or 1")
    if current not in FONT_SCALES:
        raise ValueError("current scale is not supported")
    index = FONT_SCALES.index(current)
    return FONT_SCALES[max(0, min(len(FONT_SCALES) - 1, index + direction))]


def typography_changes(before: Typography, after: Typography) -> dict[str, Any]:
    font_keys = ("body_px", "small_px", "mono_px")
    return {
        "font_changed": any(getattr(before, key) != getattr(after, key) for key in font_keys),
        "density_changed": before.density != after.density,
        "scale_changed": before.scale != after.scale,
        "spacing_changed": before.spacing_px != after.spacing_px,
    }


# ---------------------------------------------------------------------------
# G-1128 - operator-configurable result columns
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class ColumnSpec:
    key: str
    label: str = ""
    visible: bool = True
    width: int = 120
    align: str = "left"
    kind: str = "text"
    source: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(self, "key", _identifier(self.key, "column key"))
        object.__setattr__(self, "label", _text(self.label, "label", limit=MAX_LABEL) or self.key)
        if not isinstance(self.visible, bool):
            raise TypeError("visible must be a boolean")
        object.__setattr__(self, "width", _integer(self.width, "width", minimum=40, maximum=800))
        if self.align not in ("left", "center", "right"):
            raise ValueError("align must be left, center or right")
        if self.kind not in ("text", "number", "hash", "datetime", "bool"):
            raise ValueError("unsupported column kind")
        object.__setattr__(self, "source", _text(self.source, "source", limit=MAX_LABEL))


def configure_columns(
    columns: Sequence[ColumnSpec],
    *,
    show: Sequence[str] = (),
    hide: Sequence[str] = (),
    order: Sequence[str] | None = None,
    widths: Mapping[str, int] | None = None,
) -> tuple[ColumnSpec, ...]:
    """Return a new column configuration; the input is never mutated."""
    items = _tuple_of(columns, "columns", lambda item: item)
    if any(not isinstance(item, ColumnSpec) for item in items):
        raise TypeError("columns must contain ColumnSpec instances")
    if len(items) > MAX_COLUMNS:
        raise ValueError(f"at most {MAX_COLUMNS} columns are supported")
    by_key = {item.key: item for item in items}
    if len(by_key) != len(items):
        raise ValueError("column keys must be unique")
    show_keys = set(_tuple_of(show, "show", lambda item: _identifier(item, "show")))
    hide_keys = set(_tuple_of(hide, "hide", lambda item: _identifier(item, "hide")))
    if show_keys & hide_keys:
        raise ValueError("a column cannot be shown and hidden at once")
    for key in show_keys | hide_keys:
        if key not in by_key:
            raise KeyError(f"unknown column: {key}")
    if order is not None:
        ordered = _tuple_of(order, "order", lambda item: _identifier(item, "order"))
        if set(ordered) != set(by_key) or len(set(ordered)) != len(ordered):
            raise ValueError("order must list every column key exactly once")
    else:
        ordered = tuple(item.key for item in items)
    widths = widths or {}
    result: list[ColumnSpec] = []
    for key in ordered:
        base = by_key[key]
        visible = base.visible or key in show_keys
        if key in hide_keys:
            visible = False
        width = widths.get(key, base.width)
        result.append(
            ColumnSpec(base.key, base.label, visible, width, base.align, base.kind, base.source)
        )
    if not any(column.visible for column in result):
        raise ValueError("at least one column must stay visible")
    return tuple(result)


def _cell_text(value: Any, kind: str = "text") -> str:
    text = _as_text(value)
    text = _CONTROL.sub(" ", text).replace("\r", " ").replace("\n", " ").replace("\t", " ")
    if kind == "bool" and isinstance(value, bool):
        text = "true" if value else "false"
    if len(text) > MAX_CELL:
        text = text[: MAX_CELL - 1] + "…"
    return text.strip()


@dataclass(frozen=True)
class ProjectedRows:
    columns: tuple[ColumnSpec, ...]
    rows: tuple[tuple[str, ...], ...]
    row_count: int
    total_rows: int
    truncated: bool

    @property
    def keys(self) -> tuple[str, ...]:
        return tuple(column.key for column in self.columns)

    @property
    def labels(self) -> tuple[str, ...]:
        return tuple(column.label for column in self.columns)


def project_rows(
    rows: Sequence[Mapping[str, Any]],
    columns: Sequence[ColumnSpec],
    *,
    max_rows: int = MAX_ROWS,
) -> ProjectedRows:
    """Project rows onto the visible columns, in the configured order."""
    items = _tuple_of(columns, "columns", lambda item: item)
    if any(not isinstance(item, ColumnSpec) for item in items):
        raise TypeError("columns must contain ColumnSpec instances")
    limit = _integer(max_rows, "max_rows", minimum=1, maximum=100_000)
    visible = tuple(item for item in items if item.visible)
    if not visible:
        raise ValueError("at least one column must be visible")
    selected = list(rows[:limit])
    projected = tuple(
        tuple(_cell_text(row.get(column.key), column.kind) for column in visible)
        for row in selected
        if isinstance(row, Mapping)
    )
    return ProjectedRows(
        columns=visible, rows=projected, row_count=len(projected),
        total_rows=len(rows), truncated=len(rows) > limit,
    )


# ---------------------------------------------------------------------------
# G-1129 - filters and sorts saved per table/artifact type
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Filter:
    field: str
    op: str
    value: str | tuple[str, ...]

    def __post_init__(self) -> None:
        object.__setattr__(self, "field", _identifier(self.field, "filter field"))
        if self.op not in _FILTER_OPS:
            raise ValueError(f"op must be one of {', '.join(_FILTER_OPS)}")
        if self.op == "in":
            if isinstance(self.value, str):
                values = tuple(part.strip() for part in self.value.split(",") if part.strip())
            elif isinstance(self.value, (list, tuple)):
                values = tuple(_text(_as_text(item), "filter value", limit=MAX_CELL, required=True) for item in self.value)
            else:
                raise TypeError("in filters need a sequence of values")
            if not values:
                raise ValueError("in filters need at least one value")
            object.__setattr__(self, "value", values)
        else:
            object.__setattr__(self, "value", _text(_as_text(self.value), "filter value", limit=MAX_CELL))

    def token(self) -> str:
        value = self.value if isinstance(self.value, str) else "|".join(self.value)
        return f"{self.field}:{self.op}={value}"


@dataclass(frozen=True)
class SortKey:
    field: str
    direction: str = "asc"

    def __post_init__(self) -> None:
        object.__setattr__(self, "field", _identifier(self.field, "sort field"))
        if self.direction not in ("asc", "desc"):
            raise ValueError("direction must be asc or desc")

    def token(self) -> str:
        return f"{self.field}:{self.direction}"


@dataclass(frozen=True)
class TableQuery:
    table: str
    artifact_type: str
    filters: tuple[Filter, ...] = ()
    sorts: tuple[SortKey, ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "table", _identifier(self.table, "table"))
        object.__setattr__(self, "artifact_type", _identifier(self.artifact_type, "artifact_type"))
        filters = _tuple_of(self.filters, "filters", lambda item: item)
        sorts = _tuple_of(self.sorts, "sorts", lambda item: item)
        if any(not isinstance(item, Filter) for item in filters):
            raise TypeError("filters must contain Filter instances")
        if any(not isinstance(item, SortKey) for item in sorts):
            raise TypeError("sorts must contain SortKey instances")
        if len({item.token() for item in filters}) != len(filters):
            raise ValueError("duplicate filters are not allowed")
        if len({item.field for item in sorts}) != len(sorts):
            raise ValueError("a field can only be sorted once")
        object.__setattr__(self, "filters", filters)
        object.__setattr__(self, "sorts", sorts)

    def as_dict(self) -> dict[str, Any]:
        return {
            "table": self.table,
            "artifact_type": self.artifact_type,
            "filters": [
                {"field": item.field, "op": item.op, "value": item.value} for item in self.filters
            ],
            "sorts": [{"field": item.field, "direction": item.direction} for item in self.sorts],
        }

    @classmethod
    def from_dict(cls, payload: Mapping[str, Any]) -> "TableQuery":
        if not isinstance(payload, Mapping):
            raise TypeError("query payload must be a mapping")
        try:
            return cls(
                payload["table"],
                payload["artifact_type"],
                tuple(Filter(item["field"], item["op"], item["value"]) for item in payload.get("filters", ())),
                tuple(SortKey(item["field"], item.get("direction", "asc")) for item in payload.get("sorts", ())),
            )
        except (KeyError, TypeError) as error:
            raise ValueError("invalid saved query") from error

    def digest(self) -> str:
        return _digest(self.as_dict())


def _numeric(value: str) -> float | None:
    try:
        return float(value)
    except ValueError:
        return None


def matches_filter(cell: Any, filter_: Filter) -> bool:
    raw = _text(_as_text(cell), "cell", limit=MAX_CELL)
    expected = filter_.value
    op = filter_.op
    if op == "eq":
        return raw == expected
    if op == "ne":
        return raw != expected
    if op == "contains":
        return expected.casefold() in raw.casefold()
    if op == "startswith":
        return raw.casefold().startswith(expected.casefold())
    if op == "endswith":
        return raw.casefold().endswith(expected.casefold())
    if op == "in":
        return raw.casefold() in {item.casefold() for item in expected}
    left_number, right_number = _numeric(raw), _numeric(expected)
    if left_number is None or right_number is None:
        left, right = raw.casefold(), expected.casefold()
    else:
        left, right = left_number, right_number
    if op == "gt":
        return left > right
    if op == "gte":
        return left >= right
    if op == "lt":
        return left < right
    return left <= right


def apply_query(
    rows: Sequence[Mapping[str, Any]], query: TableQuery,
) -> tuple[dict[str, Any], ...]:
    """Apply saved filters and stable multi-key sorts without mutating rows."""
    if not isinstance(query, TableQuery):
        raise TypeError("query must be a TableQuery")
    selected = [
        dict(row) for row in rows
        if isinstance(row, Mapping) and all(matches_filter(row.get(item.field), item) for item in query.filters)
    ]
    if query.sorts:
        def present(row: Mapping[str, Any]) -> bool:
            return all(_text(_as_text(row.get(key.field)), key.field, limit=MAX_CELL) for key in query.sorts)

        ordered = [row for row in selected if present(row)]
        trailing = [row for row in selected if not present(row)]
        for key in reversed(query.sorts):
            def sort_value(row: Mapping[str, Any], field: str = key.field) -> tuple[int, float, str]:
                value = _text(_as_text(row.get(field)), field, limit=MAX_CELL)
                number = _numeric(value)
                if number is not None:
                    return (0, number, "")
                return (1, 0.0, value.casefold())

            ordered.sort(key=sort_value, reverse=key.direction == "desc")
        selected = ordered + trailing
    return tuple(selected)


class QueryStore:
    """Local JSON store of one saved query per (table, artifact_type)."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        payload = _read_state(self.path, "table-queries")
        self.issues: tuple[str, ...] = ()
        if payload is None and self.path.exists():
            self.issues = ("saved queries were unreadable and were ignored",)
        self._items: dict[tuple[str, str], TableQuery] = {}
        if payload is not None:
            for raw in payload.get("queries", ()):
                try:
                    item = TableQuery.from_dict(raw)
                    self._items[(item.table, item.artifact_type)] = item
                except ValueError:
                    self.issues = (*self.issues, "one saved query was invalid and was ignored")

    def _flush(self) -> None:
        body = {"queries": [item.as_dict() for item in self.list()]}
        _write_state(self.path, "table-queries", body)
        self.issues = ()

    def save(self, query: TableQuery) -> None:
        if not isinstance(query, TableQuery):
            raise TypeError("query must be a TableQuery")
        self._items[(query.table, query.artifact_type)] = query
        self._flush()

    def get(self, table: str, artifact_type: str) -> TableQuery | None:
        return self._items.get((_identifier(table, "table"), _identifier(artifact_type, "artifact_type")))

    def list(self) -> tuple[TableQuery, ...]:
        return tuple(sorted(self._items.values(), key=lambda item: (item.table, item.artifact_type)))

    def remove(self, table: str, artifact_type: str) -> bool:
        key = (_identifier(table, "table"), _identifier(artifact_type, "artifact_type"))
        if key not in self._items:
            return False
        del self._items[key]
        self._flush()
        return True


# ---------------------------------------------------------------------------
# G-1130 - comparison of active filters between two screens
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class FilterComparison:
    same_scope: bool
    equivalent: bool
    only_left: tuple[str, ...]
    only_right: tuple[str, ...]
    shared: tuple[str, ...]
    conflicting: tuple[str, ...]
    sorts_only_left: tuple[str, ...]
    sorts_only_right: tuple[str, ...]
    sorts_shared: tuple[str, ...]

    def summary(self) -> tuple[str, ...]:
        lines = [
            "Same table and artifact type" if self.same_scope else "Different table or artifact type",
            "Filters are equivalent" if self.equivalent else "Filters differ",
            f"Only on left: {', '.join(self.only_left) or 'none'}",
            f"Only on right: {', '.join(self.only_right) or 'none'}",
            f"Shared: {', '.join(self.shared) or 'none'}",
            f"Conflicting: {', '.join(self.conflicting) or 'none'}",
            f"Sorts only on left: {', '.join(self.sorts_only_left) or 'none'}",
            f"Sorts only on right: {', '.join(self.sorts_only_right) or 'none'}",
        ]
        return tuple(lines)


def compare_queries(left: TableQuery, right: TableQuery) -> FilterComparison:
    if not isinstance(left, TableQuery) or not isinstance(right, TableQuery):
        raise TypeError("both arguments must be TableQuery instances")
    left_filters = {item.token(): item for item in left.filters}
    right_filters = {item.token(): item for item in right.filters}
    left_sorts = {item.token() for item in left.sorts}
    right_sorts = {item.token() for item in right.sorts}
    left_by_field: dict[str, list[str]] = {}
    right_by_field: dict[str, list[str]] = {}
    for token, item in left_filters.items():
        left_by_field.setdefault(item.field, []).append(token)
    for token, item in right_filters.items():
        right_by_field.setdefault(item.field, []).append(token)
    conflicts: list[str] = []
    for field in sorted(set(left_by_field) & set(right_by_field)):
        left_tokens = sorted(left_by_field[field])
        right_tokens = sorted(right_by_field[field])
        if left_tokens != right_tokens:
            conflicts.append(f"{field}: {' | '.join(left_tokens)} vs {' | '.join(right_tokens)}")
    conflicting = tuple(conflicts)
    return FilterComparison(
        same_scope=(left.table, left.artifact_type) == (right.table, right.artifact_type),
        equivalent=(set(left_filters) == set(right_filters) and left_sorts == right_sorts),
        only_left=tuple(sorted(set(left_filters) - set(right_filters))),
        only_right=tuple(sorted(set(right_filters) - set(left_filters))),
        shared=tuple(sorted(set(left_filters) & set(right_filters))),
        conflicting=conflicting,
        sorts_only_left=tuple(sorted(left_sorts - right_sorts)),
        sorts_only_right=tuple(sorted(right_sorts - left_sorts)),
        sorts_shared=tuple(sorted(left_sorts & right_sorts)),
    )


# ---------------------------------------------------------------------------
# G-1131 - multi-row selection with common-field summary
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class SelectionSummary:
    count: int
    ids: tuple[str, ...]
    common: dict[str, str]
    differing: tuple[str, ...]
    missing: tuple[str, ...]
    digest: str = ""


def selection_summary(
    rows: Sequence[Mapping[str, Any]],
    ids: Sequence[Any],
    fields: Sequence[str] | None = None,
    *,
    id_field: str = "id",
    max_rows: int = 500,
    max_fields: int = MAX_COLUMNS,
) -> SelectionSummary:
    """Summarize fields shared by every selected row and fields that differ."""
    limit = _integer(max_rows, "max_rows", minimum=1, maximum=10_000)
    field_limit = _integer(max_fields, "max_fields", minimum=1, maximum=MAX_COLUMNS)
    keys = _tuple_of(ids, "ids", lambda item: _text(_as_text(item), "id", limit=MAX_LABEL, required=True))
    if len(set(keys)) != len(keys):
        raise ValueError("selection ids must be unique")
    if len(keys) > limit:
        raise ValueError(f"at most {limit} rows can be summarized")
    by_id = {
        _text(_as_text(row.get(id_field)), id_field, limit=MAX_LABEL): row
        for row in rows if isinstance(row, Mapping)
    }
    missing_ids = [key for key in keys if key not in by_id]
    if missing_ids:
        raise KeyError("unknown ids: " + ", ".join(missing_ids))
    selected = [by_id[key] for key in keys]
    if fields is None:
        available: set[str] = set()
        for row in selected:
            available.update(str(name) for name in row)
        names = tuple(sorted(name for name in available if name != id_field))[:field_limit]
    else:
        names = _tuple_of(fields, "fields", lambda item: _identifier(item, "field"))[:field_limit]
    common: dict[str, str] = {}
    differing: list[str] = []
    absent: list[str] = []
    for name in names:
        values = [_text(_as_text(row.get(name)), name, limit=MAX_CELL) for row in selected]
        if any(not value for value in values):
            absent.append(name)
        elif len(set(values)) == 1:
            common[name] = values[0]
        else:
            differing.append(name)
    return SelectionSummary(
        count=len(selected), ids=keys, common=common,
        differing=tuple(differing), missing=tuple(absent),
        digest=_digest({"ids": keys, "common": common, "differing": differing, "missing": absent}),
    )


# ---------------------------------------------------------------------------
# G-1132 - cell copy with configurable format and source indication
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class ClipboardPayload:
    text: str
    origin: str
    fmt: str
    mime: str = "text/plain"
    truncated: bool = False
    digest: str = ""

    def annotated(self) -> str:
        return f"[source: {self.origin}] {self.text}"


def copy_cell(
    value: Any,
    column: ColumnSpec | str,
    *,
    fmt: str = "raw",
    origin: str = "",
    row_id: str = "",
    max_chars: int = MAX_CELL,
) -> ClipboardPayload:
    """Build an inert clipboard payload; the caller performs any actual copy."""
    if fmt not in _COPY_FORMATS:
        raise ValueError(f"fmt must be one of {', '.join(_COPY_FORMATS)}")
    limit = _integer(max_chars, "max_chars", minimum=1, maximum=MAX_TEXT)
    key = column.key if isinstance(column, ColumnSpec) else _identifier(column, "column")
    label = column.label if isinstance(column, ColumnSpec) else key
    if isinstance(column, ColumnSpec):
        raw = _cell_text(value, column.kind)
    else:
        raw = _cell_text(value)
    if fmt == "json":
        text = json.dumps(value, ensure_ascii=False, sort_keys=True, default=str)
    elif fmt == "tsv":
        original = _CONTROL.sub(" ", _as_text(value))
        text = original.replace("\t", "\\t").replace("\r", "\\r").replace("\n", "\\n")
    elif fmt == "quoted":
        text = '"' + raw.replace('"', '""') + '"'
    elif fmt == "markdown":
        text = raw.replace("|", "\\|").replace("\r", " ").replace("\n", " ")
    else:
        text = raw
    text = _CONTROL.sub(" ", text)
    truncated = len(text) > limit
    if truncated:
        text = text[: limit - 1] + "…"
    parts = [
        _text(origin, "origin", limit=MAX_LABEL),
        _text(row_id, "row_id", limit=MAX_LABEL),
        label,
    ]
    provenance = " / ".join(part for part in parts if part) or "(unknown source)"
    return ClipboardPayload(
        text=text, origin=provenance, fmt=fmt, truncated=truncated,
        digest=_digest({"text": text, "origin": provenance, "fmt": fmt}),
    )


# ---------------------------------------------------------------------------
# G-1133 - export only the visible columns of a table
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class ExportResult:
    text: str
    fmt: str
    columns: tuple[str, ...]
    labels: tuple[str, ...]
    row_count: int
    total_rows: int
    truncated: bool
    digest: str = ""


_FORMULA_PREFIXES = ("=", "+", "-", "@")


def _export_csv_cell(value: object) -> str:
    """Keep a CSV/TSV cell inert when a spreadsheet opens the export."""
    text = str(value)
    return "'" + text if text.lstrip()[:1] in _FORMULA_PREFIXES else text


def _export_truncate(text: str, size_limit: int) -> str:
    """Cut at a complete line boundary so the remaining CSV/TSV stays valid."""
    if len(text) <= size_limit:
        return text
    cut = text[: size_limit - 1]
    boundary = cut.rfind("\n")
    return (cut[: boundary + 1] if boundary >= 0 else cut) + "…"


def export_table(
    rows: Sequence[Mapping[str, Any]],
    columns: Sequence[ColumnSpec],
    *,
    fmt: str = "csv",
    max_rows: int = MAX_ROWS,
    max_chars: int = 2_000_000,
) -> ExportResult:
    """Export visible columns only; hidden data never enters the payload."""
    if fmt not in ("csv", "tsv", "json"):
        raise ValueError("fmt must be csv, tsv or json")
    limit = _integer(max_rows, "max_rows", minimum=1, maximum=100_000)
    size_limit = _integer(max_chars, "max_chars", minimum=100, maximum=20_000_000)
    items = _tuple_of(columns, "columns", lambda item: item)
    if any(not isinstance(item, ColumnSpec) for item in items):
        raise TypeError("columns must contain ColumnSpec instances")
    visible = tuple(item for item in items if item.visible)
    if not visible:
        raise ValueError("at least one column must be visible")
    selected = list(rows[:limit])
    truncated = len(rows) > limit
    if fmt in ("csv", "tsv"):
        buffer = StringIO(newline="")
        writer = csv.writer(
            buffer, delimiter="," if fmt == "csv" else "\t",
            lineterminator="\n", quoting=csv.QUOTE_MINIMAL,
        )
        writer.writerow([_export_csv_cell(column.label) for column in visible])
        for row in selected:
            if isinstance(row, Mapping):
                writer.writerow([
                    _export_csv_cell(_cell_text(row.get(column.key), column.kind))
                    for column in visible
                ])
        text = buffer.getvalue()
    else:
        payload = [
            {
                column.key: _cell_text(row.get(column.key), column.kind)
                for column in visible
            }
            for row in selected if isinstance(row, Mapping)
        ]
        text = json.dumps(payload, ensure_ascii=False, sort_keys=True, indent=2) + "\n"
    if len(text) > size_limit:
        text = _export_truncate(text, size_limit)
        truncated = True
    columns = tuple(column.key for column in visible)
    row_count = min(len(selected), limit)
    return ExportResult(
        text=text, fmt=fmt,
        columns=columns,
        labels=tuple(column.label for column in visible),
        row_count=row_count, total_rows=len(rows), truncated=truncated,
        digest=_digest({
            "columns": columns, "fmt": fmt, "row_count": row_count,
            "truncated": truncated, "text": text,
        }),
    )


def write_export(result: ExportResult, path: str | Path) -> None:
    """Write a previously built export to a local file, atomically."""
    if not isinstance(result, ExportResult):
        raise TypeError("result must be an ExportResult")
    target = Path(path)
    if target.is_dir():
        raise ValueError("export path must name a file")
    parent = target.parent
    parent.mkdir(parents=True, exist_ok=True)
    handle_fd, temporary = tempfile.mkstemp(
        prefix=target.name + ".", suffix=".tmp", dir=str(parent)
    )
    try:
        with os.fdopen(handle_fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(result.text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, target)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)
