"""Vulnerability lifecycle analysis for catalogue area 13 (G-0618..G-0634).

This module is a *local, offline* companion to :mod:`garbage_intel.vuln_import`
and :mod:`garbage_intel.sbom`. It turns imported findings, advisories, SBOM
components and scanner metadata into the structures needed to triage and
explain a vulnerability: fix evidence (including backports), a dependency map,
SBOM reachability, dependency scopes, duplicate groups, a triage queue,
temporary exceptions with review flags, ages and timings, recurrence and
reappearance reports, scan comparisons, inventory coverage gaps, an import
ledger and adapters for dependency analyses from several languages.

Rules followed everywhere:

* standard library only, no sockets, no database, no file writes;
* all clocks are explicit -- callers pass a reference date/time, and a missing
  observation produces ``None`` instead of an invented value;
* facts are copied from the input. A version number alone never proves a
  backport, and an absent field never becomes a guess;
* in-memory registries only, bounded by :data:`MAX_ITEMS`.

Catalogue coverage: G-0618 detect backports from fix evidence; G-0619 fix
evidence per package/advisory; G-0620 asset/component/CVE/advisory/fix map;
G-0621 SBOM dependency-path reachability; G-0622 production/development/test/
build scopes; G-0623 duplicate grouping; G-0624 triage queue with decision
history; G-0625 temporary exceptions; G-0626 expired-exception review flags;
G-0627 vulnerability age; G-0628 stage timing; G-0629 recurrence report;
G-0630 reappearance after version change; G-0631 scan comparison; G-0632
scanner coverage gaps; G-0633 scanner version/config ledger; G-0634 dependency
analysis import from distinct languages.
"""

from __future__ import annotations

import copy
import hashlib
import json
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field, fields
from datetime import date, datetime, timezone
from statistics import median
from typing import Any, Iterable, Iterator, Mapping

from .errors import ValidationError

__all__ = [
    "VulnLifecycleError",
    "BACKPORT_MARKERS",
    "SCOPES",
    "SEVERITY_ORDER",
    "TIMELINE_STAGES",
    "FixEvidence",
    "FixEvidenceStore",
    "classify_fix",
    "detect_backports",
    "record_fix_evidence",
    "DependencyNode",
    "DependencyEdge",
    "DependencyMap",
    "build_dependency_map",
    "ReachableFinding",
    "ReachabilityReport",
    "analyze_reachability",
    "reachable_vulnerabilities",
    "ScopeDecision",
    "classify_scope",
    "scope_report",
    "FindingGroup",
    "version_range_key",
    "group_findings",
    "TriageDecision",
    "QueueItem",
    "TriageQueue",
    "DECISIONS",
    "TemporaryException",
    "ExceptionRegistry",
    "ReviewFlag",
    "flags_for_case_review",
    "vulnerability_age",
    "AgeEntry",
    "age_report",
    "Timeline",
    "lifecycle_timeline",
    "summarize_timelines",
    "RecurringEntry",
    "recurring_report",
    "VersionObservation",
    "Reappearance",
    "reappearing_findings",
    "StateChange",
    "ScanComparison",
    "compare_scans",
    "CoverageGap",
    "coverage_report",
    "coverage_gaps",
    "ScannerRun",
    "ImportLedger",
    "record_import",
    "DependencyRecord",
    "ECOSYSTEMS",
    "import_dependency_analysis",
    "import_npm_dependencies",
    "import_pypi_dependencies",
    "import_maven_dependencies",
    "import_go_dependencies",
    "import_cargo_dependencies",
    "import_gem_dependencies",
    "import_nuget_dependencies",
]

MAX_ITEMS = 10_000
MAX_TEXT = 500
MAX_DETAIL = 2_000
MAX_DEPTH = 32
MAX_CONFIG_KEYS = 100

SEVERITY_ORDER = {
    "info": 0,
    "unknown": 1,
    "low": 2,
    "medium": 3,
    "high": 4,
    "critical": 5,
}
SCOPES = ("production", "development", "test", "build", "unknown")
DECISIONS = (
    "needs_review",
    "accepted",
    "false_positive",
    "deferred",
    "fixed",
    "verified",
    "reopened",
)
# Textual proof of a backport. A version comparison is deliberately absent:
# a lower/higher version by itself says nothing about how a fix was applied.
BACKPORT_MARKERS = (
    "backport",
    "back-ported",
    "back ported",
    "cherry-pick",
    "cherry pick",
    "cherry-picked",
    "stable branch",
    "portada para",
    "retroport",
)
_SENSITIVE_CONFIG_KEYS = frozenset(
    {
        "password", "passwd", "pwd", "secret", "token", "apikey", "api_key",
        "accesskey", "access_key", "secretkey", "secret_key", "privatekey",
        "private_key", "authorization", "auth", "credential", "credentials",
        "cookie", "sessionkey", "session_key", "connectionstring",
    }
)
_SECRET_TEXT = re.compile(
    r"(?i)\b(?:bearer\s+[A-Za-z0-9._~+/=-]{8,}|gh[pousr]_[A-Za-z0-9]{16,}"
    r"|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,}|eyJ[A-Za-z0-9_-]{8,})"
)
_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


class VulnLifecycleError(ValidationError):
    """Malformed, unsupported or oversized lifecycle input."""


class _Record:
    """Read helpers shared by every result record of this module."""

    def as_dict(self) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for item in fields(self):  # type: ignore[arg-type]
            value = getattr(self, item.name)
            if isinstance(value, _Record):
                result[item.name] = value.as_dict()
            elif isinstance(value, (tuple, list)):
                result[item.name] = [
                    part.as_dict() if isinstance(part, _Record) else copy.deepcopy(part)
                    for part in value
                ]
            else:
                result[item.name] = copy.deepcopy(value)
        return result

    def __getitem__(self, key: str) -> Any:
        if key not in {item.name for item in fields(self)}:  # type: ignore[arg-type]
            raise KeyError(key)
        return getattr(self, key)

    def get(self, key: str, default: Any = None) -> Any:
        try:
            return self[key]
        except KeyError:
            return default


def _text(value: Any, limit: int = MAX_TEXT) -> str:
    """Short plain text; containers never become strings and bools are dropped."""
    if isinstance(value, str):
        return _CONTROL.sub(" ", value).strip()[:limit]
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return str(value)[:limit]
    return ""


def _norm(value: Any) -> str:
    return re.sub(r"\s+", " ", _text(value).lower()).strip()


def _field(record: Any, *names: str, default: Any = "") -> Any:
    """Read the first present field from a mapping, record or object."""
    if isinstance(record, _Record):
        for name in names:
            value = record.get(name)
            if value not in (None, ""):
                return value
        return default
    if isinstance(record, Mapping):
        for name in names:
            if name in record and record[name] not in (None, ""):
                return record[name]
        return default
    for name in names:
        value = getattr(record, name, None)
        if value not in (None, ""):
            return value
    return default


def _items(value: Any) -> list[Any]:
    """Bounded list of records; a single record is accepted as one item."""
    if value is None:
        return []
    if isinstance(value, (list, tuple, set, frozenset)):
        return list(value)[:MAX_ITEMS]
    if isinstance(value, (dict, str, _Record)):
        return [value]
    return []


def _moment(value: Any) -> datetime | None:
    """Parse an ISO date/datetime as an aware UTC moment; invalid -> None."""
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if isinstance(value, date):
        return datetime(value.year, value.month, value.day, tzinfo=timezone.utc)
    if not isinstance(value, str):
        return None
    raw = value.strip().replace("Z", "+00:00")
    if not raw:
        return None
    try:
        parsed = datetime.fromisoformat(raw)
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def _day(value: Any) -> date | None:
    moment = _moment(value)
    return moment.date() if moment else None


def _reference(value: Any = None) -> datetime:
    if value is None:
        return datetime.now(timezone.utc)
    moment = _moment(value)
    if moment is None:
        raise VulnLifecycleError("reference date/time is not a valid ISO value")
    return moment


def _seconds(start: Any, end: Any) -> int | None:
    first, last = _moment(start), _moment(end)
    if first is None or last is None:
        return None
    delta = int((last - first).total_seconds())
    return delta if delta >= 0 else None


def _dedup(values: Iterable[str]) -> tuple[str, ...]:
    return tuple(sorted({value for value in values if value}))


# ---------------------------------------------------------------------------
# G-0618 / G-0619 -- fix evidence and backports


def classify_fix(text: Any) -> str:
    """Classify a fix from *reported evidence*, never from versions alone.

    ``backport`` requires an explicit backport/cherry-pick marker in the
    evidence text; ``upgrade``, ``patch`` and ``version-only`` describe what
    was reported. An empty or unrecognised report is ``unknown``.
    """
    report = _norm(text)
    if not report:
        return "unknown"
    if any(marker in report for marker in BACKPORT_MARKERS):
        return "backport"
    if any(word in report for word in ("upgrade", "upgraded", "bumped", "atualiz")):
        return "upgrade"
    if any(word in report for word in ("patch", "fixed in", "applied", "aplicad", "corrig")):
        return "patch"
    if re.search(r"\bv?\d+(?:\.\d+){1,4}\b", report):
        return "version-only"
    return "unknown"


@dataclass(frozen=True)
class FixEvidence(_Record):
    """Proof that a fix was applied to a package for an advisory."""

    package: str
    advisory: str
    version: str
    kind: str
    marker: str
    source: str
    detail: str


def _fix_evidence(record: Any, *, advisory_default: str = "") -> FixEvidence:
    advisory = _text(_field(record, "advisory", "advisory_id", "ghsa", "id"))
    if not advisory:
        advisory = advisory_default
    evidence_text = _text(
        _field(record, "evidence", "note", "detail", "description", "text"),
        MAX_DETAIL,
    )
    kind = _norm(_field(record, "kind", "type")) or classify_fix(evidence_text)
    marker = _text(_field(record, "marker", "commit", "change_id"), MAX_DETAIL)
    return FixEvidence(
        package=_text(_field(record, "package", "component", "name", "product")),
        advisory=advisory,
        version=_text(_field(record, "version", "fixed_version", "patched_version")),
        kind=kind,
        marker=marker,
        source=_text(_field(record, "source", "origin", "file", "raw_ref")),
        detail=evidence_text,
    )


def _evidence_text(record: Any) -> str:
    parts = [
        _text(_field(record, "evidence", "note", "detail", "description", "text"), MAX_DETAIL),
        _text(_field(record, "marker", "commit", "change_id"), MAX_DETAIL),
    ]
    return " ".join(part for part in parts if part)


def detect_backports(advisories: Any, *, fixes: Any = ()) -> tuple[FixEvidence, ...]:
    """Find backported fixes in advisory records and explicit fix records.

    An advisory contributes only when it carries explicit fix evidence (a
    ``fix``/``fixes``/``fix_evidence`` entry, or ``evidence``/``note`` text).
    The declared ``patched_versions`` are context, not proof, and are never
    treated as a backport by themselves.
    """
    found: list[FixEvidence] = []
    for advisory in _items(advisories):
        advisory_id = _text(
            _field(advisory, "id", "advisory", "advisory_id", "ghsa", "cve")
        ).upper()
        package = _text(_field(advisory, "package", "component", "name", "product"))
        declared = _text(
            _field(advisory, "first_patched_version", "patched_version"), MAX_DETAIL
        )
        embedded = _field(advisory, "fix", "fixes", "fix_evidence", default=[])
        for record in _items(embedded):
            if isinstance(record, str):
                evidence = FixEvidence(
                    package=package,
                    advisory=advisory_id,
                    version=declared,
                    kind=classify_fix(record),
                    marker="",
                    source="",
                    detail=_text(record, MAX_DETAIL),
                )
            else:
                evidence = _fix_evidence(record, advisory_default=advisory_id)
                if not evidence.package:
                    evidence = FixEvidence(
                        package=package, **{k: getattr(evidence, k) for k in
                                            ("advisory", "version", "kind", "marker", "source", "detail")}
                    )
                if not evidence.version:
                    evidence = FixEvidence(
                        version=declared, **{k: getattr(evidence, k) for k in
                                             ("package", "advisory", "kind", "marker", "source", "detail")}
                    )
            if evidence.kind == "backport":
                found.append(evidence)
        note = _text(_field(advisory, "evidence", "note", "description"), MAX_DETAIL)
        if note and classify_fix(note) == "backport":
            found.append(
                FixEvidence(
                    package=package,
                    advisory=advisory_id,
                    version=declared,
                    kind="backport",
                    marker="",
                    source=_text(_field(advisory, "source", "raw_ref")),
                    detail=note,
                )
            )
    for record in _items(fixes):
        evidence = _fix_evidence(record)
        if evidence.kind == "backport":
            found.append(evidence)
    return tuple(found[:MAX_ITEMS])


class FixEvidenceStore:
    """In-memory index of applied fixes keyed by (package, advisory)."""

    def __init__(self) -> None:
        self._items: dict[tuple[str, str], list[FixEvidence]] = defaultdict(list)

    def add(self, evidence: FixEvidence | Mapping[str, Any]) -> FixEvidence:
        item = evidence if isinstance(evidence, FixEvidence) else _fix_evidence(evidence)
        if not item.package or not item.advisory:
            raise VulnLifecycleError("fix evidence requires a package and an advisory")
        self._items.setdefault((_norm(item.package), _norm(item.advisory)), []).append(item)
        return item

    def for_package(self, package: str) -> tuple[FixEvidence, ...]:
        return tuple(
            item
            for (name, _), values in self._items.items()
            if name == _norm(package)
            for item in values
        )

    def for_advisory(self, advisory: str) -> tuple[FixEvidence, ...]:
        return tuple(
            item
            for (_, identifier), values in self._items.items()
            if identifier == _norm(advisory)
            for item in values
        )

    def get(self, package: str, advisory: str) -> tuple[FixEvidence, ...]:
        return tuple(self._items.get((_norm(package), _norm(advisory)), ()))

    def all(self) -> tuple[FixEvidence, ...]:
        return tuple(
            sorted(
                (item for values in self._items.values() for item in values),
                key=lambda value: (
                    value.package, value.advisory, value.version, value.source, value.kind
                ),
            )
        )

    def __len__(self) -> int:
        return sum(len(values) for values in self._items.values())


def record_fix_evidence(
    store: FixEvidenceStore,
    *,
    package: str,
    advisory: str,
    version: str = "",
    evidence: str = "",
    source: str = "",
    marker: str = "",
    kind: str = "auto",
) -> FixEvidence:
    """Classify a reported fix and store it (G-0618 + G-0619)."""
    resolved = classify_fix(evidence) if kind == "auto" else _norm(kind)
    return store.add(
        FixEvidence(
            package=_text(package),
            advisory=_text(advisory),
            version=_text(version),
            kind=resolved,
            marker=_text(marker, MAX_DETAIL),
            source=_text(source),
            detail=_text(evidence, MAX_DETAIL),
        )
    )


# ---------------------------------------------------------------------------
# G-0620 -- asset / component / CVE / advisory / fix dependency map


@dataclass(frozen=True)
class DependencyNode(_Record):
    kind: str
    key: str
    label: str
    attributes: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class DependencyEdge(_Record):
    source: tuple[str, str]
    target: tuple[str, str]
    relation: str


@dataclass(frozen=True)
class DependencyMap(_Record):
    nodes: tuple[DependencyNode, ...]
    edges: tuple[DependencyEdge, ...]

    def node_index(self) -> dict[tuple[str, str], DependencyNode]:
        return {(node.kind, node.key): node for node in self.nodes}

    def neighbors(self, node: tuple[str, str]) -> tuple[tuple[str, str], ...]:
        return _dedup(
            tuple(edge.target for edge in self.edges if edge.source == node)
        )

    def paths(self, start: tuple[str, str], target: tuple[str, str]) -> tuple[tuple[tuple[str, str], ...], ...]:
        """Bounded DFS paths; cycles stop at the first revisit."""
        if start not in self.node_index() or target not in self.node_index():
            return ()
        result: list[tuple[tuple[str, str], ...]] = []
        stack: list[tuple[tuple[str, str], tuple[tuple[str, str], ...]]] = [(start, (start,))]
        while stack:
            node, path = stack.pop()
            if node == target:
                result.append(path)
                continue
            if len(path) >= MAX_DEPTH:
                continue
            for neighbor in reversed(self.neighbors(node)):
                if neighbor not in path:
                    stack.append((neighbor, path + (neighbor,)))
            if len(result) >= 100:
                break
        return tuple(result)


def _node_key(kind: str, value: Any) -> str:
    text = _text(value)
    if kind == "cve":
        return text.upper()
    if kind == "advisory":
        return text.upper()
    return _norm(text)


def build_dependency_map(
    assets: Any,
    *,
    components: Any = (),
    findings: Any = (),
    advisories: Any = (),
    fixes: Any = (),
) -> DependencyMap:
    """Link asset -> component -> CVE -> advisory -> fix without I/O.

    Accepted records are mappings (or records with ``get``) with flexible
    field names; see :func:`_field`. Embedded ``components`` on an asset and
    ``cves``/``advisories`` on a component are followed as well.
    """
    nodes: dict[tuple[str, str], DependencyNode] = {}
    edge_keys: set[tuple[tuple[str, str], tuple[str, str], str]] = set()

    def add_node(node_kind: str, value: Any, label: Any = "", **attributes: Any) -> tuple[str, str] | None:
        key_text = _node_key(node_kind, value)
        if not key_text:
            return None
        node = (node_kind, key_text)
        if node not in nodes:
            nodes[node] = DependencyNode(
                kind=node_kind, key=key_text, label=_text(label or value),
                attributes=copy.deepcopy(dict(attributes)),
            )
        elif attributes:
            merged = dict(nodes[node].attributes)
            for name, item in attributes.items():
                if item and not merged.get(name):
                    merged[name] = item
            nodes[node] = DependencyNode(
                kind=node_kind, key=key_text, label=nodes[node].label,
                attributes=copy.deepcopy(merged),
            )
        return node

    def add_edge(source: tuple[str, str] | None, target: tuple[str, str] | None, relation: str) -> None:
        if source and target and source != target:
            edge_keys.add((source, target, relation))

    for asset in _items(assets):
        asset_id = _field(asset, "id", "asset_id", "name", "host", "target", "asset")
        asset_node = add_node("asset", asset_id)
        if not asset_node:
            continue
        for component in _items(_field(asset, "components", "packages", default=[])):
            name = _field(component, "name", "purl", "package", "id")
            comp_node = add_node(
                "component", _field(component, "purl") or name, name,
                version=_text(_field(component, "version")), asset=asset_node[1],
            )
            add_edge(asset_node, comp_node, "contains")

    for component in _items(components):
        asset_id = _field(component, "asset", "asset_id", "host", "target")
        asset_node = add_node("asset", asset_id) if asset_id else None
        name = _field(component, "name", "purl", "package", "id")
        comp_node = add_node(
            "component", _field(component, "purl") or name, name,
            version=_text(_field(component, "version")),
            scope=_text(_field(component, "scope")),
        )
        if not comp_node:
            continue
        add_edge(asset_node, comp_node, "contains")
        parent = _field(component, "parent", "parent_ref", "depends_on")
        for parent_id in _items(parent):
            parent_node = add_node("component", parent_id)
            add_edge(parent_node, comp_node, "depends_on")
        for cve in _items(_field(component, "cves", "cve", "vulnerabilities", default=[])):
            identifier = _field(cve, "id", "cve", "cve_id") if not isinstance(cve, str) else cve
            cve_node = add_node("cve", identifier)
            add_edge(comp_node, cve_node, "reports")
        for advisory in _items(_field(component, "advisories", "advisory", "ghsa", default=[])):
            identifier = _field(advisory, "id", "advisory", "ghsa") if not isinstance(advisory, str) else advisory
            adv_node = add_node("advisory", identifier)
            add_edge(comp_node, adv_node, "mentions")

    for finding in _items(findings):
        asset_id = _field(finding, "asset", "asset_id", "host")
        asset_node = add_node("asset", asset_id) if asset_id else None
        comp_id = _field(finding, "component", "package", "purl", "target")
        comp_node = add_node("component", comp_id) if comp_id else None
        add_edge(asset_node, comp_node, "contains")
        cve_id = _field(finding, "cve", "cve_id", "id", "rule", "rule_id")
        cve_node = add_node("cve", cve_id) if cve_id else None
        if comp_node and cve_node:
            add_edge(comp_node, cve_node, "reports")
        adv_id = _field(finding, "advisory", "advisory_id", "ghsa")
        adv_node = add_node("advisory", adv_id) if adv_id else None
        if cve_node and adv_node:
            add_edge(cve_node, adv_node, "mapped_to")
        fix_id = _field(finding, "fix", "fix_version", "fixed_by")
        if adv_node and fix_id:
            fix_node = add_node(
                "fix", f"{_node_key('component', comp_id or '')}|{_node_key('advisory', adv_id)}|{_node_key('component', fix_id)}",
                fix_id, version=_text(fix_id),
            )
            add_edge(adv_node, fix_node, "fixed_by")

    for advisory in _items(advisories):
        adv_id = _field(advisory, "id", "advisory", "advisory_id", "ghsa")
        adv_node = add_node(
            "advisory", adv_id,
            package=_text(_field(advisory, "package", "component", "name")),
        )
        if not adv_node:
            continue
        for cve in _items(_field(advisory, "cve", "cves", "aliases", default=[])):
            identifier = _field(cve, "id", "cve") if not isinstance(cve, str) else cve
            if _text(identifier).upper().startswith("CVE-"):
                add_edge(adv_node, add_node("cve", identifier), "mapped_to")
        for evidence in _items(_field(advisory, "fix", "fixes", "fix_evidence", default=[])):
            item = _fix_evidence(evidence, advisory_default=_text(adv_id)) if not isinstance(evidence, FixEvidence) else evidence
            fix_node = add_node(
                "fix",
                f"{_node_key('component', item.package)}|{_node_key('advisory', item.advisory or adv_id)}|{_node_key('component', item.version)}",
                item.version or item.kind,
                kind=item.kind, source=item.source,
            )
            add_edge(adv_node, fix_node, "fixed_by")

    for evidence in _items(fixes):
        item = evidence if isinstance(evidence, FixEvidence) else _fix_evidence(evidence)
        fix_node = add_node(
            "fix",
            f"{_node_key('component', item.package)}|{_node_key('advisory', item.advisory)}|{_node_key('component', item.version)}",
            item.version or item.kind,
            kind=item.kind, source=item.source,
        )
        add_edge(
            add_node("advisory", item.advisory),
            fix_node,
            "fixed_by",
        )

    ordered_edges = tuple(
        DependencyEdge(source=source, target=target, relation=relation)
        for source, target, relation in sorted(edge_keys)
    )
    return DependencyMap(
        nodes=tuple(sorted(nodes.values(), key=lambda node: (node.kind, node.key)))[:MAX_ITEMS],
        edges=ordered_edges[:MAX_ITEMS],
    )


# ---------------------------------------------------------------------------
# G-0621 -- reachability through SBOM dependency paths


def _sbom_components(document: Any) -> list[Any]:
    raw = _field(document, "components", default=None)
    if raw is None and isinstance(document, (list, tuple)):
        raw = list(document)
    return _items(raw)


def _component_ref(component: Any, fallback: int) -> str:
    return (
        _text(_field(component, "bom-ref", "bom_ref", "SPDXID", "id", "purl"))
        or _text(_field(component, "name"))
        or f"component[{fallback}]"
    )


def _component_parent_map(document: Any, components: list[Any]) -> dict[str, str]:
    parents: dict[str, str] = {}
    for index, component in enumerate(components):
        child = _component_ref(component, index)
        parent = _text(_field(component, "parent_bom_ref", "parent"))
        if parent:
            parents[child] = parent
    deps = _field(document, "dependencies", default=[])
    for entry in _items(deps):
        ref = _text(_field(entry, "ref", "id"))
        for child in _items(_field(entry, "dependsOn", "depends_on", default=[])):
            child_ref = _text(child) if isinstance(child, str) else _text(_field(child, "ref", "id"))
            if ref and child_ref:
                parents[child_ref] = ref
    return parents


@dataclass(frozen=True)
class ReachableFinding(_Record):
    component: str
    cve: str
    advisory: str
    severity: str
    scope: str
    path: tuple[str, ...]


@dataclass(frozen=True)
class ReachabilityReport(_Record):
    reachable: tuple[ReachableFinding, ...]
    unreachable: tuple[ReachableFinding, ...]
    missing_components: tuple[str, ...]


def analyze_reachability(
    document: Any,
    findings: Any = (),
    *,
    scope_of: Mapping[str, str] | None = None,
) -> ReachabilityReport:
    """Split findings into SBOM-reachable and not-reachable by dependency path.

    ``document`` may be a :class:`~garbage_intel.sbom.SbomDocument`, a mapping
    with ``components``/``dependencies`` or a plain list of components. Parent
    links come from ``parent_bom_ref``/``parent`` and CycloneDX
    ``dependencies[].dependsOn``. Roots are components without a parent; the
    SBOM ``metadata.component``/root is used when present. Paths stop at the
    first repeated node (cycles are not expanded).
    """
    components = _sbom_components(document)
    parents = _component_parent_map(document, components)
    refs = [_component_ref(component, index) for index, component in enumerate(components)]
    known = set(refs)
    roots = [ref for ref in refs if ref not in parents]
    metadata = _field(document, "metadata", default=None)
    root_ref = _component_ref(metadata, -1) if metadata else ""
    if root_ref in known:
        roots = [root_ref] + [ref for ref in roots if ref != root_ref]

    def path_to(component: str) -> tuple[str, ...] | None:
        for root in roots:
            stack: list[tuple[str, tuple[str, ...]]] = [(root, (root,))]
            while stack:
                node, path = stack.pop()
                if node == component:
                    return path
                if len(path) >= MAX_DEPTH:
                    continue
                children = sorted(
                    child for child, parent in parents.items()
                    if parent == node and child not in path
                )
                for child in reversed(children):
                    stack.append((child, path + (child,)))
        return None

    reachable: list[ReachableFinding] = []
    unreachable: list[ReachableFinding] = []
    missing: set[str] = set()
    scopes = dict(scope_of or {})
    for record in _items(findings):
        component = _text(_field(record, "component", "package", "purl", "name", "target"))
        if not component:
            continue
        ref = component if component in known else next(
            (
                item for item in refs
                if _norm(_field(components[refs.index(item)], "name")) == _norm(component)
                or _norm(item) == _norm(component)
            ),
            None,
        )
        if ref is None:
            missing.add(component)
            continue
        path = path_to(ref)
        finding = ReachableFinding(
            component=ref,
            cve=_text(_field(record, "cve", "cve_id", "id", "rule", "rule_id")).upper(),
            advisory=_text(_field(record, "advisory", "advisory_id", "ghsa")).upper(),
            severity=_norm(_field(record, "severity")),
            scope=_norm(scopes.get(ref, _field(components[refs.index(ref)], "scope"))),
            path=path or (),
        )
        (reachable if finding.path else unreachable).append(finding)
    return ReachabilityReport(
        reachable=tuple(reachable),
        unreachable=tuple(unreachable),
        missing_components=tuple(sorted(missing)),
    )


def reachable_vulnerabilities(document: Any, findings: Any = (), **kwargs: Any) -> tuple[ReachableFinding, ...]:
    """Only the findings reachable through an SBOM dependency path."""
    return analyze_reachability(document, findings, **kwargs).reachable


# ---------------------------------------------------------------------------
# G-0622 -- production / development / test / build dependency scopes


@dataclass(frozen=True)
class ScopeDecision(_Record):
    component: str
    scope: str
    evidence: str
    confidence: str


_SCOPE_WORDS = {
    "production": "production",
    "prod": "production",
    "runtime": "production",
    "compile": "production",
    "required": "production",
    "development": "development",
    "dev": "development",
    "devdependencies": "development",
    "test": "test",
    "tests": "test",
    "testscope": "test",
    "build": "build",
    "provided": "build",
    "system": "build",
    "builddependencies": "build",
}


def classify_scope(component: Any) -> ScopeDecision:
    """Classify a dependency scope from declared evidence only.

    Looked at, in order: explicit ``scope``/``classifier`` fields, Maven
    scopes, purl qualifiers, npm ``dev`` flags and source groups. A name that
    merely *looks* like a test package is not evidence; the answer is
    ``unknown`` with an empty evidence string when nothing is declared.
    """
    ref = _component_ref(component, 0)
    explicit = _norm(_field(component, "scope", "maven_scope", "classifier"))
    if explicit in _SCOPE_WORDS:
        scope = _SCOPE_WORDS[explicit]
        return ScopeDecision(ref, scope, f"scope={explicit}", "explicit")
    purl = _text(_field(component, "purl"))
    for part in re.findall(r"[?&]([^?&#=]+)=([^&#]+)", purl):
        name, value = _norm(part[0]), _norm(part[1])
        if name in ("scope", "type", "classifier", "dev") and value in _SCOPE_WORDS:
            return ScopeDecision(ref, _SCOPE_WORDS[value], f"purl:{name}={value}", "explicit")
    properties = _field(component, "properties", default=[])
    for prop in _items(properties):
        name = _norm(_field(prop, "name", "key"))
        value = _norm(_field(prop, "value"))
        if name in ("scope", "classifier", "dependency_type", "type") and value in _SCOPE_WORDS:
            return ScopeDecision(ref, _SCOPE_WORDS[value], f"property:{name}={value}", "explicit")
    source_group = _norm(_field(component, "source_group", "group", "dependency_group"))
    if source_group in _SCOPE_WORDS:
        return ScopeDecision(ref, _SCOPE_WORDS[source_group], f"group={source_group}", "explicit")
    if _field(component, "dev") is True:
        return ScopeDecision(ref, "development", "dev=true", "explicit")
    if _field(component, "optional") is True:
        return ScopeDecision(ref, "unknown", "optional=true", "unknown")
    extra = _field(component, "extra", default=None)
    if extra:
        nested_extra = dict(extra) if isinstance(extra, Mapping) else {}
        nested_extra["bom-ref"] = ref
        nested = classify_scope(nested_extra)
        if nested.scope != "unknown":
            return ScopeDecision(ref, nested.scope, f"extra:{nested.evidence}", nested.confidence)
    return ScopeDecision(ref, "unknown", "", "unknown")


def scope_report(document: Any) -> dict[str, ScopeDecision]:
    """Classify every component of a document, keyed by component reference."""
    result: dict[str, ScopeDecision] = {}
    for index, component in enumerate(_sbom_components(document)):
        decision = classify_scope(component)
        result[decision.component or f"component[{index}]"] = decision
    return result


# ---------------------------------------------------------------------------
# G-0623 -- duplicate findings grouped by rule, asset, component, version range


def version_range_key(value: Any) -> str:
    """Canonical version-range label used in duplicate fingerprints.

    A plain version becomes ``=version``. Mappings/tuples with ``min``/``max``
    become ``>=min,<max`` (maximum exclusive unless ``max_inclusive``/``lte``
    is given). Bounds are sorted so equivalent input orders match.
    """
    if isinstance(value, Mapping):
        low = _text(_field(value, "min", "gte", "from", default=""))
        high = _text(_field(value, "max", "lte", "lt", "to", default=""))
        high_inclusive = bool(_field(value, "max_inclusive", "lte", default=False))
        parts: list[str] = []
        if low:
            parts.append(f">={low}")
        if high:
            parts.append(f"{'<=' if high_inclusive else '<'}{high}")
        return ",".join(parts) if parts else "any"
    if isinstance(value, (tuple, list)):
        return version_range_key({"min": value[0], "max": value[1] if len(value) > 1 else ""})
    if isinstance(value, str):
        raw = value.strip()
        if not raw:
            return "any"
        if raw[0] in ">=<^~" or "," in raw:
            return re.sub(r"\s+", "", raw)
        return f"={raw}"
    return "any"


@dataclass(frozen=True)
class FindingGroup(_Record):
    fingerprint: str
    rule: str
    asset: str
    component: str
    version_range: str
    count: int
    members: tuple[Any, ...]
    raw_refs: tuple[str, ...]
    severities: tuple[str, ...]


def group_findings(findings: Any, *, include_singles: bool = False) -> tuple[FindingGroup, ...]:
    """Group duplicates without merging away their original records.

    The fingerprint is rule + asset + component + version range. Findings are
    kept as members in input order and their ``raw_ref`` values are preserved
    so an analyst can trace every duplicate back to its source.
    """
    buckets: dict[tuple[str, str, str, str], list[Any]] = defaultdict(list)
    for record in _items(findings):
        rule = _text(_field(record, "rule", "rule_id", "ruleId", "id", "cve"))
        asset = _text(_field(record, "asset", "asset_id", "target", "host"))
        component = _text(_field(record, "component", "package", "purl"))
        version = version_range_key(
            _field(record, "version_range", "range", "versions", "version", default="")
        )
        buckets[(rule, asset, component, version)].append(record)
    groups: list[FindingGroup] = []
    for (rule, asset, component, version), members in buckets.items():
        if len(members) < 2 and not include_singles:
            continue
        groups.append(
            FindingGroup(
                fingerprint=f"{rule}|{asset}|{component}|{version}",
                rule=rule,
                asset=asset,
                component=component,
                version_range=version,
                count=len(members),
                members=tuple(copy.deepcopy(members)),
                raw_refs=_dedup(
                    tuple(_text(_field(member, "raw_ref", "source")) for member in members)
                ),
                severities=_dedup(
                    tuple(_norm(_field(member, "severity")) for member in members)
                ),
            )
        )
    return tuple(sorted(groups, key=lambda group: (-group.count, group.fingerprint)))


# ---------------------------------------------------------------------------
# G-0624 -- triage queue with justification and decision history


@dataclass(frozen=True)
class TriageDecision(_Record):
    finding_id: str
    decision: str
    reason: str
    actor: str
    at: str
    note: str


@dataclass(frozen=True)
class QueueItem(_Record):
    finding_id: str
    state: str
    enqueued_at: str
    priority: str
    decisions: tuple[TriageDecision, ...]


def _stamp(value: Any = None) -> str:
    """Validate an ISO timestamp and return it in a stable ISO form."""
    if value is None:
        return datetime.now(timezone.utc).isoformat()
    moment = _moment(value)
    if moment is None:
        raise VulnLifecycleError("timestamp is not a valid ISO value")
    return moment.isoformat()


class TriageQueue:
    """In-memory queue; decisions append to a per-finding audit history."""

    def __init__(self) -> None:
        self._items: dict[str, QueueItem] = {}
        self._history_limit = 100

    def enqueue(
        self, finding_id: str, *, severity: str = "", at: Any = None, reason: str = ""
    ) -> QueueItem:
        identifier = _text(finding_id)
        if not identifier:
            raise VulnLifecycleError("a finding id is required to enqueue")
        if identifier in self._items:
            return self._items[identifier]
        if len(self._items) >= MAX_ITEMS:
            raise VulnLifecycleError("triage queue is full")
        level = _norm(severity)
        priority = "high" if level in ("critical", "high") else "low" if level in ("low", "info") else "normal"
        item = QueueItem(
            finding_id=identifier,
            state="needs_review",
            enqueued_at=_stamp(at),
            priority=priority,
            decisions=(
                TriageDecision(identifier, "needs_review", _text(reason, MAX_DETAIL), "", _stamp(at), "")
                if _text(reason)
                else ()
            ),
        )
        self._items[identifier] = item
        return item

    def decide(
        self,
        finding_id: str,
        decision: str,
        *,
        reason: str,
        actor: str = "",
        at: Any = None,
        note: str = "",
    ) -> QueueItem:
        """Record a justified decision; ``actor`` is a free-text role label."""
        identifier = _text(finding_id)
        resolved = _norm(decision)
        if resolved not in DECISIONS:
            raise VulnLifecycleError(f"unknown triage decision: {decision!r}")
        if not _text(reason):
            raise VulnLifecycleError("a justification is required for a triage decision")
        if identifier not in self._items:
            raise VulnLifecycleError(f"finding {identifier!r} is not in the triage queue")
        item = self._items[identifier]
        entry = TriageDecision(
            finding_id=identifier,
            decision=resolved,
            reason=_text(reason, MAX_DETAIL),
            actor=_text(actor),  # a label such as a team or role; never contacted
            at=_stamp(at),
            note=_text(note, MAX_DETAIL),
        )
        decisions = (item.decisions + (entry,))[-self._history_limit :]
        self._items[identifier] = QueueItem(
            finding_id=identifier,
            state=resolved,
            enqueued_at=item.enqueued_at,
            priority=item.priority,
            decisions=decisions,
        )
        return self._items[identifier]

    def history(self, finding_id: str) -> tuple[TriageDecision, ...]:
        item = self._items.get(_text(finding_id))
        return item.decisions if item else ()

    def items(self) -> tuple[QueueItem, ...]:
        return tuple(sorted(self._items.values(), key=lambda item: item.finding_id))

    def states(self) -> dict[str, str]:
        return {item.finding_id: item.state for item in self.items()}

    def __len__(self) -> int:
        return len(self._items)


# ---------------------------------------------------------------------------
# G-0625 / G-0626 -- temporary exceptions and case-review flags


@dataclass(frozen=True)
class TemporaryException(_Record):
    finding_id: str
    owner: str
    reason: str
    expires_on: str
    granted_on: str = ""
    scope: str = ""

    def is_expired(self, reference: Any = None) -> bool:
        expires = _day(self.expires_on)
        if expires is None:
            return False
        return expires < _day(_reference(reference))

    def days_remaining(self, reference: Any = None) -> int | None:
        expires = _day(self.expires_on)
        if expires is None:
            return None
        return (expires - _day(_reference(reference))).days


class ExceptionRegistry:
    """Temporary exceptions kept in memory; no owner is ever contacted."""

    def __init__(self) -> None:
        self._items: dict[str, list[TemporaryException]] = defaultdict(list)

    def grant(
        self,
        finding_id: str,
        *,
        owner: str,
        reason: str,
        expires_on: Any,
        granted_on: Any = "",
        scope: str = "",
    ) -> TemporaryException:
        identifier = _text(finding_id)
        expires = _day(expires_on)
        if not identifier or not _text(owner) or not _text(reason):
            raise VulnLifecycleError("exception requires finding id, owner and reason")
        if expires is None:
            raise VulnLifecycleError("exception expiry is not a valid ISO date")
        granted = _stamp(granted_on) if granted_on else ""
        if granted:
            granted_day = _day(granted)
            if granted_day and expires < granted_day:
                raise VulnLifecycleError("exception expiry precedes the grant date")
        item = TemporaryException(
            finding_id=identifier,
            owner=_text(owner),
            reason=_text(reason, MAX_DETAIL),
            expires_on=expires.isoformat(),
            granted_on=granted,
            scope=_text(scope),
        )
        values = self._items[identifier]
        if len(values) >= 100:
            raise VulnLifecycleError("too many exceptions for one finding")
        values.append(item)
        return item

    def exceptions(self, finding_id: str) -> tuple[TemporaryException, ...]:
        return tuple(self._items.get(_text(finding_id), ()))

    def all(self) -> tuple[TemporaryException, ...]:
        return tuple(sorted(
            (item for values in self._items.values() for item in values),
            key=lambda value: (value.finding_id, value.expires_on),
        ))

    def active(self, reference: Any = None) -> tuple[TemporaryException, ...]:
        return tuple(item for item in self.all() if not item.is_expired(reference))

    def expired(self, reference: Any = None) -> tuple[TemporaryException, ...]:
        return tuple(item for item in self.all() if item.is_expired(reference))

    def flags(
        self, reference: Any = None, *, finding_ids: Iterable[str] | None = None
    ) -> tuple[ReviewFlag, ...]:
        """Visual markers for expired exceptions during manual case review."""
        wanted = None if finding_ids is None else {_text(item) for item in finding_ids}
        result: list[ReviewFlag] = []
        for item in self.expired(reference):
            if wanted is not None and item.finding_id not in wanted:
                continue
            overdue = -(item.days_remaining(reference) or 0)
            result.append(
                ReviewFlag(
                    finding_id=item.finding_id,
                    level="critical",
                    label="EXPIRED",
                    message=f"Exceção expirada em {item.expires_on} ({overdue} dia(s))",
                    expires_on=item.expires_on,
                    days_overdue=overdue,
                )
            )
        return tuple(result)

    def __len__(self) -> int:
        return sum(len(values) for values in self._items.values())


@dataclass(frozen=True)
class ReviewFlag(_Record):
    finding_id: str
    level: str
    label: str
    message: str
    expires_on: str
    days_overdue: int


def flags_for_case_review(
    registry: ExceptionRegistry, finding_ids: Iterable[str], reference: Any = None
) -> tuple[ReviewFlag, ...]:
    """Expired-exception markers for the findings shown in a case review."""
    return registry.flags(reference, finding_ids=finding_ids)


# ---------------------------------------------------------------------------
# G-0627 -- vulnerability age from first documented observation


def vulnerability_age(first_seen: Any, *, reference: Any = None) -> int | None:
    """Days since the first documented observation; unknown when undated.

    A date in the future relative to ``reference`` is not a documented past
    observation, so it yields ``None`` instead of a negative age.
    """
    start = _day(_field(first_seen, "first_seen", "first_observed", "observed_on", default=first_seen))
    if start is None:
        return None
    today = _day(_reference(reference))
    if start > today:
        return None
    return (today - start).days


def _age_bucket(days: int) -> str:
    if days <= 30:
        return "0-30d"
    if days <= 90:
        return "31-90d"
    if days <= 180:
        return "91-180d"
    if days <= 364:
        return "181-364d"
    return "365d+"


@dataclass(frozen=True)
class AgeEntry(_Record):
    finding_id: str
    first_seen: str
    age_days: int | None
    bucket: str


def age_report(findings: Any, *, reference: Any = None) -> tuple[AgeEntry, ...]:
    """Age every finding that carries a documented first observation."""
    result: list[AgeEntry] = []
    for record in _items(findings):
        identifier = _text(_field(record, "id", "finding_id", "rule", "rule_id", "cve"))
        first = _field(record, "first_seen", "first_observed", "observed_on")
        days = vulnerability_age(first, reference=reference)
        result.append(
            AgeEntry(
                finding_id=identifier,
                first_seen=_text(first),
                age_days=days,
                bucket=_age_bucket(days) if days is not None else "unknown",
            )
        )
    return tuple(sorted(result, key=lambda entry: (-(entry.age_days or 0), entry.finding_id)))


# ---------------------------------------------------------------------------
# G-0628 -- time between detection, acceptance, fix and verification


TIMELINE_STAGES = ("detected", "accepted", "fixed", "verified")
_STAGE_ALIASES = {
    "detected": ("detected", "detected_at", "detection", "first_seen", "discovered_at"),
    "accepted": ("accepted", "accepted_at", "acceptance", "triaged_at"),
    "fixed": ("fixed", "fixed_at", "fix_applied", "remediated_at"),
    "verified": ("verified", "verified_at", "verification", "closed_at"),
}
_DURATION_PAIRS = (
    ("detection_to_acceptance", "detected", "accepted"),
    ("acceptance_to_fix", "accepted", "fixed"),
    ("fix_to_verification", "fixed", "verified"),
    ("detection_to_verification", "detected", "verified"),
)


@dataclass(frozen=True)
class Timeline(_Record):
    finding_id: str
    stages: dict[str, str]
    durations: dict[str, int | None]
    warnings: tuple[str, ...]


def lifecycle_timeline(record: Any) -> Timeline:
    """Measure intervals from timestamps present in an imported record.

    Only the four documented stages are read. Missing stages give ``None``
    durations, and a negative interval is reported as ``out_of_order`` rather
    than silently turned into a measurement.
    """
    identifier = _text(_field(record, "id", "finding_id", "rule", "rule_id", "cve"))
    stages: dict[str, str] = {}
    warnings: list[str] = []
    for stage in TIMELINE_STAGES:
        raw = _field(record, *_STAGE_ALIASES[stage])
        moment = _moment(raw)
        if moment is None:
            warnings.append(f"missing:{stage}")
        else:
            stages[stage] = moment.isoformat()
    durations: dict[str, int | None] = {}
    for name, start, end in _DURATION_PAIRS:
        if start not in stages or end not in stages:
            durations[name] = None
            continue
        first, last = _moment(stages[start]), _moment(stages[end])
        assert first is not None and last is not None
        delta = int((last - first).total_seconds())
        if delta < 0:
            warnings.append(f"out_of_order:{name}")
            durations[name] = None
        else:
            durations[name] = delta
    return Timeline(identifier, stages, durations, tuple(sorted(warnings)))


def summarize_timelines(timelines: Any) -> dict[str, dict[str, int | None]]:
    """Median/min/max per interval over timelines that have a measurement."""
    result: dict[str, dict[str, int | None]] = {}
    for name, _, _ in _DURATION_PAIRS:
        values = [
            timeline.durations[name]
            for timeline in _items(timelines)
            if isinstance(timeline, Timeline) and timeline.durations.get(name) is not None
        ]
        result[name] = {
            "count": len(values),
            "median_seconds": int(median(values)) if values else None,
            "min_seconds": min(values) if values else None,
            "max_seconds": max(values) if values else None,
        }
    return result


# ---------------------------------------------------------------------------
# G-0629 -- recurring vulnerabilities by package and product family


@dataclass(frozen=True)
class RecurringEntry(_Record):
    package: str
    family: str
    occurrences: int
    distinct_findings: int
    assets: tuple[str, ...]
    first_seen: str
    last_seen: str


def recurring_report(
    findings: Any, *, families: Mapping[str, str] | None = None, min_occurrences: int = 2
) -> tuple[RecurringEntry, ...]:
    """Packages whose findings recur across scans, assets or observations."""
    if min_occurrences < 2:
        raise VulnLifecycleError("min_occurrences must be at least 2")
    family_map = {_norm(name): _text(value) for name, value in (families or {}).items()}
    buckets: dict[tuple[str, str], list[Any]] = defaultdict(list)
    for record in _items(findings):
        package = _text(_field(record, "package", "component", "purl", "name"))
        if not package:
            continue
        family = _text(_field(record, "family", "product_family"))
        if not family:
            family = family_map.get(_norm(package), "")
        buckets[(_norm(package), _norm(family))].append(record)
    entries: list[RecurringEntry] = []
    for (package_key, family_key), members in buckets.items():
        if len(members) < min_occurrences:
            continue
        first_values = [_text(_field(member, "first_seen", "detected_at", "observed_on")) for member in members]
        last_values = [_text(_field(member, "last_seen", "observed_on", "detected_at")) for member in members]
        entries.append(
            RecurringEntry(
                package=_text(_field(members[0], "package", "component", "purl", "name")),
                family=_field(members[0], "family", "product_family", default="") or family_map.get(package_key, ""),
                occurrences=len(members),
                distinct_findings=len({
                    _norm(_field(member, "id", "finding_id", "cve", "rule", "rule_id"))
                    for member in members
                }),
                assets=_dedup(tuple(_norm(_field(member, "asset", "target", "host")) for member in members)),
                first_seen=min((value for value in first_values if value), default=""),
                last_seen=max((value for value in last_values if value), default=""),
            )
        )
    return tuple(sorted(entries, key=lambda entry: (-entry.occurrences, entry.package, entry.family)))


# ---------------------------------------------------------------------------
# G-0630 -- findings that reappear after a version change


@dataclass(frozen=True)
class VersionObservation(_Record):
    finding_id: str
    asset: str
    component: str
    version: str
    observed_on: str
    status: str


@dataclass(frozen=True)
class Reappearance(_Record):
    finding_id: str
    asset: str
    component: str
    first_version: str
    absent_version: str
    reappeared_version: str
    first_seen: str
    absent_on: str
    reappeared_on: str


_PRESENT_STATES = frozenset({"open", "present", "found", "detected", "active", "reopened"})
_ABSENT_STATES = frozenset({"absent", "fixed", "resolved", "closed", "not_found", "verified"})


def _observation(record: Any) -> VersionObservation:
    status = _norm(_field(record, "status", "state"))
    if not status:
        status = "present" if _field(record, "present", default=False) else "unknown"
    return VersionObservation(
        finding_id=_text(_field(record, "finding_id", "id", "rule", "rule_id", "cve")),
        asset=_text(_field(record, "asset", "target", "host")),
        component=_text(_field(record, "component", "package", "purl")),
        version=_text(_field(record, "version")),
        observed_on=_text(_field(record, "observed_on", "detected_at", "first_seen", "at")),
        status=status,
    )


def reappearing_findings(
    observations: Any, *, require_version_change: bool = True
) -> tuple[Reappearance, ...]:
    """Find present -> absent -> present sequences for the same finding.

    ``version`` is compared as a reported label, not as a semantic version:
    any different string counts as an update. Records are ordered by their
    documented observation date, and a finding without an intervening absent
    record is not a reappearance.
    """
    groups: dict[tuple[str, str, str], list[VersionObservation]] = defaultdict(list)
    for record in _items(observations):
        item = record if isinstance(record, VersionObservation) else _observation(record)
        if not item.finding_id:
            continue
        groups[(item.finding_id, item.asset, item.component)].append(item)
    result: list[Reappearance] = []
    for (finding_id, asset, component), values in groups.items():
        ordered = sorted(values, key=lambda item: (item.observed_on, item.version))
        first = next((item for item in ordered if item.status in _PRESENT_STATES), None)
        if first is None:
            continue
        after_first = ordered[ordered.index(first) + 1 :]
        absent = next((item for item in after_first if item.status in _ABSENT_STATES), None)
        if absent is None:
            continue
        after_absent = after_first[after_first.index(absent) + 1 :]
        again = next(
            (
                item for item in after_absent
                if item.status in _PRESENT_STATES
                and (not require_version_change or item.version != first.version)
            ),
            None,
        )
        if again is None:
            continue
        result.append(
            Reappearance(
                finding_id=finding_id, asset=asset, component=component,
                first_version=first.version, absent_version=absent.version,
                reappeared_version=again.version, first_seen=first.observed_on,
                absent_on=absent.observed_on, reappeared_on=again.observed_on,
            )
        )
    return tuple(sorted(
        result, key=lambda item: (item.reappeared_on, item.finding_id, item.component)
    ))


# ---------------------------------------------------------------------------
# G-0631 -- compare two scanner runs and explain state changes


@dataclass(frozen=True)
class StateChange(_Record):
    finding_id: str
    state: str
    explanation: str
    before: dict[str, Any]
    after: dict[str, Any]


@dataclass(frozen=True)
class ScanComparison(_Record):
    previous_count: int
    current_count: int
    added: tuple[StateChange, ...]
    removed: tuple[StateChange, ...]
    changes: tuple[StateChange, ...]
    unchanged: tuple[str, ...]


def _scan_key(record: Any) -> tuple[str, str, str, str]:
    return (
        _norm(_field(record, "tool", "scanner")),
        _norm(_field(record, "id", "rule", "rule_id", "ruleId", "cve")),
        _norm(_field(record, "target", "host", "asset")),
        _norm(_field(record, "component", "package", "purl")),
    )


def _scan_value(record: Any) -> dict[str, Any]:
    if isinstance(record, _Record):
        return record.as_dict()
    if isinstance(record, Mapping):
        return copy.deepcopy(dict(record))
    return {"value": _text(record, MAX_DETAIL)}


def _scan_brief(record: Any) -> dict[str, Any]:
    value = _scan_value(record)
    return {
        name: value.get(name, "")
        for name in ("tool", "id", "severity", "target", "component", "version", "evidence", "advisory", "cve")
    }


def compare_scans(previous: Any, current: Any) -> ScanComparison:
    """Explain how findings differ between two runs, field by field.

    Only observable fields are compared. Severity changes are reported using
    the documented order; a stable finding is ``unchanged`` when none of the
    compared fields differ. No cause is inferred for added or removed items.
    """
    old: dict[tuple[str, str, str, str], Any] = {}
    new: dict[tuple[str, str, str, str], Any] = {}
    for record in _items(previous):
        old.setdefault(_scan_key(record), record)
    for record in _items(current):
        new.setdefault(_scan_key(record), record)
    added: list[StateChange] = []
    removed: list[StateChange] = []
    changes: list[StateChange] = []
    unchanged: list[str] = []
    for key in sorted(set(new) - set(old)):
        added.append(StateChange("|".join(key), "added", "achado presente apenas na execução atual", {}, _scan_brief(new[key])))
    for key in sorted(set(old) - set(new)):
        removed.append(StateChange("|".join(key), "removed", "achado ausente na execução atual", _scan_brief(old[key]), {}))
    for key in sorted(set(old) & set(new)):
        before, after = _scan_brief(old[key]), _scan_brief(new[key])
        identifier = "|".join(key)
        found: list[StateChange] = []
        old_severity = _norm(before.get("severity"))
        new_severity = _norm(after.get("severity"))
        if old_severity != new_severity and old_severity in SEVERITY_ORDER and new_severity in SEVERITY_ORDER:
            direction = "aumentou" if SEVERITY_ORDER[new_severity] > SEVERITY_ORDER[old_severity] else "diminuiu"
            found.append(StateChange(identifier, f"severity_{direction}", f"severidade {direction}: {old_severity} -> {new_severity}", before, after))
        for name, label in (("evidence", "evidência"), ("version", "versão"), ("advisory", "advisory"), ("cve", "CVE")):
            if _text(before.get(name)) != _text(after.get(name)):
                found.append(
                    StateChange(
                        identifier, f"{name}_changed",
                        f"{label} alterado: {_text(before.get(name)) or 'ausente'} -> {_text(after.get(name)) or 'ausente'}",
                        before, after,
                    )
                )
        if found:
            changes.extend(found)
        else:
            unchanged.append(identifier)
    return ScanComparison(len(old), len(new), tuple(added), tuple(removed), tuple(changes), tuple(unchanged))


# ---------------------------------------------------------------------------
# G-0632 -- scanner coverage gaps for inventoried assets


@dataclass(frozen=True)
class CoverageGap(_Record):
    asset: str
    reason: str
    last_seen: str
    tool: str


def _asset_variants(value: Any) -> set[str]:
    raw = _norm(_field(value, "id", "asset_id", "name", "host", "target", "asset"))
    if not raw:
        return set()
    variants = {raw}
    unqualified = re.sub(r"^[a-z][a-z0-9+.-]*://", "", raw)
    variants.add(unqualified)
    variants.add(unqualified.rstrip("/"))
    variants.add(re.sub(r":\d+$", "", unqualified.rstrip("/")))
    return {item for item in variants if item}


def coverage_report(
    inventory: Any,
    *,
    scanned: Any,
    reference: Any = None,
    stale_after_days: int | None = None,
) -> dict[str, Any]:
    """Coverage statistics and gaps for assets present in the inventory."""
    if stale_after_days is not None and stale_after_days < 1:
        raise VulnLifecycleError("stale_after_days must be a positive integer")
    scanned_keys: set[str] = set()
    last_seen: dict[str, str] = {}
    tools: dict[str, str] = {}
    for record in _items(scanned):
        keys = _asset_variants(record)
        scanned_keys.update(keys)
        seen = _text(_field(record, "scanned_at", "last_scan", "at", "observed_on"))
        tool = _text(_field(record, "tool", "scanner"))
        for key in keys:
            if seen and (not last_seen.get(key) or seen > last_seen[key]):
                last_seen[key] = seen
            if tool and not tools.get(key):
                tools[key] = tool
    ref = _reference(reference)
    gaps: list[CoverageGap] = []
    covered = 0
    for record in _items(inventory):
        variants = _asset_variants(record)
        if not variants:
            continue
        asset = _text(_field(record, "id", "asset_id", "name", "host", "target", "asset"))
        matched = variants & scanned_keys
        if not matched:
            gaps.append(CoverageGap(asset, "no_scan", "", ""))
            continue
        seen = max((last_seen.get(key, "") for key in matched), default="")
        if stale_after_days is not None:
            moment = _moment(seen)
            if moment is None or (ref - moment).days > stale_after_days:
                gaps.append(CoverageGap(asset, "stale", seen, tools.get(sorted(matched)[0], "")))
                continue
        covered += 1
    total = len(_items(inventory))
    return {
        "total": total,
        "covered": covered,
        "missing": sum(1 for gap in gaps if gap.reason == "no_scan"),
        "stale": sum(1 for gap in gaps if gap.reason == "stale"),
        "ratio": round(covered / total, 4) if total else 0.0,
        "gaps": tuple(gaps),
    }


def coverage_gaps(inventory: Any, **kwargs: Any) -> tuple[CoverageGap, ...]:
    """Only the assets without scanner coverage (and optionally stale ones)."""
    return coverage_report(inventory, **kwargs)["gaps"]


# ---------------------------------------------------------------------------
# G-0633 -- scanner version and configuration recorded for each import


@dataclass(frozen=True)
class ScannerRun(_Record):
    tool: str
    version: str
    config: dict[str, Any]
    imported_at: str
    finding_count: int
    source: str
    run_id: str


def _sanitize_config(value: Any, depth: int = 0) -> Any:
    """Copy configuration without authentication material or live objects."""
    if depth > 6:
        return ""
    if isinstance(value, Mapping):
        result: dict[str, Any] = {}
        for name, item in list(value.items())[:MAX_CONFIG_KEYS]:
            key = _text(name, 100)
            if not key or _norm(key).replace("_", "") in _SENSITIVE_CONFIG_KEYS:
                continue
            result[key] = _sanitize_config(item, depth + 1)
        return result
    if isinstance(value, (list, tuple)):
        return [_sanitize_config(item, depth + 1) for item in list(value)[:50]]
    if isinstance(value, bool) or isinstance(value, int) or isinstance(value, float):
        return value
    if isinstance(value, str):
        return _SECRET_TEXT.sub("[REDACTED]", _text(value, MAX_DETAIL))
    return ""


class ImportLedger:
    """In-memory record of each import's scanner version and safe config."""

    def __init__(self) -> None:
        self._runs: list[ScannerRun] = []

    def record(
        self,
        *,
        tool: str,
        version: str = "",
        config: Any = None,
        findings: Any = (),
        imported_at: Any = None,
        source: str = "",
    ) -> ScannerRun:
        tool_name = _text(tool)
        if not tool_name:
            raise VulnLifecycleError("a scanner tool name is required")
        if isinstance(findings, int) and not isinstance(findings, bool):
            count = max(findings, 0)
        else:
            count = len(_items(findings))
        stamp = _stamp(imported_at)
        safe_config = _sanitize_config(config or {})
        try:
            encoded = json.dumps(safe_config, sort_keys=True, default=str)
        except (TypeError, ValueError):
            encoded = ""
        digest = hashlib.sha256(
            f"{tool_name}|{_text(version)}|{stamp}|{_text(source)}|{count}|{encoded}".encode("utf-8")
        ).hexdigest()[:16]
        run = ScannerRun(
            tool=tool_name, version=_text(version), config=safe_config,
            imported_at=stamp, finding_count=count, source=_text(source), run_id=digest,
        )
        if len(self._runs) >= MAX_ITEMS:
            raise VulnLifecycleError("import ledger is full")
        self._runs.append(run)
        return run

    def runs_for(self, tool: str) -> tuple[ScannerRun, ...]:
        return tuple(run for run in self._runs if _norm(run.tool) == _norm(tool))

    def latest(self, tool: str) -> ScannerRun | None:
        runs = self.runs_for(tool)
        return max(runs, key=lambda run: (run.imported_at, run.run_id)) if runs else None

    def versions(self, tool: str) -> tuple[str, ...]:
        return _dedup(tuple(run.version for run in self.runs_for(tool) if run.version))

    def all(self) -> tuple[ScannerRun, ...]:
        return tuple(self._runs)

    def __len__(self) -> int:
        return len(self._runs)


def record_import(ledger: ImportLedger, **kwargs: Any) -> ScannerRun:
    """Convenience wrapper around :meth:`ImportLedger.record`."""
    return ledger.record(**kwargs)


# ---------------------------------------------------------------------------
# G-0634 -- dependency analyses from different languages


ECOSYSTEMS = ("npm", "pypi", "maven", "go", "cargo", "gem", "nuget")


@dataclass(frozen=True)
class DependencyRecord(_Record):
    ecosystem: str
    name: str
    version: str
    scope: str
    parent: str
    asset: str
    raw_ref: str


def _depend(
    rows: list[DependencyRecord], *, ecosystem: str, name: Any, version: Any = "",
    scope: Any = "", parent: Any = "", asset: str = "", raw_ref: str = "",
) -> None:
    name_text = _text(name)
    if not name_text or len(rows) >= MAX_ITEMS:
        return
    resolved = _norm(scope)
    if resolved not in SCOPES:
        resolved = "unknown"
    rows.append(
        DependencyRecord(
            ecosystem=ecosystem, name=name_text, version=_text(version),
            scope=resolved, parent=_text(parent), asset=asset, raw_ref=_text(raw_ref, MAX_DETAIL),
        )
    )


def _npm_scope(meta: Any) -> str:
    if isinstance(meta, Mapping) and (meta.get("dev") is True or meta.get("devDependencies")):
        return "development"
    return "production"


def import_npm_dependencies(data: Any, *, asset: str = "") -> tuple[DependencyRecord, ...]:
    """Read ``package-lock.json`` or ``npm ls --json`` without running npm."""
    rows: list[DependencyRecord] = []
    if isinstance(data, Mapping) and "packages" in data:
        packages = data.get("packages")
        if not isinstance(packages, Mapping):
            raise VulnLifecycleError("npm packages must be a mapping")
        for path, meta in packages.items():
            path_text = _text(path)
            if not path_text or not isinstance(meta, Mapping):
                continue
            name = _text(meta.get("name")) or path_text.split("node_modules/")[-1].rstrip("/")
            if not name or path_text == "":
                continue
            parent = ""
            if "/node_modules/" in path_text:
                parent = path_text.rsplit("/node_modules/", 1)[0].split("node_modules/")[-1]
            _depend(rows, ecosystem="npm", name=name, version=meta.get("version", ""),
                    scope="development" if meta.get("dev") is True else "production",
                    parent=parent, asset=asset, raw_ref=f"npm:packages[{path_text}]")
        return tuple(rows)
    if isinstance(data, Mapping) and "dependencies" in data:
        def walk(deps: Any, parent: str) -> None:
            if not isinstance(deps, Mapping):
                return
            for name, meta in deps.items():
                if not isinstance(meta, Mapping):
                    continue
                _depend(rows, ecosystem="npm", name=name, version=meta.get("version", ""),
                        scope=_npm_scope(meta), parent=parent, asset=asset,
                        raw_ref=f"npm:dependencies[{name}]")
                walk(meta.get("dependencies"), _text(name))
        walk(data.get("dependencies"), "")
        return tuple(rows)
    for item in _items(data):
        if isinstance(item, Mapping):
            _depend(rows, ecosystem="npm", name=_field(item, "name", "package"),
                    version=_field(item, "version"), scope=_npm_scope(item),
                    asset=asset, raw_ref="npm:list")
    return tuple(rows)


def import_pypi_dependencies(data: Any, *, asset: str = "") -> tuple[DependencyRecord, ...]:
    """Read ``pip list --format=json`` or ``pipdeptree --json`` output."""
    rows: list[DependencyRecord] = []
    for item in _items(data):
        if not isinstance(item, Mapping):
            continue
        package = item.get("package") if isinstance(item.get("package"), Mapping) else item
        name = _field(package, "name", "package_name", "key")
        version = _field(package, "version", "installed_version")
        if not name:
            continue
        _depend(rows, ecosystem="pypi", name=name, version=version, asset=asset,
                raw_ref=_text(item.get("raw_ref"), MAX_DETAIL) or "pypi:package")
        for child in _items(item.get("dependencies")):
            child_name = _field(child, "name", "key", "package_name") if not isinstance(child, str) else child
            child_version = _field(child, "installed_version", "version", "required_version") if not isinstance(child, str) else ""
            _depend(rows, ecosystem="pypi", name=child_name, version=child_version,
                    parent=name, asset=asset, raw_ref=f"pypi:dependency[{name}]")
    return tuple(rows)


_MAVEN_COORD = re.compile(
    r"([A-Za-z0-9_.-]+):([A-Za-z0-9_.-]+):([A-Za-z0-9_.-]+):([A-Za-z0-9_.-]+)(?::([A-Za-z0-9_.-]+))?"
)
_MAVEN_SCOPES = {"test": "test", "provided": "build", "system": "build", "runtime": "production", "compile": "production"}


def import_maven_dependencies(data: Any, *, asset: str = "") -> tuple[DependencyRecord, ...]:
    """Read ``dependency:tree`` text (or structured JSON) offline."""
    rows: list[DependencyRecord] = []
    if isinstance(data, str):
        stack: dict[int, str] = {}
        for index, line in enumerate(data.splitlines(), 1):
            if "omitted for duplicate" in line or "omitted for conflict" in line:
                continue
            match = _MAVEN_COORD.search(line)
            if not match:
                continue
            prefix = line[: match.start()]
            # Maven draws one connector per level; the first level has one
            # connector ("+-" or "\-"), so depth is connectors minus one.
            depth = max(prefix.count("+-") + prefix.count("\\-") + prefix.count("|") - 1, 0)
            name = f"{match.group(1)}:{match.group(2)}"
            scope = match.group(5) or ""
            parent = stack.get(depth - 1, "") if depth else ""
            stack[depth] = name
            for key in list(stack):
                if key > depth:
                    del stack[key]
            _depend(rows, ecosystem="maven", name=name, version=match.group(4),
                    scope=_MAVEN_SCOPES.get(_norm(scope), "unknown"), parent=parent,
                    asset=asset, raw_ref=f"maven:line[{index}]")
        return tuple(rows)

    def walk(items: Any, parent: str) -> None:
        for item in _items(items):
            if not isinstance(item, Mapping):
                continue
            name = _field(item, "artifactId", "name", "id")
            group = _field(item, "groupId", "group")
            full = f"{group}:{name}" if group else name
            version = _field(item, "version")
            scope = _MAVEN_SCOPES.get(_norm(_field(item, "scope")), "unknown")
            _depend(rows, ecosystem="maven", name=full, version=version,
                    scope=scope, parent=parent, asset=asset, raw_ref="maven:tree")
            walk(_field(item, "children", "dependencies", default=[]), full)
    walk(data, "")
    return tuple(rows)


def import_go_dependencies(data: Any, *, asset: str = "") -> tuple[DependencyRecord, ...]:
    """Read ``go list -m -json`` objects or ``go.mod`` require lines."""
    rows: list[DependencyRecord] = []
    objects: list[Any] = []
    if isinstance(data, str):
        decoder = json.JSONDecoder()
        rest = data.strip()
        while rest:
            try:
                value, end = decoder.raw_decode(rest)
            except ValueError:
                objects = []
                break
            objects.append(value)
            rest = rest[end:].lstrip()
        if not objects:
            depth = 0
            in_block = False
            for index, line in enumerate(data.splitlines(), 1):
                stripped = line.strip()
                if stripped.startswith("require ("):
                    in_block = True
                    continue
                if in_block and stripped == ")":
                    in_block = False
                    continue
                if in_block or stripped.startswith("require "):
                    parts = stripped.replace("require ", "").split()
                    if len(parts) >= 2:
                        _depend(rows, ecosystem="go", name=parts[0], version=parts[1],
                                asset=asset, raw_ref=f"go:line[{index}]")
            del depth
            return tuple(rows)
    else:
        objects = _items(data)
    for item in objects:
        if not isinstance(item, Mapping):
            continue
        name = _field(item, "Path", "path", "ImportPath", "Module")
        replacement = item.get("Replace")
        version = _field(item, "Version", "version")
        if isinstance(replacement, Mapping):
            version = _field(replacement, "Version", "version") or version
        _depend(rows, ecosystem="go", name=name, version=version,
                scope="production", asset=asset, raw_ref=_text(item.get("Dir"), MAX_DETAIL) or "go:module")
    return tuple(rows)


def import_cargo_dependencies(data: Any, *, asset: str = "") -> tuple[DependencyRecord, ...]:
    """Read ``Cargo.lock`` text or ``cargo metadata`` JSON packages/resolve."""
    rows: list[DependencyRecord] = []
    if isinstance(data, str):
        current: dict[str, str] = {}
        index = 0
        def flush() -> None:
            if current.get("name"):
                _depend(rows, ecosystem="cargo", name=current["name"], version=current.get("version", ""),
                        asset=asset, raw_ref=f"cargo:package[{index}]")
            current.clear()
        for line in data.splitlines() + ["[[package]]"]:
            stripped = line.strip()
            if stripped == "[[package]]":
                flush()
                index += 1
                continue
            match = re.match(r'^(name|version)\s*=\s*"([^"]+)"', stripped)
            if match:
                current[match.group(1)] = match.group(2)
        return tuple(rows)
    resolve = data.get("resolve") if isinstance(data, Mapping) else None
    parents: dict[str, str] = {}
    if isinstance(resolve, Mapping):
        for node in _items(resolve.get("nodes")):
            if not isinstance(node, Mapping):
                continue
            for child in _items(node.get("deps")):
                child_id = _field(child, "pkg", "name") if isinstance(child, Mapping) else _text(child)
                if child_id:
                    parents[_text(child_id)] = _field(node, "id", "name")
    packages = data.get("packages") if isinstance(data, Mapping) else _items(data)
    for item in _items(packages):
        if not isinstance(item, Mapping):
            continue
        identifier = _text(item.get("id"))
        _depend(rows, ecosystem="cargo", name=_field(item, "name"), version=_field(item, "version"),
                parent=parents.get(identifier, ""), asset=asset, raw_ref="cargo:package")
    return tuple(rows)


def import_gem_dependencies(data: Any, *, asset: str = "") -> tuple[DependencyRecord, ...]:
    """Read the ``GEM``/``specs`` section of a ``Gemfile.lock`` or JSON rows."""
    rows: list[DependencyRecord] = []
    if isinstance(data, str):
        in_specs = False
        for index, line in enumerate(data.splitlines(), 1):
            stripped = line.strip()
            if stripped == "GEM":
                in_specs = True
                continue
            if in_specs and re.match(r"^[A-Z]+$", stripped):
                in_specs = False
            if not in_specs:
                continue
            match = re.match(r"^([A-Za-z0-9_.-]+)\s+\(([^)]+)\)", stripped)
            if match and line.startswith("    "):
                _depend(rows, ecosystem="gem", name=match.group(1), version=match.group(2),
                        asset=asset, raw_ref=f"gem:line[{index}]")
        return tuple(rows)
    for item in _items(data):
        if isinstance(item, Mapping):
            _depend(rows, ecosystem="gem", name=_field(item, "name", "gem"),
                    version=_field(item, "version"), asset=asset, raw_ref="gem:package")
    return tuple(rows)


def import_nuget_dependencies(data: Any, *, asset: str = "") -> tuple[DependencyRecord, ...]:
    """Read ``packages.lock.json`` dependency maps."""
    rows: list[DependencyRecord] = []
    if not isinstance(data, Mapping):
        return rows
    dependencies = data.get("dependencies")
    if not isinstance(dependencies, Mapping):
        for item in _items(dependencies):
            if isinstance(item, Mapping):
                _depend(rows, ecosystem="nuget", name=_field(item, "id", "name"),
                        version=_field(item, "resolved", "version"), asset=asset, raw_ref="nuget:package")
        return tuple(rows)
    for framework, packages in dependencies.items():
        if not isinstance(packages, Mapping):
            continue
        for name, meta in packages.items():
            if not isinstance(meta, Mapping):
                continue
            scope = "production" if _norm(meta.get("type")) == "direct" else "unknown"
            _depend(rows, ecosystem="nuget", name=name, version=_field(meta, "resolved", "requested"),
                    scope=scope, asset=asset, raw_ref=f"nuget:{_text(framework)}[{name}]")
    return tuple(rows)


def _detect_ecosystem(data: Any) -> str:
    if isinstance(data, str):
        if "[[package]]" in data:
            return "cargo"
        if re.search(r"^GEM\s*$", data, re.MULTILINE) and re.search(r"^\s+specs:", data, re.MULTILINE):
            return "gem"
        if "[INFO]" in data and _MAVEN_COORD.search(data):
            return "maven"
        if "require (" in data or re.search(r'"(?:Path|Module)"\s*:', data):
            return "go"
        if _MAVEN_COORD.search(data):
            return "maven"
        try:
            data = json.loads(data)
        except (TypeError, ValueError) as exc:
            raise VulnLifecycleError("cannot detect the dependency analysis format") from exc
    if isinstance(data, Mapping):
        if "packages" in data and "dev" in str(data.get("packages"))[:2000]:
            return "npm"
        if "resolve" in data or ("packages" in data and isinstance(data.get("packages"), list)):
            return "cargo"
        if "dependencies" in data and isinstance(data.get("dependencies"), Mapping):
            # NuGet nests packages under a framework name; npm nests them
            # directly under "dependencies".
            framework = next(iter(data["dependencies"].values()), {})
            sample = next(iter(framework.values()), {}) if isinstance(framework, Mapping) else framework
            if isinstance(sample, Mapping) and any(
                key in sample for key in ("resolved", "requested", "contentHash", "type")
            ):
                return "nuget"
            return "npm"
        if "Path" in data or "Module" in data:
            return "go"
        if "dependencies" in data or "lockfileVersion" in data:
            return "npm"
        if "package" in data or "package_name" in data:
            return "pypi"
    if isinstance(data, (list, tuple)):
        sample = next((item for item in data if isinstance(item, Mapping)), {})
        if "artifactId" in sample:
            return "maven"
        if "Path" in sample or "Module" in sample:
            return "go"
        if "package_name" in sample or "key" in sample or "installed_version" in sample:
            return "pypi"
        if "dev" in sample:
            return "npm"
        return "pypi"
    raise VulnLifecycleError("cannot detect the dependency analysis format")


_IMPORTERS = {
    "npm": import_npm_dependencies,
    "pypi": import_pypi_dependencies,
    "maven": import_maven_dependencies,
    "go": import_go_dependencies,
    "cargo": import_cargo_dependencies,
    "gem": import_gem_dependencies,
    "nuget": import_nuget_dependencies,
}


def import_dependency_analysis(
    data: Any, *, ecosystem: str = "auto", asset: str = ""
) -> tuple[DependencyRecord, ...]:
    """Normalise a dependency analysis from any supported language.

    ``ecosystem`` accepts one of :data:`ECOSYSTEMS` or ``auto`` (detection by
    document shape). Each adapter is independent: none of them invokes an
    external package manager and none opens a network connection.
    """
    resolved = _norm(ecosystem) or "auto"
    if resolved == "auto":
        resolved = _detect_ecosystem(data)
    if resolved not in ECOSYSTEMS:
        raise VulnLifecycleError(f"unsupported dependency ecosystem: {ecosystem!r}")
    return _IMPORTERS[resolved](data, asset=asset)
