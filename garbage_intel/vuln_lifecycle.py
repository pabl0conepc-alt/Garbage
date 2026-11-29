"""Offline vulnerability lifecycle analysis (catalogue area 13, G-0635..G-0650).

The module turns advisory data, scanner findings and patch inventories into
deterministic, in-memory decisions.  It is deliberately self-contained: it
uses only the standard library, performs no network I/O, reads no credentials,
touches no database and executes nothing from the data it inspects.  Every
entry point accepts plain dictionaries/JSON and returns plain dataclasses or
dictionaries, so callers can persist or render the result however they like.

Coverage (one function group per catalogue idea):

====================  =========================================================
Idea                  Entry point
====================  =========================================================
G-0635                :func:`parse_ghsa`
G-0636                :func:`import_osv`, :func:`validate_affected_range`
G-0637                :func:`native_identifier`
G-0638                :func:`classify_matches`
G-0639                :func:`version_status`, :func:`needs_manual_review`
G-0640                :func:`apply_filters`
G-0641                :func:`remediation_plan`
G-0642                :func:`breaking_change_risk`
G-0643                :func:`record_regression_test`
G-0644                :func:`import_patch_status`
G-0645                :func:`compare_patch_baseline`
G-0646                :func:`coverage_matrix`
G-0647                :func:`register_false_positive`, :func:`is_valid`
G-0648                :func:`reevaluate_exceptions`
G-0649                :func:`export_vex`, :func:`export_cdx_vdr`
G-0650                :func:`build_fixtures`, :func:`validate_fixtures`
====================  =========================================================

Nothing here is authoritative about the outside world: advisories and patch
statuses are taken at face value from the caller's own documents.  Ambiguous
version matches are never guessed — they are flagged for manual review.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import date
from typing import Any, Iterable, Mapping, NamedTuple, Sequence

from .errors import ValidationError

__all__ = [
    # constants
    "MAX_ITEMS",
    "MAX_TEXT_CHARS",
    "VEX_STATUSES",
    "VEX_JUSTIFICATIONS",
    "MATCH_METHODS",
    "PATCH_STATUSES",
    "CRITICALITIES",
    "ENVIRONMENTS",
    "VERSION_TYPES",
    # version handling (G-0636, G-0639, G-0642, G-0650)
    "Version",
    "parse_version",
    "compare_versions",
    "is_affected_version",
    "version_status",
    # advisories (G-0635, G-0636, G-0637)
    "AffectedPackage",
    "Advisory",
    "parse_ghsa",
    "import_osv",
    "validate_affected_range",
    "native_identifier",
    # matching and triage (G-0638, G-0639, G-0640)
    "ClassifiedMatch",
    "ManualReview",
    "classify_matches",
    "needs_manual_review",
    "apply_filters",
    # remediation (G-0641, G-0642, G-0643)
    "RemediationGroup",
    "BreakingRisk",
    "RegressionTest",
    "remediation_plan",
    "breaking_change_risk",
    "record_regression_test",
    # patch management (G-0644, G-0645, G-0646)
    "PatchStatus",
    "BaselineReport",
    "import_patch_status",
    "compare_patch_baseline",
    "coverage_matrix",
    # exceptions (G-0647, G-0648)
    "FalsePositive",
    "ReopenedFinding",
    "register_false_positive",
    "is_valid",
    "reevaluate_exceptions",
    # export (G-0649)
    "validate_schema",
    "export_vex",
    "export_cdx_vdr",
    # fixtures (G-0650)
    "build_fixtures",
    "validate_fixtures",
]

MAX_ITEMS = 10_000
MAX_TEXT_CHARS = 2_000

VEX_STATUSES = ("affected", "not_affected", "fixed", "under_investigation")
VEX_JUSTIFICATIONS = (
    "component_not_present",
    "vulnerable_code_not_present",
    "vulnerable_code_not_in_execute_path",
    "vulnerable_code_cannot_be_controlled_by_adversary",
    "inline_mitigations_already_exist",
)
MATCH_METHODS = ("purl", "cpe", "exact", "heuristic")
CONFIRMED_METHODS = frozenset({"purl", "exact"})
PATCH_STATUSES = ("installed", "pending", "missing", "not_applicable")
CRITICALITIES = ("critical", "high", "medium", "low", "info")
ENVIRONMENTS = ("production", "staging", "development", "test")
VERSION_TYPES = ("SEMVER", "ECOSYSTEM", "GIT")

_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
_GHSA_RE = re.compile(r"^GHSA-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4}$", re.IGNORECASE)
_VERSION_RE = re.compile(
    r"^v?(?P<release>\d+(?:\.\d+)*)"
    r"(?:[-.]?(?P<pre>dev|alpha|beta|pre|rc|a|b|c)[-.]?(?P<pre_n>\d+)?)?$",
    re.IGNORECASE,
)
_PRE_RANK = {"dev": -5, "alpha": -4, "a": -4, "beta": -3, "b": -3,
             "pre": -2, "rc": -1, "c": -1}


def _fail(message: str, field_name: str | None = None) -> None:
    raise ValidationError(message, field=field_name)


def _text(value: Any, label: str, *, required: bool = True) -> str:
    if value is None and not required:
        return ""
    if not isinstance(value, str):
        _fail(f"{label} must be a string", label)
    cleaned = value.strip()
    if required and not cleaned:
        _fail(f"{label} must not be empty", label)
    if len(cleaned) > MAX_TEXT_CHARS:
        _fail(f"{label} exceeds {MAX_TEXT_CHARS} characters", label)
    return cleaned


def _mapping(value: Any, label: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        _fail(f"{label} must be a mapping", label)
    return value


def _sequence(value: Any, label: str) -> Sequence[Any]:
    if isinstance(value, (str, bytes)) or not isinstance(value, Sequence):
        _fail(f"{label} must be a list", label)
    if len(value) > MAX_ITEMS:
        _fail(f"{label} has too many items (limit {MAX_ITEMS})", label)
    return value


def _enum(value: Any, allowed: Sequence[str], label: str) -> str:
    name = _text(value, label)
    if name not in allowed:
        _fail(f"{label} must be one of {', '.join(allowed)}", label)
    return name


# ---------------------------------------------------------------------------
# Version handling (G-0636, G-0639, G-0642, G-0650)
# ---------------------------------------------------------------------------


class Version(NamedTuple):
    """A comparable, PEP-440-lite version: release tuple and pre-release rank."""

    release: tuple[int, ...]
    pre_rank: int
    pre_number: int


def parse_version(value: Any) -> Version | None:
    """Parse a dotted version, or return ``None`` when it cannot be compared.

    Leading ``v``, omitted trailing zeros and common pre-release suffixes
    (``dev``, ``alpha``/``a``, ``beta``/``b``, ``pre``, ``rc``/``c``) are
    understood.  An unparseable value is *not* an error here: callers use
    ``None`` to decide that a match is ambiguous rather than inventing an
    ordering.
    """
    if not isinstance(value, str):
        return None
    match = _VERSION_RE.match(value.strip())
    if not match:
        return None
    release = tuple(int(part) for part in match.group("release").split("."))
    pre = match.group("pre")
    if pre:
        rank = _PRE_RANK[pre.lower()]
        number = int(match.group("pre_n") or 0)
    else:
        rank, number = 0, 0
    return Version(release, rank, number)


def _key(version: Version, width: int) -> tuple[Any, ...]:
    release = version.release + (0,) * (width - len(version.release))
    return (release, version.pre_rank, version.pre_number)


def compare_versions(left: Any, right: Any) -> int | None:
    """Return -1/0/1, or ``None`` if either version cannot be parsed."""
    a, b = parse_version(left), parse_version(right)
    if a is None or b is None:
        return None
    width = max(len(a.release), len(b.release))
    ka, kb = _key(a, width), _key(b, width)
    return (ka > kb) - (ka < kb)


def _intervals(ranges: Sequence[Any]) -> list[tuple[str | None, str | None, bool]]:
    """Turn OSV range events into ``(start, end, end_inclusive)`` intervals.

    ``fixed`` ends are exclusive; ``last_affected`` ends are inclusive.  An
    interval with an open end is represented by ``end=None``.
    """
    result: list[tuple[str | None, str | None, bool]] = []
    for raw in ranges:
        entry = _mapping(raw, "range")
        rtype = entry.get("type")
        if rtype not in VERSION_TYPES:
            _fail(f"unsupported range type: {rtype!r}", "type")
        if rtype == "GIT":
            # Commit hashes have no meaningful ordering here.
            result.append((None, None, False))
            continue
        start: str | None = None
        produced = 0
        for event in _sequence(entry.get("events", []), "range.events"):
            ev = _mapping(event, "event")
            keys = [k for k in ("introduced", "fixed", "last_affected", "limit")
                    if k in ev]
            if len(keys) != 1:
                _fail("each range event must have exactly one of "
                      "introduced/fixed/last_affected/limit", "events")
            key = keys[0]
            value = _text(ev[key], key) if key != "limit" else str(ev[key])
            if key == "introduced":
                if start is not None:
                    result.append((start, None, False))
                    produced += 1
                start = value
            elif key in ("fixed", "last_affected"):
                result.append((start if start is not None else "0", value,
                               key == "last_affected"))
                produced += 1
                start = None
        if start is not None:
            result.append((start, None, False))
        elif produced == 0:
            # No boundary events: the whole version space is affected.
            result.append(("0", None, False))
    return result


def validate_affected_range(raw: Any) -> dict[str, Any]:
    """Validate one OSV ``affected`` entry and return its normalised form.

    Checks the package identifier (non-empty ecosystem and name) and the
    affected range: event names/order and, when both ends are parseable, that
    ``fixed``/``last_affected`` does not precede ``introduced``.
    """
    entry = _mapping(raw, "affected")
    package = _mapping(entry.get("package", {}), "affected.package")
    result: dict[str, Any] = {
        "ecosystem": _text(package.get("ecosystem"), "package.ecosystem"),
        "name": _text(package.get("name"), "package.name"),
        "purl": _text(package.get("purl"), "package.purl", required=False),
        "ranges": [],
        "versions": [],
    }
    raw_ranges = _sequence(entry.get("ranges", []), "affected.ranges")
    for item in raw_ranges:
        rng = _mapping(item, "range")
        rtype = _enum(rng.get("type", "ECOSYSTEM"), VERSION_TYPES, "range.type")
        events: list[dict[str, str]] = []
        introduced: str | None = None
        for event in _sequence(rng.get("events", []), "range.events"):
            ev = _mapping(event, "event")
            keys = [k for k in ("introduced", "fixed", "last_affected", "limit")
                    if k in ev]
            if len(keys) != 1:
                _fail("each range event must have exactly one of "
                      "introduced/fixed/last_affected/limit", "events")
            key = keys[0]
            value = _text(ev[key], key) if key != "limit" else str(ev[key])
            events.append({key: value})
            if key == "introduced":
                introduced = value
            elif key in ("fixed", "last_affected") and introduced is not None:
                order = compare_versions(introduced, value)
                if order == 1:
                    _fail(f"{key} version {value!r} precedes introduced "
                          f"version {introduced!r}", "events")
        result["ranges"].append({"type": rtype, "events": events})
    for version in _sequence(entry.get("versions", []), "affected.versions"):
        result["versions"].append(_text(version, "version"))
    return result


def version_status(version: Any, ranges: Sequence[Any], versions: Sequence[Any] = ()) -> str:
    """Classify ``version`` against OSV-style ranges/explicit versions.

    Returns ``"affected"``, ``"not_affected"`` or ``"ambiguous"`` (G-0639).
    A malformed observed version or a range boundary that cannot be ordered
    yields ``ambiguous``; an absent parseable range yields ``not_affected``.
    """
    observed = parse_version(version)
    explicit = {_text(v, "version") for v in _sequence(versions, "versions")}
    if isinstance(version, str) and version.strip() in explicit:
        return "affected"
    if observed is None:
        return "ambiguous"
    intervals = _intervals(_sequence(ranges, "ranges"))
    undecidable = False
    for start, end, inclusive in intervals:
        if start is None:
            undecidable = True
            continue
        start_cmp = compare_versions(version, start)
        if start_cmp is None:
            undecidable = True
            continue
        if start_cmp < 0:
            continue
        if end is None:
            return "affected"
        end_cmp = compare_versions(version, end)
        if end_cmp is None:
            undecidable = True
        elif end_cmp < 0 or (inclusive and end_cmp == 0):
            return "affected"
    return "ambiguous" if undecidable else "not_affected"


def is_affected_version(version: Any, ranges: Sequence[Any], versions: Sequence[Any] = ()) -> bool:
    """Convenience wrapper: only an explicit ``affected`` result is True."""
    return version_status(version, ranges, versions) == "affected"


# ---------------------------------------------------------------------------
# Advisories (G-0635, G-0636, G-0637)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class AffectedPackage:
    """A validated package identifier plus its affected ranges and versions."""

    ecosystem: str
    name: str
    purl: str
    ranges: tuple[dict[str, Any], ...]
    versions: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "ecosystem": self.ecosystem,
            "name": self.name,
            "purl": self.purl,
            "ranges": [dict(r) for r in self.ranges],
            "versions": list(self.versions),
        }


@dataclass(frozen=True)
class Advisory:
    """A normalised advisory with its *native* identifier always preserved."""

    source: str
    source_id: str
    cves: tuple[str, ...]
    aliases: tuple[str, ...]
    summary: str
    affected: tuple[AffectedPackage, ...]

    @property
    def identifier(self) -> str:
        """The CVE when one was supplied, otherwise the native source ID."""
        return native_identifier(self)

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "source_id": self.source_id,
            "cves": list(self.cves),
            "aliases": list(self.aliases),
            "summary": self.summary,
            "identifier": self.identifier,
            "affected": [a.to_dict() for a in self.affected],
        }


def _aliases(data: Mapping[str, Any]) -> tuple[tuple[str, ...], tuple[str, ...]]:
    aliases: list[str] = []
    cves: list[str] = []
    for item in _sequence(data.get("aliases", []), "aliases"):
        alias = _text(item, "alias")
        if alias not in aliases:
            aliases.append(alias)
        if _CVE_RE.match(alias):
            canonical = alias.upper()
            if canonical not in cves:
                cves.append(canonical)
    return tuple(aliases), tuple(cves)


def parse_ghsa(raw: Any) -> Advisory:
    """Interpret a GHSA advisory and link any CVEs supplied in ``aliases``.

    Accepts a mapping with ``ghsa_id``/``id``, optional ``aliases`` (CVEs are
    extracted from it), ``summary`` and ``affected``.  A malformed GHSA ID is
    rejected; a missing CVE alias is fine — the GHSA ID is kept as the native
    identifier (G-0637).
    """
    data = _mapping(raw, "advisory")
    ghsa_id = _text(data.get("ghsa_id") or data.get("id"), "ghsa_id")
    if not _GHSA_RE.match(ghsa_id):
        _fail("invalid GHSA identifier (expected GHSA-xxxx-xxxx-xxxx)", "ghsa_id")
    aliases, cves = _aliases(data)
    if "cve_id" in data and data["cve_id"]:
        cve = _text(data["cve_id"], "cve_id")
        if not _CVE_RE.match(cve):
            _fail("invalid CVE identifier", "cve_id")
        if cve.upper() not in cves:
            cves += (cve.upper(),)
        if cve not in aliases:
            aliases += (cve,)
    affected = tuple(
        AffectedPackage(**validate_affected_range(item))
        for item in _sequence(data.get("affected", []), "affected")
    )
    return Advisory(
        source="ghsa",
        source_id=ghsa_id.upper(),
        cves=cves,
        aliases=aliases,
        summary=_text(data.get("summary", ""), "summary", required=False),
        affected=affected,
    )


def import_osv(raw: Any) -> Advisory:
    """Import an OSV record, validating package identifiers and ranges.

    OSV's own ``id`` (``GHSA-*``, ``PYSEC-*``, ``RUSTSEC-*``, ...) is kept as
    the native identifier even when CVE aliases are present (G-0637).
    """
    data = _mapping(raw, "osv")
    osv_id = _text(data.get("id"), "id")
    if not re.match(r"^[A-Za-z][A-Za-z0-9]+-\d{4,}-\d+$", osv_id):
        _fail("invalid OSV identifier", "id")
    aliases, cves = _aliases(data)
    affected = tuple(
        AffectedPackage(**validate_affected_range(item))
        for item in _sequence(data.get("affected", []), "affected")
    )
    return Advisory(
        source="osv",
        source_id=osv_id,
        cves=cves,
        aliases=aliases,
        summary=_text(data.get("summary", ""), "summary", required=False),
        affected=affected,
    )


def native_identifier(advisory: Advisory | Mapping[str, Any]) -> str:
    """Return the CVE if informed, else the source's own identifier (G-0637).

    Accepts an :class:`Advisory` or a plain mapping; never fabricates an ID.
    """
    if isinstance(advisory, Advisory):
        return advisory.cves[0] if advisory.cves else advisory.source_id
    data = _mapping(advisory, "advisory")
    cves = data.get("cves") or []
    if isinstance(cves, Sequence) and not isinstance(cves, (str, bytes)):
        for cve in cves:
            if isinstance(cve, str) and _CVE_RE.match(cve):
                return cve.upper()
    native = data.get("source_id") or data.get("id") or data.get("ghsa_id")
    return _text(native, "source_id")


# ---------------------------------------------------------------------------
# Matching and triage (G-0638, G-0639, G-0640)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ClassifiedMatch:
    """A match separated into ``confirmed`` or ``candidate`` (G-0638)."""

    identifier: str
    method: str
    confidence: float
    classification: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "identifier": self.identifier,
            "method": self.method,
            "confidence": self.confidence,
            "classification": self.classification,
        }


def classify_matches(matches: Iterable[Any]) -> list[ClassifiedMatch]:
    """Separate confirmed matches from possible CPE/heuristic correspondences.

    Package-URL and exact matches are confirmed; CPE and heuristic matches are
    candidates regardless of a high score, because CPE wildcard expansion can
    produce false positives.
    """
    result: list[ClassifiedMatch] = []
    for raw in _sequence(list(matches), "matches"):
        item = _mapping(raw, "match")
        method = _enum(item.get("method"), MATCH_METHODS, "method")
        confidence = item.get("confidence", 1.0)
        if isinstance(confidence, bool) or not isinstance(confidence, (int, float)):
            _fail("confidence must be a number", "confidence")
        if not 0.0 <= float(confidence) <= 1.0:
            _fail("confidence must be between 0 and 1", "confidence")
        classification = "confirmed" if method in CONFIRMED_METHODS else "candidate"
        result.append(ClassifiedMatch(
            identifier=_text(item.get("identifier") or item.get("id"), "identifier"),
            method=method,
            confidence=float(confidence),
            classification=classification,
        ))
    return result


@dataclass(frozen=True)
class ManualReview:
    """A mandatory manual review created for an ambiguous version match."""

    identifier: str
    version: str
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return {"identifier": self.identifier, "version": self.version,
                "reason": self.reason}


def needs_manual_review(
    identifier: Any,
    version: Any,
    ranges: Sequence[Any] = (),
    versions: Sequence[Any] = (),
) -> ManualReview | None:
    """Create a mandatory review when a version match is ambiguous (G-0639)."""
    status = version_status(version, ranges, versions)
    if status == "ambiguous":
        return ManualReview(
            identifier=_text(identifier, "identifier"),
            version=_text(version, "version"),
            reason="version range comparison was ambiguous; manual confirmation required",
        )
    return None


def apply_filters(
    findings: Iterable[Any],
    *,
    exposed_service: bool | None = None,
    environment: str | None = None,
    min_criticality: str | None = None,
) -> list[dict[str, Any]]:
    """Apply owner-declared exposure/environment/criticality filters (G-0640).

    ``min_criticality`` keeps findings at or above the given rank, so
    ``"high"`` keeps high and critical.  Unknown values are rejected rather
    than silently widening a filter.
    """
    env = _enum(environment, ENVIRONMENTS, "environment") if environment else None
    crit = (_enum(min_criticality, CRITICALITIES, "min_criticality")
            if min_criticality else None)
    # Higher number = more severe, so a minimum threshold keeps everything
    # at or above it (critical=4 ... info=0).
    rank = {name: len(CRITICALITIES) - 1 - i
            for i, name in enumerate(CRITICALITIES)}
    kept: list[dict[str, Any]] = []
    for raw in findings:
        item = _mapping(raw, "finding")
        if exposed_service is not None:
            flag = item.get("exposed_service", False)
            if not isinstance(flag, bool) or flag != exposed_service:
                continue
        if env is not None and item.get("environment") != env:
            continue
        if crit is not None:
            value = item.get("criticality", "info")
            if value not in rank or rank[value] < rank[crit]:
                continue
        kept.append(dict(item))
    return kept


# ---------------------------------------------------------------------------
# Remediation (G-0641, G-0642, G-0643)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class BreakingRisk:
    """Whether a fix crosses a major-version boundary (G-0642)."""

    level: str
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return {"level": self.level, "reason": self.reason}


def breaking_change_risk(current: Any, fixed: Any) -> BreakingRisk:
    """Flag fixes that jump a major version (or 0.x minor) as breaking risk."""
    a, b = parse_version(current), parse_version(fixed)
    if a is None or b is None:
        return BreakingRisk("unknown", "one or both versions cannot be compared")
    if b.release[0] != a.release[0]:
        return BreakingRisk("high", "major version change")
    if a.release[0] == 0 and len(b.release) > 1 and len(a.release) > 1 \
            and b.release[1] != a.release[1]:
        return BreakingRisk("high", "breaking minor version change in 0.x")
    if compare_versions(fixed, current) == -1:
        return BreakingRisk("high", "target version is older than installed version")
    return BreakingRisk("low", "no major version change")


@dataclass(frozen=True)
class RemediationGroup:
    """Findings consolidated into one update that fixes all of them (G-0641)."""

    update_id: str
    target_version: str
    current_version: str
    finding_ids: tuple[str, ...]
    breaking: BreakingRisk

    @property
    def count(self) -> int:
        return len(self.finding_ids)

    def to_dict(self) -> dict[str, Any]:
        return {
            "update_id": self.update_id,
            "target_version": self.target_version,
            "current_version": self.current_version,
            "finding_ids": list(self.finding_ids),
            "count": self.count,
            "breaking": self.breaking.to_dict(),
        }


def remediation_plan(findings: Iterable[Any], fixes: Mapping[str, Any]) -> list[RemediationGroup]:
    """Group findings by the single update that resolves them (G-0641).

    ``fixes`` maps a finding id (or ``"default"``) to an update description
    with ``update_id`` and ``target_version``.  Findings sharing an update are
    consolidated so the operator applies it once; every group carries the
    major-version breaking risk (G-0642).
    """
    groups: dict[str, dict[str, Any]] = {}
    for raw in _sequence(list(findings), "findings"):
        item = _mapping(raw, "finding")
        finding_id = _text(item.get("id"), "finding.id")
        fix = _mapping(fixes.get(finding_id, fixes.get("default", {})), "fix")
        update_id = _text(fix.get("update_id"), "fix.update_id")
        target = _text(fix.get("target_version"), "fix.target_version")
        current = _text(item.get("version", fix.get("current_version", "unknown")),
                        "finding.version")
        group = groups.setdefault(update_id, {
            "target_version": target,
            "current_version": current,
            "finding_ids": [],
        })
        group["finding_ids"].append(finding_id)
    plan: list[RemediationGroup] = []
    for update_id, group in groups.items():
        plan.append(RemediationGroup(
            update_id=update_id,
            target_version=group["target_version"],
            current_version=group["current_version"],
            finding_ids=tuple(dict.fromkeys(group["finding_ids"])),
            breaking=breaking_change_risk(group["current_version"], group["target_version"]),
        ))
    return plan


@dataclass(frozen=True)
class RegressionTest:
    """A regression test recorded after a fix, with attached evidence (G-0643)."""

    finding_id: str
    test_name: str
    result: str
    evidence: str

    def to_dict(self) -> dict[str, Any]:
        return {"finding_id": self.finding_id, "test_name": self.test_name,
                "result": self.result, "evidence": self.evidence}


def record_regression_test(
    finding_id: Any,
    test_name: Any,
    result: Any,
    evidence: Any,
) -> RegressionTest:
    """Register a post-fix regression test; evidence is mandatory."""
    return RegressionTest(
        finding_id=_text(finding_id, "finding_id"),
        test_name=_text(test_name, "test_name"),
        result=_enum(result, ("pass", "fail", "skipped"), "result"),
        evidence=_text(evidence, "evidence"),
    )


# ---------------------------------------------------------------------------
# Patch management (G-0644, G-0645, G-0646)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class PatchStatus:
    """Patch state of one package on one operating system (G-0644)."""

    package: str
    os: str
    status: str
    version: str

    def to_dict(self) -> dict[str, Any]:
        return {"package": self.package, "os": self.os,
                "status": self.status, "version": self.version}


def import_patch_status(data: Any) -> list[PatchStatus]:
    """Import patch-management status by package and operating system.

    Accepts a JSON string/bytes or a list of mappings.  Only the four allow-
    listed fields are read; every other key (including anything resembling
    credentials) is ignored.
    """
    if isinstance(data, (str, bytes, bytearray)):
        try:
            data = json.loads(data)
        except (ValueError, UnicodeDecodeError) as exc:
            _fail(f"invalid patch-status JSON: {exc}", "data")
    if isinstance(data, Mapping):
        records = data.get("patches", data.get("records", []))
    else:
        records = data
    result: list[PatchStatus] = []
    for raw in _sequence(records, "patches"):
        item = _mapping(raw, "patch")
        result.append(PatchStatus(
            package=_text(item.get("package"), "package"),
            os=_text(item.get("os"), "os"),
            status=_enum(item.get("status"), PATCH_STATUSES, "status"),
            version=_text(item.get("version", ""), "version", required=False),
        ))
    return result


@dataclass(frozen=True)
class BaselineReport:
    """Compliance of a technical group against its patch baseline (G-0645)."""

    group: str
    compliant: tuple[str, ...]
    drifted: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {"group": self.group, "compliant": list(self.compliant),
                "drifted": list(self.drifted)}


def compare_patch_baseline(
    current: Iterable[PatchStatus | Mapping[str, Any]],
    baseline: Mapping[str, Any],
    groups: Mapping[str, Iterable[str]],
) -> list[BaselineReport]:
    """Compare installed patch status with the administrator's baseline.

    ``baseline`` maps a package key ``"package|os"`` (or a package name) to the
    expected status; ``groups`` maps a group label to its package names.  A
    missing package or a status other than the expected one is drift.
    """
    expected = dict(_mapping(baseline, "baseline"))
    statuses: dict[str, str] = {}
    for raw in current:
        item = raw.to_dict() if isinstance(raw, PatchStatus) else dict(_mapping(raw, "patch"))
        key = f"{item.get('package')}|{item.get('os')}"
        statuses[key] = str(item.get("status"))
        statuses[str(item.get("package"))] = str(item.get("status"))
    reports: list[BaselineReport] = []
    for group, packages in _mapping(groups, "groups").items():
        compliant: list[str] = []
        drifted: list[str] = []
        for package in _sequence(list(packages), f"groups.{group}"):
            name = _text(package, "package")
            want = expected.get(name) or expected.get(f"{name}|any")
            if want is None:
                continue
            got = statuses.get(name)
            if got == want:
                compliant.append(name)
            else:
                drifted.append(name)
        reports.append(BaselineReport(
            group=_text(group, "group"),
            compliant=tuple(compliant),
            drifted=tuple(drifted),
        ))
    return reports


def coverage_matrix(
    findings: Iterable[Any],
    environments: Iterable[str] = ENVIRONMENTS,
) -> dict[str, Any]:
    """Build a vulnerability-by-environment coverage matrix (G-0646)."""
    env_list = list(environments)
    for env in env_list:
        _enum(env, ENVIRONMENTS, "environment")
    rows: dict[str, dict[str, int]] = {}
    for raw in findings:
        item = _mapping(raw, "finding")
        identifier = _text(item.get("id") or item.get("cve"), "finding.id")
        env = _enum(item.get("environment", "production"), ENVIRONMENTS,
                    "finding.environment")
        row = rows.setdefault(identifier, {name: 0 for name in env_list})
        if env in row:
            row[env] += 1
    return {
        "environments": env_list,
        "rows": [
            {"identifier": identifier, "counts": counts,
             "covered": sum(1 for value in counts.values() if value > 0)}
            for identifier, counts in rows.items()
        ],
    }


# ---------------------------------------------------------------------------
# Exceptions and false positives (G-0647, G-0648)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class FalsePositive:
    """A documented false positive with a reproduction rule and expiry (G-0647)."""

    finding_id: str
    reproduction_rule: str
    rationale: str
    decided_on: date
    valid_until: date

    def to_dict(self) -> dict[str, Any]:
        return {
            "finding_id": self.finding_id,
            "reproduction_rule": self.reproduction_rule,
            "rationale": self.rationale,
            "decided_on": self.decided_on.isoformat(),
            "valid_until": self.valid_until.isoformat(),
        }


def _iso_date(value: Any, label: str) -> date:
    text = _text(value, label)
    try:
        return date.fromisoformat(text)
    except ValueError:
        _fail(f"{label} must be an ISO date (YYYY-MM-DD)", label)


def register_false_positive(raw: Any) -> FalsePositive:
    """Register a false positive; reproduction rule and validity are required."""
    data = _mapping(raw, "false_positive")
    decided = _iso_date(data.get("decided_on"), "decided_on")
    until = _iso_date(data.get("valid_until"), "valid_until")
    if until <= decided:
        _fail("valid_until must be later than decided_on", "valid_until")
    return FalsePositive(
        finding_id=_text(data.get("finding_id"), "finding_id"),
        reproduction_rule=_text(data.get("reproduction_rule"), "reproduction_rule"),
        rationale=_text(data.get("rationale"), "rationale"),
        decided_on=decided,
        valid_until=until,
    )


def is_valid(fp: FalsePositive, on_date: Any = None) -> bool:
    """Whether a false-positive decision is still valid on ``on_date``."""
    today = _iso_date(on_date, "on_date") if on_date is not None else date.today()
    return fp.decided_on <= today <= fp.valid_until


@dataclass(frozen=True)
class ReopenedFinding:
    """A finding reopened because new evidence contradicts its exception."""

    finding_id: str
    exception_finding_id: str
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return {"finding_id": self.finding_id,
                "exception_finding_id": self.exception_finding_id,
                "reason": self.reason}


def reevaluate_exceptions(
    findings: Iterable[Any],
    exceptions: Iterable[FalsePositive | Mapping[str, Any]],
    new_evidence: Mapping[str, Any],
    *,
    on_date: Any = None,
) -> list[ReopenedFinding]:
    """Reopen only findings whose new evidence contradicts the exception (G-0648).

    ``new_evidence`` maps a finding id to a mapping with a boolean
    ``contradicts_rule`` and a short ``detail``.  An exception that is expired
    (as of ``on_date``, default today) or not contradicted is left alone;
    unrelated findings are never reopened.
    """
    evidence = _mapping(new_evidence, "new_evidence")
    exceptions_by_id: dict[str, FalsePositive] = {}
    for raw in exceptions:
        fp = raw if isinstance(raw, FalsePositive) else register_false_positive(raw)
        exceptions_by_id[fp.finding_id] = fp
    reopened: list[ReopenedFinding] = []
    seen: set[str] = set()
    for raw in findings:
        item = _mapping(raw, "finding")
        finding_id = _text(item.get("id"), "finding.id")
        if finding_id in seen or finding_id not in evidence:
            continue
        seen.add(finding_id)
        fp = exceptions_by_id.get(finding_id)
        if fp is None or not is_valid(fp, on_date):
            continue
        proof = _mapping(evidence[finding_id], "evidence")
        if proof.get("contradicts_rule") is True:
            reopened.append(ReopenedFinding(
                finding_id=finding_id,
                exception_finding_id=fp.finding_id,
                reason=_text(proof.get("detail", "new evidence contradicts the exception"),
                             "detail"),
            ))
    return reopened


# ---------------------------------------------------------------------------
# Export (G-0649)
# ---------------------------------------------------------------------------

_STRING = {"type": "string"}
_ARRAY_OF_STRINGS = {"type": "array", "items": _STRING}


def validate_schema(document: Any, schema: Mapping[str, Any], path: str = "$") -> None:
    """Validate a document against a small embedded JSON-Schema subset.

    Supports ``type`` (``object``/``array``/``string``/``number``/``boolean``),
    ``required``, ``properties``, ``enum`` and ``items``.  This keeps VEX/VDR
    validation offline and dependency-free; the subset is sufficient for the
    documents produced below.
    """
    kind = schema.get("type")
    if kind == "object":
        if not isinstance(document, Mapping):
            _fail(f"{path} must be an object", path)
        for key in schema.get("required", ()):
            if key not in document:
                _fail(f"{path}.{key} is required", key)
        for key, sub in schema.get("properties", {}).items():
            if key in document:
                validate_schema(document[key], sub, f"{path}.{key}")
    elif kind == "array":
        if not isinstance(document, list):
            _fail(f"{path} must be an array", path)
        if len(document) > MAX_ITEMS:
            _fail(f"{path} has too many items", path)
        for index, value in enumerate(document):
            validate_schema(value, schema.get("items", {}), f"{path}[{index}]")
    elif kind == "string":
        if not isinstance(document, str):
            _fail(f"{path} must be a string", path)
    elif kind == "number":
        if isinstance(document, bool) or not isinstance(document, (int, float)):
            _fail(f"{path} must be a number", path)
    elif kind == "boolean":
        if not isinstance(document, bool):
            _fail(f"{path} must be a boolean", path)
    if "enum" in schema and document not in schema["enum"]:
        _fail(f"{path} must be one of {', '.join(map(str, schema['enum']))}", path)


_VEX_SCHEMA: dict[str, Any] = {
    "type": "object",
    "required": ("@context", "@id", "statement"),
    "properties": {
        "@context": _STRING,
        "@id": _STRING,
        "statement": {"type": "array", "items": {
            "type": "object",
            "required": ("vulnerability", "products", "status"),
            "properties": {
                "vulnerability": {"type": "object", "required": ("@id",),
                                  "properties": {"@id": _STRING, "name": _STRING}},
                "products": _ARRAY_OF_STRINGS,
                "status": {"type": "string", "enum": VEX_STATUSES},
                "justification": {"type": "string", "enum": VEX_JUSTIFICATIONS},
                "statement": _STRING,
            },
        }},
    },
}

_VDR_SCHEMA: dict[str, Any] = {
    "type": "object",
    "required": ("bomFormat", "specVersion", "version", "vulnerabilities"),
    "properties": {
        "bomFormat": {"type": "string", "enum": ("CycloneDX",)},
        "specVersion": _STRING,
        "version": {"type": "number"},
        "vulnerabilities": {"type": "array", "items": {
            "type": "object",
            "required": ("id", "analysis"),
            "properties": {
                "id": _STRING,
                "source": _STRING,
                "analysis": {"type": "object", "required": ("state",),
                             "properties": {
                                 "state": {"type": "string", "enum": (
                                     "resolved", "resolved_with_pedigree",
                                     "exploitable", "in_triage", "false_positive",
                                     "not_affected")},
                                 "justification": {"type": "string",
                                                   "enum": VEX_JUSTIFICATIONS},
                                 "detail": _STRING,
                             }},
                "affects": {"type": "array", "items": {"type": "object",
                                                        "required": ("ref",),
                                                        "properties": {"ref": _STRING}}},
            },
        }},
    },
}

_VDR_STATES = {
    "affected": "exploitable",
    "not_affected": "not_affected",
    "fixed": "resolved",
    "under_investigation": "in_triage",
}


def export_vex(
    decisions: Iterable[Any],
    *,
    document_id: Any = "urn:garbage:vex:local",
    context: Any = "https://cyclonedx.org/schema/vex-1.1",
) -> dict[str, Any]:
    """Build and schema-validate a VEX document from local decisions (G-0649).

    Each decision supplies ``vulnerability`` (an ID string or ``{"@id": ...}``),
    ``status`` (one of :data:`VEX_STATUSES`), ``products`` and optionally a
    ``justification``.  No data is transmitted; validation is local.
    """
    statements: list[dict[str, Any]] = []
    for raw in _sequence(list(decisions), "decisions"):
        item = _mapping(raw, "decision")
        vuln = item.get("vulnerability")
        if isinstance(vuln, Mapping):
            vuln_id = _text(vuln.get("@id") or vuln.get("id"), "vulnerability")
        else:
            vuln_id = _text(vuln, "vulnerability")
        statement: dict[str, Any] = {
            "vulnerability": {"@id": vuln_id},
            "products": [_text(p, "product") for p in
                         _sequence(item.get("products", []), "products")],
            "status": _enum(item.get("status"), VEX_STATUSES, "status"),
        }
        if "justification" in item and item["justification"]:
            statement["justification"] = _enum(item["justification"],
                                               VEX_JUSTIFICATIONS, "justification")
        if "statement" in item:
            statement["statement"] = _text(item["statement"], "statement", required=False)
        statements.append(statement)
    document = {
        "@context": _text(context, "@context"),
        "@id": _text(document_id, "@id"),
        "statement": statements,
    }
    validate_schema(document, _VEX_SCHEMA)
    return document


def export_cdx_vdr(
    decisions: Iterable[Any],
    *,
    spec_version: Any = "1.5",
    document_version: int = 1,
) -> dict[str, Any]:
    """Build and schema-validate a CycloneDX VDR document (G-0649)."""
    if not isinstance(document_version, int) or isinstance(document_version, bool):
        _fail("document_version must be an integer", "document_version")
    vulnerabilities: list[dict[str, Any]] = []
    for raw in _sequence(list(decisions), "decisions"):
        item = _mapping(raw, "decision")
        status = _enum(item.get("status"), VEX_STATUSES, "status")
        vuln = item.get("vulnerability")
        vuln_id = (_text(vuln.get("@id") or vuln.get("id"), "vulnerability")
                   if isinstance(vuln, Mapping) else _text(vuln, "vulnerability"))
        analysis: dict[str, Any] = {"state": _VDR_STATES[status]}
        if "justification" in item and item["justification"]:
            analysis["justification"] = _enum(item["justification"],
                                              VEX_JUSTIFICATIONS, "justification")
        if "detail" in item:
            analysis["detail"] = _text(item["detail"], "detail", required=False)
        entry: dict[str, Any] = {"id": vuln_id, "analysis": analysis}
        if "source" in item:
            entry["source"] = _text(item["source"], "source", required=False)
        if "products" in item:
            entry["affects"] = [
                {"ref": _text(ref, "ref")}
                for ref in _sequence(item["products"], "products")
            ]
        vulnerabilities.append(entry)
    document = {
        "bomFormat": "CycloneDX",
        "specVersion": _text(spec_version, "specVersion"),
        "version": document_version,
        "vulnerabilities": vulnerabilities,
    }
    validate_schema(document, _VDR_SCHEMA)
    return document


# ---------------------------------------------------------------------------
# Fixtures (G-0650)
# ---------------------------------------------------------------------------

_FIXTURE_RANGE = [{"type": "SEMVER", "events": [
    {"introduced": "0"}, {"fixed": "1.2.3"},
]}]


def build_fixtures() -> list[dict[str, Any]]:
    """Return deterministic fixtures for affected/unaffected version checks.

    Each fixture has a ``version``, ``ranges``, optional explicit ``versions``
    and the ``expected`` result (``affected``, ``not_affected`` or
    ``ambiguous``).  Boundaries are covered: introduced inclusive, fixed
    exclusive, last_affected inclusive, explicit versions, pre-releases and
    unparseable/ambiguous inputs.
    """
    return [
        {"name": "before-introduced", "version": "1.1.9",
         "ranges": [{"type": "SEMVER", "events": [
             {"introduced": "1.2.0"}, {"fixed": "1.3.0"}]}],
         "expected": "not_affected"},
        {"name": "at-introduced", "version": "1.2.0",
         "ranges": [{"type": "SEMVER", "events": [
             {"introduced": "1.2.0"}, {"fixed": "1.3.0"}]}],
         "expected": "affected"},
        {"name": "before-fixed", "version": "1.2.2",
         "ranges": _FIXTURE_RANGE, "expected": "affected"},
        {"name": "at-fixed", "version": "1.2.3",
         "ranges": _FIXTURE_RANGE, "expected": "not_affected"},
        {"name": "after-fixed", "version": "1.3.0",
         "ranges": _FIXTURE_RANGE, "expected": "not_affected"},
        {"name": "at-last-affected", "version": "2.0.4",
         "ranges": [{"type": "ECOSYSTEM", "events": [
             {"introduced": "2.0.0"}, {"last_affected": "2.0.4"}]}],
         "expected": "affected"},
        {"name": "after-last-affected", "version": "2.0.5",
         "ranges": [{"type": "ECOSYSTEM", "events": [
             {"introduced": "2.0.0"}, {"last_affected": "2.0.4"}]}],
         "expected": "not_affected"},
        {"name": "explicit-version", "version": "3.1.0",
         "ranges": [], "versions": ["3.0.9", "3.1.0"], "expected": "affected"},
        {"name": "not-in-versions", "version": "3.1.1",
         "ranges": [], "versions": ["3.1.0"], "expected": "not_affected"},
        {"name": "prerelease-before-final", "version": "1.2.3-rc1",
         "ranges": _FIXTURE_RANGE, "expected": "affected"},
        {"name": "unparseable-version", "version": "not-a-version",
         "ranges": _FIXTURE_RANGE, "expected": "ambiguous"},
        {"name": "git-range", "version": "abc123",
         "ranges": [{"type": "GIT", "events": [
             {"introduced": "0"}]}], "expected": "ambiguous"},
        {"name": "no-range", "version": "1.0.0",
         "ranges": [], "expected": "not_affected"},
    ]


def validate_fixtures(fixtures: Sequence[Any] | None = None) -> dict[str, Any]:
    """Run the fixtures through :func:`version_status` and report any mismatch."""
    items = _sequence(list(build_fixtures() if fixtures is None else fixtures), "fixtures")
    failures: list[dict[str, str]] = []
    for raw in items:
        fixture = _mapping(raw, "fixture")
        name = _text(fixture.get("name"), "name")
        expected = _enum(fixture.get("expected"),
                         ("affected", "not_affected", "ambiguous"), "expected")
        actual = version_status(
            fixture.get("version"),
            fixture.get("ranges", []),
            fixture.get("versions", []),
        )
        if actual != expected:
            failures.append({"name": name, "expected": expected, "actual": actual})
    return {"total": len(items), "passed": len(items) - len(failures),
            "failures": failures}
