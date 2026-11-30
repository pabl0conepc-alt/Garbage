"""Offline vulnerability-context analysis for catalogue area 13 (G-0604..G-0617).

This module is deliberately self-contained: it uses only the Python standard
library, performs no network I/O, spawns no processes and never reads
credentials or personal data.  Callers pass in local documents (dicts, lists
and strings) that they obtained through their own authorised workflow; every
function returns plain data that can be stored as evidence.

Implemented ideas
-----------------
* G-0604 -- CPE 2.3 validation against a *local* dictionary before association.
* G-0605 -- Package URL (PURL) parsing and package/version mapping.
* G-0606 -- CVSS v3.1 vs v4.0 comparison with strictly separated vectors.
* G-0607 -- CVSS component display and analyst review of the interpretation.
* G-0608 -- EPSS kept as a probabilistic estimate, separate from CVSS severity.
* G-0609 -- VEX import and affected/not-affected/under-investigation marking.
* G-0610 -- documented justification required for "not affected" statements.
* G-0611 -- CVEs linked to installed versions through explicit ranges.
* G-0612 -- detected, declared and scanner-inferred versions kept distinct.
* G-0613 -- vendor advisory treated as the primary fix-status source.
* G-0614 -- contradictory vendor/aggregator advisories are reported.
* G-0615 -- end-of-support catalogues imported and out-of-maintenance flagged.
* G-0616 -- end-of-support calendar built per product and installed version.
* G-0617 -- package inventory compared with vendor security advisories.

G-0601..G-0603 (SARIF, GVM/OpenVAS and Nessus import) already exist in
:mod:`garbage_intel.vuln_import` and are intentionally not duplicated here.

CVSS base scores follow the published FIRST specifications.  The CVSS v4.0
macro-vector lookup table and interpolation data are embedded verbatim from
the public FIRST reference implementation (BSD-2-Clause, FIRST, Red Hat and
contributors) so that scoring stays deterministic and offline.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass, field
from datetime import date
from typing import Any, Iterable, Mapping, Sequence
from urllib.parse import unquote

from .errors import ValidationError

__all__ = [
    "VulnContextError",
    "CPEValidation",
    "CPEDictionary",
    "PURL",
    "CVSSVector",
    "EPSSRecord",
    "VEXStatement",
    "VersionRange",
    "VersionEvidence",
    "ProductAdvisory",
    "AdvisoryConflict",
    "EOLRecord",
    "CPE_PART_FIELD",
    "CPE_FIELDS",
    "KNOWN_PURL_TYPES",
    "VEX_STATUSES",
    "ADVISORY_STATUSES",
    "parse_cpe",
    "validate_cpe",
    "associate_cpe",
    "parse_purl",
    "purl_to_package",
    "is_known_purl_type",
    "parse_cvss",
    "compare_cvss",
    "cvss_components",
    "review_interpretation",
    "severity_from_score",
    "record_epss",
    "epss_context",
    "rank_epss",
    "parse_vex",
    "validate_vex_statement",
    "is_valid_vex",
    "apply_vex",
    "parse_version_range",
    "is_version_affected",
    "link_cve_to_versions",
    "build_version_evidence",
    "reconcile_versions",
    "record_advisory",
    "resolve_fix_status",
    "detect_advisory_conflicts",
    "parse_eol_catalog",
    "is_end_of_life",
    "highlight_eol",
    "build_eol_calendar",
    "compare_inventory_to_advisories",
]


class VulnContextError(ValidationError):
    """Safe, user-displayable error raised by this module (G-0604..G-0617)."""


# ---------------------------------------------------------------------------
# G-0604 -- CPE 2.3 validation against a local dictionary
# ---------------------------------------------------------------------------

CPE_FIELDS = (
    "part", "vendor", "product", "version", "update", "edition",
    "language", "sw_edition", "target_sw", "target_hw", "other",
)
CPE_PART_FIELD = frozenset({"a", "o", "h", "*", "-"})
_CPE_ESCAPABLE = frozenset(
    ":*?^()[]{}\\-._~!$&'+,;=@"
)


def _split_cpe(value: str) -> list[str]:
    """Split on unescaped colons, keeping ``\\:`` inside a field."""
    fields: list[str] = []
    current: list[str] = []
    index = 0
    while index < len(value):
        char = value[index]
        if char == "\\":
            if index + 1 >= len(value):
                raise VulnContextError("CPE ends with an incomplete escape")
            current.append(value[index:index + 2])
            index += 2
        elif char == ":":
            fields.append("".join(current))
            current = []
            index += 1
        else:
            current.append(char)
            index += 1
    fields.append("".join(current))
    return fields


def _unescape_cpe(field: str) -> str:
    result: list[str] = []
    index = 0
    while index < len(field):
        if field[index] == "\\":
            if index + 1 >= len(field):
                raise VulnContextError("CPE ends with an incomplete escape")
            char = field[index + 1]
            if char not in _CPE_ESCAPABLE:
                raise VulnContextError(f"invalid CPE escape: \\{char}")
            result.append(char)
            index += 2
        else:
            result.append(field[index])
            index += 1
    return "".join(result)


def _escape_cpe(field: str) -> str:
    """Re-escape separators in a decoded attribute for formatted output.

    Only ``:`` and ``\\`` are structural in the canonical form used here: an
    escaped colon must stay escaped or the attribute count changes from 11 to
    12 (W4-05-06).  Other characters are left as supplied by the caller so
    existing canonical forms remain stable.
    """
    return field.replace("\\", "\\\\").replace(":", "\\:")


@dataclass(frozen=True)
class CPEValidation:
    """Result of validating one CPE 2.3 formatted string (G-0604)."""

    value: str
    valid: bool
    parts: dict[str, str] = field(default_factory=dict)
    normalized: str = ""
    known: bool = False
    issues: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "value": self.value,
            "valid": self.valid,
            "parts": dict(self.parts),
            "normalized": self.normalized,
            "known": self.known,
            "issues": list(self.issues),
        }


def parse_cpe(value: Any) -> dict[str, str]:
    """Parse a CPE 2.3 formatted string into eleven attributes (G-0604).

    A :class:`VulnContextError` is raised for a malformed string; no wildcard
    expansion or external dictionary lookup happens here.
    """
    if not isinstance(value, str) or not value.strip():
        raise VulnContextError("CPE must be a non-empty string")
    text = value.strip()
    if not text.lower().startswith("cpe:2.3:"):
        raise VulnContextError("only CPE 2.3 formatted strings are supported")
    fields = _split_cpe(text)
    if len(fields) != 13 or fields[0].lower() != "cpe" or fields[1] != "2.3":
        raise VulnContextError("CPE 2.3 must contain exactly eleven attributes")
    parts: dict[str, str] = {}
    for name, raw in zip(CPE_FIELDS, fields[2:]):
        parts[name] = _unescape_cpe(raw)
    if parts["part"] not in CPE_PART_FIELD:
        raise VulnContextError("CPE part must be a, o, h, * or -")
    return parts


class CPEDictionary:
    """Small offline dictionary of CPEs known to the operator.

    The dictionary is populated from a local source chosen by the caller.  It
    is never downloaded: G-0604 requires validation *before* association, not
    a network query.
    """

    def __init__(self, values: Iterable[Any] = ()) -> None:
        self._values: set[str] = set()
        for value in values:
            self.add(value)

    def add(self, value: Any) -> None:
        if isinstance(value, Mapping):
            value = value.get("cpe", value.get("criteria", ""))
        parts = parse_cpe(value)
        self._values.add(_canonical_cpe(parts))

    def contains(self, value: Any) -> bool:
        parts = parse_cpe(value)
        return _canonical_cpe(parts) in self._values

    def __contains__(self, value: Any) -> bool:
        return self.contains(value)

    def __len__(self) -> int:
        return len(self._values)


def _canonical_cpe(parts: Mapping[str, str]) -> str:
    return "cpe:2.3:" + ":".join(_escape_cpe(parts[name]) for name in CPE_FIELDS)


def validate_cpe(value: Any, *, dictionary: CPEDictionary | None = None) -> CPEValidation:
    """Validate structure and local-dictionary membership (G-0604)."""
    issues: list[str] = []
    try:
        parts = parse_cpe(value)
    except VulnContextError as exc:
        return CPEValidation(str(value), False, issues=(str(exc),))
    if not parts["vendor"] or not parts["product"]:
        issues.append("CPE vendor and product must not be empty")
    normalized = _canonical_cpe(parts)
    known = False
    if dictionary is not None:
        known = dictionary.contains(value)
        if not known:
            issues.append("CPE is not present in the supplied local dictionary")
    return CPEValidation(
        str(value), not issues, parts, normalized, known, tuple(issues)
    )


def associate_cpe(
    component: str, cpe: Any, *, dictionary: CPEDictionary | None = None
) -> dict[str, str]:
    """Return a component/CPE link only after validation succeeds (G-0604)."""
    if not isinstance(component, str) or not component.strip():
        raise VulnContextError("component must be a non-empty string")
    result = validate_cpe(cpe, dictionary=dictionary)
    if not result.valid:
        raise VulnContextError("CPE rejected: " + "; ".join(result.issues))
    return {"component": component.strip(), "cpe": result.normalized}


# ---------------------------------------------------------------------------
# G-0605 -- Package URL (PURL) mapping
# ---------------------------------------------------------------------------

KNOWN_PURL_TYPES = frozenset({
    "bitbucket", "bower", "cargo", "composer", "conan", "conda", "cocoapods",
    "cran", "deb", "docker", "gem", "generic", "github", "gitlab", "golang",
    "hackage", "hex", "maven", "npm", "nuget", "pub", "pypi", "rpm", "swift",
})


@dataclass(frozen=True)
class PURL:
    """A parsed package URL with its standard components (G-0605)."""

    type: str
    name: str
    namespace: str = ""
    version: str | None = None
    qualifiers: dict[str, str] = field(default_factory=dict)
    subpath: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "type": self.type,
            "namespace": self.namespace,
            "name": self.name,
            "version": self.version,
            "qualifiers": dict(self.qualifiers),
            "subpath": self.subpath,
        }


def is_known_purl_type(ptype: str) -> bool:
    """True for a type in the local offline PURL list (G-0605)."""
    return isinstance(ptype, str) and ptype.lower() in KNOWN_PURL_TYPES


def parse_purl(value: Any) -> PURL:
    """Parse a PURL using the pkg:url specification (G-0605; offline)."""
    if not isinstance(value, str) or not value.startswith("pkg:"):
        raise VulnContextError("PURL must start with 'pkg:'")
    body = value[4:]
    subpath = ""
    if "#" in body:
        body, raw_subpath = body.split("#", 1)
        subpath = unquote(raw_subpath)
    qualifiers: dict[str, str] = {}
    if "?" in body:
        body, raw_qualifiers = body.split("?", 1)
        for item in raw_qualifiers.split("&"):
            if not item:
                continue
            key, _, val = item.partition("=")
            key = unquote(key)
            if not re.fullmatch(r"[a-z0-9._-]+", key):
                raise VulnContextError(f"invalid PURL qualifier: {key}")
            qualifiers[key] = unquote(val)
    if "/" not in body:
        raise VulnContextError("PURL must contain a type and a name")
    ptype, rest = body.split("/", 1)
    ptype = ptype.lower()
    if not ptype:
        raise VulnContextError("PURL type must not be empty")
    if "@" in rest:
        name_part, raw_version = rest.rsplit("@", 1)
        version: str | None = unquote(raw_version) or None
    else:
        name_part, version = rest, None
    segments = name_part.split("/")
    name = unquote(segments[-1])
    namespace = unquote("/".join(segments[:-1]))
    if not name:
        raise VulnContextError("PURL name must not be empty")
    return PURL(ptype, name, namespace, version, qualifiers, subpath)


def purl_to_package(value: Any) -> dict[str, Any]:
    """Map a PURL to ecosystem, namespace, package and version (G-0605)."""
    purl = parse_purl(value)
    result = purl.to_dict()
    result["ecosystem"] = purl.type
    result["known_ecosystem"] = is_known_purl_type(purl.type)
    return result


# ---------------------------------------------------------------------------
# G-0606 / G-0607 -- CVSS parsing, separated comparison and review
# ---------------------------------------------------------------------------

_CVSS31_BASE = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "C": {"H": 0.56, "L": 0.22, "N": 0.0},
    "I": {"H": 0.56, "L": 0.22, "N": 0.0},
    "A": {"H": 0.56, "L": 0.22, "N": 0.0},
}
_CVSS31_PR = {
    "U": {"N": 0.85, "L": 0.62, "H": 0.27},
    "C": {"N": 0.85, "L": 0.68, "H": 0.50},
}
_CVSS31_ALLOWED = {
    "AV", "AC", "PR", "UI", "S", "C", "I", "A",
    "E", "RL", "RC", "CR", "IR", "AR",
    "MAV", "MAC", "MPR", "MUI", "MS", "MC", "MI", "MA",
}
_CVSS31_REQUIRED = frozenset({"AV", "AC", "PR", "UI", "S", "C", "I", "A"})

_CVSS40_BASE = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20},
    "AC": {"L": 0.77, "H": 0.44},
    "AT": {"N": 0.85, "P": 0.62},
    "PR": {"N": 0.85, "L": 0.62, "H": 0.27},
    "UI": {"N": 0.85, "P": 0.62, "A": 0.50},
}
_CVSS40_IMPACT = {"H": 0.56, "L": 0.22, "N": 0.0}
_CVSS40_ALLOWED = {
    "AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA",
    "E", "CR", "IR", "AR",
    "MAV", "MAC", "MAT", "MPR", "MUI", "MVC", "MVI", "MVA", "MSC", "MSI", "MSA",
    "S", "AU", "R", "V", "RE", "U",
}
_CVSS40_REQUIRED = frozenset(
    {"AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA"}
)
_CVSS31_ONLY = frozenset({"S", "C", "I", "A", "RL", "RC", "MS", "MC", "MI", "MA"})
_CVSS40_ONLY = frozenset(
    {"AT", "VC", "VI", "VA", "SC", "SI", "SA", "MAT", "MVC", "MVI",
     "MVA", "MSC", "MSI", "MSA", "AU", "R", "V", "RE"}
)

# Every metric that accepts a value must have its domain checked, not just the
# base and impact metrics.  Otherwise values such as MAV:Z / CR:Z survive
# parsing and explode later inside the level tables (W4-05-04), and E:Z is
# silently mapped to E:A.  ``X`` is only valid where the FIRST spec allows it.
_CVSS31_VALUES = {
    "AV": frozenset("NALP"), "AC": frozenset("LH"),
    "PR": frozenset("NLH"), "UI": frozenset("NR"), "S": frozenset("UC"),
    "C": frozenset("HLN"), "I": frozenset("HLN"), "A": frozenset("HLN"),
    "E": frozenset("XUPFH"), "RL": frozenset("XOTWU"),
    "RC": frozenset("XURC"), "CR": frozenset("XHML"),
    "IR": frozenset("XHML"), "AR": frozenset("XHML"),
    "MAV": frozenset("XNALP"), "MAC": frozenset("XLH"),
    "MPR": frozenset("XNLH"), "MUI": frozenset("XNR"),
    "MS": frozenset("XUC"), "MC": frozenset("XHLN"),
    "MI": frozenset("XHLN"), "MA": frozenset("XHLN"),
}
_CVSS40_VALUES = {
    "AV": frozenset("NALP"), "AC": frozenset("LH"), "AT": frozenset("NP"),
    "PR": frozenset("NLH"), "UI": frozenset("NPA"),
    "VC": frozenset("HLN"), "VI": frozenset("HLN"), "VA": frozenset("HLN"),
    "SC": frozenset("HLN"), "SI": frozenset("SHLN"), "SA": frozenset("SHLN"),
    "E": frozenset("XAPU"), "CR": frozenset("XHML"),
    "IR": frozenset("XHML"), "AR": frozenset("XHML"),
    "MAV": frozenset("XNALP"), "MAC": frozenset("XLH"),
    "MAT": frozenset("XNP"), "MPR": frozenset("XNLH"),
    "MUI": frozenset("XNPA"), "MVC": frozenset("XHLN"),
    "MVI": frozenset("XHLN"), "MVA": frozenset("XHLN"),
    "MSC": frozenset("XHLN"), "MSI": frozenset("XSHLN"),
    "MSA": frozenset("XSHLN"),
    "S": frozenset("XPU"), "AU": frozenset("XNY"),
    "R": frozenset("XAUI"), "V": frozenset("XDC"),
    "RE": frozenset("XLMH"),
}

# Macro-vector scores from the public FIRST cvss-v4-calculator reference
# implementation (BSD-2-Clause, FIRST / Red Hat and contributors).
_CVSS40_LOOKUP = {
    "000000": 10, "000001": 9.9, "000010": 9.8, "000011": 9.5, "000020": 9.5, "000021": 9.2,
    "000100": 10, "000101": 9.6, "000110": 9.3, "000111": 8.7, "000120": 9.1, "000121": 8.1,
    "000200": 9.3, "000201": 9, "000210": 8.9, "000211": 8, "000220": 8.1, "000221": 6.8,
    "001000": 9.8, "001001": 9.5, "001010": 9.5, "001011": 9.2, "001020": 9, "001021": 8.4,
    "001100": 9.3, "001101": 9.2, "001110": 8.9, "001111": 8.1, "001120": 8.1, "001121": 6.5,
    "001200": 8.8, "001201": 8, "001210": 7.8, "001211": 7, "001220": 6.9, "001221": 4.8,
    "002001": 9.2, "002011": 8.2, "002021": 7.2, "002101": 7.9, "002111": 6.9, "002121": 5,
    "002201": 6.9, "002211": 5.5, "002221": 2.7, "010000": 9.9, "010001": 9.7, "010010": 9.5,
    "010011": 9.2, "010020": 9.2, "010021": 8.5, "010100": 9.5, "010101": 9.1, "010110": 9,
    "010111": 8.3, "010120": 8.4, "010121": 7.1, "010200": 9.2, "010201": 8.1, "010210": 8.2,
    "010211": 7.1, "010220": 7.2, "010221": 5.3, "011000": 9.5, "011001": 9.3, "011010": 9.2,
    "011011": 8.5, "011020": 8.5, "011021": 7.3, "011100": 9.2, "011101": 8.2, "011110": 8,
    "011111": 7.2, "011120": 7, "011121": 5.9, "011200": 8.4, "011201": 7, "011210": 7.1,
    "011211": 5.2, "011220": 5, "011221": 3, "012001": 8.6, "012011": 7.5, "012021": 5.2,
    "012101": 7.1, "012111": 5.2, "012121": 2.9, "012201": 6.3, "012211": 2.9, "012221": 1.7,
    "100000": 9.8, "100001": 9.5, "100010": 9.4, "100011": 8.7, "100020": 9.1, "100021": 8.1,
    "100100": 9.4, "100101": 8.9, "100110": 8.6, "100111": 7.4, "100120": 7.7, "100121": 6.4,
    "100200": 8.7, "100201": 7.5, "100210": 7.4, "100211": 6.3, "100220": 6.3, "100221": 4.9,
    "101000": 9.4, "101001": 8.9, "101010": 8.8, "101011": 7.7, "101020": 7.6, "101021": 6.7,
    "101100": 8.6, "101101": 7.6, "101110": 7.4, "101111": 5.8, "101120": 5.9, "101121": 5,
    "101200": 7.2, "101201": 5.7, "101210": 5.7, "101211": 5.2, "101220": 5.2, "101221": 2.5,
    "102001": 8.3, "102011": 7, "102021": 5.4, "102101": 6.5, "102111": 5.8, "102121": 2.6,
    "102201": 5.3, "102211": 2.1, "102221": 1.3, "110000": 9.5, "110001": 9, "110010": 8.8,
    "110011": 7.6, "110020": 7.6, "110021": 7, "110100": 9, "110101": 7.7, "110110": 7.5,
    "110111": 6.2, "110120": 6.1, "110121": 5.3, "110200": 7.7, "110201": 6.6, "110210": 6.8,
    "110211": 5.9, "110220": 5.2, "110221": 3, "111000": 8.9, "111001": 7.8, "111010": 7.6,
    "111011": 6.7, "111020": 6.2, "111021": 5.8, "111100": 7.4, "111101": 5.9, "111110": 5.7,
    "111111": 5.7, "111120": 4.7, "111121": 2.3, "111200": 6.1, "111201": 5.2, "111210": 5.7,
    "111211": 2.9, "111220": 2.4, "111221": 1.6, "112001": 7.1, "112011": 5.9, "112021": 3,
    "112101": 5.8, "112111": 2.6, "112121": 1.5, "112201": 2.3, "112211": 1.3, "112221": 0.6,
    "200000": 9.3, "200001": 8.7, "200010": 8.6, "200011": 7.2, "200020": 7.5, "200021": 5.8,
    "200100": 8.6, "200101": 7.4, "200110": 7.4, "200111": 6.1, "200120": 5.6, "200121": 3.4,
    "200200": 7, "200201": 5.4, "200210": 5.2, "200211": 4, "200220": 4, "200221": 2.2,
    "201000": 8.5, "201001": 7.5, "201010": 7.4, "201011": 5.5, "201020": 6.2, "201021": 5.1,
    "201100": 7.2, "201101": 5.7, "201110": 5.5, "201111": 4.1, "201120": 4.6, "201121": 1.9,
    "201200": 5.3, "201201": 3.6, "201210": 3.4, "201211": 1.9, "201220": 1.9, "201221": 0.8,
    "202001": 6.4, "202011": 5.1, "202021": 2, "202101": 4.7, "202111": 2.1, "202121": 1.1,
    "202201": 2.4, "202211": 0.9, "202221": 0.4, "210000": 8.8, "210001": 7.5, "210010": 7.3,
    "210011": 5.3, "210020": 6, "210021": 5, "210100": 7.3, "210101": 5.5, "210110": 5.9,
    "210111": 4, "210120": 4.1, "210121": 2, "210200": 5.4, "210201": 4.3, "210210": 4.5,
    "210211": 2.2, "210220": 2, "210221": 1.1, "211000": 7.5, "211001": 5.5, "211010": 5.8,
    "211011": 4.5, "211020": 4, "211021": 2.1, "211100": 6.1, "211101": 5.1, "211110": 4.8,
    "211111": 1.8, "211120": 2, "211121": 0.9, "211200": 4.6, "211201": 1.8, "211210": 1.7,
    "211211": 0.7, "211220": 0.8, "211221": 0.2, "212001": 5.3, "212011": 2.4, "212021": 1.4,
    "212101": 2.4, "212111": 1.2, "212121": 0.5, "212201": 1, "212211": 0.3, "212221": 0.1,
}

_CVSS40_MAX_SEVERITY = {
    "eq1": {"0": 1, "1": 4, "2": 5},
    "eq2": {"0": 1, "1": 2},
    "eq3eq6": {"0": {"0": 7, "1": 6}, "1": {"0": 8, "1": 8}, "2": {"1": 10}},
    "eq4": {"0": 6, "1": 5, "2": 4},
    "eq5": {"0": 1, "1": 1, "2": 1},
}

_CVSS40_MAX_COMPOSED = {
    "eq1": {
        "0": ["AV:N/PR:N/UI:N/"],
        "1": ["AV:A/PR:N/UI:N/", "AV:N/PR:L/UI:N/", "AV:N/PR:N/UI:P/"],
        "2": ["AV:P/PR:N/UI:N/", "AV:A/PR:L/UI:P/"],
    },
    "eq2": {
        "0": ["AC:L/AT:N/"],
        "1": ["AC:H/AT:N/", "AC:L/AT:P/"],
    },
    "eq3": {
        "0": {
            "0": ["VC:H/VI:H/VA:H/CR:H/IR:H/AR:H/"],
            "1": ["VC:H/VI:H/VA:L/CR:M/IR:M/AR:H/", "VC:H/VI:H/VA:H/CR:M/IR:M/AR:M/"],
        },
        "1": {
            "0": ["VC:L/VI:H/VA:H/CR:H/IR:H/AR:H/", "VC:H/VI:L/VA:H/CR:H/IR:H/AR:H/"],
            "1": [
                "VC:L/VI:H/VA:L/CR:H/IR:M/AR:H/", "VC:L/VI:H/VA:H/CR:H/IR:M/AR:M/",
                "VC:H/VI:L/VA:H/CR:M/IR:H/AR:M/", "VC:H/VI:L/VA:L/CR:M/IR:H/AR:H/",
                "VC:L/VI:L/VA:H/CR:H/IR:H/AR:M/",
            ],
        },
        "2": {"1": ["VC:L/VI:L/VA:L/CR:H/IR:H/AR:H/"]},
    },
    "eq4": {
        "0": ["SC:H/SI:S/SA:S/"],
        "1": ["SC:H/SI:H/SA:H/"],
        "2": ["SC:L/SI:L/SA:L/"],
    },
    "eq5": {"0": ["E:A/"], "1": ["E:P/"], "2": ["E:U/"]},
}

_CVSS40_LEVELS = {
    "AV": {"N": 0.0, "A": 0.1, "L": 0.2, "P": 0.3},
    "PR": {"N": 0.0, "L": 0.1, "H": 0.2},
    "UI": {"N": 0.0, "P": 0.1, "A": 0.2},
    "AC": {"L": 0.0, "H": 0.1},
    "AT": {"N": 0.0, "P": 0.1},
    "VC": {"H": 0.0, "L": 0.1, "N": 0.2},
    "VI": {"H": 0.0, "L": 0.1, "N": 0.2},
    "VA": {"H": 0.0, "L": 0.1, "N": 0.2},
    "SC": {"H": 0.1, "L": 0.2, "N": 0.3},
    "SI": {"S": 0.0, "H": 0.1, "L": 0.2, "N": 0.3},
    "SA": {"S": 0.0, "H": 0.1, "L": 0.2, "N": 0.3},
    "CR": {"H": 0.0, "M": 0.1, "L": 0.2},
    "IR": {"H": 0.0, "M": 0.1, "L": 0.2},
    "AR": {"H": 0.0, "M": 0.1, "L": 0.2},
}


# Macro-vector level tables derived from the FIRST CVSS v4.0 specification,
# Tables 24-29 (https://www.first.org/cvss/v4.0/specification-document).
# Membership is precomputed for *every* metric combination so scoring is a
# table lookup instead of an ad-hoc chain of conditions (W4-05-02).  The
# highest-severity vectors in _CVSS40_MAX_COMPOSED describe only maximal
# members of a level, not the full set of members.
def _eq1_level(av: str, pr: str, ui: str) -> int:
    """FIRST v4.0 Table 24 constraints, not just the three sample vectors.

    Level 1 is ``(AV:N or PR:N or UI:N) and not (AV:N and PR:N and UI:N)
    and not AV:P`` -- so AV:L/PR:N/UI:N belongs to level 1.  The three vectors
    in the right-hand column of Table 24 are only the *highest severity
    vectors* of the class, not its complete membership.  Treating them as the
    full set (as W4-AUDIT_05/W5_VERIFY_05 did) is a misreading; R02-N4 is
    resolved in favour of the spec and this function stays unchanged.
    """
    if av == "N" and pr == "N" and ui == "N":
        return 0
    if av != "P" and (av == "N" or pr == "N" or ui == "N"):
        return 1
    return 2


def _eq2_level(ac: str, at: str) -> int:
    return 0 if ac == "L" and at == "N" else 1


def _eq3_level(vc: str, vi: str, va: str) -> int:
    if vc == "H" and vi == "H":
        return 0
    return 1 if vc == "H" or vi == "H" or va == "H" else 2


def _eq4_level(sc: str, si: str, sa: str, msi: str, msa: str) -> int:
    if msi == "S" or msa == "S":
        return 0
    return 1 if sc == "H" or si == "H" or sa == "H" else 2


def _eq5_level(e: str) -> int:
    return {"A": 0, "P": 1, "U": 2}.get(e, 0)


def _eq6_level(vc: str, vi: str, va: str, cr: str, ir: str, ar: str) -> int:
    if (cr == "H" and vc == "H") or (ir == "H" and vi == "H") or (ar == "H" and va == "H"):
        return 0
    return 1


_CVSS40_EQ1_TABLE = {
    (av, pr, ui): _eq1_level(av, pr, ui)
    for av in _CVSS40_LEVELS["AV"] for pr in _CVSS40_LEVELS["PR"]
    for ui in _CVSS40_LEVELS["UI"]
}
_CVSS40_EQ2_TABLE = {
    (ac, at): _eq2_level(ac, at)
    for ac in _CVSS40_LEVELS["AC"] for at in _CVSS40_LEVELS["AT"]
}
_CVSS40_EQ3_TABLE = {
    (vc, vi, va): _eq3_level(vc, vi, va)
    for vc in _CVSS40_LEVELS["VC"] for vi in _CVSS40_LEVELS["VI"]
    for va in _CVSS40_LEVELS["VA"]
}
_CVSS40_EQ4_TABLE = {
    (sc, si, sa, msi, msa): _eq4_level(sc, si, sa, msi, msa)
    for sc in _CVSS40_LEVELS["SC"] for si in _CVSS40_LEVELS["SI"]
    for sa in _CVSS40_LEVELS["SA"] for msi in _CVSS40_LEVELS["SI"]
    for msa in _CVSS40_LEVELS["SA"]
}
_CVSS40_EQ5_TABLE = {e: _eq5_level(e) for e in "APU"}
_CVSS40_EQ6_TABLE = {
    (vc, vi, va, cr, ir, ar): _eq6_level(vc, vi, va, cr, ir, ar)
    for vc in _CVSS40_LEVELS["VC"] for vi in _CVSS40_LEVELS["VI"]
    for va in _CVSS40_LEVELS["VA"] for cr in _CVSS40_LEVELS["CR"]
    for ir in _CVSS40_LEVELS["IR"] for ar in _CVSS40_LEVELS["AR"]
}

# Human-readable names used by G-0607 to display and review each component.
_CVSS_METRIC_NAMES = {
    "AV": ("Attack Vector", "exploitability"),
    "AC": ("Attack Complexity", "exploitability"),
    "PR": ("Privileges Required", "exploitability"),
    "UI": ("User Interaction", "exploitability"),
    "S": ("Scope", "impact"),
    "C": ("Confidentiality Impact", "impact"),
    "I": ("Integrity Impact", "impact"),
    "A": ("Availability Impact", "impact"),
    "AT": ("Attack Requirements", "exploitability"),
    "VC": ("Confidentiality Impact (vulnerable system)", "impact"),
    "VI": ("Integrity Impact (vulnerable system)", "impact"),
    "VA": ("Availability Impact (vulnerable system)", "impact"),
    "SC": ("Confidentiality Impact (subsequent system)", "impact"),
    "SI": ("Integrity Impact (subsequent system)", "impact"),
    "SA": ("Availability Impact (subsequent system)", "impact"),
    "E": ("Exploit Maturity", "threat"),
    "RL": ("Remediation Level", "threat"),
    "RC": ("Report Confidence", "threat"),
    "CR": ("Confidentiality Requirement", "environmental"),
    "IR": ("Integrity Requirement", "environmental"),
    "AR": ("Availability Requirement", "environmental"),
}


def severity_from_score(score: float) -> str:
    """Map a 0..10 CVSS score to its severity rating (G-0606)."""
    try:
        value = float(score)
    except (TypeError, ValueError) as exc:
        raise VulnContextError("score must be numeric") from exc
    if value <= 0:
        return "none"
    if value < 4.0:
        return "low"
    if value < 7.0:
        return "medium"
    if value < 9.0:
        return "high"
    return "critical"


def _roundup(value: float) -> float:
    return math.ceil(round(value * 10, 10)) / 10


def _round1(value: float) -> float:
    return math.floor(value * 10 + 0.5) / 10


def _cvss31_score(metrics: dict[str, str]) -> float:
    av = _CVSS31_BASE["AV"][metrics["AV"]]
    ac = _CVSS31_BASE["AC"][metrics["AC"]]
    pr = _CVSS31_PR[metrics["S"]][metrics["PR"]]
    ui = _CVSS31_BASE["UI"][metrics["UI"]]
    iss = 1.0 - (
        (1.0 - _CVSS31_BASE["C"][metrics["C"]])
        * (1.0 - _CVSS31_BASE["I"][metrics["I"]])
        * (1.0 - _CVSS31_BASE["A"][metrics["A"]])
    )
    if metrics["S"] == "U":
        impact = 6.42 * iss
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)
    if impact <= 0:
        return 0.0
    exploitability = 8.22 * av * ac * pr * ui
    if metrics["S"] == "U":
        return _roundup(min(impact + exploitability, 10.0))
    return _roundup(min(1.08 * (impact + exploitability), 10.0))


def _v4_metric(metrics: Mapping[str, str], name: str) -> str:
    """Resolve a CVSS 4.0 metric value including modified/default rules.

    Per the FIRST specification: a modified metric defaults to its base value
    when absent or ``X``; ``E:X`` defaults to ``A``; ``CR/IR/AR:X`` default to
    ``H``; and ``MSI/MSA:X`` default to the corresponding ``SI``/``SA`` value
    (section 4.2).  The last rule is required for a correct EQ4 level.
    """
    modified = "M" + name
    if modified in metrics and metrics[modified] != "X":
        return metrics[modified]
    value = metrics.get(name, "X")
    if name == "E" and value == "X":
        return "A"
    if name in {"CR", "IR", "AR"} and value == "X":
        return "H"
    if name in {"MSI", "MSA"} and value == "X":
        return metrics.get(name[1:], "X")
    return value


def _cvss40_macrovector(metrics: Mapping[str, str]) -> str:
    """Resolve the six equivalence-class levels as FIRST Tables 24-29."""
    av, pr, ui = (_v4_metric(metrics, k) for k in ("AV", "PR", "UI"))
    ac, at = (_v4_metric(metrics, k) for k in ("AC", "AT"))
    vc, vi, va = (_v4_metric(metrics, k) for k in ("VC", "VI", "VA"))
    sc, si, sa = (_v4_metric(metrics, k) for k in ("SC", "SI", "SA"))
    msi, msa = (_v4_metric(metrics, k) for k in ("MSI", "MSA"))
    e = _v4_metric(metrics, "E")
    cr, ir, ar = (_v4_metric(metrics, k) for k in ("CR", "IR", "AR"))
    levels = (
        _CVSS40_EQ1_TABLE[(av, pr, ui)],
        _CVSS40_EQ2_TABLE[(ac, at)],
        _CVSS40_EQ3_TABLE[(vc, vi, va)],
        _CVSS40_EQ4_TABLE[(sc, si, sa, msi, msa)],
        _CVSS40_EQ5_TABLE.get(e, 0),
        _CVSS40_EQ6_TABLE[(vc, vi, va, cr, ir, ar)],
    )
    return "".join(str(level) for level in levels)


def _extract_metric(metric: str, vector: str) -> str:
    marker = metric + ":"
    index = vector.find(marker)
    if index < 0:
        return ""
    rest = vector[index + len(marker):]
    return rest.split("/", 1)[0]


def _cvss40_score(metrics: dict[str, str]) -> float:
    """Exact CVSS 4.0 base score using FIRST macro-vectors and interpolation."""
    if all(_v4_metric(metrics, k) == "N" for k in ("VC", "VI", "VA", "SC", "SI", "SA")):
        return 0.0
    macro = _cvss40_macrovector(metrics)
    value = _CVSS40_LOOKUP.get(macro)
    if value is None:  # defensive: every valid macro is in the table
        return 0.0
    e1, e2, e3, e4, e5, e6 = (int(char) for char in macro)
    lower = _CVSS40_LOOKUP.get
    s1 = lower(f"{e1 + 1}{e2}{e3}{e4}{e5}{e6}")
    s2 = lower(f"{e1}{e2 + 1}{e3}{e4}{e5}{e6}")
    if e3 in (0, 1) and e6 == 1:
        s36 = lower(f"{e1}{e2}{e3 + 1}{e4}{e5}{e6}")
    elif e3 == 1 and e6 == 0:
        s36 = lower(f"{e1}{e2}{e3}{e4}{e5}{e6 + 1}")
    elif e3 == 0 and e6 == 0:
        left = lower(f"{e1}{e2}{e3}{e4}{e5}{e6 + 1}")
        right = lower(f"{e1}{e2}{e3 + 1}{e4}{e5}{e6}")
        if left is not None and right is not None:
            s36 = left if left > right else right
        else:
            s36 = left if right is None else right
    else:
        s36 = lower(f"{e1}{e2}{e3 + 1}{e4}{e5}{e6 + 1}")
    s4 = lower(f"{e1}{e2}{e3}{e4 + 1}{e5}{e6}")
    s5 = lower(f"{e1}{e2}{e3}{e4}{e5 + 1}{e6}")

    max_vectors = [
        a + b + c + d + e
        for a in _CVSS40_MAX_COMPOSED["eq1"][macro[0]]
        for b in _CVSS40_MAX_COMPOSED["eq2"][macro[1]]
        for c in _CVSS40_MAX_COMPOSED["eq3"][macro[2]][macro[5]]
        for d in _CVSS40_MAX_COMPOSED["eq4"][macro[3]]
        for e in _CVSS40_MAX_COMPOSED["eq5"][macro[4]]
    ]
    names = ("AV", "PR", "UI", "AC", "AT", "VC", "VI", "VA", "SC", "SI", "SA", "CR", "IR", "AR")
    distances: dict[str, float] = {}
    for candidate in max_vectors:
        candidate_distances = {
            name: _CVSS40_LEVELS[name][_v4_metric(metrics, name)]
            - _CVSS40_LEVELS[name][_extract_metric(name, candidate)]
            for name in names
        }
        if all(value >= 0 for value in candidate_distances.values()):
            distances = candidate_distances
            break
    if not distances:
        distances = candidate_distances
    d1 = sum(distances[name] for name in ("AV", "PR", "UI"))
    d2 = sum(distances[name] for name in ("AC", "AT"))
    d36 = sum(distances[name] for name in ("VC", "VI", "VA", "CR", "IR", "AR"))
    d4 = sum(distances[name] for name in ("SC", "SI", "SA"))

    entries = (
        (s1, d1, _CVSS40_MAX_SEVERITY["eq1"][macro[0]] * 0.1),
        (s2, d2, _CVSS40_MAX_SEVERITY["eq2"][macro[1]] * 0.1),
        (s36, d36, _CVSS40_MAX_SEVERITY["eq3eq6"][macro[2]][macro[5]] * 0.1),
        (s4, d4, _CVSS40_MAX_SEVERITY["eq4"][macro[3]] * 0.1),
        (s5, 0.0, 0.1),
    )
    normalized = [
        (value - score) * (distance / depth) if depth else 0.0
        for score, distance, depth in entries
        if score is not None
    ]
    mean = sum(normalized) / len(normalized) if normalized else 0.0
    # CVSS v4.0 section 7.6 requires Roundup (ceiling to one decimal), not the
    # half-up rounding used by CVSS v3.1 or by this module's delta helpers.
    return min(10.0, max(0.0, _roundup(max(0.0, min(10.0, value - mean)))))


@dataclass(frozen=True)
class CVSSVector:
    """A parsed CVSS vector; each version keeps its own metric namespace (G-0606)."""

    version: str
    raw: str
    metrics: dict[str, str]
    base_score: float
    severity: str
    nomenclature: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "vector": self.raw,
            "metrics": dict(self.metrics),
            "base_score": self.base_score,
            "severity": self.severity,
            "nomenclature": self.nomenclature,
        }


def parse_cvss(value: Any) -> CVSSVector:
    """Parse a CVSS v3.1/v4.0 vector, refusing mixed namespaces (G-0606)."""
    if not isinstance(value, str):
        raise VulnContextError("CVSS vector must be a string")
    text = value.strip()
    match = re.match(r"^CVSS:(3\.1|4\.0)/(.+)$", text, re.IGNORECASE)
    if not match:
        raise VulnContextError("only CVSS:3.1 and CVSS:4.0 vectors are supported")
    version = match.group(1)
    allowed = _CVSS31_ALLOWED if version == "3.1" else _CVSS40_ALLOWED
    required = _CVSS31_REQUIRED if version == "3.1" else _CVSS40_REQUIRED
    metrics: dict[str, str] = {}
    for token in match.group(2).split("/"):
        if not token:
            continue
        key, sep, val = token.partition(":")
        key, val = key.strip().upper(), val.strip().upper()
        if not sep or not key or not val:
            raise VulnContextError(f"malformed CVSS metric: {token}")
        if key in metrics:
            raise VulnContextError(f"duplicate CVSS metric: {key}")
        if key not in allowed:
            if version == "3.1" and key in _CVSS40_ONLY:
                raise VulnContextError(
                    f"CVSS 4.0 metric {key} cannot appear in a CVSS 3.1 vector"
                )
            if version == "4.0" and key in _CVSS31_ONLY:
                raise VulnContextError(
                    f"CVSS 3.1 metric {key} cannot appear in a CVSS 4.0 vector"
                )
            raise VulnContextError(f"unknown CVSS {version} metric: {key}")
        if len(val) != 1:
            raise VulnContextError(f"invalid CVSS metric value: {key}:{val}")
        metrics[key] = val
    missing = sorted(required - metrics.keys())
    if missing:
        raise VulnContextError("missing CVSS base metrics: " + ", ".join(missing))
    if version == "3.1":
        for key, values in _CVSS31_BASE.items():
            if metrics[key] not in values:
                raise VulnContextError(f"invalid value for {key}: {metrics[key]}")
        if metrics["S"] not in _CVSS31_PR or metrics["PR"] not in _CVSS31_PR[metrics["S"]]:
            raise VulnContextError("invalid Scope/Privileges Required combination")
        for key, values in _CVSS31_VALUES.items():
            if key in metrics and metrics[key] not in values:
                raise VulnContextError(f"invalid value for {key}: {metrics[key]}")
        score = _cvss31_score(metrics)
    else:
        for key in _CVSS40_BASE:
            if metrics[key] not in _CVSS40_BASE[key]:
                raise VulnContextError(f"invalid value for {key}: {metrics[key]}")
        for key in ("VC", "VI", "VA", "SC", "SI", "SA"):
            # FIRST v4.0 sec. 3.2 / Tables 9 and 11: the *base* subsequent
            # system impact metrics accept only H/L/N.  Safety (S) is not a
            # base value; it exists only as MSI:S/MSA:S (sec. 4.2.1) and as
            # the supplemental metric S:P/S:N (Table 16).  Accepting SI:S or
            # SA:S here would invent a non-standard base vector (R02-N6).
            if metrics[key] not in _CVSS40_IMPACT:
                raise VulnContextError(f"invalid value for {key}: {metrics[key]}")
        for key, values in _CVSS40_VALUES.items():
            if key in metrics and metrics[key] not in values:
                raise VulnContextError(f"invalid value for {key}: {metrics[key]}")
        score = _cvss40_score(metrics)
    # FIRST nomenclature: "X" means Not Defined, i.e. the metric was not
    # supplied and the worst-case default is used.  An absent (X) Threat or
    # Environmental metric does not change the score and must not relabel a
    # base score as CVSS-BTE (R02-N1).  Only explicitly supplied metrics count.
    contextual = {
        key for key in ("E", "CR", "IR", "AR")
        if metrics.get(key, "X") != "X"
    }
    modified = {
        key for key in metrics
        if key.startswith("M") and metrics[key] != "X" and key != "MA"
    }
    nomenclature = "CVSS-BTE" if contextual or modified else "CVSS-B"
    return CVSSVector(version, text, metrics, score, severity_from_score(score), nomenclature)


def compare_cvss(left: Any, right: Any) -> dict[str, Any]:
    """Compare one v3.1 with one v4.0 vector, unmixed (G-0606)."""
    a = left if isinstance(left, CVSSVector) else parse_cvss(left)
    b = right if isinstance(right, CVSSVector) else parse_cvss(right)
    if {a.version, b.version} != {"3.1", "4.0"}:
        raise VulnContextError("comparison requires one CVSS 3.1 and one CVSS 4.0 vector")
    v31, v40 = (a, b) if a.version == "3.1" else (b, a)
    delta = _round1(v40.base_score - v31.base_score)
    if delta > 0:
        ordering = "v40_higher"
    elif delta < 0:
        ordering = "v31_higher"
    else:
        ordering = "equal"
    return {
        "v31": v31.to_dict(),
        "v40": v40.to_dict(),
        "delta": delta,
        "ordering": ordering,
        "vectors_separate": True,
    }


def cvss_components(vector: Any) -> list[dict[str, str]]:
    """Display each metric of a CVSS vector with its name and group (G-0607)."""
    parsed = vector if isinstance(vector, CVSSVector) else parse_cvss(vector)
    components: list[dict[str, str]] = []
    for key in sorted(parsed.metrics, key=lambda item: (item not in _CVSS_METRIC_NAMES, item)):
        name, group = _CVSS_METRIC_NAMES.get(key, (key, "supplemental"))
        components.append({
            "metric": key,
            "value": parsed.metrics[key],
            "name": name,
            "group": group,
        })
    return components


def review_interpretation(vector: Any, overrides: Mapping[str, Any]) -> dict[str, Any]:
    """Review metric interpretations without mutating the original (G-0607)."""
    parsed = vector if isinstance(vector, CVSSVector) else parse_cvss(vector)
    if not isinstance(overrides, Mapping):
        raise VulnContextError("overrides must be a mapping of metric to value")
    metrics = dict(parsed.metrics)
    changes: list[dict[str, str]] = []
    for key, value in overrides.items():
        name = str(key).strip().upper()
        val = str(value).strip().upper()
        if name not in metrics:
            raise VulnContextError(f"metric not present in vector: {name}")
        if len(val) != 1:
            raise VulnContextError(f"invalid reviewed value for {name}")
        if val != metrics[name]:
            changes.append({
                "metric": name,
                "original": metrics[name],
                "reviewed": val,
                "name": _CVSS_METRIC_NAMES.get(name, (name, "supplemental"))[0],
            })
            metrics[name] = val
    prefix = f"CVSS:{parsed.version}/"
    reviewed_text = prefix + "/".join(f"{key}:{val}" for key, val in metrics.items())
    reviewed = parse_cvss(reviewed_text)
    return {
        "original": parsed.to_dict(),
        "reviewed": reviewed.to_dict(),
        "changes": changes,
        "score_delta": _round1(reviewed.base_score - parsed.base_score),
    }


# ---------------------------------------------------------------------------
# G-0608 -- EPSS as a probabilistic estimate, separate from CVSS severity
# ---------------------------------------------------------------------------

_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)


def _normalize_cve(value: Any) -> str:
    if not isinstance(value, str) or not _CVE_RE.fullmatch(value.strip()):
        raise VulnContextError("invalid CVE identifier")
    return value.strip().upper()


@dataclass(frozen=True)
class EPSSRecord:
    """A probabilistic exploitation estimate, never a severity score (G-0608)."""

    cve: str
    probability: float
    percentile: float | None = None
    date: str = ""
    source: str = "first-epss"

    def to_dict(self) -> dict[str, Any]:
        return {
            "cve": self.cve,
            "probability": self.probability,
            "percentile": self.percentile,
            "date": self.date,
            "source": self.source,
        }


def _unit(value: Any, label: str) -> float:
    try:
        number = float(value)
    except (TypeError, ValueError) as exc:
        raise VulnContextError(f"{label} must be numeric") from exc
    if not 0.0 <= number <= 1.0:
        raise VulnContextError(f"{label} must be between 0 and 1")
    return number


def record_epss(
    cve: Any,
    probability: Any,
    *,
    percentile: Any = None,
    date: str = "",
    source: str = "first-epss",
) -> EPSSRecord:
    """Record an EPSS estimate with probability/percentile (G-0608)."""
    value = _unit(probability, "EPSS probability")
    pct = None if percentile is None else _unit(percentile, "EPSS percentile")
    if not isinstance(date, str) or not isinstance(source, str):
        raise VulnContextError("EPSS date and source must be strings")
    return EPSSRecord(_normalize_cve(cve), value, pct, date, source)


def epss_context(record: EPSSRecord, cvss_vector: Any = None) -> dict[str, Any]:
    """Keep EPSS and CVSS separate; never produce a combined score (G-0608)."""
    if not isinstance(record, EPSSRecord):
        raise VulnContextError("record must be an EPSSRecord")
    parsed = None
    if cvss_vector is not None:
        parsed = cvss_vector if isinstance(cvss_vector, CVSSVector) else parse_cvss(cvss_vector)
    return {
        "cve": record.cve,
        "epss": {
            "probability": record.probability,
            "percentile": record.percentile,
            "date": record.date,
            "source": record.source,
            "kind": "probabilistic_estimate",
        },
        "cvss": None if parsed is None else {
            "score": parsed.base_score,
            "severity": parsed.severity,
            "vector": parsed.raw,
            "kind": "severity_score",
        },
        "combined_score": None,
        "note": "EPSS estimates exploitation likelihood; CVSS expresses severity. They are not interchangeable.",
    }


def rank_epss(records: Iterable[EPSSRecord]) -> list[dict[str, Any]]:
    """Rank EPSS by probability without turning it into severity (G-0608)."""
    for record in records:
        if not isinstance(record, EPSSRecord):
            raise VulnContextError("rank_epss expects EPSSRecord objects")
    ordered = sorted(records, key=lambda record: (-record.probability, record.cve))
    return [
        {"cve": record.cve, "probability": record.probability,
         "percentile": record.percentile, "band": (
             "high" if record.probability >= 0.5 else
             "medium" if record.probability >= 0.1 else "low")}
        for record in ordered
    ]


# ---------------------------------------------------------------------------
# G-0609 / G-0610 -- VEX import and justification policy
# ---------------------------------------------------------------------------

VEX_STATUSES = frozenset({"affected", "not_affected", "under_investigation", "fixed"})


@dataclass(frozen=True)
class VEXStatement:
    """One VEX statement about a product and a vulnerability (G-0609)."""

    vulnerability: str
    product: str
    status: str
    justification: str = ""
    impact_statement: str = ""
    timestamp: str = ""
    source: str = ""

    def to_dict(self) -> dict[str, str]:
        return {
            "vulnerability": self.vulnerability,
            "product": self.product,
            "status": self.status,
            "justification": self.justification,
            "impact_statement": self.impact_statement,
            "timestamp": self.timestamp,
            "source": self.source,
        }


_VEX_ALIASES = {
    "notaffected": "not_affected", "not_impacted": "not_affected",
    "not_impacted_by_default": "not_affected", "under_investigation": "under_investigation",
    "investigating": "under_investigation", "in_investigation": "under_investigation",
    "affected": "affected", "fixed": "fixed", "resolved": "fixed",
}


def _vex_status(value: Any) -> str:
    text = str(value or "").strip().lower().replace(" ", "_").replace("-", "_")
    status = _VEX_ALIASES.get(text, text)
    if status not in VEX_STATUSES:
        raise VulnContextError(f"unsupported VEX status: {value}")
    return status


def validate_vex_statement(statement: VEXStatement) -> list[str]:
    """Return issues; 'not affected' needs justification (G-0610)."""
    issues: list[str] = []
    if not statement.vulnerability or not _CVE_RE.fullmatch(statement.vulnerability):
        issues.append("VEX statement needs a valid CVE identifier")
    if not statement.product:
        issues.append("VEX statement needs a product identifier")
    if statement.status not in VEX_STATUSES:
        issues.append("VEX statement has an unsupported status")
    if statement.status == "not_affected" and not statement.justification.strip():
        issues.append("a 'not affected' statement requires documented justification")
    return issues


def is_valid_vex(statement: VEXStatement) -> bool:
    """True when the statement satisfies the G-0610 justification policy."""
    return not validate_vex_statement(statement)


def parse_vex(data: Any, *, require_justification: bool = True) -> list[VEXStatement]:
    """Import OpenVEX/CycloneDX-like statements offline (G-0609/G-0610)."""
    if isinstance(data, Mapping):
        if "statements" in data:
            raw_statements = data["statements"]
        elif "vulnerabilities" in data:
            raw_statements = []
            for item in data["vulnerabilities"] or []:
                if not isinstance(item, Mapping):
                    continue
                analysis = item.get("analysis") if isinstance(item.get("analysis"), Mapping) else {}
                products = item.get("products", item.get("affects", []))
                if isinstance(products, Mapping):
                    products = list(products.values())
                for product in products or [""]:
                    if isinstance(product, Mapping):
                        product = product.get("ref", product.get("purl", product.get("cpe", "")))
                    raw_statements.append({
                        "vulnerability": item.get("id", item.get("cve", item.get("@id", ""))),
                        "product": product,
                        "status": analysis.get("state", item.get("status", "")),
                        "justification": analysis.get("justification", item.get("justification", "")),
                        "impact_statement": item.get("description", item.get("impact_statement", "")),
                        "timestamp": data.get("timestamp", item.get("timestamp", "")),
                        "source": data.get("source", item.get("source", "")),
                    })
        else:
            raw_statements = [data]
    elif isinstance(data, Sequence) and not isinstance(data, (str, bytes)):
        raw_statements = list(data)
    else:
        raise VulnContextError("VEX data must be a mapping or a list")
    statements: list[VEXStatement] = []
    for item in raw_statements:
        if not isinstance(item, Mapping):
            continue
        statement = VEXStatement(
            vulnerability=str(item.get("vulnerability", item.get("cve", item.get("id", "")))).strip().upper(),
            product=str(item.get("product", item.get("purl", item.get("cpe", "")))).strip(),
            status=_vex_status(item.get("status", item.get("state", ""))),
            justification=str(item.get("justification", "")).strip(),
            impact_statement=str(item.get("impact_statement", item.get("description", ""))).strip(),
            timestamp=str(item.get("timestamp", "")).strip(),
            source=str(item.get("source", "")).strip(),
        )
        issues = validate_vex_statement(statement)
        if issues and (require_justification or any(
                "justification" not in issue for issue in issues)):
            raise VulnContextError("invalid VEX statement: " + "; ".join(issues))
        statements.append(statement)
    return statements


def apply_vex(
    findings: Iterable[Any], statements: Iterable[VEXStatement]
) -> list[dict[str, Any]]:
    """Mark findings with VEX status by CVE and product (G-0609)."""
    by_cve: dict[str, list[VEXStatement]] = {}
    for statement in statements:
        if not isinstance(statement, VEXStatement):
            raise VulnContextError("apply_vex expects VEXStatement objects")
        by_cve.setdefault(statement.vulnerability, []).append(statement)
    results: list[dict[str, Any]] = []
    for finding in findings:
        row = finding.to_dict() if hasattr(finding, "to_dict") else dict(finding)
        cve = str(row.get("id", row.get("cve", row.get("vulnerability", "")))).strip().upper()
        product = str(row.get("product", row.get("purl", row.get("target", "")))).strip()
        matching = [s for s in by_cve.get(cve, []) if not s.product or s.product == product]
        row["vex_status"] = matching[-1].status if matching else "unknown"
        row["vex_justification"] = matching[-1].justification if matching else ""
        results.append(row)
    return results


# ---------------------------------------------------------------------------
# G-0611 / G-0612 -- version ranges and version provenance
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class VersionRange:
    """An explicit version interval: [introduced, fixed) (G-0611)."""

    introduced: str | None = None
    fixed: str | None = None
    limit: str | None = None

    def to_dict(self) -> dict[str, str | None]:
        return {"introduced": self.introduced, "fixed": self.fixed, "limit": self.limit}


def _version_key(value: str) -> tuple[tuple[int, Any], ...]:
    key: list[tuple[int, Any]] = []
    for part in re.split(r"(\d+)", str(value)):
        if not part:
            continue
        if part.isdigit():
            key.append((1, int(part)))
        else:
            key.append((0, part.lower()))
    return tuple(key)


def parse_version_range(data: Any) -> VersionRange:
    """Parse an advisory version range with explicit bounds (G-0611)."""
    if isinstance(data, VersionRange):
        return data
    if isinstance(data, str):
        introduced = data.strip() or None
        fixed = None
        limit = None
    elif isinstance(data, Mapping):
        introduced = data.get("introduced", data.get("from"))
        fixed = data.get("fixed", data.get("until"))
        limit = data.get("limit")
        for value in (introduced, fixed, limit):
            if value is not None and not isinstance(value, str):
                raise VulnContextError("version range bounds must be strings")
        introduced = introduced.strip() if isinstance(introduced, str) else None
        fixed = fixed.strip() if isinstance(fixed, str) else None
        limit = limit.strip() if isinstance(limit, str) else None
    else:
        raise VulnContextError("version range must be a string or mapping")
    if introduced is not None and not introduced:
        introduced = None
    if fixed is not None and not fixed:
        fixed = None
    if limit is not None and not limit:
        limit = None
    if introduced and fixed and _version_key(fixed) <= _version_key(introduced):
        raise VulnContextError("fixed version must be greater than introduced version")
    return VersionRange(introduced, fixed, limit)


def is_version_affected(version: Any, version_range: Any) -> bool:
    """Check a version against an explicit range, no guessed bounds (G-0611)."""
    if not isinstance(version, str) or not version.strip():
        raise VulnContextError("version must be a non-empty string")
    bounds = parse_version_range(version_range)
    key = _version_key(version.strip())
    if bounds.introduced and key < _version_key(bounds.introduced):
        return False
    if bounds.fixed and key >= _version_key(bounds.fixed):
        return False
    return True


def link_cve_to_versions(
    cve: Any, installed_versions: Iterable[str], ranges: Iterable[Any]
) -> list[dict[str, Any]]:
    """Link a CVE to installed versions using explicit ranges (G-0611)."""
    identifier = _normalize_cve(cve)
    parsed_ranges = [parse_version_range(item) for item in ranges]
    results: list[dict[str, Any]] = []
    for version in installed_versions:
        for bounds in parsed_ranges:
            if is_version_affected(version, bounds):
                results.append({
                    "cve": identifier,
                    "version": version,
                    "range": bounds.to_dict(),
                })
    return results


_VERSION_SOURCES = ("detected", "declared", "inferred")


@dataclass(frozen=True)
class VersionEvidence:
    """Version values from different sources, never collapsed into one (G-0612)."""

    component: str
    detected: str | None = None
    declared: str | None = None
    inferred: str | None = None
    sources: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "component": self.component,
            "detected": self.detected,
            "declared": self.declared,
            "inferred": self.inferred,
            "sources": dict(self.sources),
        }


def build_version_evidence(
    component: str,
    *,
    detected: str | None = None,
    declared: str | None = None,
    inferred: str | None = None,
    sources: Mapping[str, str] | None = None,
) -> VersionEvidence:
    """Keep detected, declared and scanner-inferred versions separate (G-0612)."""
    if not isinstance(component, str) or not component.strip():
        raise VulnContextError("component must be a non-empty string")
    values = {"detected": detected, "declared": declared, "inferred": inferred}
    for name, value in values.items():
        if value is not None and (not isinstance(value, str) or not value.strip()):
            raise VulnContextError(f"{name} version must be a non-empty string or None")
    clean_sources: dict[str, str] = {}
    for name, source in (sources or {}).items():
        if name not in _VERSION_SOURCES:
            raise VulnContextError(f"unknown version source: {name}")
        clean_sources[name] = str(source)
    return VersionEvidence(component.strip(), detected, declared, inferred, clean_sources)


def reconcile_versions(evidence: VersionEvidence) -> dict[str, Any]:
    """Report provenance agreement/conflict without overwriting (G-0612)."""
    if not isinstance(evidence, VersionEvidence):
        raise VulnContextError("evidence must be a VersionEvidence")
    values = {name: getattr(evidence, name) for name in _VERSION_SOURCES}
    present = {name: value for name, value in values.items() if value is not None}
    distinct = set(present.values())
    return {
        "component": evidence.component,
        "versions": dict(values),
        "sources": dict(evidence.sources),
        "agreement": len(distinct) <= 1,
        "conflict": len(distinct) > 1,
        "distinct_versions": sorted(distinct),
    }


# ---------------------------------------------------------------------------
# G-0613 / G-0614 -- advisories and contradiction detection
# ---------------------------------------------------------------------------

ADVISORY_STATUSES = frozenset({"affected", "fixed", "under_investigation"})


@dataclass(frozen=True)
class ProductAdvisory:
    """A vendor or aggregator advisory about a product and vulnerability (G-0613)."""

    advisory_id: str
    product: str
    cve: str
    status: str
    source: str
    source_type: str = "vendor"
    fixed_versions: tuple[str, ...] = ()
    affected_ranges: tuple[VersionRange, ...] = ()
    published: str = ""
    url: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "advisory_id": self.advisory_id,
            "product": self.product,
            "cve": self.cve,
            "status": self.status,
            "source": self.source,
            "source_type": self.source_type,
            "fixed_versions": list(self.fixed_versions),
            "affected_ranges": [item.to_dict() for item in self.affected_ranges],
            "published": self.published,
            "url": self.url,
        }


def record_advisory(
    advisory_id: str,
    product: str,
    cve: Any,
    status: str,
    *,
    source: str,
    source_type: str = "vendor",
    fixed_versions: Iterable[str] = (),
    affected_ranges: Iterable[Any] = (),
    published: str = "",
    url: str = "",
) -> ProductAdvisory:
    """Record an advisory; vendor is the primary source (G-0613)."""
    for label, value in (("advisory_id", advisory_id), ("product", product), ("source", source)):
        if not isinstance(value, str) or not value.strip():
            raise VulnContextError(f"{label} must be a non-empty string")
    if source_type not in {"vendor", "aggregator"}:
        raise VulnContextError("source_type must be vendor or aggregator")
    normalized_status = str(status).strip().lower()
    if normalized_status not in ADVISORY_STATUSES:
        raise VulnContextError("unsupported advisory status")
    return ProductAdvisory(
        advisory_id.strip(), product.strip(), _normalize_cve(cve), normalized_status,
        source.strip(), source_type,
        tuple(str(value).strip() for value in fixed_versions),
        tuple(parse_version_range(item) for item in affected_ranges),
        str(published).strip(), str(url).strip(),
    )


def _normalize_product(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", "", str(value).lower())


def _product_identity(value: Any) -> str:
    """Normalize a product reference (name, PURL or CPE) for VEX joins."""
    text = str(value or "").strip()
    if text.startswith("pkg:"):
        try:
            return _normalize_product(parse_purl(text).name)
        except VulnContextError:
            pass
    if text.lower().startswith("cpe:2.3:"):
        try:
            return _normalize_product(parse_cpe(text)["product"])
        except VulnContextError:
            pass
    return _normalize_product(text)


def _advisory_precedence(advisory: ProductAdvisory) -> tuple[int, str, str, str]:
    """Deterministic precedence for advisories about the same CVE/product.

    FIRST publishes CVSS, not vendor remediation policy, so the specification
    cannot arbitrate this choice (R02-N3).  The advisory model already carries
    ``published``: a dated advisory supersedes an undated one, and the newest
    date wins.  Ties (including all-undated sets) fall back to advisory_id and
    source, which makes the result independent of input order.
    """
    published = advisory.published.strip()
    return (
        1 if published else 0,
        published,
        advisory.advisory_id,
        advisory.source,
    )


def resolve_fix_status(
    advisories: Iterable[ProductAdvisory], cve: Any, product: str
) -> dict[str, Any]:
    """Use the most recent vendor advisory as the fix-status source (G-0613)."""
    identifier = _normalize_cve(cve)
    target = _normalize_product(product)
    matches = [
        advisory for advisory in advisories
        if isinstance(advisory, ProductAdvisory)
        and advisory.cve == identifier
        and _normalize_product(advisory.product) == target
    ]
    if not matches:
        return {
            "cve": identifier, "product": product, "status": "unknown",
            "source": "", "source_type": "", "primary": False,
        }
    vendors = [item for item in matches if item.source_type == "vendor"]
    chosen = max(vendors or matches, key=_advisory_precedence)
    return {
        "cve": identifier,
        "product": product,
        "status": chosen.status,
        "source": chosen.source,
        "source_type": chosen.source_type,
        "primary": chosen.source_type == "vendor",
        "fixed_versions": list(chosen.fixed_versions),
    }


@dataclass(frozen=True)
class AdvisoryConflict:
    """Two or more sources disagree about the status of the same CVE/product (G-0614)."""

    cve: str
    product: str
    statuses: dict[str, str]
    sources: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "cve": self.cve,
            "product": self.product,
            "statuses": dict(self.statuses),
            "sources": list(self.sources),
        }


def detect_advisory_conflicts(advisories: Iterable[ProductAdvisory]) -> list[AdvisoryConflict]:
    """Report contradictory security advisories between sources (G-0614)."""
    groups: dict[tuple[str, str], list[ProductAdvisory]] = {}
    for advisory in advisories:
        if not isinstance(advisory, ProductAdvisory):
            raise VulnContextError("detect_advisory_conflicts expects ProductAdvisory objects")
        key = (advisory.cve, _normalize_product(advisory.product))
        groups.setdefault(key, []).append(advisory)
    conflicts: list[AdvisoryConflict] = []
    for (cve, _), items in sorted(groups.items()):
        statuses = {item.source: item.status for item in items}
        if len(set(statuses.values())) <= 1:
            continue
        conflicts.append(AdvisoryConflict(
            cve, items[0].product, statuses,
            tuple(sorted({f"{item.source_type}:{item.source}" for item in items})),
        ))
    return conflicts


# ---------------------------------------------------------------------------
# G-0615 / G-0616 -- end-of-support catalogues and calendars
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class EOLRecord:
    """One end-of-life entry from a locally supplied catalogue (G-0615/G-0616)."""

    product: str
    version: str
    eol_date: str
    source: str = ""
    support_until: str = ""

    def to_dict(self) -> dict[str, str]:
        return {
            "product": self.product,
            "version": self.version,
            "eol_date": self.eol_date,
            "source": self.source,
            "support_until": self.support_until,
        }


def _parse_date(value: Any, label: str) -> date:
    if not isinstance(value, str):
        raise VulnContextError(f"{label} must be an ISO date string")
    try:
        return date.fromisoformat(value.strip())
    except ValueError as exc:
        raise VulnContextError(f"invalid ISO date for {label}: {value}") from exc


def parse_eol_catalog(data: Any) -> tuple[EOLRecord, ...]:
    """Import a locally supplied end-of-support catalogue (G-0615)."""
    if isinstance(data, Mapping):
        rows = data.get("products", data.get("records", data.get("catalog", [])))
    elif isinstance(data, Sequence) and not isinstance(data, (str, bytes)):
        rows = data
    else:
        raise VulnContextError("EOL catalogue must be a list or mapping")
    records: list[EOLRecord] = []
    for row in rows or []:
        if isinstance(row, EOLRecord):
            records.append(row)
            continue
        if not isinstance(row, Mapping):
            raise VulnContextError("EOL catalogue rows must be mappings")
        product = row.get("product", row.get("name", ""))
        version = row.get("version", "")
        eol_date = row.get("eol_date", row.get("eol", row.get("end_of_life", "")))
        for label, value in (("product", product), ("version", version)):
            if not isinstance(value, str) or not value.strip():
                raise VulnContextError(f"EOL {label} must be a non-empty string")
        _parse_date(eol_date, "eol_date")
        support = row.get("support_until", "")
        if support:
            _parse_date(support, "support_until")
        records.append(EOLRecord(
            product.strip(), version.strip(), str(eol_date).strip(),
            str(row.get("source", "")).strip(), str(support).strip(),
        ))
    return tuple(records)


def is_end_of_life(record: EOLRecord, reference_date: Any = None) -> bool:
    """True when the EOL date is not in the future (G-0615)."""
    if not isinstance(record, EOLRecord):
        raise VulnContextError("record must be an EOLRecord")
    today = _parse_date(reference_date, "reference_date") if reference_date else date.today()
    return _parse_date(record.eol_date, "eol_date") <= today


def _inventory_versions(inventory: Iterable[Any]) -> list[tuple[str, str, str]]:
    items: list[tuple[str, str, str]] = []
    for item in inventory:
        if isinstance(item, PURL):
            items.append((item.name, item.version or "", item.namespace))
            continue
        if isinstance(item, Mapping):
            purl = item.get("purl", "")
            if purl:
                parsed = parse_purl(purl)
                items.append((parsed.name, parsed.version or "", parsed.namespace))
                continue
            product = item.get("product", item.get("component", item.get("name", "")))
            version = item.get("version", "")
            if isinstance(product, str) and isinstance(version, str) and product and version:
                items.append((product, version, str(item.get("namespace", ""))))
                continue
        raise VulnContextError("inventory items need a product/PURL and a version")
    return items


def highlight_eol(
    records: Iterable[EOLRecord], inventory: Iterable[Any], reference_date: Any = None
) -> list[dict[str, Any]]:
    """Flag installed software that is out of maintenance (G-0615)."""
    catalog = list(records)
    for record in catalog:
        if not isinstance(record, EOLRecord):
            raise VulnContextError("highlight_eol expects EOLRecord objects")
    return [entry for entry in _build_calendar(catalog, inventory, reference_date)
            if entry["out_of_maintenance"]]


def _build_calendar(
    records: Sequence[EOLRecord], inventory: Iterable[Any], reference_date: Any = None
) -> list[dict[str, Any]]:
    today = _parse_date(reference_date, "reference_date") if reference_date else date.today()
    entries: list[dict[str, Any]] = []
    for product, version, namespace in _inventory_versions(inventory):
        target = _normalize_product(product)
        for record in records:
            if (_normalize_product(record.product) != target
                    or _version_key(record.version) != _version_key(version)):
                continue
            eol = _parse_date(record.eol_date, "eol_date")
            days = (eol - today).days
            entries.append({
                "product": product,
                "version": version,
                "namespace": namespace,
                "eol_date": record.eol_date,
                "days_remaining": days,
                # On the EOL date itself the product is already out of
                # maintenance (matches is_end_of_life(), W4-05-10).
                "out_of_maintenance": days <= 0,
                "approaching": 0 < days <= 180,
                "source": record.source,
            })
    entries.sort(key=lambda entry: (entry["eol_date"], entry["product"], entry["version"]))
    return entries


def build_eol_calendar(
    records: Iterable[EOLRecord], inventory: Iterable[Any], reference_date: Any = None
) -> list[dict[str, Any]]:
    """Build an EOL calendar per product/installed version (G-0616)."""
    return _build_calendar(list(records), inventory, reference_date)


# ---------------------------------------------------------------------------
# G-0617 -- compare inventory with vendor advisories
# ---------------------------------------------------------------------------

def compare_inventory_to_advisories(
    inventory: Iterable[Any],
    advisories: Iterable[ProductAdvisory],
    *,
    vex_statements: Iterable[VEXStatement] = (),
    eol_records: Iterable[EOLRecord] = (),
    reference_date: Any = None,
) -> list[dict[str, Any]]:
    """Join inventory, advisories, VEX and EOL data offline (G-0617)."""
    advisory_list = list(advisories)
    for item in advisory_list:
        if not isinstance(item, ProductAdvisory):
            raise VulnContextError("compare_inventory_to_advisories expects ProductAdvisory objects")
    conflicts = detect_advisory_conflicts(advisory_list)
    conflict_map: dict[tuple[str, str], list[AdvisoryConflict]] = {}
    for conflict in conflicts:
        conflict_map.setdefault(
            (conflict.cve, _normalize_product(conflict.product)), []
        ).append(conflict)
    # A VEX statement is about a CVE *and a product*: a "not_affected" claim
    # for one product must never be applied to a different product (W4-05-07).
    vex_by_key: dict[tuple[str, str], VEXStatement] = {}
    for statement in vex_statements:
        if not isinstance(statement, VEXStatement):
            raise VulnContextError("vex_statements must contain VEXStatement objects")
        vex_by_key[(_product_identity(statement.product), statement.vulnerability)] = statement
    inventory_items = list(inventory)  # generators must survive both passes (W4-05-08)
    eol_entries = _build_calendar(list(eol_records), inventory_items, reference_date) if eol_records else []
    eol_lookup = {
        (entry["product"], entry["version"]): entry for entry in eol_entries
    }
    results: list[dict[str, Any]] = []
    for product, version, namespace in _inventory_versions(inventory_items):
        for advisory in advisory_list:
            if _normalize_product(advisory.product) != _normalize_product(product):
                continue
            ranges = list(advisory.affected_ranges)
            if ranges and not any(is_version_affected(version, item) for item in ranges):
                continue
            fix = resolve_fix_status(advisory_list, advisory.cve, product)
            conflict = conflict_map.get((advisory.cve, _normalize_product(product)), [])
            vex = vex_by_key.get((_product_identity(product), advisory.cve))
            if vex is None:  # product-agnostic statements remain applicable
                vex = vex_by_key.get(("", advisory.cve))
            eol = eol_lookup.get((product, version), {})
            results.append({
                "product": product,
                "version": version,
                "namespace": namespace,
                "cve": advisory.cve,
                "advisory_id": advisory.advisory_id,
                "advisory_source": advisory.source,
                "source_type": advisory.source_type,
                "fix_status": fix["status"],
                "primary_source": fix["primary"],
                "fixed_versions": list(advisory.fixed_versions),
                "vex_status": vex.status if vex else "unknown",
                "contradictory_sources": conflict[0].to_dict() if conflict else None,
                "eol_date": eol.get("eol_date"),
                "out_of_maintenance": eol.get("out_of_maintenance", False),
            })
    results.sort(key=lambda row: (row["product"], row["version"], row["cve"], row["advisory_id"]))
    return results
