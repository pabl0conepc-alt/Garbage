"""Normalised import of vulnerability scanner exports (catalogue area 13).

Covers three exchange formats (G-0601 SARIF 2.x, G-0602 GVM/OpenVAS GMP XML,
G-0603 Nessus ``.nessus`` XML). Every importer returns the same
:class:`Finding` with six string fields: ``tool``, ``id``, ``severity``,
``target``, ``evidence`` and ``raw_ref``.

The scanner that produced the export is kept: SARIF uses
``runs[].tool.driver.name`` (with its own name for each run), the XML formats
use ``gvm`` and ``nessus``. ``raw_ref`` is a position in the source document
(for example ``sarif:run[0]/results[2]``), not a copy of the raw result.

Only an allowlist of fields is read. Scanner configuration, credentials and
authentication material (Nessus ``Policy``/``HostProperties``, GMP
``credentials``, arbitrary SARIF ``properties``) are never copied into a
Finding, and secret-looking values in the fields that are read are replaced
by ``[REDACTED]``. Nothing is sent over the network and nothing is stored.
"""

from __future__ import annotations

import ipaddress
import json
import re
import xml.etree.ElementTree as ElementTree
from dataclasses import dataclass
from typing import Any, Iterator
from urllib.parse import urlsplit, urlunsplit

from .errors import ValidationError

__all__ = [
    "Finding",
    "VulnImportError",
    "SENSITIVE_KEYS",
    "FIELDS",
    "REDACTED",
    "SEVERITIES",
    "redact_secrets",
    "is_sensitive_key",
    "severity_from_score",
    "severity_from_text",
    "severity_from_nessus",
    "normalize_severity",
    "import_sarif",
    "import_gvm_xml",
    "import_nessus",
    "normalize",
]

MAX_INPUT_BYTES = 16 * 1024 * 1024
MAX_FINDINGS = 10_000
MAX_EVIDENCE_CHARS = 4_000
MAX_TEXT_CHARS = 500
MAX_REF_CHARS = 300
REDACTED = "[REDACTED]"
FIELDS = ("tool", "id", "severity", "target", "evidence", "raw_ref")
SEVERITIES = ("critical", "high", "medium", "low", "info", "unknown")

SARIF_TOOL = "sarif"
GVM_TOOL = "gvm"
NESSUS_TOOL = "nessus"

# Keys whose values are authentication material. They are never read from an
# export; the importers below use field allowlists rather than copying maps.
SENSITIVE_KEYS = frozenset(
    {
        "password", "passwd", "pwd", "passphrase", "pass",
        "secret", "token", "apikey", "accesskey", "secretkey",
        "privatekey", "authorization", "auth", "authentication",
        "credential", "credentials", "sessionkey", "sessionid",
        "cookie", "bearer", "basic", "connectionstring",
    }
)

_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_DTD = re.compile(rb"<!\s*(?:DOCTYPE|ENTITY)", re.IGNORECASE)

_SECRET_NAMES = (
    "password", "passwd", "pwd", "passphrase", "secret", "token",
    "api[_-]?key", "apikey", "access[_-]?key", "secret[_-]?key",
    "private[_-]?key", "authorization", "authentication", "auth",
    "credential(?:s)?", "session[_-]?(?:key|id)", "cookie", "bearer", "basic",
)
# The key may be quoted (JSON-like evidence quotes) and carry a prefix such as
# ``db_password`` or ``client_secret``; a bare ``\bpassword\b`` misses both.
_KEY_PATTERN = (
    r"(?<!\w)(?P<key_quote>[\"']?)"
    r"(?P<key>(?:[A-Za-z0-9]+[_-])*(?:" + "|".join(_SECRET_NAMES) + r"))\b(?P=key_quote)"
)
_ASSIGNMENT = re.compile(
    r"(?i)" + _KEY_PATTERN +
    # A space is also used as a separator ("db password hunter2"); require a
    # word character next so a leftover "=" is never mistaken for a value.
    r"(?:\s*[:=]\s*|\s+(?=[A-Za-z0-9_]))(?P<value_quote>[\"']?)"
    r"(?P<value>[^\s,;\[\]{}\"']{1,200})(?![A-Za-z0-9_])(?P=value_quote)"
    r"(?!\s*\[REDACTED\])"
)
# Quoted values may contain spaces: the unquoted pattern above stops at the
# first whitespace and would leave "super secret value" in the evidence.
_QUOTED_ASSIGNMENT = re.compile(
    r"(?i)" + _KEY_PATTERN +
    r"\s*[:=]\s*(?P<value_quote>[\"'])(?P<value>[^\"'\r\n]{1,200})(?P=value_quote)"
)
_SCHEME_SECRET = re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=\-]{8,}")
_JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
_CLOUD_TOKEN = re.compile(
    r"\b(?:AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{16,}"
    r"|xox[baprs]-[A-Za-z0-9-]{10,}|sk-[A-Za-z0-9]{16,})\b"
)
_URL_USERINFO = re.compile(r"(?i)\b([a-z][a-z0-9+.\-]{1,11}://)[^/@\s]+@")
_URL_SECRET = re.compile(
    r"(?i)([?&](?:password|passwd|token|api[_-]?key|apikey|secret|"
    r"access[_-]?token|key)=)[^&#\s]+"
)
_XML_SECRET = re.compile(
    r"(?i)<(?P<tag>password|passwd|secret|token|api[_-]?key|authorization|credential)>"
    r"[^<]{1,200}</(?P=tag)>"
)

_LEVEL_TO_SEVERITY = {
    "error": "high",
    "warning": "medium",
    "note": "low",
    "none": "info",
}
_TEXT_TO_SEVERITY = {
    "critical": "critical",
    "high": "high",
    "severe": "high",
    "error": "high",
    "medium": "medium",
    "moderate": "medium",
    "warning": "medium",
    "low": "low",
    "note": "low",
    "info": "info",
    "information": "info",
    "informational": "info",
    "none": "info",
    "log": "info",
    "false positive": "info",
}
_NESSUS_LEVELS = ("info", "low", "medium", "high", "critical")


class VulnImportError(ValidationError):
    """The export is malformed, unsupported or too large to import."""


@dataclass(frozen=True)
class Finding:
    """One normalised finding; all six fields are plain, bounded strings."""

    tool: str
    id: str
    severity: str
    target: str
    evidence: str
    raw_ref: str

    def to_dict(self) -> dict[str, str]:
        return {field: getattr(self, field) for field in FIELDS}

    def __getitem__(self, key: str) -> str:
        if key not in FIELDS:
            raise KeyError(key)
        return getattr(self, key)

    def get(self, key: str, default: str = "") -> str:
        return getattr(self, key, default) if key in FIELDS else default


# ---------------------------------------------------------------------------
# Text, secrets and severity


def is_sensitive_key(key: str) -> bool:
    """True for field names that must never be copied out of an export."""
    return re.sub(r"[^a-z0-9]", "", str(key).lower()) in SENSITIVE_KEYS


def redact_secrets(text: str) -> str:
    """Replace credentials and authentication strings found in free text.

    This is a backstop for evidence text (which may quote a scanner's output);
    the importers do not read credential-bearing fields in the first place.
    """
    value = _string(text, limit=MAX_EVIDENCE_CHARS * 4)
    value = _SCHEME_SECRET.sub(lambda match: f"{match.group(1)} {REDACTED}", value)
    value = _JWT.sub(REDACTED, value)
    value = _CLOUD_TOKEN.sub(REDACTED, value)
    value = _URL_USERINFO.sub(lambda match: f"{match.group(1)}{REDACTED}@", value)
    value = _URL_SECRET.sub(lambda match: f"{match.group(1)}{REDACTED}", value)
    value = _XML_SECRET.sub(
        lambda match: f"<{match.group('tag')}>{REDACTED}</{match.group('tag')}>", value
    )

    def replace_quoted(match: re.Match[str]) -> str:
        if match.group("value") == REDACTED:
            return match.group(0)  # idempotent; do not nest markers
        start = match.start("value") - match.start()
        end = match.end("value") - match.start()
        text = match.group(0)
        return text[:start] + REDACTED + text[end:]

    value = _QUOTED_ASSIGNMENT.sub(replace_quoted, value)
    value = _ASSIGNMENT.sub(
        lambda match: match.group(0) if match.group("value") == REDACTED
        else f"{match.group('key')}={REDACTED}",
        value,
    )
    return value


def _string(value: Any, default: str = "", limit: int = MAX_TEXT_CHARS) -> str:
    if value is None:
        text = default
    elif isinstance(value, str):
        text = value
    elif isinstance(value, (int, float, bool)):
        text = str(value)
    else:
        raise VulnImportError("expected a scalar string value in the export")
    text = _CONTROL.sub(" ", text).strip()
    return text[:limit]


def _one_line(value: Any, limit: int = MAX_TEXT_CHARS) -> str:
    return re.sub(r"\s+", " ", _string(value, limit=limit * 4)).strip()[:limit]


def _dict(value: Any, name: str = "object") -> dict[str, Any]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise VulnImportError(f"{name} must be an object")
    return value


def _list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def _evidence(*parts: Any) -> str:
    pieces = [_one_line(part, limit=2_000) for part in parts]
    text = "\n".join(piece for piece in pieces if piece)
    return redact_secrets(text)[:MAX_EVIDENCE_CHARS]


def _safe_target(value: Any) -> str:
    text = redact_secrets(_string(value, limit=MAX_TEXT_CHARS))
    if "://" not in text:
        return text[:MAX_TEXT_CHARS]
    try:
        parsed = urlsplit(text)
        if "[" in parsed.netloc:
            # ``urlsplit`` only validates a bracketed host from Python 3.11 on.
            # An invalid one (``[REDACTED]`` from the redaction above, or a
            # host smuggled after the bracket) keeps the already-redacted text
            # verbatim, which is the documented behaviour on every version.
            bracketed = parsed.netloc.rpartition("]")[0].rpartition("[")[2]
            ipaddress.ip_address(bracketed)
        # userinfo, query and fragment are never part of a finding's target.
        host = parsed.hostname or ""
        if parsed.port:
            host = f"{host}:{parsed.port}"
        if parsed.username:
            host = f"{REDACTED}@{host}"
        return urlunsplit((parsed.scheme, host, parsed.path, "", ""))[:MAX_TEXT_CHARS]
    except ValueError:
        return text[:MAX_TEXT_CHARS]


def _join_target(host: Any, port: Any = "") -> str:
    target = _safe_target(host)
    suffix = _safe_target(port)
    if not target or not suffix or suffix == "0":
        return target or suffix
    number, separator, protocol = suffix.partition("/")
    if not number.isdigit() and not re.fullmatch(r"\d+-\d+", number):
        return target
    if separator:
        return f"{target}:{number}/{protocol}"
    return f"{target}:{number}"


def severity_from_score(value: Any) -> str:
    """Map a CVSS-like 0-10 score to the common severity scale."""
    text = _string(value, limit=40)
    if not text:
        return "unknown"
    try:
        score = float(text)
    except ValueError:
        return "unknown"
    if not 0 <= score <= 10:
        return "unknown"
    if score >= 9:
        return "critical"
    if score >= 7:
        return "high"
    if score >= 4:
        return "medium"
    if score > 0:
        return "low"
    return "info"


def severity_from_text(value: Any) -> str:
    """Map a scanner's threat/risk label to the common severity scale."""
    text = re.sub(r"[\s_-]+", " ", _string(value, limit=80).lower())
    return _TEXT_TO_SEVERITY.get(text, "unknown")


def severity_from_nessus(value: Any) -> str:
    """Nessus uses severity 0-4; labels also occur in older exports."""
    text = _string(value, limit=40)
    if text in {"0", "1", "2", "3", "4"}:
        return _NESSUS_LEVELS[int(text)]
    return severity_from_text(text)


def normalize_severity(value: Any) -> str:
    """Normalise a severity from a finding dict (score or label)."""
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return severity_from_score(value)
    text = _string(value, limit=80)
    if re.fullmatch(r"\d+(?:\.\d+)?", text):
        return severity_from_score(text)
    return severity_from_text(text) if severity_from_text(text) != "unknown" else severity_from_score(text)


def _make_finding(tool: Any, identifier: Any, severity: Any, target: Any,
                  evidence: Any, raw_ref: Any) -> Finding:
    return Finding(
        tool=_safe_target(tool) or SARIF_TOOL,
        id=_string(identifier, default="unknown", limit=MAX_TEXT_CHARS) or "unknown",
        severity=normalize_severity(severity),
        target=_safe_target(target),
        evidence=_evidence(evidence),
        raw_ref=_one_line(raw_ref, limit=MAX_REF_CHARS) or "unknown",
    )


# ---------------------------------------------------------------------------
# Input helpers


def _as_bytes(data: Any) -> bytes:
    if isinstance(data, str):
        raw = data.lstrip("\ufeff").encode("utf-8")
    elif isinstance(data, (bytes, bytearray, memoryview)):
        raw = bytes(data).lstrip(b"\xef\xbb\xbf")
    else:
        raise VulnImportError("export must be bytes or text")
    if len(raw) > MAX_INPUT_BYTES:
        raise VulnImportError(f"export exceeds {MAX_INPUT_BYTES} bytes")
    return raw


def _xml_root(data: Any) -> ElementTree.Element:
    raw = _as_bytes(data)
    if _DTD.search(raw):
        raise VulnImportError("XML with a DTD or entity declaration is not accepted")
    try:
        return ElementTree.fromstring(raw)
    except ElementTree.ParseError as exc:
        raise VulnImportError(f"invalid XML: {exc}") from exc


def _local(tag: Any) -> str:
    return str(tag).rsplit("}", 1)[-1]


def _children(element: ElementTree.Element | None, name: str) -> Iterator[ElementTree.Element]:
    if element is not None:
        for child in element:
            if _local(child.tag) == name:
                yield child


def _child(element: ElementTree.Element | None, name: str) -> ElementTree.Element | None:
    return next(_children(element, name), None)


def _iter(element: ElementTree.Element, name: str) -> Iterator[ElementTree.Element]:
    for node in element.iter():
        if _local(node.tag) == name:
            yield node


def _text(element: ElementTree.Element | None, limit: int = MAX_TEXT_CHARS) -> str:
    if element is None:
        return ""
    return _string("".join(element.itertext()), limit=limit)


# ---------------------------------------------------------------------------
# G-0601: SARIF


def _sarif_rule(result: dict[str, Any], rules: list[Any]) -> tuple[str, dict[str, Any]]:
    rule_id = _string(result.get("ruleId"), limit=MAX_TEXT_CHARS)
    index = result.get("ruleIndex")
    rule: dict[str, Any] = {}
    if isinstance(index, int) and not isinstance(index, bool) and 0 <= index < len(rules):
        rule = _dict(rules[index], "rule")
    if not rule_id:
        rule_id = _string(rule.get("id"), limit=MAX_TEXT_CHARS)
    return rule_id, rule


def import_sarif(data: Any) -> list[Finding]:
    """Import SARIF 2.x results, preserving the originating tool per run."""
    if isinstance(data, dict):
        document = data
    else:
        raw = _as_bytes(data)
        try:
            document = json.loads(raw.decode("utf-8", errors="replace"))
        except (UnicodeError, ValueError) as exc:
            raise VulnImportError("invalid SARIF JSON") from exc
    document = _dict(document, "SARIF export")
    runs = _list(document.get("runs"))
    if not runs:
        raise VulnImportError("SARIF export has no runs")

    findings: list[Finding] = []
    for run_index, value in enumerate(runs):
        if len(findings) >= MAX_FINDINGS:
            break
        run = _dict(value, "run")
        # Only driver name/rules are read: tool configuration and properties
        # may contain the scanner's own authentication settings.
        driver = _dict(_dict(run.get("tool"), "tool").get("driver"), "driver")
        tool = _string(driver.get("name"), limit=MAX_TEXT_CHARS) or SARIF_TOOL
        rules = _list(driver.get("rules"))

        for result_index, item in enumerate(_list(run.get("results"))):
            if len(findings) >= MAX_FINDINGS:
                break
            result = _dict(item, "result")
            rule_id, rule = _sarif_rule(result, rules)

            properties = _dict(result.get("properties"), "properties")
            rule_properties = _dict(rule.get("properties"), "properties")
            score = properties.get("security-severity")
            if score is None:
                score = rule_properties.get("security-severity")
            severity = severity_from_score(score)
            if severity == "unknown":
                level = result.get("level")
                if level is None:
                    level = _dict(rule.get("defaultConfiguration"), "configuration").get("level")
                severity = _LEVEL_TO_SEVERITY.get(_string(level, limit=40).lower(), "unknown")

            location = next((item for item in _list(result.get("locations")) if isinstance(item, dict)), {})
            physical = _dict(location.get("physicalLocation"), "physicalLocation")
            artifact = _dict(physical.get("artifactLocation"), "artifactLocation")
            region = _dict(physical.get("region"), "region")
            uri = _string(artifact.get("uri"), limit=MAX_TEXT_CHARS)
            start = region.get("startLine")
            if isinstance(start, int) and not isinstance(start, bool) and start > 0:
                target = f"{uri}:{start}" if uri else f"line {start}"
            else:
                target = uri
            if not target:
                logical_items = _list(result.get("logicalLocations")) or _list(location.get("logicalLocations"))
                logical = next((item for item in logical_items if isinstance(item, dict)), {})
                target = _string(logical.get("fullyQualifiedName") or logical.get("name"), limit=MAX_TEXT_CHARS)

            message = _dict(result.get("message"), "message")
            snippet = _string(_dict(region.get("snippet"), "snippet").get("text"), limit=1_000)
            evidence = _evidence(
                message.get("text") or message.get("markdown"),
                f"Snippet: {snippet}" if snippet else "",
            )
            findings.append(
                _make_finding(
                    tool,
                    rule_id,
                    severity,
                    target,
                    evidence,
                    f"sarif:run[{run_index}]/results[{result_index}]",
                )
            )
    return findings


# ---------------------------------------------------------------------------
# G-0602: GVM / OpenVAS XML


def _gvm_evidence(result: ElementTree.Element, nvt: ElementTree.Element | None) -> str:
    parts: list[str] = []
    description = _text(_child(result, "description"), limit=2_000)
    if description:
        parts.append(description)
    summary = _text(_child(nvt, "summary"), limit=1_000)
    if summary and summary != description:
        parts.append(f"Summary: {summary}")
    # nvt/ref elements carry CVE and other public identifiers, not scanner
    # credentials. Other nvt children (including descriptions) are ignored.
    references = [
        _string(ref.get("id"), limit=120)
        for ref in _children(nvt, "ref")
        if _string(ref.get("type"), limit=40).lower() == "cve"
    ]
    references = [item for item in references if item]
    if references:
        parts.append("CVE: " + ", ".join(references[:10]))
    return _evidence("\n".join(parts))


def import_gvm_xml(data: Any) -> list[Finding]:
    """Import GMP/OpenVAS ``result`` elements into the common schema."""
    root = _xml_root(data)
    findings: list[Finding] = []
    for index, result in enumerate(_iter(root, "result")):
        if len(findings) >= MAX_FINDINGS:
            break
        nvt = _child(result, "nvt")
        identifier = (
            _string(nvt.get("oid"), limit=MAX_TEXT_CHARS) if nvt is not None else ""
        ) or _text(_child(nvt, "name")) or _string(result.get("id"), limit=MAX_TEXT_CHARS) or "unknown"

        threat = _text(_child(result, "threat")) or _text(_child(nvt, "threat"))
        severity = severity_from_text(threat)
        if severity == "unknown":
            score = (
                _text(_child(result, "severity"))
                or _text(_child(result, "cvss_base"))
                or _text(_child(nvt, "cvss_base"))
            )
            severity = severity_from_score(score)

        target = _join_target(_text(_child(result, "host")), _text(_child(result, "port")))
        findings.append(
            Finding(
                tool=GVM_TOOL,
                id=identifier,
                severity=severity,
                target=target,
                evidence=_gvm_evidence(result, nvt),
                raw_ref=f"gvm:results[{index}]",
            )
        )
    return findings


# ---------------------------------------------------------------------------
# G-0603: Nessus XML


# Only these children of ReportItem contribute to evidence. Policy,
# HostProperties and all credential tags are deliberately not read.
NESSUS_EVIDENCE_TAGS = frozenset({"description", "plugin_output", "solution", "synopsis"})


def _nessus_host(report_host: ElementTree.Element) -> str:
    host = _string(report_host.get("name"), limit=MAX_TEXT_CHARS)
    if host:
        return host
    properties = _child(report_host, "HostProperties")
    for tag in _children(properties, "tag"):
        if _string(tag.get("name"), limit=80).lower() in {"host-ip", "hostname", "fqdn"}:
            return _text(tag)
    return ""


def import_nessus(data: Any) -> list[Finding]:
    """Import exported Nessus results; scan policies and credentials are discarded."""
    root = _xml_root(data)
    findings: list[Finding] = []
    reports = list(_iter(root, "Report")) or [root]

    for report_index, report in enumerate(reports):
        if len(findings) >= MAX_FINDINGS:
            break
        hosts = list(_children(report, "ReportHost"))
        if not hosts:
            hosts = [host for host in _iter(report, "ReportHost")]
        for host_index, report_host in enumerate(hosts):
            if len(findings) >= MAX_FINDINGS:
                break
            host = _nessus_host(report_host)
            items = list(_children(report_host, "ReportItem"))
            if not items:
                items = [item for item in _iter(report_host, "ReportItem")]
            for item_index, item in enumerate(items):
                if len(findings) >= MAX_FINDINGS:
                    break
                identifier = (
                    _string(item.get("pluginID"), limit=MAX_TEXT_CHARS)
                    or _string(item.get("pluginName"), limit=MAX_TEXT_CHARS)
                    or "unknown"
                )
                severity = severity_from_nessus(item.get("severity"))
                if severity == "unknown":
                    severity = severity_from_text(_text(_child(item, "risk_factor")))
                if severity == "unknown":
                    severity = severity_from_score(_text(_child(item, "cvss_base_score")))

                target = _join_target(host, item.get("port"))
                protocol = _string(item.get("protocol"), limit=20).lower()
                if protocol and ":" in target and not target.rsplit(":", 1)[1].startswith(protocol):
                    target = f"{target}/{protocol}"

                evidence = _evidence(
                    *(
                        _text(child, limit=2_000)
                        for child in item
                        if _local(child.tag) in NESSUS_EVIDENCE_TAGS
                    )
                )
                findings.append(
                    Finding(
                        tool=NESSUS_TOOL,
                        id=identifier,
                        severity=severity,
                        target=target,
                        evidence=evidence,
                        raw_ref=(
                            f"nessus:Report[{report_index}]/ReportHost[{host_index}]"
                            f"/ReportItem[{item_index}]"
                        ),
                    )
                )
    return findings


# ---------------------------------------------------------------------------
# Format dispatch


def normalize(data: Any, *, fmt: str = "auto") -> list[Finding]:
    """Normalise an export (or one finding dict) to ``list[Finding]``.

    ``fmt`` may be ``auto`` (default), ``sarif``, ``gvm``, ``nessus`` or
    ``finding``. Auto-detection uses the document's root shape.
    """
    fmt = _string(fmt, limit=40).lower()
    if fmt not in {"auto", "sarif", "gvm", "nessus", "finding"}:
        raise VulnImportError("unknown format; use auto, sarif, gvm, nessus or finding")
    if fmt == "sarif":
        return import_sarif(data)
    if fmt == "gvm":
        return import_gvm_xml(data)
    if fmt == "nessus":
        return import_nessus(data)
    if fmt == "finding":
        return [_finding_from_dict(data)]
    if isinstance(data, Finding):
        return [data]
    if isinstance(data, (list, tuple)):
        findings: list[Finding] = []
        for item in data:
            findings.extend(normalize(item))
            if len(findings) >= MAX_FINDINGS:
                break
        return findings
    if isinstance(data, dict):
        if "runs" in data or ("version" in data and "results" in data):
            return import_sarif(data)
        if any(field in data for field in FIELDS):
            return [_finding_from_dict(data)]
        raise VulnImportError("unrecognised finding object")
    text = _as_bytes(data).decode("utf-8", errors="replace").lstrip()
    if text.startswith("<"):
        if re.search(r"NessusClientData|NessusClientData_v2|<ReportItem", text[:2_000], re.IGNORECASE):
            return import_nessus(data)
        return import_gvm_xml(data)
    if text.startswith("{") or text.startswith("["):
        return import_sarif(data)
    raise VulnImportError("cannot detect the export format")


def _finding_from_dict(value: Any) -> Finding:
    record = _dict(value, "finding")
    return _make_finding(
        record.get("tool"),
        record.get("id"),
        record.get("severity"),
        record.get("target"),
        record.get("evidence"),
        record.get("raw_ref"),
    )
