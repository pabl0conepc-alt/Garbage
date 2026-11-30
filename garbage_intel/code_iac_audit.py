"""Offline import and static audit of code-analysis and IaC exports (area 15).

The module covers catalogue ideas G-0704 through G-0725. G-0701..G-0703 are
already implemented in :mod:`garbage_intel.sarif_code` and are deliberately not
duplicated here.

Every public function is self-contained: it consumes Python objects (parsed
JSON) or text supplied by the caller and returns plain dictionaries/lists. It
never opens a network connection, spawns a tool, writes to disk or executes
configuration. Source excerpts that belong to findings (code snippets, raw
properties, secrets) are intentionally not copied into the results.

Inputs are bounded (``MAX_ITEMS``, ``MAX_TEXT``, ``MAX_FILE_CHARS``) so that a
hostile export cannot exhaust memory. Malformed top-level documents raise
:class:`~garbage_intel.errors.ValidationError`; individual malformed records
are skipped where that keeps the rest of the report useful.
"""

from __future__ import annotations

import hashlib
import json
import posixpath
import re
from datetime import date, timedelta
from typing import Any, Iterable, Iterator, Mapping

from .errors import ValidationError
from .sarif_code import map_cwe, validate_sarif

__all__ = [
    "import_semgrep",
    "import_codeql_sarif",
    "import_bandit",
    "import_gosec",
    "import_cargo_audit",
    "import_eslint",
    "import_cpp_sarif",
    "detect_moved_duplicates",
    "compare_findings",
    "create_baseline",
    "validate_baseline",
    "apply_baseline",
    "terraform_inventory",
    "compare_terraform_plan",
    "summarize_terraform_plan",
    "missing_terraform_tags",
    "terraform_modules",
    "validate_provider_constraints",
    "import_pulumi_manifest",
    "analyze_cloudformation",
    "import_cdk_template",
    "analyze_ansible",
    "inventory_ansible_dependencies",
]

MAX_ITEMS = 10_000
MAX_TEXT = 500
MAX_MESSAGE = 2_000
MAX_FILE_CHARS = 1_000_000
MAX_PATH_CHARS = 500
MAX_DEPTH = 24

_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_LEVELS = frozenset({"error", "warning", "note", "info", "none"})
_SEVERITY_LEVEL = {
    "critical": "error",
    "high": "error",
    "error": "error",
    "medium": "warning",
    "moderate": "warning",
    "warning": "warning",
    "low": "note",
    "info": "note",
    "note": "note",
}
_ESLINT_SEVERITY = {0: "note", 1: "warning", 2: "error", 3: "note"}
_SECURITY_RULE_PREFIXES = (
    "security/",
    "no-eval",
    "no-implied-eval",
    "no-new-func",
    "no-unsafe-",
    "@typescript-eslint/no-unsafe-",
    "react/no-danger",
)
_SECURITY_RULE_TAILS = (
    "no-eval",
    "no-implied-eval",
    "no-new-func",
    "no-unsafe-",
    "no-danger",
)
_ISO_DATE = re.compile(r"\d{4}-\d{2}-\d{2}")


def _obj(value: Any, label: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ValidationError(f"{label} must be a JSON object")
    return value


def _list(value: Any, label: str, *, required: bool = True) -> list[Any]:
    if value is None and not required:
        return []
    if not isinstance(value, list):
        raise ValidationError(f"{label} must be a list")
    if len(value) > MAX_ITEMS:
        raise ValidationError(f"{label} exceeds {MAX_ITEMS} items")
    return value


def _text(value: Any, limit: int = MAX_TEXT) -> str:
    if not isinstance(value, str):
        return ""
    return _CONTROL.sub(" ", value).strip()[:limit]


def _required_text(value: Any, label: str, limit: int = MAX_TEXT) -> str:
    text = _text(value, limit)
    if not text:
        raise ValidationError(f"{label} must be a non-empty string")
    return text


def _positive_int(value: Any) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        return None
    return value


def _index(value: Any) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        return None
    return value


def _path(value: Any) -> str:
    text = _text(value, MAX_PATH_CHARS).replace("\\", "/")
    while text.startswith("./"):
        text = text[2:]
    return text.strip("/")[:MAX_PATH_CHARS]


def _directory(path: str) -> str:
    parent = posixpath.dirname(path)
    return parent or "."


def _basename(path: str) -> str:
    """Final component of a path (used for DB/package names, not full paths)."""
    return posixpath.basename(path.rstrip("/")) or ""


def _level(value: Any, default: str = "warning") -> str:
    if isinstance(value, int) and not isinstance(value, bool):
        return _ESLINT_SEVERITY.get(value, default)
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered in _LEVELS:
            return lowered
        return _SEVERITY_LEVEL.get(lowered, default)
    return default


def _norm_message(value: Any) -> str:
    return " ".join(_text(value, MAX_MESSAGE).lower().split()).rstrip(".;,:")


def _nested_text(parent: Any, key: str, limit: int = MAX_MESSAGE) -> str:
    if not isinstance(parent, dict):
        return ""
    return _text(parent.get(key), limit)


def _first_text(item: dict[str, Any], keys: Iterable[str], limit: int = MAX_TEXT) -> str:
    for key in keys:
        value = item.get(key)
        if isinstance(value, str) and value.strip():
            return _text(value, limit)
    return ""


def _finding(value: Any) -> dict[str, Any]:
    """Normalise a finding-like dict to rule/path/line/message."""
    item = _obj(value, "finding")
    extra = item.get("extra") if isinstance(item.get("extra"), dict) else {}
    metadata = extra.get("metadata") if isinstance(extra.get("metadata"), dict) else {}
    rule = _first_text(item, ("rule_id", "ruleId", "check_id", "RuleID", "test_id"))
    message = _first_text(
        item,
        ("message", "issue_text", "Message", "text"),
        MAX_MESSAGE,
    ) or _nested_text(extra, "message") or _nested_text(
        item.get("message") if isinstance(item.get("message"), dict) else {}, "text"
    ) or _nested_text(metadata, "description")
    path = _first_text(
        item,
        ("path", "file", "filename", "filePath", "File", "uri"),
        MAX_PATH_CHARS,
    )
    line = _positive_int(
        _first_int(item, ("line", "start_line", "startLine", "Line"))
    )
    return {"rule_id": rule, "path": path, "line": line, "message": message}


def _first_int(item: Mapping[str, Any], keys: Iterable[str]) -> Any:
    for key in keys:
        if key in item and not isinstance(item[key], bool):
            return item[key]
    return None


def _findings(items: Any, label: str = "findings") -> list[dict[str, Any]]:
    return [_finding(item) for item in _list(items, label)]


def _identity(finding: Mapping[str, Any]) -> str:
    raw = "|".join(
        (
            _text(finding.get("rule_id")),
            _path(finding.get("path")),
            _norm_message(finding.get("message")),
        )
    )
    return hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest()[:16]


def _finding_key(finding: Mapping[str, Any]) -> tuple[str, str, str]:
    return (
        _text(finding.get("rule_id")),
        _path(finding.get("path")),
        _norm_message(finding.get("message")),
    )


def _sarif_rows(data: Any) -> list[dict[str, Any]]:
    """Normalise validated SARIF results without copying code snippets."""
    rows: list[dict[str, Any]] = []
    for run in data.get("runs") or []:
        driver = run.get("tool", {}).get("driver", {})
        rules = driver.get("rules") if isinstance(driver.get("rules"), list) else []
        by_index: dict[int, dict[str, Any]] = {}
        by_id: dict[str, dict[str, Any]] = {}
        for position, rule in enumerate(rules):
            if not isinstance(rule, dict):
                continue
            by_index[position] = rule
            identifier = _text(rule.get("id"))
            if identifier:
                by_id[identifier] = rule
        for result in run.get("results") or []:
            rule_index = _index(result.get("ruleIndex"))
            rule_id = _text(result.get("ruleId"))
            rule = by_index.get(rule_index) if rule_index is not None else None
            if rule is None:
                rule = by_id.get(rule_id, {})
            path = ""
            line: int | None = None
            locations = result.get("locations")
            if isinstance(locations, list) and locations:
                physical = locations[0]
                if isinstance(physical, dict):
                    physical = physical.get("physicalLocation")
                if isinstance(physical, dict):
                    artifact = physical.get("artifactLocation")
                    region = physical.get("region")
                    if isinstance(artifact, dict):
                        path = _path(artifact.get("uri") or artifact.get("uriBaseId"))
                    if isinstance(region, dict):
                        line = _positive_int(region.get("startLine"))
            tags = rule.get("properties", {}).get("tags")
            if not isinstance(tags, list):
                tags = []
            cwe = [tag for tag in tags if isinstance(tag, str) and "cwe" in tag.lower()]
            rows.append(
                {
                    "tool": _text(driver.get("name")),
                    "rule_id": rule_id or _text(rule.get("id")),
                    "rule_index": rule_index,
                    "level": _level(result.get("level")),
                    "message": _nested_text(result.get("message"), "text"),
                    "path": path,
                    "line": line,
                    "query": {
                        "id": _text(rule.get("id")),
                        "name": _text(rule.get("name")),
                        "help_uri": _text(rule.get("helpUri")),
                    },
                    "cwe": [tag[:MAX_TEXT] for tag in cwe[:20]],
                }
            )
    return rows


# ---------------------------------------------------------------------------
# G-0704 .. G-0710: importers for static analyser exports
# ---------------------------------------------------------------------------


def import_semgrep(data: Any) -> dict[str, Any]:
    """Import Semgrep JSON, preserving rule id and engine version (G-0704).

    ``data`` is the parsed JSON document. Only metadata and locations are
    kept: the ``extra.lines`` source excerpt is deliberately discarded.
    """
    document = _obj(data, "Semgrep document")
    results = _list(document.get("results"), "Semgrep results")
    findings: list[dict[str, Any]] = []
    for item in results:
        entry = _obj(item, "Semgrep result")
        extra = entry.get("extra") if isinstance(entry.get("extra"), dict) else {}
        metadata = extra.get("metadata") if isinstance(extra.get("metadata"), dict) else {}
        start = entry.get("start") if isinstance(entry.get("start"), dict) else {}
        end = entry.get("end") if isinstance(entry.get("end"), dict) else {}
        cwe_labels = metadata.get("cwe")
        if isinstance(cwe_labels, str):
            cwe_labels = [cwe_labels]
        if isinstance(cwe_labels, list):
            cwe_labels = [label for label in cwe_labels if isinstance(label, str)][:20]
        else:
            cwe_labels = []
        findings.append(
            {
                "rule_id": _first_text(entry, ("check_id", "ruleId", "rule_id")),
                "path": _path(entry.get("path")),
                "start_line": _positive_int(start.get("line")),
                "start_column": _positive_int(start.get("col")),
                "end_line": _positive_int(end.get("line")),
                "end_column": _positive_int(end.get("col")),
                "severity": _level(
                    extra.get("severity") or metadata.get("severity"), "warning"
                ),
                "message": _nested_text(extra, "message"),
                "cwe": [label[:MAX_TEXT] for label in cwe_labels],
            }
        )
    scanned = document.get("paths")
    if isinstance(scanned, dict):
        listed = scanned.get("scanned")
        scanned_count = len(listed) if isinstance(listed, list) else len(scanned)
    else:
        scanned_count = len(scanned) if isinstance(scanned, list) else 0
    return {
        "engine": "semgrep",
        "version": _text(document.get("version"), 100),
        "scanned_paths": scanned_count,
        "findings": findings,
        "finding_count": len(findings),
    }


def import_codeql_sarif(data: Any) -> dict[str, Any]:
    """Import CodeQL SARIF with query and database references (G-0705).

    The document is validated with :func:`garbage_intel.sarif_code.validate_sarif`.
    Database paths are reduced to their final component and the command lines
    of invocations are never copied. No CodeQL binary is invoked.
    """
    summary = validate_sarif(data)
    databases: list[str] = []
    queries: list[dict[str, Any]] = []
    for run in data.get("runs") or []:
        properties = run.get("properties")
        if isinstance(properties, dict):
            for key in ("database", "databasePath", "codeql.database", "databaseSource"):
                name = _basename(_path(properties.get(key)))
                if name and name not in databases:
                    databases.append(name)
        invocations = run.get("invocations")
        if isinstance(invocations, list):
            for invocation in invocations:
                if not isinstance(invocation, dict):
                    continue
                command = invocation.get("commandLine")
                if not isinstance(command, str):
                    continue
                match = re.search(r"(?:--database=|-d\s+)(\S+)", command)
                if match:
                    name = _basename(_path(match.group(1)))
                    if name and name not in databases:
                        databases.append(name)
        driver = run.get("tool", {}).get("driver", {})
        rules = driver.get("rules") if isinstance(driver.get("rules"), list) else []
        for rule in rules:
            if not isinstance(rule, dict):
                continue
            properties = rule.get("properties")
            properties = properties if isinstance(properties, dict) else {}
            tags = properties.get("tags")
            tags = tags if isinstance(tags, list) else []
            cwe = [tag for tag in tags if isinstance(tag, str) and "cwe" in tag.lower()]
            queries.append(
                {
                    "id": _text(rule.get("id")),
                    "name": _text(rule.get("name")),
                    "help_uri": _text(rule.get("helpUri")),
                    "cwe": map_cwe(cwe[:20]),
                }
            )
    findings = _sarif_rows(data)
    return {
        "engine": "codeql",
        "version": summary["version"],
        "tool_names": [run["tool"] for run in summary["runs"]],
        "databases": databases,
        "queries": queries,
        "query_count": len(queries),
        "findings": findings,
        "finding_count": len(findings),
    }


def import_bandit(data: Any) -> dict[str, Any]:
    """Import Bandit JSON and group findings by source directory (G-0706)."""
    document = _obj(data, "Bandit document")
    results = _list(document.get("results"), "Bandit results")
    errors = document.get("errors")
    error_count = len(errors) if isinstance(errors, list) else 0
    groups: dict[str, list[dict[str, Any]]] = {}
    for item in results:
        entry = _obj(item, "Bandit result")
        path = _path(entry.get("filename"))
        finding = {
            "test_id": _first_text(entry, ("test_id", "testID")),
            "test_name": _first_text(entry, ("test_name", "testName")),
            "severity": _level(entry.get("issue_severity"), "warning"),
            "confidence": _text(entry.get("issue_confidence")),
            "line": _positive_int(entry.get("line_number")),
            "path": path,
            "message": _nested_text(entry, "issue_text"),
        }
        groups.setdefault(_directory(path), []).append(finding)
    return {
        "engine": "bandit",
        "generated_at": _text(document.get("generated_at"), 100),
        "error_count": error_count,
        "groups": [
            {"directory": directory, "count": len(items), "findings": items}
            for directory, items in sorted(groups.items())
        ],
        "result_count": len(results),
    }


def import_gosec(data: Any) -> dict[str, Any]:
    """Import gosec JSON, grouping issues by Go package (G-0707).

    The package comes from an explicit ``Package`` field when present,
    otherwise from the directory of the reported file.
    """
    document = _obj(data, "gosec document")
    issues = _list(document.get("Issues"), "gosec Issues")
    groups: dict[str, list[dict[str, Any]]] = {}
    for item in issues:
        wrapper = _obj(item, "gosec issue")
        entry = wrapper.get("Issue")
        entry = _obj(entry, "gosec issue.Issue")
        path = _path(_first_text(entry, ("File", "file", "Filename")))
        package = _text(wrapper.get("Package")) or _text(entry.get("Package")) or _basename(_directory(path))
        cwe = entry.get("CWE") if isinstance(entry.get("CWE"), dict) else {}
        finding = {
            "rule_id": _first_text(entry, ("RuleID", "rule_id", "ruleId")),
            "severity": _level(entry.get("Severity"), "warning"),
            "confidence": _text(entry.get("Confidence")),
            "line": _positive_int(entry.get("Line")),
            "column": _positive_int(entry.get("Column")),
            "path": path,
            "message": _first_text(entry, ("Message", "message"), MAX_MESSAGE),
            "cwe": _text(cwe.get("ID"), 100),
        }
        groups.setdefault(package or "(unknown)", []).append(finding)
    stats = document.get("Stats")
    return {
        "engine": "gosec",
        "stats_fields": sorted(stats.keys()) if isinstance(stats, dict) else [],
        "groups": [
            {"package": package, "count": len(items), "findings": items}
            for package, items in sorted(groups.items())
        ],
        "issue_count": len(issues),
    }


def import_cargo_audit(data: Any) -> dict[str, Any]:
    """Associate Rust crates with cargo-audit advisories (G-0708)."""
    document = _obj(data, "cargo-audit document")
    raw_advisories = document.get("advisories")
    if isinstance(raw_advisories, dict):
        advisory_items = list(raw_advisories.values())
    elif isinstance(raw_advisories, list):
        advisory_items = raw_advisories
    elif raw_advisories is None:
        advisory_items = []
    else:
        raise ValidationError("cargo-audit advisories must be an object or list")
    if len(advisory_items) > MAX_ITEMS:
        raise ValidationError("cargo-audit advisories exceed the item limit")

    by_id: dict[str, dict[str, Any]] = {}
    for item in advisory_items:
        entry = _obj(item, "cargo-audit advisory")
        identifier = _first_text(entry, ("id", "advisory_id"))
        if not identifier:
            continue
        affected = entry.get("affected") or entry.get("versions") or []
        affected = [v for v in affected if isinstance(v, str)] if isinstance(affected, list) else []
        by_id[identifier] = {
            "advisory_id": identifier,
            "package": _text(entry.get("package")),
            "title": _text(entry.get("title"), MAX_MESSAGE),
            "severity": _level(entry.get("severity"), "warning"),
            "url": _text(entry.get("url"), 300),
            "affected": [v[:MAX_TEXT] for v in affected[:50]],
        }

    vulnerabilities = document.get("vulnerabilities")
    if vulnerabilities is not None and not isinstance(vulnerabilities, dict):
        raise ValidationError("cargo-audit vulnerabilities must be an object")
    vulnerabilities = vulnerabilities or {}
    findings: dict[tuple[str, str], dict[str, Any]] = {}
    for package, entries in vulnerabilities.items():
        package_name = _text(package, 200)
        entries = _list(entries, f"vulnerabilities[{package}]")
        for item in entries:
            if isinstance(item, str):
                identifier = _text(item, 200)
                installed: list[str] = []
            elif isinstance(item, dict):
                identifier = _first_text(item, ("advisory", "id", "advisory_id"), 200)
                raw_versions = item.get("versions") or []
                installed = (
                    [v for v in raw_versions if isinstance(v, str)][:50]
                    if isinstance(raw_versions, list)
                    else []
                )
            else:
                continue
            advisory = by_id.get(identifier, {})
            key = (package_name or advisory.get("package", ""), identifier)
            if not key[0] or not key[1] or key in findings:
                continue
            findings[key] = {
                "package": key[0],
                "advisory_id": identifier,
                "title": advisory.get("title", ""),
                "severity": advisory.get("severity", "warning"),
                "url": advisory.get("url", ""),
                "installed_versions": [v[:MAX_TEXT] for v in installed],
                "known_advisory": identifier in by_id,
            }
    warnings = document.get("warnings")
    return {
        "engine": "cargo-audit",
        "advisory_count": len(by_id),
        "warning_count": len(warnings) if isinstance(warnings, list) else 0,
        "findings": list(findings.values()),
        "finding_count": len(findings),
    }


def _is_security_rule(rule_id: str) -> bool:
    """Recognise security rules even under a plugin/scope namespace.

    ESLint rules are commonly reported as ``@typescript-eslint/no-eval`` or
    ``react/no-danger``; matching only the full identifier drops those.
    """
    lowered = rule_id.lower()
    if any(lowered.startswith(prefix) for prefix in _SECURITY_RULE_PREFIXES):
        return True
    tail = lowered.rsplit("/", 1)[-1]
    return any(tail.startswith(prefix) for prefix in _SECURITY_RULE_TAILS)


def import_eslint(data: Any, *, security_only: bool = True) -> dict[str, Any]:
    """Import ESLint JSON results as code findings (G-0709).

    With ``security_only=True`` (default) only rules associated with security
    plugins or dangerous constructs are kept; pass ``False`` for every rule.
    """
    entries = _list(data, "ESLint results")
    findings: list[dict[str, Any]] = []
    file_count = 0
    for item in entries:
        file_entry = _obj(item, "ESLint file result")
        path = _path(file_entry.get("filePath") or file_entry.get("file"))
        messages = _list(file_entry.get("messages"), "ESLint messages", required=False)
        file_count += 1
        for message in messages:
            if not isinstance(message, dict):
                continue
            rule_id = _text(message.get("ruleId"))
            if security_only and not _is_security_rule(rule_id):
                continue
            findings.append(
                {
                    "rule_id": rule_id,
                    "path": path,
                    "line": _positive_int(message.get("line")),
                    "column": _positive_int(message.get("column")),
                    "end_line": _positive_int(message.get("endLine")),
                    "severity": _level(message.get("severity"), "warning"),
                    "message": _first_text(message, ("message", "msg"), MAX_MESSAGE),
                }
            )
    return {
        "engine": "eslint",
        "security_only": bool(security_only),
        "file_count": file_count,
        "findings": findings,
        "finding_count": len(findings),
    }


_CPP_TOOLS = (
    "clang",
    "clang-tidy",
    "cppcheck",
    "clang static analyzer",
    "scan-build",
    "gcc",
    "csmith",
)


def import_cpp_sarif(data: Any) -> dict[str, Any]:
    """Import C/C++ static-analyser SARIF without running any tool (G-0710).

    Accepts SARIF from clang-tidy, cppcheck, the Clang Static Analyzer or any
    other analyser using the SARIF envelope. Findings are grouped by tool.
    """
    summary = validate_sarif(data)
    rows = _sarif_rows(data)
    by_tool: dict[str, list[dict[str, Any]]] = {
        run["tool"]: [] for run in summary["runs"]
    }
    for row in rows:
        by_tool.setdefault(row["tool"] or "(unknown)", []).append(row)
    tools = sorted(by_tool)
    return {
        "engine": "cpp-sarif",
        "version": summary["version"],
        "tools": tools,
        "known_cpp_tools": [name for name in tools if name.lower() in _CPP_TOOLS],
        "findings": rows,
        "finding_count": len(rows),
        "groups": [
            {"tool": name, "count": len(by_tool[name]), "findings": by_tool[name]}
            for name in tools
        ],
    }


# ---------------------------------------------------------------------------
# G-0711 .. G-0714: finding lifecycle (moves, revisions, baseline)
# ---------------------------------------------------------------------------


def detect_moved_duplicates(before: Any, after: Any) -> dict[str, Any]:
    """Detect findings duplicated after a line/file move (G-0711).

    Findings match when rule id and normalised message are equal. An exact
    path/line match is ``unchanged``; a match at a different location is
    ``moved`` (with ``line_delta`` when the path is the same). Multiple
    candidates are reported as ``ambiguous`` instead of being guessed.
    """
    old = _findings(before, "before findings")
    new = _findings(after, "after findings")
    index: dict[tuple[str, str], list[int]] = {}
    for position, finding in enumerate(old):
        index.setdefault((finding["rule_id"], _norm_message(finding["message"])), []).append(position)
    used: set[int] = set()
    unchanged: list[dict[str, Any]] = []
    moved: list[dict[str, Any]] = []
    ambiguous: list[dict[str, Any]] = []
    introduced: list[dict[str, Any]] = []
    for finding in new:
        signature = (finding["rule_id"], _norm_message(finding["message"]))
        candidates = [i for i in index.get(signature, []) if i not in used]
        exact = next(
            (
                i
                for i in candidates
                if old[i]["path"] == finding["path"] and old[i]["line"] == finding["line"]
            ),
            None,
        )
        if exact is not None:
            used.add(exact)
            unchanged.append({"finding": finding, "before": old[exact]})
        elif len(candidates) == 1:
            position = candidates[0]
            used.add(position)
            previous = old[position]
            moved.append(
                {
                    "finding": finding,
                    "from": previous,
                    "same_file": previous["path"] == finding["path"],
                    "line_delta": (
                        finding["line"] - previous["line"]
                        if previous["path"] == finding["path"]
                        and previous["line"] is not None
                        and finding["line"] is not None
                        else None
                    ),
                }
            )
        elif candidates:
            ambiguous.append(
                {
                    "finding": finding,
                    "candidates": [old[i] for i in candidates[:10]],
                }
            )
        else:
            introduced.append(finding)
    return {
        "unchanged": unchanged,
        "moved": moved,
        "ambiguous": ambiguous,
        "introduced": introduced,
        "counts": {
            "unchanged": len(unchanged),
            "moved": len(moved),
            "ambiguous": len(ambiguous),
            "introduced": len(introduced),
        },
    }


def compare_findings(before: Any, after: Any) -> dict[str, Any]:
    """Split findings into new, resolved and persistent (G-0712).

    Identity is rule id + path + normalised message, so a finding that only
    moved to another line is persistent and flagged with ``line_changed``.
    """
    old = _findings(before, "before findings")
    new = _findings(after, "after findings")
    old_index: dict[tuple[str, str, str], list[dict[str, Any]]] = {}
    new_index: dict[tuple[str, str, str], list[dict[str, Any]]] = {}
    for finding in old:
        old_index.setdefault(_finding_key(finding), []).append(finding)
    for finding in new:
        new_index.setdefault(_finding_key(finding), []).append(finding)

    persistent: list[dict[str, Any]] = []
    introduced: list[dict[str, Any]] = []
    for key, findings in new_index.items():
        previous = old_index.get(key, [])
        for position, finding in enumerate(findings):
            prior = previous[position] if position < len(previous) else (previous[-1] if previous else None)
            if prior is None:
                introduced.append(finding)
            else:
                persistent.append(
                    {
                        "finding": finding,
                        "line_changed": prior["line"] != finding["line"],
                        "previous_line": prior["line"],
                    }
                )
    resolved = []
    for key, findings in old_index.items():
        remaining = max(0, len(findings) - len(new_index.get(key, [])))
        resolved.extend(findings[:remaining])
    return {
        "new": introduced,
        "resolved": resolved,
        "persistent": persistent,
        "counts": {
            "new": len(introduced),
            "resolved": len(resolved),
            "persistent": len(persistent),
        },
    }


_BASELINE_DEFAULT_REASON = "accepted (sem justificativa explicitada)"


def _justification_lookup(mapping: Any, finding: Mapping[str, Any]) -> str:
    if not isinstance(mapping, Mapping):
        return ""
    keys = (
        _identity(finding),
        f"{_text(finding.get('rule_id'))}:{_path(finding.get('path'))}",
        _text(finding.get("rule_id")),
        _path(finding.get("path")),
    )
    for key in keys:
        value = mapping.get(key)
        if isinstance(value, str) and value.strip():
            return _text(value, MAX_MESSAGE)
    return ""


def create_baseline(
    findings: Any,
    *,
    justifications: Any = None,
    review_dates: Any = None,
    generated_on: Any = None,
) -> dict[str, Any]:
    """Create a baseline of accepted findings (G-0713/G-0714).

    ``justifications`` and ``review_dates`` are mappings keyed by finding
    identity (``create_baseline`` exposes the identity in each entry), by
    ``"rule:path"``, by rule id or by path. Entries without an explicit
    justification are flagged with ``has_justification=False`` and entries
    without a review date get ``reviewed_at=None``; :func:`validate_baseline`
    reports both cases.
    """
    items = _findings(findings)
    if generated_on is None:
        generated = date.today().isoformat()
    else:
        generated = _text(generated_on, 10)
        try:
            if not _ISO_DATE.fullmatch(generated):
                raise ValueError("not an ISO calendar date")
            date.fromisoformat(generated)
        except ValueError as exc:
            raise ValidationError("generated_on must be an ISO date (YYYY-MM-DD)") from exc
    entries: list[dict[str, Any]] = []
    seen: set[str] = set()
    for finding in items:
        identity = _identity(finding)
        if identity in seen:
            continue
        seen.add(identity)
        justification = _justification_lookup(justifications, finding)
        review = _justification_lookup(review_dates, finding)
        entries.append(
            {
                "identity": identity,
                "rule_id": finding["rule_id"],
                "path": finding["path"],
                "line": finding["line"],
                "message": finding["message"],
                "justification": justification or _BASELINE_DEFAULT_REASON,
                "has_justification": bool(justification),
                "reviewed_at": review or None,
            }
        )
    return {
        "schema": 1,
        "generated_at": generated,
        "entries": entries,
        "entry_count": len(entries),
        "rule_count": len({entry["rule_id"] for entry in entries}),
        "path_count": len({entry["path"] for entry in entries}),
    }


def _as_of_date(value: Any) -> date:
    if value is None:
        return date.today()
    if isinstance(value, date):
        return value
    text = _text(value, 10)
    try:
        if not _ISO_DATE.fullmatch(text):
            raise ValueError("not an ISO calendar date")
        return date.fromisoformat(text)
    except ValueError as exc:
        raise ValidationError("as_of must be an ISO date (YYYY-MM-DD)") from exc


def validate_baseline(
    baseline: Any,
    *,
    as_of: Any = None,
    max_age_days: int | None = None,
) -> dict[str, Any]:
    """Require justification and a review date for every exception (G-0714).

    Returns a structured report instead of raising for individual problems.
    ``max_age_days`` optionally flags stale reviews relative to ``as_of``.
    """
    document = _obj(baseline, "baseline")
    entries = _list(document.get("entries"), "baseline entries")
    today = _as_of_date(as_of)
    if max_age_days is not None and (
        isinstance(max_age_days, bool) or not isinstance(max_age_days, int) or max_age_days < 0
    ):
        raise ValidationError("max_age_days must be a non-negative integer")
    problems: list[dict[str, Any]] = []
    valid_count = 0
    for position, item in enumerate(entries):
        entry = _obj(item, f"baseline entries[{position}]")
        identity = _text(entry.get("identity")) or f"row-{position}"
        reasons: list[str] = []
        if not _text(entry.get("rule_id")) or not _path(entry.get("path")):
            reasons.append("missing_rule_or_path")
        if not _text(entry.get("justification")) or not entry.get("has_justification", True):
            reasons.append("missing_justification")
        reviewed = entry.get("reviewed_at")
        if not reviewed:
            reasons.append("missing_review_date")
        else:
            text = _text(reviewed, 10)
            try:
                if not _ISO_DATE.fullmatch(text) or len(text) != 10:
                    raise ValueError("not an ISO date")
                parsed = date.fromisoformat(text)
            except ValueError:
                reasons.append("invalid_review_date")
            else:
                if parsed > today:
                    reasons.append("future_review_date")
                elif max_age_days is not None and today - parsed > timedelta(days=max_age_days):
                    reasons.append("stale_review_date")
        if reasons:
            problems.append({"identity": identity, "reasons": reasons})
        else:
            valid_count += 1
    return {
        "valid": not problems,
        "checked": len(entries),
        "valid_count": valid_count,
        "problem_count": len(problems),
        "problems": problems,
        "as_of": today.isoformat(),
    }


def apply_baseline(findings: Any, baseline: Any) -> dict[str, Any]:
    """Split findings into accepted (baseline) and outstanding ones."""
    items = _findings(findings)
    document = _obj(baseline, "baseline")
    accepted_ids = {
        _text(entry.get("identity"))
        for entry in document.get("entries") or []
        if isinstance(entry, dict)
    }
    accepted = [item for item in items if _identity(item) in accepted_ids]
    outstanding = [item for item in items if _identity(item) not in accepted_ids]
    return {"accepted": accepted, "outstanding": outstanding, "counts": {
        "accepted": len(accepted), "outstanding": len(outstanding)
    }}


# ---------------------------------------------------------------------------
# G-0715 .. G-0720: Terraform / HCL (parsed locally, never executed)
# ---------------------------------------------------------------------------


def _source_items(files: Any) -> tuple[list[tuple[str, str]], list[dict[str, str]]]:
    """Normalise ``{path: text}`` or ``[(path, text)]`` input."""
    if isinstance(files, Mapping):
        pairs = list(files.items())
    elif isinstance(files, (list, tuple)) and all(
        isinstance(item, (list, tuple)) and len(item) == 2 for item in files
    ):
        pairs = [(item[0], item[1]) for item in files]
    else:
        raise ValidationError("files must be a mapping or a list of (path, text) pairs")
    sources: list[tuple[str, str]] = []
    skipped: list[dict[str, str]] = []
    for path, content in pairs:
        name = _path(path) or "input"
        if isinstance(content, bytes):
            text = content.decode("utf-8", "replace")
        elif isinstance(content, str):
            text = content
        else:
            raise ValidationError(f"content for {name!r} must be str or bytes")
        if len(text) > MAX_FILE_CHARS:
            skipped.append({"path": name, "reason": "too_large"})
            continue
        sources.append((name, text))
    return sources, skipped


def _quoted(text: str, start: int) -> tuple[str, int]:
    """Read a quoted HCL string starting at ``start``."""
    quote = text[start]
    index = start + 1
    chunks: list[str] = []
    while index < len(text):
        char = text[index]
        if char == "\\" and index + 1 < len(text):
            following = text[index + 1]
            chunks.append(
                {"n": "\n", "r": "\r", "t": "\t", '"': '"'}.get(following, following)
            )
            index += 2
            continue
        if char == quote:
            return "".join(chunks)[:MAX_TEXT], index + 1
        chunks.append(char)
        index += 1
    return "".join(chunks)[:MAX_TEXT], len(text)


def _mask_comments(text: str) -> str:
    """Blank out HCL comments while keeping offsets and newlines intact."""
    out = list(text)
    index = 0
    length = len(text)
    while index < length:
        char = text[index]
        if char == '"':
            index += 1
            while index < length:
                if text[index] == "\\":
                    index += 2
                    continue
                if text[index] == '"':
                    index += 1
                    break
                index += 1
            continue
        if char == "#" or (char == "/" and index + 1 < length and text[index + 1] == "/"):
            while index < length and text[index] != "\n":
                out[index] = " "
                index += 1
            continue
        if char == "/" and index + 1 < length and text[index + 1] == "*":
            out[index] = out[index + 1] = " "
            index += 2
            while index < length:
                if text[index] == "*" and index + 1 < length and text[index + 1] == "/":
                    out[index] = out[index + 1] = " "
                    index += 2
                    break
                if text[index] != "\n":
                    out[index] = " "
                index += 1
            continue
        index += 1
    return "".join(out)


def _scan_hcl(text: str) -> list[dict[str, Any]]:
    """Locate HCL blocks (type, labels, body span, parent) without evaluating."""
    clean = _mask_comments(text)
    blocks: list[dict[str, Any]] = []
    stack: list[dict[str, Any]] = []
    index = 0
    length = len(clean)
    while index < length:
        char = clean[index]
        if char == '"':
            _, index = _quoted(clean, index)
            continue
        if char == "{":
            stack.append({"block": None})
            index += 1
            continue
        if char == "}":
            frame = stack.pop() if stack else None
            if frame and frame["block"] is not None:
                frame["block"]["body_end"] = index
            index += 1
            continue
        if not (char.isalpha() or char == "_"):
            index += 1
            continue
        previous = clean[index - 1] if index else "\n"
        if previous.isalnum() or previous in "_-.":
            index += 1
            continue
        match = re.match(r"[A-Za-z_][A-Za-z0-9_-]*", clean[index:])
        token = match.group(0) if match else ""
        if not token:
            index += 1
            continue
        cursor = index + len(token)
        labels: list[str] = []
        while True:
            probe = cursor
            while probe < length and clean[probe] in " \t":
                probe += 1
            if probe < length and clean[probe] == '"':
                label, cursor = _quoted(clean, probe)
                labels.append(label)
                continue
            break
        while cursor < length and clean[cursor] in " \t":
            cursor += 1
        if cursor < length and clean[cursor] == "{":
            block = {
                "type": token,
                "labels": labels,
                "start": index,
                "body_start": cursor + 1,
                "body_end": None,
                "depth": len(stack),
                "parent": stack[-1]["block"] if stack else None,
            }
            blocks.append(block)
            stack.append({"block": block})
            index = cursor + 1
            continue
        index += len(token)
    for block in blocks:
        if block["body_end"] is None:
            block["body_end"] = length
    return blocks


def _split_top_level(text: str, separator: str = ",") -> list[str]:
    parts: list[str] = []
    depth = 0
    quote = ""
    start = 0
    index = 0
    while index < len(text):
        char = text[index]
        if quote:
            if char == "\\":
                index += 2
                continue
            if char == quote:
                quote = ""
        elif char in ('"', "'"):
            quote = char
        elif char in "{[":
            depth += 1
        elif char in "}]":
            depth = max(0, depth - 1)
        elif char == separator and depth == 0:
            parts.append(text[start:index])
            start = index + 1
        index += 1
    parts.append(text[start:])
    return parts


def _split_hcl_entries(text: str) -> list[str]:
    """Split an HCL literal body on top-level commas *or* line breaks.

    Terraform maps and lists are idiomatically written one entry per line
    without trailing commas; ``_split_top_level`` only recognised commas and
    therefore collapsed those literals into a single entry.
    """
    parts: list[str] = []
    depth = 0
    quote = ""
    start = 0
    index = 0
    while index < len(text):
        char = text[index]
        if quote:
            if char == "\\":
                index += 2
                continue
            if char == quote:
                quote = ""
        elif char in ('"', "'"):
            quote = char
        elif char in "{[":
            depth += 1
        elif char in "}]":
            depth = max(0, depth - 1)
        elif depth == 0 and (char == "," or char in "\r\n"):
            parts.append(text[start:index])
            start = index + 1
        index += 1
    parts.append(text[start:])
    return parts


def _balanced_end(text: str, start: int) -> int:
    depth = 0
    quote = ""
    index = start
    while index < len(text):
        char = text[index]
        if quote:
            if char == "\\":
                index += 2
                continue
            if char == quote:
                quote = ""
        elif char in ('"', "'"):
            quote = char
        elif char in "{[":
            depth += 1
        elif char in "}]":
            depth -= 1
            if depth == 0:
                return index + 1
        index += 1
    return len(text)


def _hcl_value(raw: str) -> Any:
    text = raw.strip()
    if not text:
        return ""
    if text[0] == "{":
        return _hcl_map(text)
    if text[0] == "[":
        values = [_hcl_value(part) for part in _split_hcl_entries(text[1:-1])]
        return [value for value in values if value != ""][:50]
    if text[0] in ('"', "'"):
        value, _ = _quoted(text, 0)
        return value
    return text[:MAX_TEXT]


def _hcl_map(raw: str) -> dict[str, Any]:
    inner = raw[1:-1] if raw.startswith("{") and raw.endswith("}") else raw
    result: dict[str, Any] = {}
    for part in _split_hcl_entries(inner)[:100]:
        match = re.match(r'\s*(?:"([^"]*)"|([A-Za-z_][\w.-]*))\s*=\s*(.*)$', part, re.S)
        if not match:
            continue
        key = match.group(1) if match.group(1) is not None else match.group(2)
        result[key[:MAX_TEXT]] = _hcl_value(match.group(3))
    return result


def _attributes(
    block: dict[str, Any], blocks: list[dict[str, Any]], clean: str
) -> dict[str, Any]:
    """Read top-level attributes of a block, masking nested block bodies."""
    begin = block["body_start"]
    end = block["body_end"]
    body = list(clean[begin:end])
    for child in blocks:
        if child is not block and child["parent"] is block:
            first = max(child["start"], begin) - begin
            last = min(child["body_end"], end) - begin
            for position in range(max(0, first), max(0, last)):
                if position < len(body):
                    body[position] = " "
    text = "".join(body)
    pattern = r"(?m)^[ \t]*([A-Za-z_][A-Za-z0-9_-]*)[ \t]*=[ \t]*"
    # A literal ``{ ... }``/``[ ... ]`` is one attribute of this block. Its
    # inner ``key = value`` lines are map/list entries, not attributes of the
    # enclosing block, and must not leak into the report.
    literal_ranges: list[tuple[int, int]] = []
    for opening in re.finditer(pattern, text):
        cursor = opening.end()
        if cursor < len(text) and text[cursor] in "{[":
            literal_ranges.append((cursor, _balanced_end(text, cursor)))
    attributes: dict[str, Any] = {}
    for match in re.finditer(pattern, text):
        if any(begin <= match.start() < end for begin, end in literal_ranges):
            continue
        key = match.group(1)
        start = match.end()
        if start >= len(text):
            attributes[key] = ""
            continue
        if text[start] in "{[":
            finish = _balanced_end(text, start)
        else:
            finish = text.find("\n", start)
            if finish < 0:
                finish = len(text)
        attributes[key] = _hcl_value(text[start:finish])
        if len(attributes) >= 100:
            break
    return attributes


def _block_entry(block: dict[str, Any], attributes: dict[str, Any], path: str) -> dict[str, Any]:
    labels = block["labels"]
    kind = labels[0] if labels else ""
    name = labels[1] if len(labels) > 1 else (labels[0] if labels else "")
    return {
        "block": block["type"],
        "type": kind,
        "name": name,
        "path": path,
        "attributes": attributes,
    }


def _tags_of(value: Any) -> dict[str, Any]:
    if isinstance(value, dict):
        return value
    return {}


def _tag_present(value: Any) -> bool:
    """A null or blank tag does not satisfy a mandatory-tag requirement."""
    if value is None:
        return False
    return bool(str(value).strip())


def terraform_inventory(files: Any) -> dict[str, Any]:
    """Inventory declared Terraform resources and blocks (G-0715).

    ``files`` maps paths to HCL text (or is a list of ``(path, text)`` pairs).
    The HCL subset parser recognises blocks, labels and literal attributes;
    it does not evaluate expressions, interpolations, functions or modules.
    """
    sources, skipped = _source_items(files)
    sections: dict[str, list[dict[str, Any]]] = {
        "resources": [],
        "data_sources": [],
        "modules": [],
        "variables": [],
        "outputs": [],
        "providers": [],
        "terraform": [],
    }
    destination = {
        "resource": "resources",
        "data": "data_sources",
        "module": "modules",
        "variable": "variables",
        "output": "outputs",
        "provider": "providers",
        "terraform": "terraform",
    }
    for path, text in sources:
        clean = _mask_comments(text)
        blocks = _scan_hcl(text)
        for block in blocks:
            if block["parent"] is not None:
                continue
            key = destination.get(block["type"])
            if key is None:
                continue
            entry = _block_entry(block, _attributes(block, blocks, clean), path)
            if key == "resources":
                entry["address"] = f"{entry['type']}.{entry['name']}"
                entry["tags"] = _tags_of(entry["attributes"].get("tags"))
            elif key == "data_sources":
                entry["address"] = f"data.{entry['type']}.{entry['name']}"
            sections[key].append(entry)
    return {
        "files": [path for path, _ in sources],
        "skipped": skipped,
        **sections,
        "counts": {key: len(value) for key, value in sections.items()},
    }


def _inventory_from(source: Any) -> dict[str, Any]:
    if isinstance(source, dict) and "resources" in source:
        return source
    return terraform_inventory(source)


def _planned_resources(plan: Mapping[str, Any]) -> list[dict[str, Any]]:
    values = plan.get("planned_values")
    root = values.get("root_module") if isinstance(values, dict) else None
    result: list[dict[str, Any]] = []

    def walk(module: Any, depth: int = 0) -> None:
        if not isinstance(module, dict) or depth > MAX_DEPTH:
            return
        for resource in module.get("resources") or []:
            if not isinstance(resource, dict):
                continue
            result.append(
                {
                    "address": _text(resource.get("address"), MAX_PATH_CHARS),
                    "type": _text(resource.get("type"), 200),
                    "name": _text(resource.get("name"), 200),
                    "values": resource.get("values")
                    if isinstance(resource.get("values"), dict)
                    else {},
                }
            )
        for child in module.get("child_modules") or []:
            walk(child, depth + 1)

    walk(root)
    return result


def _value_digest(value: Any) -> str:
    if isinstance(value, (dict, list)):
        raw = json.dumps(value, sort_keys=True, default=str, ensure_ascii=False)
    else:
        raw = str(value)
    return hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest()[:12]


def compare_terraform_plan(inventory: Any, plan: Any) -> dict[str, Any]:
    """Compare a saved plan with the declared configuration (G-0716).

    Attribute differences are reported by key and short digests only, never
    with the values themselves (they may contain secrets).
    """
    declared = _inventory_from(inventory)
    document = _obj(plan, "Terraform plan")
    configured = {
        entry.get("address", ""): entry
        for section in ("resources", "data_sources")
        for entry in declared.get(section, [])
        if isinstance(entry, dict) and entry.get("address")
    }
    planned = {entry["address"]: entry for entry in _planned_resources(document) if entry["address"]}
    added = [entry for address, entry in planned.items() if address not in configured]
    removed = [
        {"address": address, "type": entry.get("type", ""), "name": entry.get("name", "")}
        for address, entry in configured.items()
        if address not in planned
    ]
    changes: list[dict[str, Any]] = []
    for address in sorted(set(planned) & set(configured)):
        config_attrs = configured[address].get("attributes", {})
        plan_values = planned[address]["values"]
        if not isinstance(config_attrs, dict):
            config_attrs = {}
        for key in sorted(set(config_attrs) & set(plan_values))[:100]:
            if _value_digest(config_attrs[key]) != _value_digest(plan_values[key]):
                changes.append(
                    {
                        "address": address,
                        "attribute": key,
                        "config_digest": _value_digest(config_attrs[key]),
                        "planned_digest": _value_digest(plan_values[key]),
                    }
                )
    return {
        "added": added,
        "removed": removed,
        "attribute_changes": changes,
        "unchanged_count": max(0, len(set(planned) & set(configured)) - len({c["address"] for c in changes})),
        "counts": {
            "added": len(added),
            "removed": len(removed),
            "attribute_changes": len(changes),
        },
    }


def summarize_terraform_plan(data: Any) -> dict[str, Any]:
    """Summarise ``terraform show -json`` output (G-0717)."""
    document = _obj(data, "Terraform show JSON")
    changes = _list(document.get("resource_changes"), "resource_changes", required=False)
    by_action: dict[str, int] = {}
    rows: list[dict[str, Any]] = []
    for item in changes:
        entry = _obj(item, "resource change")
        change = entry.get("change") if isinstance(entry.get("change"), dict) else {}
        actions = change.get("actions")
        actions = [action for action in actions if isinstance(action, str)][:10] if isinstance(actions, list) else []
        label = "+".join(actions) if actions else "unknown"
        by_action[label] = by_action.get(label, 0) + 1
        after = change.get("after")
        before = change.get("before")
        rows.append(
            {
                "address": _text(entry.get("address"), MAX_PATH_CHARS),
                "type": _text(entry.get("type"), 200),
                "name": _text(entry.get("name"), 200),
                "provider_name": _text(entry.get("provider_name"), 200),
                "actions": actions,
                "action": label,
                "sensitive_before": len(before) if isinstance(before, dict) else 0,
                "sensitive_after": len(after) if isinstance(after, dict) else 0,
            }
        )
    outputs = document.get("output_changes")
    output_rows: list[dict[str, Any]] = []
    if isinstance(outputs, dict):
        for name, entry in list(outputs.items())[:1000]:
            if isinstance(entry, dict):
                output_rows.append({"name": _text(name, 200), "actions": [
                    action for action in (entry.get("actions") or []) if isinstance(action, str)
                ]})
    return {
        "format_version": _text(document.get("format_version"), 50),
        "terraform_version": _text(document.get("terraform_version"), 50),
        "total_changes": len(rows),
        "by_action": dict(sorted(by_action.items())),
        "changes": rows,
        "output_changes": output_rows,
    }


def _required_tag_map(required_tags: Any) -> tuple[list[str], dict[str, list[str]]]:
    if isinstance(required_tags, str):
        return [_text(required_tags, 200)], {}
    if isinstance(required_tags, Mapping):
        default = required_tags.get("*", [])
        per_type = {
            _text(key, 200): [tag for tag in value if isinstance(tag, str)]
            for key, value in required_tags.items()
            if key != "*" and isinstance(value, (list, tuple))
        }
        if isinstance(default, str):
            default = [default]
        defaults = [tag for tag in default if isinstance(tag, str)] if isinstance(default, (list, tuple)) else []
        return defaults, per_type
    if isinstance(required_tags, (list, tuple)):
        return [tag for tag in required_tags if isinstance(tag, str)], {}
    raise ValidationError("required_tags must be a string, list or mapping")


def missing_terraform_tags(source: Any, required_tags: Any) -> list[dict[str, Any]]:
    """Find resources missing project-mandatory tags (G-0718)."""
    inventory = _inventory_from(source)
    defaults, per_type = _required_tag_map(required_tags)
    findings: list[dict[str, Any]] = []
    for resource in inventory.get("resources", []):
        if not isinstance(resource, dict):
            continue
        kind = _text(resource.get("type"), 200)
        expected = list(defaults) + [tag for tag in per_type.get(kind, []) if tag not in defaults]
        if not expected:
            continue
        tags = resource.get("tags")
        tags = tags if isinstance(tags, dict) else {}
        missing = [
            tag
            for tag in expected
            if tag not in tags or not _tag_present(tags[tag])
        ]
        if missing:
            findings.append(
                {
                    "address": _text(resource.get("address"), MAX_PATH_CHARS),
                    "type": kind,
                    "path": _text(resource.get("path"), MAX_PATH_CHARS),
                    "missing": missing,
                }
            )
    return findings


def _module_origin(source: str) -> str:
    lowered = source.lower()
    if lowered.startswith(("git::", "git@", "github.com/", "gitlab.com/", "bitbucket.org/")):
        return "git"
    if lowered.startswith(("./", "../", "/")):
        return "local"
    if lowered.startswith(("s3::", "gcs::", "azurerm::")):
        return "storage"
    if lowered.startswith(("http://", "https://")):
        return "http"
    if lowered.startswith("registry.terraform.io/") or re.fullmatch(
        r"[A-Za-z0-9_-]+/[A-Za-z0-9_-]+/[A-Za-z0-9_-]+", source
    ):
        return "registry"
    return "unknown"


def terraform_modules(files: Any) -> dict[str, Any]:
    """Inventory referenced Terraform modules and their sources (G-0719)."""
    inventory = terraform_inventory(files)
    modules: list[dict[str, Any]] = []
    for entry in inventory["modules"]:
        attributes = entry["attributes"]
        source = _text(attributes.get("source"), 400)
        version = _text(attributes.get("version"), 100)
        modules.append(
            {
                "name": entry["name"],
                "path": entry["path"],
                "source": source,
                "version": version,
                "origin": _module_origin(source),
                "version_pinned": bool(version and not _constraint_floating(version)),
            }
        )
    return {
        "modules": modules,
        "module_count": len(modules),
        "origins": {
            origin: sum(1 for module in modules if module["origin"] == origin)
            for origin in sorted({module["origin"] for module in modules})
        },
        "unpinned": [module for module in modules if not module["version_pinned"]],
    }


def _constraint_floating(constraint: str) -> bool:
    stripped = constraint.strip()
    if re.fullmatch(r"=?\s*\d+\.\d+(?:\.\d+)?(?:[-+][0-9A-Za-z.\-]+)?", stripped):
        return False
    return True


def validate_provider_constraints(files: Any) -> dict[str, Any]:
    """Validate provider constraints and flag floating versions (G-0720)."""
    sources, skipped = _source_items(files)
    providers: list[dict[str, Any]] = []
    for path, text in sources:
        clean = _mask_comments(text)
        blocks = _scan_hcl(text)
        for block in blocks:
            if block["parent"] is not None or block["type"] not in ("terraform", "provider"):
                continue
            if block["type"] == "provider":
                attributes = _attributes(block, blocks, clean)
                name = block["labels"][0] if block["labels"] else ""
                providers.append(
                    {
                        "path": path,
                        "name": _text(name, 200),
                        "source": "",
                        "version": _text(attributes.get("version"), 100),
                        "style": "legacy",
                    }
                )
                continue
            for child in blocks:
                if child["parent"] is not block or child["type"] != "required_providers":
                    continue
                for name, value in _attributes(child, blocks, clean).items():
                    details = value if isinstance(value, dict) else {}
                    version = _text(details.get("version") if details else value, 100)
                    providers.append(
                        {
                            "path": path,
                            "name": _text(name, 200),
                            "source": _text(details.get("source"), 300),
                            "version": version,
                            "style": "required_providers",
                        }
                    )
    rows: list[dict[str, Any]] = []
    invalid: list[dict[str, Any]] = []
    for provider in providers:
        version = provider["version"]
        if any(ord(char) < 32 for char in version):
            invalid.append(provider)
            state = "invalid"
        elif not version:
            state = "missing"
        elif _constraint_floating(version):
            state = "floating"
        else:
            state = "pinned"
        rows.append({**provider, "state": state})
    return {
        "providers": rows,
        "provider_count": len(rows),
        "floating": [row for row in rows if row["state"] in ("floating", "missing")],
        "invalid": invalid,
        "skipped": skipped,
    }


# ---------------------------------------------------------------------------
# Minimal, read-only YAML subset (no PyYAML, no tags execution, no I/O)
# ---------------------------------------------------------------------------


def _strip_yaml_comment(value: str) -> str:
    quote = ""
    for index, char in enumerate(value):
        if quote:
            if char == quote:
                quote = ""
            continue
        if char in ('"', "'"):
            quote = char
        elif char == "#" and (index == 0 or value[index - 1].isspace()):
            return value[:index].rstrip()
    return value.strip()


def _split_yaml_key(value: str) -> tuple[str, str] | None:
    quote = ""
    depth = 0
    for index, char in enumerate(value):
        if quote:
            if char == quote:
                quote = ""
            continue
        if char in ('"', "'"):
            quote = char
        elif char in "[{":
            depth += 1
        elif char in "]}":
            depth = max(0, depth - 1)
        elif char == ":" and depth == 0:
            following = value[index + 1 : index + 2]
            if not following or following.isspace():
                raw_key = value[:index].strip()
                if not raw_key:
                    return None
                if len(raw_key) >= 2 and raw_key[0] == raw_key[-1] and raw_key[0] in ('"', "'"):
                    raw_key = raw_key[1:-1]
                return raw_key, value[index + 1 :].strip()
    return None


def _parse_yaml_scalar(value: str, depth: int = 0) -> Any:
    text = _strip_yaml_comment(value)[:MAX_FILE_CHARS]
    if not text:
        return None
    if depth > MAX_DEPTH:
        return text[:MAX_TEXT]
    if text.startswith("!"):
        match = re.match(r"!([A-Za-z0-9_:-]+)\s*(.*)$", text, re.S)
        if match:
            tag, remainder = match.group(1), match.group(2)
            key = {
                "Ref": "Ref",
                "GetAtt": "Fn::GetAtt",
                "Sub": "Fn::Sub",
                "Join": "Fn::Join",
                "Select": "Fn::Select",
                "Split": "Fn::Split",
                "If": "Fn::If",
                "Equals": "Fn::Equals",
                "Not": "Fn::Not",
                "And": "Fn::And",
                "Or": "Fn::Or",
                "FindInMap": "Fn::FindInMap",
                "ImportValue": "Fn::ImportValue",
                "Base64": "Fn::Base64",
                "GetAZs": "Fn::GetAZs",
                "Cidr": "Fn::Cidr",
                "Transform": "Fn::Transform",
            }.get(tag, f"Fn::{tag}")
            return {key: _parse_yaml_scalar(remainder, depth + 1)}
    if text.startswith('"') and text.endswith('"') and len(text) >= 2:
        try:
            decoded = json.loads(text)
            return decoded if isinstance(decoded, str) else text[1:-1]
        except (ValueError, TypeError):
            return text[1:-1][:MAX_TEXT]
    if text.startswith("'") and text.endswith("'") and len(text) >= 2:
        return text[1:-1].replace("''", "'")[:MAX_TEXT]
    if text.startswith("[") and text.endswith("]"):
        return [
            _parse_yaml_scalar(part, depth + 1)
            for part in _split_top_level(text[1:-1])[:500]
        ]
    if text.startswith("{") and text.endswith("}"):
        result: dict[str, Any] = {}
        for part in _split_top_level(text[1:-1])[:500]:
            pair = _split_yaml_key(part)
            if pair:
                result[pair[0][:MAX_TEXT]] = _parse_yaml_scalar(pair[1], depth + 1)
        return result
    lowered = text.lower()
    if lowered in ("true", "yes", "on"):
        return True
    if lowered in ("false", "no", "off"):
        return False
    if lowered in ("null", "~", "none"):
        return None
    if re.fullmatch(r"[-+]?\d+", text):
        try:
            return int(text)
        except ValueError:
            return text[:MAX_TEXT]
    if re.fullmatch(r"[-+]?\d+\.\d+(?:[eE][-+]?\d+)?", text):
        try:
            return float(text)
        except ValueError:
            return text[:MAX_TEXT]
    return text[:MAX_TEXT]


def _parse_yaml(data: Any) -> Any:
    """Parse the conservative YAML subset used by IaC manifests.

    Supports indentation-based maps/sequences, flow collections, quoted and
    scalar values and CloudFormation short tags (``!Ref``, ``!GetAtt``, ...).
    Anchors, aliases, merge keys and custom Python object tags are *not*
    interpreted: they become plain strings. Nothing is executed or fetched.
    """
    if isinstance(data, (dict, list)):
        return data
    if isinstance(data, bytes):
        text = data.decode("utf-8", "replace")
    elif isinstance(data, str):
        text = data
    else:
        raise ValidationError("YAML input must be str, bytes, dict or list")
    if len(text) > MAX_FILE_CHARS:
        raise ValidationError("YAML input exceeds the size limit")

    lines: list[tuple[int, str]] = []
    for raw in text.splitlines():
        expanded = raw.replace("\t", "  ")
        stripped = expanded.strip()
        if not stripped or stripped.startswith("#") or stripped in ("---", "..."):
            continue
        indent = len(expanded) - len(expanded.lstrip(" "))
        content = _strip_yaml_comment(stripped)
        if content:
            lines.append((indent, content))
    if not lines:
        return None
    if len(lines) > MAX_ITEMS:
        raise ValidationError("YAML input exceeds the line limit")

    def block_scalar(position: int, parent_indent: int, marker: str) -> tuple[str, int]:
        chunks: list[str] = []
        while position < len(lines) and lines[position][0] > parent_indent:
            chunks.append(lines[position][1])
            position += 1
        separator = " " if marker.startswith(">") else "\n"
        return separator.join(chunks), position

    def parse_block(position: int, indent: int) -> tuple[Any, int]:
        if position >= len(lines):
            return None, position
        if lines[position][1] == "-" or lines[position][1].startswith("- "):
            return parse_sequence(position, indent)
        return parse_mapping(position, indent)

    def parse_mapping(position: int, indent: int) -> tuple[dict[str, Any], int]:
        result: dict[str, Any] = {}
        while position < len(lines):
            current, content = lines[position]
            if current < indent or content == "-" or content.startswith("- "):
                break
            if current > indent:
                position += 1
                continue
            pair = _split_yaml_key(content)
            if pair is None:
                position += 1
                continue
            key, remainder = pair
            position += 1
            if remainder in ("|", ">", "|-", ">-", "|+", ">+"):
                value, position = block_scalar(position, current, remainder)
            elif not remainder:
                if position < len(lines) and lines[position][0] > current:
                    value, position = parse_block(position, lines[position][0])
                else:
                    value = None
            else:
                value = _parse_yaml_scalar(remainder)
            result[key[:MAX_TEXT]] = value
            if len(result) > MAX_ITEMS:
                break
        return result, position

    def parse_sequence(position: int, indent: int) -> tuple[list[Any], int]:
        result: list[Any] = []
        while position < len(lines):
            current, content = lines[position]
            if current != indent or not (content == "-" or content.startswith("- ")):
                break
            remainder = content[1:].strip()
            position += 1
            if not remainder:
                if position < len(lines) and lines[position][0] > current:
                    value, position = parse_block(position, lines[position][0])
                else:
                    value = None
            else:
                pair = _split_yaml_key(remainder)
                if pair is None:
                    value = _parse_yaml_scalar(remainder)
                else:
                    key, inline = pair
                    item: dict[str, Any] = {}
                    if inline in ("|", ">", "|-", ">-"):
                        item[key], position = block_scalar(position, current, inline)
                    elif inline:
                        item[key] = _parse_yaml_scalar(inline)
                    elif position < len(lines) and lines[position][0] > current:
                        item[key], position = parse_block(position, lines[position][0])
                    else:
                        item[key] = None
                    if position < len(lines) and lines[position][0] > current:
                        extra, position = parse_block(position, lines[position][0])
                        if isinstance(extra, dict):
                            item.update(extra)
                        elif extra is not None:
                            item["_value"] = extra
                    value = item
            result.append(value)
            if len(result) > MAX_ITEMS:
                break
        return result, position

    parsed, _ = parse_block(0, lines[0][0])
    return parsed


# ---------------------------------------------------------------------------
# G-0721: Pulumi stack export
# ---------------------------------------------------------------------------


def _count_secrets(value: Any, depth: int = 0) -> int:
    """Count secret markers anywhere inside an inputs/outputs payload."""
    if depth > MAX_DEPTH or not isinstance(value, dict):
        return 0
    count = 1 if value.get("secret") is True or "fn::secret" in value else 0
    for nested in value.values():
        count += _count_secrets(nested, depth + 1)
    return count


def import_pulumi_manifest(data: Any) -> dict[str, Any]:
    """Map exported Pulumi stack resources by type (G-0721).

    Only identifiers, types and structural counts are kept; ``inputs`` and
    ``outputs`` may contain secrets and are counted, never copied.
    """
    document = _obj(data, "Pulumi stack export")
    deployment = document.get("deployment")
    deployment = _obj(deployment, "Pulumi deployment") if deployment is not None else document
    resources = _list(deployment.get("resources"), "Pulumi resources", required=False)
    by_type: dict[str, list[dict[str, Any]]] = {}
    secret_inputs = 0
    secret_outputs = 0
    edges: list[dict[str, str]] = []
    for item in resources:
        entry = _obj(item, "Pulumi resource")
        kind = _text(entry.get("type"), 300) or "(unknown)"
        urn = _text(entry.get("urn"), MAX_PATH_CHARS)
        name = _text(entry.get("name"), 300)
        parent = _text(entry.get("parent"), MAX_PATH_CHARS)
        dependencies = entry.get("dependencies")
        dependencies = [d for d in dependencies if isinstance(d, str)] if isinstance(dependencies, list) else []
        for dependency in dependencies[:100]:
            edges.append({"from": urn or name, "to": _text(dependency, MAX_PATH_CHARS)})
        for key, payload in (("inputs", entry.get("inputs")), ("outputs", entry.get("outputs"))):
            count = _count_secrets(payload)
            if key == "inputs":
                secret_inputs += count
            else:
                secret_outputs += count
        by_type.setdefault(kind, []).append(
            {
                "urn": urn,
                "name": name,
                "parent": parent,
                "dependency_count": len(dependencies),
                "provider": _text(entry.get("provider"), MAX_PATH_CHARS),
            }
        )
    return {
        "version": document.get("version") if isinstance(document.get("version"), int) else None,
        "resource_count": len(resources),
        "resources_by_type": {key: value for key, value in sorted(by_type.items())},
        "type_count": len(by_type),
        "dependency_edges": edges[:MAX_ITEMS],
        "secret_fields": {"inputs": secret_inputs, "outputs": secret_outputs},
    }


# ---------------------------------------------------------------------------
# G-0722: CloudFormation
# ---------------------------------------------------------------------------

_PSEUDO_PARAMETERS = frozenset(
    {
        "AWS::AccountId",
        "AWS::NotificationARNs",
        "AWS::NoValue",
        "AWS::Partition",
        "AWS::Region",
        "AWS::StackId",
        "AWS::StackName",
        "AWS::URLSuffix",
    }
)


def _cfn_reference_names(value: Any, key: str) -> list[str]:
    if key == "Fn::Sub":
        template = value[0] if isinstance(value, list) and value else value
        if not isinstance(template, str):
            return []
        return [name.split(".")[0] for name in re.findall(r"\$\{([^}!]+)", template)]
    if key == "Fn::GetAtt":
        if isinstance(value, str):
            return [value.split(".")[0]]
        if isinstance(value, list) and value and isinstance(value[0], str):
            return [value[0].split(".")[0]]
        return []
    if isinstance(value, str):
        return [value.split(".")[0]]
    return []


def _walk_cfn(
    value: Any,
    *,
    declared: set[str],
    resources: set[str],
    references: list[dict[str, str]],
    problems: list[dict[str, str]],
    origin: str,
    depth: int = 0,
) -> None:
    if depth > MAX_DEPTH or len(references) > MAX_ITEMS:
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if key in ("Ref", "Fn::GetAtt", "Fn::Sub"):
                # Fn::Sub locals: both the full map keys and their first
                # dotted segment resolve locally (G-0736, W8-FIX-04).
                local_names: set[str] = set()
                if (key == "Fn::Sub" and isinstance(item, list)
                        and len(item) > 1 and isinstance(item[1], dict)):
                    local_names = {_text(name, 200) for name in item[1]}
                    local_names.update(
                        str(name).split(".")[0] for name in item[1]
                        if isinstance(name, str))
                names = _cfn_reference_names(item, key)
                for name in names[:50]:
                    clean = _text(name, 200)
                    if not clean or clean in local_names:
                        continue
                    references.append({"kind": key, "name": clean, "origin": origin})
                    if key == "Fn::GetAtt":
                        valid = clean in resources
                    else:
                        valid = (clean in local_names or clean in declared
                                 or clean in _PSEUDO_PARAMETERS)
                    if not valid:
                        problems.append(
                            {"kind": key, "name": clean, "origin": origin, "reason": "unresolved"}
                        )
            elif key == "Fn::ImportValue":
                references.append({"kind": "Fn::ImportValue", "name": "", "origin": origin})
            else:
                _walk_cfn(
                    item,
                    declared=declared,
                    resources=resources,
                    references=references,
                    problems=problems,
                    origin=origin,
                    depth=depth + 1,
                )
    elif isinstance(value, list):
        for item in value[:MAX_ITEMS]:
            _walk_cfn(
                item,
                declared=declared,
                resources=resources,
                references=references,
                problems=problems,
                origin=origin,
                depth=depth + 1,
            )


def analyze_cloudformation(data: Any) -> dict[str, Any]:
    """Validate references and dependencies in a CloudFormation template (G-0722).

    Accepts JSON or the documented YAML subset. External ``Fn::ImportValue``
    references are counted but not resolved (no network calls).
    """
    document = _obj(_parse_yaml(data), "CloudFormation template")
    parameters = document.get("Parameters")
    resources = document.get("Resources")
    parameters = parameters if isinstance(parameters, dict) else {}
    resources = resources if isinstance(resources, dict) else {}
    declared = set(parameters) | set(resources) | set(_PSEUDO_PARAMETERS)
    references: list[dict[str, str]] = []
    problems: list[dict[str, str]] = []
    rows: list[dict[str, Any]] = []
    for logical_id, resource in list(resources.items())[:MAX_ITEMS]:
        entry = _obj(resource, f"resource {logical_id}")
        depends = entry.get("DependsOn")
        depends = [depends] if isinstance(depends, str) else depends
        depends = [d for d in depends if isinstance(d, str)] if isinstance(depends, list) else []
        for dependency in depends[:100]:
            if dependency not in resources:
                problems.append(
                    {
                        "kind": "DependsOn",
                        "name": _text(dependency, 200),
                        "origin": logical_id,
                        "reason": "unresolved",
                    }
                )
        properties = entry.get("Properties")
        _walk_cfn(
            properties,
            declared=declared,
            resources=set(resources),
            references=references,
            problems=problems,
            origin=_text(logical_id, 200),
        )
        metadata = entry.get("Metadata")
        rows.append(
            {
                "logical_id": _text(logical_id, 200),
                "type": _text(entry.get("Type"), 300),
                "depends_on": [_text(d, 200) for d in depends[:50]],
                "condition": _text(entry.get("Condition"), 200),
                "property_keys": sorted(properties.keys())[:100]
                if isinstance(properties, dict)
                else [],
                "metadata_keys": sorted(metadata.keys())[:100]
                if isinstance(metadata, dict)
                else [],
            }
        )
    outputs = document.get("Outputs")
    if isinstance(outputs, dict):
        for name, output in list(outputs.items())[:MAX_ITEMS]:
            _walk_cfn(
                output,
                declared=declared,
                resources=set(resources),
                references=references,
                problems=problems,
                origin=f"Output:{_text(name, 200)}",
            )
    return {
        "sections": sorted(
            key
            for key in ("Parameters", "Resources", "Outputs", "Conditions", "Mappings")
            if key in document
        ),
        "resource_count": len(resources),
        "parameter_count": len(parameters),
        "resources": rows,
        "references": references[:MAX_ITEMS],
        "problems": problems[:MAX_ITEMS],
        "counts": {
            "references": len(references),
            "problems": len(problems),
            "external_imports": sum(
                1 for ref in references if ref["kind"] == "Fn::ImportValue"
            ),
        },
    }


# ---------------------------------------------------------------------------
# G-0723: AWS CDK synthesized templates
# ---------------------------------------------------------------------------


def _as_template(value: Any) -> dict[str, Any]:
    """Accept parsed templates or their YAML/JSON text without any I/O."""
    parsed = _parse_yaml(value) if isinstance(value, (str, bytes)) else value
    return parsed if isinstance(parsed, dict) else {}


def import_cdk_template(data: Any, *, templates: Any = None) -> dict[str, Any]:
    """Summarise a synthesized CDK assembly or template (G-0723).

    ``data`` may be a CDK assembly manifest (``artifacts``) or a raw stack
    template. ``templates`` optionally maps ``templateFile`` names to the
    parsed templates. No CDK command is executed and no file is opened.
    """
    document = _obj(_parse_yaml(data), "CDK assembly or template")
    template_map = templates or {}
    if not isinstance(template_map, Mapping):
        raise ValidationError("templates must be a mapping of names to templates")
    stacks: list[dict[str, Any]] = []
    if "Resources" in document:
        stacks.append(
            {
                "name": _text(document.get("Description"), 300) or "(inline)",
                "template_file": "",
                "template": document,
                "artifact_type": "aws:cloudformation:stack",
            }
        )
    else:
        artifacts = document.get("artifacts")
        if not isinstance(artifacts, dict):
            raise ValidationError("CDK assembly must contain artifacts or Resources")
        for identifier, artifact in list(artifacts.items())[:MAX_ITEMS]:
            if not isinstance(artifact, dict):
                continue
            artifact_type = _text(artifact.get("type"), 200)
            properties = artifact.get("properties")
            properties = properties if isinstance(properties, dict) else {}
            template_file = _text(properties.get("templateFile"), MAX_PATH_CHARS)
            raw_template = properties.get("template")
            if not isinstance(raw_template, (dict, str, bytes)):
                raw_template = template_map.get(template_file)
            template = _as_template(raw_template) if raw_template is not None else None
            if "cloudformation" not in artifact_type.lower() and template is None:
                continue
            stacks.append(
                {
                    "name": _text(properties.get("stackName"), 300) or _text(identifier, 300),
                    "template_file": template_file,
                    "template": template if isinstance(template, dict) else {},
                    "artifact_type": artifact_type,
                }
            )
    if not stacks:
        raise ValidationError("no CloudFormation stack found in CDK assembly or template")
    summaries: list[dict[str, Any]] = []
    prefixes: dict[str, int] = {}
    metadata_count = 0
    for stack in stacks:
        template = stack.pop("template")
        resources = template.get("Resources")
        resources = resources if isinstance(resources, dict) else {}
        resource_rows: list[dict[str, Any]] = []
        for logical_id, resource in list(resources.items())[:MAX_ITEMS]:
            if not isinstance(resource, dict):
                continue
            metadata = resource.get("Metadata")
            path = ""
            if isinstance(metadata, dict):
                for key, value in metadata.items():
                    if "cdk" in str(key).lower() and isinstance(value, str):
                        path = _text(value, MAX_PATH_CHARS)
                        break
                if path:
                    metadata_count += 1
                    prefix = path.split("/")[0]
                    prefixes[prefix] = prefixes.get(prefix, 0) + 1
            properties = resource.get("Properties")
            resource_rows.append(
                {
                    "logical_id": _text(logical_id, 200),
                    "type": _text(resource.get("Type"), 300),
                    "cdk_path": path,
                    "property_keys": sorted(properties.keys())[:100]
                    if isinstance(properties, dict)
                    else [],
                    "dependency_count": len(
                        resource.get("DependsOn")
                        if isinstance(resource.get("DependsOn"), list)
                        else [resource.get("DependsOn")]
                        if resource.get("DependsOn")
                        else []
                    ),
                }
            )
        stack.update(
            {
                "resource_count": len(resource_rows),
                "parameter_count": len(template.get("Parameters") or {})
                if isinstance(template.get("Parameters"), dict)
                else 0,
                "output_count": len(template.get("Outputs") or {})
                if isinstance(template.get("Outputs"), dict)
                else 0,
                "condition_count": len(template.get("Conditions") or {})
                if isinstance(template.get("Conditions"), dict)
                else 0,
                "resources": resource_rows,
            }
        )
        summaries.append(stack)
    return {
        "assembly_version": document.get("version") if isinstance(document.get("version"), str) else None,
        "stacks": summaries,
        "stack_count": len(summaries),
        "resource_count": sum(stack["resource_count"] for stack in summaries),
        "cdk_metadata_count": metadata_count,
        "constructs_by_prefix": dict(sorted(prefixes.items())),
    }


# ---------------------------------------------------------------------------
# G-0724 / G-0725: Ansible
# ---------------------------------------------------------------------------

_TASK_CONTROL_KEYS = frozenset(
    {
        "name", "become", "become_user", "become_method", "become_flags", "sudo",
        "sudo_user", "when", "notify", "tags", "loop", "loop_control", "with_items",
        "register", "delegate_to", "vars", "no_log", "ignore_errors", "changed_when",
        "failed_when", "until", "retries", "delay", "async", "poll", "environment",
        "args", "listen", "run_once", "any_errors_fatal", "collections",
        "module_defaults", "action", "local_action", "block", "rescue", "always",
    }
)


def _is_true(value: Any) -> bool:
    return value is True or (isinstance(value, str) and value.lower() in ("yes", "true", "on", "1"))


def _named_items(value: Any) -> list[Any]:
    if isinstance(value, list):
        return value[:MAX_ITEMS]
    if isinstance(value, dict):
        return [value]
    return []


def _iter_tasks(value: Any, depth: int = 0) -> Iterator[Any]:
    """Yield tasks, unfolding ``block``/``rescue``/``always`` groups."""
    if depth > MAX_DEPTH:
        return
    for item in _named_items(value):
        if not isinstance(item, dict):
            continue
        # A pure group wrapper is not a task itself; only its children are.
        if set(item) - {"name", "block", "rescue", "always", "when", "tags"}:
            yield item
        for key in ("block", "rescue", "always"):
            nested = item.get(key)
            if isinstance(nested, list):
                yield from _iter_tasks(nested, depth + 1)
            elif isinstance(nested, dict):
                yield from _iter_tasks([nested], depth + 1)


def analyze_ansible(files: Any) -> dict[str, Any]:
    """Analyse Ansible YAML for tasks with declared privileges (G-0724).

    Parses the supplied documents only; never connects to hosts, resolves
    variables, imports roles from disk or executes a module.
    """
    sources, skipped = _source_items(files)
    plays: list[dict[str, Any]] = []
    tasks: list[dict[str, Any]] = []
    privileged: list[dict[str, Any]] = []
    for path, text in sources:
        document = _parse_yaml(text)
        candidates: list[Any]
        if isinstance(document, list):
            candidates = document
        elif isinstance(document, dict):
            candidates = document.get("plays") if isinstance(document.get("plays"), list) else [document]
        else:
            candidates = []
        for play in candidates:
            if not isinstance(play, dict):
                continue
            play_name = _text(play.get("name"), 300)
            play_vars = play.get("vars") if isinstance(play.get("vars"), dict) else {}
            play_become = _is_true(play.get("become")) or _is_true(
                play_vars.get("ansible_become")
            ) or _is_true(play_vars.get("become"))
            plays.append({"path": path, "name": play_name, "declared_become": play_become})
            for section in ("pre_tasks", "tasks", "post_tasks", "handlers"):
                for item in _iter_tasks(play.get(section)):
                    if not isinstance(item, dict):
                        continue
                    module = ""
                    for key, value in item.items():
                        if key not in _TASK_CONTROL_KEYS:
                            module = _text(key, 200)
                            if isinstance(value, dict):
                                module = _text(value.get("module"), 200) or module
                            break
                    variables = item.get("vars") if isinstance(item.get("vars"), dict) else {}
                    direct = (
                        _is_true(item.get("become"))
                        or _is_true(item.get("sudo"))
                        or _is_true(variables.get("ansible_become"))
                    )
                    explicit_off = (
                        ("become" in item and not _is_true(item.get("become")))
                        or ("sudo" in item and not _is_true(item.get("sudo")))
                    )
                    user = _text(item.get("become_user") or item.get("sudo_user"), 200)
                    task_become = direct or (play_become and not explicit_off)
                    row = {
                        "path": path,
                        "play": play_name,
                        "section": section,
                        "task": _text(item.get("name"), 300),
                        "module": module,
                        "become_user": user,
                        "privileged": bool(task_become or (user and not explicit_off)),
                        "inherited": bool(play_become and task_become and not direct),
                        "delegated": bool(_text(item.get("delegate_to"))),
                    }
                    tasks.append(row)
                    if row["privileged"]:
                        privileged.append(row)
    return {
        "files": [path for path, _ in sources],
        "skipped": skipped,
        "play_count": len(plays),
        "task_count": len(tasks),
        "plays": plays,
        "privileged_tasks": privileged,
        "counts": {
            "privileged": len(privileged),
            "inherited": sum(1 for task in privileged if task["inherited"]),
            "delegated": sum(1 for task in tasks if task["delegated"]),
        },
    }


def _dependency_origin(value: str) -> str:
    lowered = value.lower()
    if lowered.startswith(("git+", "git@", "https://", "http://", "ssh://")) or "github.com/" in lowered:
        return "git"
    if lowered.startswith(("./", "../", "/")):
        return "local"
    if lowered.startswith("registry.") or re.fullmatch(r"[A-Za-z0-9_.]+\.[A-Za-z0-9_.]+", value):
        return "galaxy"
    return "galaxy" if value else "unknown"


def _dependency_pinned(version: str) -> bool:
    return bool(
        re.fullmatch(r"=?v?\d+\.\d+(?:\.\d+)?(?:[-+][0-9A-Za-z.\-]+)?", version)
        or re.fullmatch(r"[0-9a-f]{7,40}", version, re.IGNORECASE)
    )


def inventory_ansible_dependencies(files: Any) -> dict[str, Any]:
    """Inventory Ansible roles and collections with origin/version (G-0725)."""
    sources, skipped = _source_items(files)
    roles: list[dict[str, Any]] = []
    collections: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()

    def add(bucket: list[dict[str, Any]], path: str, entry: Mapping[str, Any]) -> None:
        name = _text(entry.get("name") or entry.get("role") or entry.get("src"), 300)
        if not name:
            return
        key = (name, path)
        if key in seen:
            return
        seen.add(key)
        source = _text(entry.get("src") or entry.get("source"), 400)
        version = _text(entry.get("version"), 100)
        bucket.append(
            {
                "name": name,
                "path": path,
                "source": source,
                "version": version,
                "origin": _dependency_origin(source or name),
                "pinned": _dependency_pinned(version),
                "scm": _text(entry.get("scm"), 50),
            }
        )

    for path, text in sources:
        document = _parse_yaml(text)
        filename = posixpath.basename(path).lower()
        if "requirement" in filename:
            groups: dict[str, list[Any]] = {}
            if isinstance(document, list):
                groups["roles"] = document
            elif isinstance(document, dict):
                for key in ("roles", "collections"):
                    groups[key] = _named_items(document.get(key))
            for group, entries in groups.items():
                bucket = collections if group == "collections" else roles
                for item in entries:
                    if isinstance(item, str):
                        add(bucket, path, {"name": item})
                    elif isinstance(item, dict):
                        add(bucket, path, item)
            continue
        if not isinstance(document, dict):
            continue
        namespace = _text(document.get("namespace"), 200)
        name = _text(document.get("name"), 200)
        if namespace and name:
            collections.append(
                {
                    "name": f"{namespace}.{name}",
                    "path": path,
                    "source": "",
                    "version": _text(document.get("version"), 100),
                    "origin": "galaxy",
                    "pinned": _dependency_pinned(_text(document.get("version"), 100)),
                    "scm": "",
                }
            )
        for dependency in _named_items(document.get("dependencies")):
            if isinstance(dependency, str):
                add(roles, path, {"name": dependency})
            elif isinstance(dependency, dict):
                add(roles, path, dependency)
    return {
        "roles": roles,
        "collections": collections,
        "role_count": len(roles),
        "collection_count": len(collections),
        "unpinned": [
            entry
            for bucket in (roles, collections)
            for entry in bucket
            if not entry["pinned"]
        ],
        "skipped": skipped,
    }
