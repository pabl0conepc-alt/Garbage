"""Offline audit of exported AWS account inventories (catalogue area 09).

Companion to :mod:`garbage_intel.cloud_audit` (G-0401..G-0403). This module
covers G-0404..G-0417: IAM wildcard rules, policy comparison, S3 public
access block/versioning/retention/lifecycle, AWS Config baselines, Security
Hub, Access Analyzer, KMS, security groups, network ACLs, EC2 tags and VPC
Flow Logs.

Every input is data the operator already exported: a parsed object, JSON
text/bytes or a local JSON/gzip/flow-log file (or a directory tree). Nothing
here imports a cloud SDK, reads credentials, opens a socket or changes an
account. Results are findings for static review, never automatic decisions.

Unified offline implementations from:
- w3_09b
Offline posture review of exported cloud configuration (area 09, G-0418..G-0434).

This module reads only files the operator already exported and placed on disk,
or already-parsed objects passed directly by the caller. It imports no cloud
SDK, holds no credentials, opens no socket and never calls a cloud API. Every
function is a static reading of *declared* configuration: it reports what the
export says, not what is actually reachable or effective in an account.

The seventeen entries cover AWS load balancers, CloudFront and CloudWatch
retention (G-0418..G-0420), Azure Activity Logs, Entra sign-ins, Conditional
Access, service principals, role assignments, NSG rules, Resource Graph CSV
and Activity Log retention (G-0421..G-0428), and GCP audit logs, IAM bindings,
service-account recency, Organization Policy, VPC firewalls and Cloud Storage
IAM (G-0429..G-0434).

Every public ``source`` argument accepts a local file path, a directory tree,
a parsed mapping or a list of parsed mappings. Non-local paths are rejected.
Resources are bounded so a hostile export cannot exhaust the process. Results
are dictionaries/lists of plain values, sorted for reproducible reports, and
never echo personal identifiers from audit logs (only their presence is kept).
- w3_09c
Offline posture audit of exported cloud artifacts (catalogue area 09).

Items **G-0435 to G-0450**.  This module reads only data the operator
exported and placed on disk, or Python objects passed by the caller.  It is
stdlib-only: no SDK import, no credential lookup, no socket, no subprocess and
no cloud API call.  Findings are inputs for a human review, never an automatic
decision about an account.

What is here:

* :func:`gcp_audit_log_coverage` - GCP audit-log configuration per service;
* :func:`load_oci_audit` / :func:`group_by_compartment` - OCI Audit export;
* :func:`analyze_oci_policy` - OCI IAM policy verbs, resources and conditions;
* :func:`catalog_resources_by_region` - region inventory from exports;
* :func:`compare_inventories` - two inventory snapshots explained;
* :func:`find_orphan_resources` - dangling declared dependencies;
* :func:`build_evidence_package` - original exports plus per-file hashes;
* :func:`map_cis_controls` - heuristic CIS Benchmark mapping;
* :func:`load_cspm_results` - documented SARIF 2.x / CSPM JSON only;
* :func:`normalize_cloud_findings` - common finding schema, raw fields kept;
* :func:`describe_cloud_records` - provenance/account/project/region view;
* :func:`detect_region_conflicts` - configured vs reported region;
* :func:`validate_audit_export_completeness` - operator-defined completeness;
* :func:`query_audit_trail` - in-memory period/operation queries;
* :func:`demo_exports` / :func:`run_demo` - synthetic, credential-free demo;
* :func:`describe_required_apis` - documentation of APIs a live integration
  would need.  No such integration is implemented here.

w50-d additions (offline, bounded, deterministic):

* :func:`track_gcp_iam_resources` - change feed between successive GCP IAM
  binding/resource exports, returning a bounded state snapshot for the next
  run; nothing is scheduled and no GCP API is contacted;
* :func:`verify_cloud_config_integrity` - per-record SHA-256 manifest and
  tamper check of exported account configuration against a prior manifest."""

from __future__ import annotations

import csv
import fnmatch
import gzip
import hashlib
import io
import ipaddress
import json
import os
import re
import zlib

from .cloud_audit import expand_iam_policy
from .errors import ValidationError
from collections import Counter, defaultdict, deque
from collections.abc import Iterable, Mapping
from copy import deepcopy
from datetime import date, datetime, timedelta, timezone
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any, Iterable, Mapping

_MAX_JSON_BYTES = 64 * 1024 * 1024

_MAX_FILES = 10_000

_MAX_ITEMS = 20_000

_MAX_LINES = 200_000

_MAX_LINE_BYTES = 4096

_MAX_FLOW_BYTES = 64 * 1024 * 1024

_MAX_STATEMENTS = 1_000

_MAX_POLICY_ITEMS = 10_000

_MAX_NEST = 4

_MAX_DEPTH = 6

_MAX_PATHS = 500

# Baseline comparison must not silently truncate a real drift behind the
# generic _MAX_PATHS bound used for required_fields (see W4_AUDIT_04 A7).
_BASELINE_MAX_PATHS = 5_000

_MAX_RULE_ITEMS = 100

_MAX_REQUIRED_TAGS = 50

_MAX_TOP = 20

_CONTAINER_KEYS = ("data", "payload", "response", "result", "body", "content")

_PUBLIC_ACL_URIS = frozenset({
    "http://acs.amazonaws.com/groups/global/AllUsers",
    "https://acs.amazonaws.com/groups/global/AllUsers",
    "http://acs.amazonaws.com/groups/global/AllUsers/",
    "http://acs.amazonaws.com/groups/global/AuthenticatedUsers",
    "https://acs.amazonaws.com/groups/global/AuthenticatedUsers",
    "http://acs.amazonaws.com/groups/global/AuthenticatedUsers/",
})

_SEVERITY_ORDER = ("INFORMATIONAL", "LOW", "MEDIUM", "HIGH", "CRITICAL")

_SEVERITY_SCORE = {"INFORMATIONAL": 0, "LOW": 1, "MEDIUM": 40, "HIGH": 70, "CRITICAL": 90}

_DEFAULT_REQUIRED_EC2_TAGS = ("Environment", "Owner", "Project")

_SENSITIVE_PORTS = frozenset({22, 3389, 3306, 5432, 27017, 6379, 1433})

_AWS_MANAGERS = frozenset({"AWS", "AWS_MANAGED", "AWS_OWNED"})

_FLOW_FIELDS = (
    "version", "srcaddr", "dstaddr", "srcport", "dstport", "protocol",
    "packets", "bytes", "start", "end", "action", "log_status",
)

_FLOW_INT_FIELDS = frozenset({
    "version", "srcport", "dstport", "protocol", "packets", "bytes", "start", "end",
})

_INTERVAL_SECONDS = {"minute": 60, "hour": 3600, "day": 86400}



# ---------------------------------------------------------------------------
# Shared loading and normalisation helpers
# ---------------------------------------------------------------------------

def _local_path(source: Any, label: str) -> Path:
    raw = os.fspath(source)
    if "://" in raw or raw.startswith("\\\\"):
        raise ValidationError(f"{label}: only local exports are accepted")
    try:
        path = Path(raw)
        if not path.exists():
            raise ValidationError(f"{label}: file not found: {path}")
    except OSError as exc:
        raise ValidationError(f"{label}: cannot access {path}: {exc}") from exc
    return path

def _read_bytes(path: Path) -> bytes:
    with path.open("rb") as handle:
        magic = handle.read(2)
    opener = gzip.open if magic == b"\x1f\x8b" else open
    try:
        with opener(path, "rb") as handle:
            raw = handle.read(_MAX_JSON_BYTES + 1)
    except (OSError, EOFError, gzip.BadGzipFile, zlib.error) as exc:
        raise ValidationError(f"cannot read {path}: {exc}") from exc
    if len(raw) > _MAX_JSON_BYTES:
        raise ValidationError(f"file {path} is too large to review safely")
    return raw

def _parse_json(raw: Any, label: str) -> Any:
    if isinstance(raw, (bytes, bytearray)):
        if bytes(raw[:2]) == b"\x1f\x8b":
            if len(raw) > _MAX_JSON_BYTES:
                raise ValidationError(f"{label}: compressed input too large")
            try:
                raw = gzip.decompress(bytes(raw))[: _MAX_JSON_BYTES + 1]
            except (OSError, EOFError, zlib.error) as exc:
                raise ValidationError(f"{label}: invalid gzip data: {exc}") from exc
        try:
            raw = bytes(raw).decode("utf-8-sig")
        except UnicodeDecodeError as exc:
            raise ValidationError(f"{label}: bytes must be UTF-8 JSON") from exc
    if len(str(raw)) > _MAX_JSON_BYTES:
        raise ValidationError(f"{label}: JSON text too large")
    try:
        return json.loads(raw)
    except (TypeError, ValueError) as exc:
        raise ValidationError(f"{label}: invalid JSON: {exc}") from exc

def _documents(source: Any, label: str) -> list[Any]:
    """Return parsed documents from data, JSON text/bytes or a local path."""
    if isinstance(source, (dict, list)):
        return [deepcopy(source)]
    if isinstance(source, (bytes, bytearray)):
        return [_parse_json(bytes(source), label)]
    if isinstance(source, str):
        stripped = source.strip()
        if stripped.startswith(("{", "[")):
            return [_parse_json(stripped, label)]
        source = Path(stripped)
    if isinstance(source, os.PathLike):
        path = _local_path(source, label)
        if path.is_file():
            files = [path]
        elif path.is_dir():
            files = sorted(
                item for item in path.rglob("*")
                if item.is_file() and not item.is_symlink()
                and item.suffix.lower() in (".json", ".gz")
            )
            if len(files) > _MAX_FILES:
                raise ValidationError(f"{label}: too many export files (limit {_MAX_FILES})")
        else:
            raise ValidationError(f"{label}: not a regular file or directory: {path}")
        return [_parse_json(_read_bytes(item), f"{label}: {item}") for item in files]
    raise ValidationError(f"{label}: expected data, JSON text/bytes or a local path")

def _walk_items(node: Any, keys: tuple[str, ...], depth: int) -> list[Any]:
    if depth > _MAX_NEST:
        return []
    if isinstance(node, list):
        found: list[Any] = []
        for item in node[: _MAX_ITEMS + 1]:
            found.extend(_walk_items(item, keys, depth + 1))
        return found
    if isinstance(node, dict):
        for key in keys:
            value = node.get(key)
            if isinstance(value, list):
                return value
            if isinstance(value, dict):
                return [value]
        for key in _CONTAINER_KEYS:
            value = node.get(key)
            if isinstance(value, (dict, list)):
                found = _walk_items(value, keys, depth + 1)
                if found:
                    return found
        return [node]
    return []

def _items(source: Any, label: str, *keys: str) -> list[dict[str, Any]]:
    """Normalise an export into a bounded list of mapping records."""
    records: list[dict[str, Any]] = []
    for document in _documents(source, label):
        for item in _walk_items(document, keys, 0):
            if not isinstance(item, dict):
                continue
            if len(records) >= _MAX_ITEMS:
                raise ValidationError(f"{label}: too many records (limit {_MAX_ITEMS})")
            records.append(deepcopy(item))
    return records

def _text(value: Any) -> str:
    return "" if value is None else str(value)

def _mapping(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}

def _str_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, (str, bytes)):
        return [_text(value)]
    if isinstance(value, (list, tuple, set, frozenset)):
        return [_text(item) for item in value]
    return [_text(value)]

def _to_int(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float) and value.is_integer():
        return int(value)
    if isinstance(value, str) and re.fullmatch(r"[+-]?\d+", value.strip()):
        return int(value.strip())
    return None

def _int_value(value: Any, label: str, *, minimum: int | None = None, maximum: int | None = None) -> int:
    number = _to_int(value)
    if number is None:
        raise ValidationError(f"{label} must be an integer")
    if minimum is not None and number < minimum:
        raise ValidationError(f"{label} must be at least {minimum}")
    if maximum is not None and number > maximum:
        raise ValidationError(f"{label} must be at most {maximum}")
    return number

def _bool_value(value: Any, default: bool | None = None) -> bool | None:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)) and not isinstance(value, bool) and value in (0, 1):
        return bool(value)
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered in ("true", "yes", "1"):
            return True
        if lowered in ("false", "no", "0"):
            return False
    return default

def _parse_time(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        moment = value
    elif isinstance(value, bool):
        return None
    elif isinstance(value, (int, float)):
        try:
            moment = datetime.fromtimestamp(value, tz=timezone.utc)
        except (ValueError, OverflowError, OSError):
            return None
    elif isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        if re.fullmatch(r"[+-]?\d+", text):
            return _parse_time(int(text))
        try:
            moment = datetime.fromisoformat(text.replace("Z", "+00:00"))
        except ValueError:
            return None
    else:
        return None
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc)

def _iso(moment: datetime) -> str:
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")

def _cidr(value: Any) -> ipaddress.IPv4Network | ipaddress.IPv6Network | None:
    try:
        return ipaddress.ip_network(_text(value).strip(), strict=False)
    except ValueError:
        return None

def _finding(code: str, severity: str, **fields: Any) -> dict[str, Any]:
    return {"code": code, "severity": severity, **fields}

def _sorted_findings(findings: Iterable[dict[str, Any]], *keys: str) -> list[dict[str, Any]]:
    def key_of(item: dict[str, Any]) -> tuple[Any, ...]:
        parts: list[Any] = []
        for name in keys:
            value = item.get(name)
            parts.append((0, value) if isinstance(value, int) else (1, _text(value)))
        return tuple(parts)

    return sorted(findings, key=key_of)

def _counts(findings: Iterable[dict[str, Any]]) -> dict[str, int]:
    return dict(sorted(Counter(item["code"] for item in findings).items()))

def _account_from_arn(value: str) -> str | None:
    """Read the 12-digit account segment of any AWS ARN, when present."""
    parts = value.split(":")
    if len(parts) >= 6 and parts[0] == "arn" and re.fullmatch(r"\d{12}", parts[4]):
        return parts[4]
    return None

def _principals(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        result: list[str] = []
        for kind, entries in value.items():
            for entry in _str_list(entries):
                result.append(entry if kind == "AWS" else f"{kind}:{entry}")
        return result
    return _str_list(value)

def _is_public_principal(values: Iterable[str]) -> bool:
    for value in values:
        if value == "*" or value == "AWS:*" or "*" in value and value.endswith(":root"):
            return True
    return False

def _statements(policy: dict[str, Any]) -> list[dict[str, Any]]:
    statement = policy.get("Statement")
    if isinstance(statement, dict):
        return [statement]
    if isinstance(statement, list):
        return [item for item in statement if isinstance(item, dict)]
    return []

def _policy_from(value: Any, label: str) -> dict[str, Any]:
    """Accept a policy object, its JSON text/bytes or a local JSON file."""
    if isinstance(value, str) and not value.strip().startswith(("{", "[")):
        documents = _documents(value, label)
        for document in documents:
            try:
                return _policy_from(document, label)
            except ValidationError:
                continue
        raise ValidationError(f"{label}: no IAM policy document found")
    if isinstance(value, (str, bytes, bytearray)):
        return _policy_from(_parse_json(value, label), label)
    if isinstance(value, os.PathLike) and not isinstance(value, dict):
        documents = _documents(value, label)
        for document in documents:
            try:
                return _policy_from(document, label)
            except ValidationError:
                continue
        raise ValidationError(f"{label}: no IAM policy document found")
    if not isinstance(value, dict):
        raise ValidationError(f"{label}: IAM policy must be an object")
    if "Statement" in value:
        statements = value.get("Statement")
        if isinstance(statements, (dict, list)):
            if isinstance(statements, list) and len(statements) > _MAX_STATEMENTS:
                raise ValidationError(f"{label}: too many policy statements (limit {_MAX_STATEMENTS})")
            return value
    for key in ("PolicyDocument", "policyDocument", "Policy", "policy"):
        nested = value.get(key)
        if isinstance(nested, dict):
            try:
                return _policy_from(nested, label)
            except ValidationError:
                continue
        if isinstance(nested, (str, bytes, bytearray)):
            try:
                return _policy_from(nested, label)
            except ValidationError:
                continue
    raise ValidationError(f"{label}: IAM policy needs a Statement object or list")

def _flatten_bounded(
    value: Any, prefix: str = "", depth: int = 0, *, max_paths: int = _MAX_PATHS
) -> tuple[dict[str, Any], bool]:
    """Flatten a configuration and report whether ``max_paths`` was reached.

    The boolean lets callers surface truncation instead of reporting "no
    divergence" for a difference hidden beyond the bound.
    """
    result: dict[str, Any] = {}
    truncated = False
    if isinstance(value, dict):
        for key in sorted(value):
            if len(result) >= max_paths:
                truncated = True
                break
            path = f"{prefix}.{key}" if prefix else _text(key)
            child = value[key]
            if isinstance(child, (dict, list)) and depth + 1 < _MAX_DEPTH:
                child_flat, child_truncated = _flatten_bounded(
                    child, path, depth + 1, max_paths=max_paths
                )
                result.update(child_flat)
                if child_truncated or len(result) >= max_paths:
                    truncated = True
                    break
            else:
                result[path] = child
    elif isinstance(value, list):
        for index, child in enumerate(value):
            if len(result) >= max_paths:
                truncated = True
                break
            path = f"{prefix}[{index}]"
            if isinstance(child, (dict, list)) and depth + 1 < _MAX_DEPTH:
                child_flat, child_truncated = _flatten_bounded(
                    child, path, depth + 1, max_paths=max_paths
                )
                result.update(child_flat)
                if child_truncated or len(result) >= max_paths:
                    truncated = True
                    break
            else:
                result[path] = child
    elif prefix:
        result[prefix] = value
    return result, truncated


def _flatten(value: Any, prefix: str = "", depth: int = 0) -> dict[str, Any]:
    """Flatten an exported configuration into bounded, dotted field paths."""
    return _flatten_bounded(value, prefix, depth)[0]



# ---------------------------------------------------------------------------
# G-0404: configurable broad-wildcard rules for IAM policies
# ---------------------------------------------------------------------------

def default_wildcard_rules() -> dict[str, Any]:
    """Return a fresh copy of the default rules for :func:`detect_broad_wildcards`."""
    return {
        "broad_actions": ["*:*", "*"],
        "broad_resources": ["*"],
        "max_actions": 50,
        "max_resources": 50,
        "ignore": [],
    }

def _normalise_rules(rules: Any) -> dict[str, Any]:
    config = default_wildcard_rules()
    if rules is None:
        return config
    if not isinstance(rules, dict):
        raise ValidationError("rules must be a dict")
    unknown = sorted(set(rules) - set(config))
    if unknown:
        raise ValidationError(f"unknown wildcard rules: {', '.join(unknown)}")
    config.update(deepcopy(rules))
    for key in ("broad_actions", "broad_resources", "ignore"):
        config[key] = _str_list(config[key])
        if len(config[key]) > _MAX_RULE_ITEMS:
            raise ValidationError(f"too many {key} (limit {_MAX_RULE_ITEMS})")
    for key in ("max_actions", "max_resources"):
        config[key] = _int_value(config[key], key, minimum=1, maximum=_MAX_POLICY_ITEMS)
    return config

def detect_broad_wildcards(policy: Any, *, rules: dict[str, Any] | None = None) -> dict[str, Any]:
    """Flag broad action/resource wildcards in a policy, using configurable rules.

    ``rules`` accepts ``broad_actions``, ``broad_resources``, ``max_actions``,
    ``max_resources`` and ``ignore``; omitted keys keep their defaults (see
    :func:`default_wildcard_rules`). In addition to the configured patterns,
    ``service:*`` is always treated as a broad action. ``Deny`` statements
    keep their patterns but are reported as informational, since a broad deny
    is a common and intentional construction.
    """
    document = _policy_from(policy, "policy")
    config = _normalise_rules(rules)
    findings: list[dict[str, Any]] = []

    for index, statement in enumerate(_statements(document)):
        effect = _text(statement.get("Effect")).upper() or "UNKNOWN"
        sid = statement.get("Sid")
        for kind, broad_key, limit_key, code_root in (
            ("Action", "broad_actions", "max_actions", "ACTION"),
            ("NotAction", "broad_actions", "max_actions", "NOT_ACTION"),
            ("Resource", "broad_resources", "max_resources", "RESOURCE"),
            ("NotResource", "broad_resources", "max_resources", "NOT_RESOURCE"),
        ):
            patterns = _str_list(statement.get(kind))
            if len(patterns) > _MAX_POLICY_ITEMS:
                raise ValidationError(f"statement {index}: too many {kind} entries")
            if len(patterns) > config[limit_key]:
                findings.append(_finding(
                    f"MANY_{code_root}S", "MEDIUM", statement=index, sid=sid,
                    effect=effect, count=len(patterns), limit=config[limit_key],
                    detail=f"statement {index} declares {len(patterns)} {kind} entries",
                ))
            for pattern in patterns:
                if any(fnmatch.fnmatchcase(pattern, ignored) for ignored in config["ignore"]):
                    continue
                broad = (
                    pattern in config[broad_key]
                    or any(
                        fnmatch.fnmatchcase(pattern, item)
                        for item in config[broad_key]
                        if item not in ("*", "*:*")
                    )
                    or (code_root.endswith("ACTION") and bool(re.fullmatch(r"[^:]+:\*", pattern)))
                )
                if not broad and "*" not in pattern and "?" not in pattern:
                    continue
                severity = "INFORMATIONAL" if effect == "DENY" else ("HIGH" if broad else "LOW")
                code = ("BROAD_" if broad else "WILDCARD_") + code_root
                findings.append(_finding(
                    code, severity, statement=index, sid=sid, effect=effect, pattern=pattern,
                    detail=f"statement {index} uses {kind} pattern '{pattern}'",
                ))

    return {
        "findings": _sorted_findings(findings, "statement", "code", "pattern"),
        "counts": _counts(findings),
        "rules": config,
    }



# ---------------------------------------------------------------------------
# G-0405: compare exported effective policies
# ---------------------------------------------------------------------------

def _statement_map(document: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Pair statements by Sid (index fallback) with their expanded index."""
    result: dict[str, dict[str, Any]] = {}
    for index, statement in enumerate(_statements(document)):
        sid = _text(statement.get("Sid")) or f"#{index}"
        key = sid if sid not in result else f"{sid}#{index}"
        result[key] = {"statement": statement, "index": index}
    return result

def _entry(key: str, sid: Any, statement: dict[str, Any]) -> dict[str, Any]:
    """Small projection used for added/removed statements."""
    return {
        "key": key,
        "sid": sid,
        "effect": statement.get("Effect"),
        "actions": sorted(_str_list(statement.get("actions"))),
        "resources": sorted(_str_list(statement.get("resources"))),
    }

def compare_iam_policies(
    before: Any,
    after: Any,
    *,
    known_actions: Iterable[str] | None = None,
    known_resources: Iterable[str] | None = None,
) -> dict[str, Any]:
    """Compare two exported IAM policies and describe the effective delta.

    Both policies are expanded with :func:`garbage_intel.cloud_audit.expand_iam_policy`
    so wildcard patterns are compared as the actions/resources they cover.
    Statements are paired by ``Sid`` (falling back to their index). The result
    contains union-level action/resource deltas, added, removed and changed
    statements, and a compact summary. Nothing is applied to any account.
    """
    old = _policy_from(before, "before policy")
    new = _policy_from(after, "after policy")
    old_expanded = expand_iam_policy(old, known_actions=known_actions, known_resources=known_resources)
    new_expanded = expand_iam_policy(new, known_actions=known_actions, known_resources=known_resources)
    old_statements = _statement_map(old)
    new_statements = _statement_map(new)
    old_entries = {item["index"]: item for item in old_expanded["statements"]}
    new_entries = {item["index"]: item for item in new_expanded["statements"]}

    added: list[dict[str, Any]] = []
    removed: list[dict[str, Any]] = []
    changed: list[dict[str, Any]] = []
    for key in sorted(set(old_statements) | set(new_statements)):
        if key not in old_statements:
            entry = new_entries.get(new_statements[key]["index"], {})
            added.append(_entry(key, new_statements[key]["statement"].get("Sid"), entry))
            continue
        if key not in new_statements:
            entry = old_entries.get(old_statements[key]["index"], {})
            removed.append(_entry(key, old_statements[key]["statement"].get("Sid"), entry))
            continue
        old_stmt = old_statements[key]["statement"]
        new_stmt = new_statements[key]["statement"]
        old_entry = old_entries.get(old_statements[key]["index"], {})
        new_entry = new_entries.get(new_statements[key]["index"], {})
        old_actions, new_actions = set(old_entry.get("actions", [])), set(new_entry.get("actions", []))
        old_resources, new_resources = set(old_entry.get("resources", [])), set(new_entry.get("resources", []))
        effect_changed = old_stmt.get("Effect") != new_stmt.get("Effect")
        condition_changed = old_stmt.get("Condition") != new_stmt.get("Condition")
        principal_changed = old_stmt.get("Principal") != new_stmt.get("Principal")
        new_actions_added, new_actions_removed = sorted(new_actions - old_actions), sorted(old_actions - new_actions)
        new_resources_added, new_resources_removed = sorted(new_resources - old_resources), sorted(old_resources - new_resources)
        if not any((effect_changed, condition_changed, principal_changed,
                    new_actions_added, new_actions_removed, new_resources_added, new_resources_removed)):
            continue
        changed.append({
            "key": key,
            "sid": new_stmt.get("Sid"),
            "effect_before": old_stmt.get("Effect"),
            "effect_after": new_stmt.get("Effect"),
            "effect_changed": effect_changed,
            "added_actions": new_actions_added,
            "removed_actions": new_actions_removed,
            "added_resources": new_resources_added,
            "removed_resources": new_resources_removed,
            "condition_changed": condition_changed,
            "principal_changed": principal_changed,
        })

    old_actions, new_actions = set(old_expanded["actions"]), set(new_expanded["actions"])
    old_resources, new_resources = set(old_expanded["resources"]), set(new_expanded["resources"])
    return {
        "before": {
            "version": old.get("Version"),
            "statement_count": len(old_statements),
            "actions": sorted(old_actions),
            "resources": sorted(old_resources),
        },
        "after": {
            "version": new.get("Version"),
            "statement_count": len(new_statements),
            "actions": sorted(new_actions),
            "resources": sorted(new_resources),
        },
        "version_changed": old.get("Version") != new.get("Version"),
        "added_actions": sorted(new_actions - old_actions),
        "removed_actions": sorted(old_actions - new_actions),
        "added_resources": sorted(new_resources - old_resources),
        "removed_resources": sorted(old_resources - new_resources),
        "statements": {"added": added, "removed": removed, "changed": changed},
        "summary": {"added": len(added), "removed": len(removed), "changed": len(changed)},
    }



# ---------------------------------------------------------------------------
# G-0406/G-0407/G-0408: S3 inventory review
# ---------------------------------------------------------------------------

def _bucket_name(bucket: dict[str, Any], index: int) -> str:
    return _text(bucket.get("Name") or bucket.get("BucketName") or bucket.get("name")) or f"#{index}"

def _bucket_inventory(source: Any) -> list[dict[str, Any]]:
    return _items(source, "S3 inventory", "Buckets", "buckets", "BucketList", "Inventories")

def _public_block(bucket: dict[str, Any]) -> dict[str, bool | None]:
    config = _mapping(bucket.get("PublicAccessBlockConfiguration") or bucket.get("public_access_block"))
    return {
        "block_public_acls": _bool_value(config.get("BlockPublicAcls", config.get("block_public_acls"))),
        "ignore_public_acls": _bool_value(config.get("IgnorePublicAcls", config.get("ignore_public_acls"))),
        "block_public_policy": _bool_value(config.get("BlockPublicPolicy", config.get("block_public_policy"))),
        "restrict_public_buckets": _bool_value(config.get("RestrictPublicBuckets", config.get("restrict_public_buckets"))),
    }

def _public_acl_grants(bucket: dict[str, Any]) -> list[str]:
    acl = bucket.get("BucketAcl") or bucket.get("ACL") or {}
    grants = (acl.get("Grants") if isinstance(acl, dict) else None) or bucket.get("Grants") or []
    public: list[str] = []
    for grant in grants if isinstance(grants, list) else []:
        if not isinstance(grant, dict):
            continue
        grantee = _mapping(grant.get("Grantee"))
        uri = _text(grantee.get("URI")).rstrip("/")
        if uri in _PUBLIC_ACL_URIS:
            public.append(_text(grant.get("Permission")) or "UNKNOWN")
    return public

def _public_policy_statements(bucket: dict[str, Any]) -> list[int]:
    policy = bucket.get("BucketPolicy") or bucket.get("Policy") or bucket.get("policy")
    if not policy:
        return []
    try:
        document = _policy_from(policy, "bucket policy")
    except ValidationError:
        return []
    result: list[int] = []
    for index, statement in enumerate(_statements(document)):
        if _text(statement.get("Effect")).upper() != "ALLOW":
            continue
        if _is_public_principal(_principals(statement.get("Principal"))):
            result.append(index)
    return result

def audit_s3_buckets(source: Any) -> dict[str, Any]:
    """Report S3 buckets whose public-access-block signals are incomplete.

    Checks the four block flags, public ACL grants to the AllUsers /
    AuthenticatedUsers groups, public ``Allow`` statements in an exported
    bucket policy and the presence of website hosting. All values come from
    the inventory; no bucket setting is queried or changed.
    """
    findings: list[dict[str, Any]] = []
    buckets: list[dict[str, Any]] = []
    flag_labels = (
        ("block_public_acls", "BLOCK_PUBLIC_ACLS_DISABLED"),
        ("ignore_public_acls", "IGNORE_PUBLIC_ACLS_DISABLED"),
        ("block_public_policy", "BLOCK_PUBLIC_POLICY_DISABLED"),
        ("restrict_public_buckets", "RESTRICT_PUBLIC_BUCKETS_DISABLED"),
    )
    for index, bucket in enumerate(_bucket_inventory(source)):
        name = _bucket_name(bucket, index)
        block = _public_block(bucket)
        flags = [label for key, label in flag_labels if block[key] is not True]
        if len(flags) == len(flag_labels):
            flags.insert(0, "NO_PUBLIC_ACCESS_BLOCK")
        for code in flags:
            findings.append(_finding(code, "HIGH", bucket=name, detail=f"bucket {name}: {code}"))
        grants = _public_acl_grants(bucket)
        for permission in grants:
            findings.append(_finding(
                "PUBLIC_ACL", "CRITICAL" if permission.upper() in ("WRITE", "FULL_CONTROL", "WRITE_ACP") else "HIGH",
                bucket=name, permission=permission,
                detail=f"bucket {name}: public ACL grant ({permission})",
            ))
        for statement in _public_policy_statements(bucket):
            findings.append(_finding(
                "PUBLIC_BUCKET_POLICY", "HIGH", bucket=name, statement=statement,
                detail=f"bucket {name}: bucket policy statement {statement} allows a public principal",
            ))
        website_enabled = _bool_value(
            bucket.get("WebsiteConfiguration") is not None or bucket.get("website") is not None, False
        )
        if website_enabled:
            findings.append(_finding("WEBSITE_ENABLED", "INFORMATIONAL", bucket=name,
                                     detail=f"bucket {name}: website hosting is declared"))
        buckets.append({
            "name": name, "public_access_block": block,
            "public_acl_permissions": grants, "website_enabled": bool(website_enabled),
        })
    return {
        "buckets": buckets,
        "findings": _sorted_findings(findings, "bucket", "code", "permission"),
        "counts": _counts(findings),
    }

def _retention_days(config: dict[str, Any]) -> int | None:
    if "Days" in config:
        return _to_int(config.get("Days"))
    years = _to_int(config.get("Years"))
    return years * 365 if years is not None else None

def _bucket_retention(bucket: dict[str, Any]) -> dict[str, Any]:
    versioning = bucket.get("VersioningConfiguration") or bucket.get("BucketVersioning") or {}
    status = _text(versioning.get("Status")) if isinstance(versioning, dict) else _text(versioning)
    if not status:
        status = _text(bucket.get("versioning_status") or bucket.get("Versioning")) or "unknown"
    lock = _mapping(bucket.get("ObjectLockConfiguration"))
    rule = _mapping(lock.get("Rule"))
    default = _mapping(rule.get("DefaultRetention"))
    enabled = _bool_value(lock.get("ObjectLockEnabled") or bucket.get("ObjectLockEnabledForBucket"))
    return {
        "versioning": status or "unknown",
        "object_lock_enabled": enabled,
        "retention_mode": _text(default.get("Mode")) or None,
        "retention_days": _retention_days(default),
    }

def audit_s3_retention(source: Any, *, expected_min_days: int | None = None) -> dict[str, Any]:
    """Validate declared versioning and object-lock retention for S3 buckets.

    ``expected_min_days`` is the operator's intended minimum retention; it is
    compared with the bucket's declared ``DefaultRetention``. A bucket without
    a declared retention is reported as unknown, never assumed compliant.
    """
    minimum = None if expected_min_days is None else _int_value(expected_min_days, "expected_min_days", minimum=1)
    findings: list[dict[str, Any]] = []
    buckets: list[dict[str, Any]] = []
    for index, bucket in enumerate(_bucket_inventory(source)):
        name = _bucket_name(bucket, index)
        state = _bucket_retention(bucket)
        if state["versioning"].lower() != "enabled":
            code = "VERSIONING_SUSPENDED" if state["versioning"].lower() == "suspended" else "VERSIONING_NOT_ENABLED"
            findings.append(_finding(code, "HIGH", bucket=name, detail=f"bucket {name}: versioning is {state['versioning']}"))
        if state["object_lock_enabled"] is not True:
            findings.append(_finding("OBJECT_LOCK_MISSING", "MEDIUM", bucket=name,
                                     detail=f"bucket {name}: object lock is not declared as enabled"))
        if not state["retention_mode"] or state["retention_days"] is None:
            findings.append(_finding("RETENTION_NOT_CONFIGURED", "MEDIUM", bucket=name,
                                     detail=f"bucket {name}: no default retention is declared"))
        elif minimum is not None and state["retention_days"] < minimum:
            findings.append(_finding(
                "RETENTION_TOO_SHORT", "HIGH", bucket=name,
                days=state["retention_days"], expected_days=minimum,
                detail=f"bucket {name}: retention {state['retention_days']}d < expected {minimum}d",
            ))
        buckets.append({"name": name, **state})
    return {
        "buckets": buckets,
        "findings": _sorted_findings(findings, "bucket", "code"),
        "counts": _counts(findings),
    }

def check_lifecycle_retention(
    source: Any,
    *,
    expected_retention_days: int | dict[str, int] | None = None,
) -> dict[str, Any]:
    """Find lifecycle rules that could expire objects before intended retention.

    The intended retention comes from ``expected_retention_days`` (a number or
    a ``{bucket_name: days}`` map), from a bucket's ``IntendedRetentionDays``
    / ``RetentionDays`` field, or from its declared object-lock retention. If
    none is available, the rule is reported as unverifiable instead of being
    silently passed.
    """
    if isinstance(expected_retention_days, dict):
        expected = {
            _text(name): _int_value(days, f"expected_retention_days[{name!r}]", minimum=1)
            for name, days in expected_retention_days.items()
        }
    elif expected_retention_days is None:
        expected = {}
    else:
        days = _int_value(expected_retention_days, "expected_retention_days", minimum=1)
        expected = {"*": days}

    findings: list[dict[str, Any]] = []
    checked = 0
    for index, bucket in enumerate(_bucket_inventory(source)):
        name = _bucket_name(bucket, index)
        state = _bucket_retention(bucket)
        intended = expected.get(name, expected.get("*"))
        if intended is None:
            for key in ("IntendedRetentionDays", "RetentionDays", "ExpectedRetentionDays"):
                if key in bucket:
                    intended = _int_value(bucket[key], f"{name}.{key}", minimum=1)
                    break
        if intended is None:
            intended = state["retention_days"]
        config = bucket.get("LifecycleConfiguration") or bucket.get("LifecycleRules") or bucket.get("lifecycle_rules") or {}
        rules = config.get("Rules", []) if isinstance(config, dict) else config
        for rule in rules if isinstance(rules, list) else []:
            if not isinstance(rule, dict):
                continue
            rule_id = _text(rule.get("ID") or rule.get("Id")) or "unnamed"
            expiration = _mapping(rule.get("Expiration"))
            expiry_days = _to_int(expiration.get("Days"))
            noncurrent = _to_int(_mapping(rule.get("NoncurrentVersionExpiration")).get("NoncurrentDays"))
            if expiry_days is None and noncurrent is None and expiration.get("ExpiredObjectDeleteMarker") is not True:
                continue
            checked += 1
            common = {"bucket": name, "rule": rule_id}
            if expiration.get("ExpiredObjectDeleteMarker") is True:
                findings.append(_finding(
                    "DELETE_MARKER_EXPIRY", "INFORMATIONAL", **common,
                    detail=f"bucket {name}: rule {rule_id} removes expired-object delete markers",
                ))
            if intended is None:
                if expiry_days is not None or noncurrent is not None:
                    findings.append(_finding(
                        "NO_EXPECTED_RETENTION", "INFORMATIONAL", **common,
                        detail=f"bucket {name}: rule {rule_id} expires objects but no intended retention is declared",
                    ))
                continue
            if expiry_days is not None and expiry_days < intended:
                findings.append(_finding(
                    "EXPIRES_BEFORE_RETENTION", "HIGH", **common,
                    days=expiry_days, expected_days=intended, gap_days=intended - expiry_days,
                    detail=f"bucket {name}: rule {rule_id} expires at {expiry_days}d, before {intended}d",
                ))
            if noncurrent is not None and noncurrent < intended:
                findings.append(_finding(
                    "NONCURRENT_EXPIRES_BEFORE_RETENTION", "HIGH", **common,
                    days=noncurrent, expected_days=intended, gap_days=intended - noncurrent,
                    detail=f"bucket {name}: rule {rule_id} expires noncurrent versions at {noncurrent}d",
                ))
    return {
        "findings": _sorted_findings(findings, "bucket", "rule", "code"),
        "counts": _counts(findings),
        "rules_checked": checked,
        "expected_retention_days": expected or None,
    }



# ---------------------------------------------------------------------------
# G-0409: AWS Config reports against a chosen baseline
# ---------------------------------------------------------------------------

def _maybe_json(value: Any) -> Any:
    if isinstance(value, str):
        try:
            return json.loads(value)
        except ValueError:
            return value
    return value

def load_config_report(source: Any) -> list[dict[str, Any]]:
    """Normalise an exported AWS Config report into reviewable records.

    Accepts a list of configuration items, ``ConfigurationItems``/``results``
    wrappers, a single item, JSON text/bytes or local JSON/gzip files and
    directories. ``Configuration`` strings are decoded when they contain JSON.
    Only whitelisted metadata is kept; nothing is fetched from AWS Config.
    """
    records = _items(source, "AWS Config report", "ConfigurationItems", "configurationItems", "results", "items")
    result: list[dict[str, Any]] = []
    for index, item in enumerate(records):
        configuration = _maybe_json(item.get("Configuration"))
        supplementary = _maybe_json(item.get("SupplementaryConfiguration"))
        tags = item.get("Tags")
        if isinstance(tags, list):
            tags = {_text(tag.get("Key")): tag.get("Value") for tag in tags if isinstance(tag, dict)}
        compliance = item.get("Compliance")
        status = item.get("ComplianceStatus")
        if status is None and isinstance(compliance, dict):
            status = compliance.get("ComplianceStatus") or compliance.get("ComplianceType")
        elif status is None and isinstance(compliance, list) and compliance:
            statuses = sorted({
                _text(entry.get("ComplianceType") or entry.get("ComplianceStatus")).strip().upper()
                for entry in compliance if isinstance(entry, dict)
            } - {""})
            # A single non-COMPLIANT entry must not be hidden by a COMPLIANT one.
            status = next((value for value in statuses if value != "COMPLIANT"),
                          statuses[0] if statuses else None)
        result.append({
            "resource_id": _text(item.get("ResourceId") or item.get("resourceId")) or f"#{index}",
            "resource_type": _text(item.get("ResourceType") or item.get("resourceType")) or "unknown",
            "resource_name": item.get("ResourceName") or item.get("resourceName"),
            "account_id": item.get("AccountId") or item.get("accountId"),
            "region": item.get("AwsRegion") or item.get("region"),
            "recorded_at": item.get("ConfigurationItemCaptureTime") or item.get("recordedAt"),
            "configuration": configuration if isinstance(configuration, dict) else {"value": configuration},
            "supplementary_configuration": supplementary if isinstance(supplementary, dict) else {},
            "tags": tags if isinstance(tags, dict) else {},
            "compliance_status": _text(status).upper() or None,
        })
    return result

def _baseline_map(baseline: Any) -> dict[str, dict[str, Any]]:
    if isinstance(baseline, dict):
        entries = [
            {"resource_id": key, "configuration": value}
            for key, value in baseline.items()
        ]
    else:
        entries = _items(baseline, "baseline", "Resources", "resources", "items")
    result: dict[str, dict[str, Any]] = {}
    for index, entry in enumerate(entries):
        if not isinstance(entry, dict):
            continue
        resource_id = _text(entry.get("resource_id") or entry.get("ResourceId")) or f"#{index}"
        configuration = _maybe_json(entry.get("configuration") or entry.get("Configuration") or {})
        result[resource_id] = {
            "resource_id": resource_id,
            "resource_type": _text(entry.get("resource_type") or entry.get("ResourceType")) or None,
            "configuration": configuration if isinstance(configuration, dict) else {"value": configuration},
        }
    return result

def compare_config_baseline(
    report: Any,
    baseline: Any,
    *,
    required_fields: Iterable[str] | None = None,
) -> dict[str, Any]:
    """Compare exported AWS Config records with an operator-supplied baseline.

    ``baseline`` is either ``{resource_id: configuration}`` or a list of
    ``{"resource_id", "resource_type", "configuration"}`` entries. Findings
    cover missing/unexpected resources, dotted-field drift, missing required
    fields and non-compliant records. ``required_fields`` accepts dotted paths.
    """
    records = load_config_report(report) if not (
        isinstance(report, list) and report and "resource_id" in report[0]
    ) else deepcopy(report)
    expected = _baseline_map(baseline)
    wanted = sorted(_str_list(required_fields))
    if len(wanted) > _MAX_PATHS:
        raise ValidationError(f"too many required_fields (limit {_MAX_PATHS})")
    actual = {record["resource_id"]: record for record in records}
    findings: list[dict[str, Any]] = []

    for resource_id in sorted(expected):
        if resource_id not in actual:
            findings.append(_finding("MISSING_RESOURCE", "HIGH", resource=resource_id,
                                     detail=f"baseline resource {resource_id} is absent from the report"))
            continue
        record = actual[resource_id]
        baseline_type = expected[resource_id]["resource_type"]
        if baseline_type and baseline_type != record["resource_type"]:
            findings.append(_finding(
                "RESOURCE_TYPE_CHANGED", "HIGH", resource=resource_id,
                expected=baseline_type, actual=record["resource_type"],
                detail=f"resource {resource_id} changed type",
            ))
        wanted_config, wanted_truncated = _flatten_bounded(
            expected[resource_id]["configuration"], max_paths=_BASELINE_MAX_PATHS
        )
        actual_config, actual_truncated = _flatten_bounded(
            record.get("configuration") or {}, max_paths=_BASELINE_MAX_PATHS
        )
        if wanted_truncated or actual_truncated:
            findings.append(_finding(
                "BASELINE_TRUNCATED", "MEDIUM", resource=resource_id,
                limit=_BASELINE_MAX_PATHS,
                baseline_truncated=wanted_truncated, report_truncated=actual_truncated,
                detail=f"resource {resource_id}: comparison is incomplete because a "
                       f"configuration exceeded {_BASELINE_MAX_PATHS} paths",
            ))
        for path in sorted(wanted_config):
            if path not in actual_config:
                findings.append(_finding("MISSING_FIELD", "HIGH", resource=resource_id, field=path,
                                         detail=f"resource {resource_id}: baseline field {path} is missing"))
            elif actual_config[path] != wanted_config[path]:
                findings.append(_finding(
                    "CONFIG_DRIFT", "MEDIUM", resource=resource_id, field=path,
                    expected=wanted_config[path], actual=actual_config[path],
                    detail=f"resource {resource_id}: field {path} differs from baseline",
                ))
        for path in wanted:
            if path not in actual_config:
                findings.append(_finding("MISSING_REQUIRED_FIELD", "HIGH", resource=resource_id, field=path,
                                         detail=f"resource {resource_id}: required field {path} is missing"))

    for resource_id in sorted(set(actual) - set(expected)):
        findings.append(_finding("UNEXPECTED_RESOURCE", "INFORMATIONAL", resource=resource_id,
                                 detail=f"resource {resource_id} is not in the baseline"))
    for record in records:
        compliance = record.get("compliance_status")
        if compliance and compliance != "COMPLIANT":
            findings.append(_finding(
                "NON_COMPLIANT", "MEDIUM", resource=record["resource_id"],
                status=compliance,
                detail=f"resource {record['resource_id']} is {compliance}",
            ))

    return {
        "findings": _sorted_findings(findings, "resource", "code", "field"),
        "counts": _counts(findings),
        "resources": {"expected": len(expected), "actual": len(actual), "matched": len(set(expected) & set(actual))},
        "baseline_fields": {
            key: sorted(_flatten_bounded(item["configuration"],
                                         max_paths=_BASELINE_MAX_PATHS)[0])
            for key, item in sorted(expected.items())
        },
    }



# ---------------------------------------------------------------------------
# G-0410/G-0411: Security Hub and Access Analyzer findings
# ---------------------------------------------------------------------------

def _severity_label(item: dict[str, Any], parent: str = "Severity") -> str:
    severity = _mapping(item.get(parent))
    label = _text(severity.get("Label")).strip().upper()
    if label in _SEVERITY_ORDER:
        return label
    score = _to_int(severity.get("Normalized"))
    if score is None:
        return "INFORMATIONAL"
    for candidate, threshold in (("CRITICAL", 90), ("HIGH", 70), ("MEDIUM", 40), ("LOW", 1)):
        if score >= threshold:
            return candidate
    return "INFORMATIONAL"

def summarize_securityhub_findings(
    source: Any,
    *,
    min_severity: str | int | None = None,
    include_archived: bool = False,
) -> dict[str, Any]:
    """Summarise administrator-exported AWS Security Hub findings.

    Only findings metadata (id, title, severity, product, resources, status,
    timestamps) is retained; identities and free-form detail are deliberately
    dropped. ``min_severity`` accepts a label or a 0-100 normalised score.
    """
    if isinstance(min_severity, int) and not isinstance(min_severity, bool):
        if not 0 <= min_severity <= 100:
            raise ValidationError("min_severity score must be between 0 and 100")
        threshold = min_severity
    elif min_severity is None:
        threshold = 0
    else:
        label = _text(min_severity).strip().upper()
        if label not in _SEVERITY_ORDER:
            raise ValidationError("min_severity must be a severity label or a 0-100 score")
        threshold = _SEVERITY_SCORE[label]

    findings: list[dict[str, Any]] = []
    for item in _items(source, "Security Hub findings", "Findings", "findings"):
        record_state = _text(item.get("RecordState")).upper() or "UNKNOWN"
        if not include_archived and record_state == "ARCHIVED":
            continue
        label = _severity_label(item)
        if _SEVERITY_SCORE[label] < threshold:
            continue
        resources = item.get("Resources") or []
        resources = [resources] if isinstance(resources, dict) else resources
        resource_types = sorted({_text(_mapping(entry).get("Type")) for entry in resources if isinstance(entry, dict)} - {""})
        compliance = _mapping(item.get("Compliance"))
        compliance_status = (
            compliance.get("Status") or compliance.get("ComplianceStatus")
            or _text(item.get("ComplianceStatus")) or None
        )
        findings.append({
            "id": _text(item.get("Id")),
            "title": _text(item.get("Title")),
            "severity": label,
            "severity_score": _to_int(_mapping(item.get("Severity")).get("Normalized")),
            "product": _text(_mapping(item.get("ProductFields")).get("ProductName"))
            or _text(_mapping(item.get("ProductFields")).get("Product")),
            "generator": _text(item.get("GeneratorId")),
            "resource_types": resource_types,
            "workflow_status": _text(item.get("WorkflowStatus")).upper() or None,
            "compliance_status": _text(compliance_status).upper() or None,
            "record_state": record_state,
            "updated_at": item.get("UpdatedAt") or item.get("updatedAt"),
        })
    findings.sort(key=lambda item: (-_SEVERITY_SCORE[item["severity"]], item["id"], item["title"]))
    return {
        "findings": findings,
        "counts": {
            "total": len(findings),
            "by_severity": dict(sorted(Counter(item["severity"] for item in findings).items())),
            "by_product": dict(sorted(Counter(item["product"] or "unknown" for item in findings).items())),
            "by_resource_type": dict(sorted(
                Counter(kind for item in findings for kind in item["resource_types"]).items()
            )),
        },
        "min_severity": min_severity,
        "include_archived": include_archived,
    }

def _principal_scope(principal: Any, account_id: str | None, resource: str) -> tuple[str, list[str]]:
    values = _principals(principal)
    if not values:
        return "unknown", []
    if _is_public_principal(values):
        return "public", values
    kind = "aws"
    for value in values:
        if ":" in value and not value.startswith("arn:"):
            kind = value.split(":", 1)[0].lower()
    if kind != "aws":
        return kind, values
    owner = account_id or _account_from_arn(resource)
    accounts = {_account_from_arn(value) for value in values} - {None}
    if not accounts:
        return "unknown", values
    if owner and accounts == {owner}:
        return "internal", values
    if owner and accounts != {owner}:
        return "external", values
    return "unknown", values

def analyze_access_findings(source: Any) -> dict[str, Any]:
    """Analyse exported IAM Access Analyzer findings without touching the account.

    Findings are classified as public, external, internal, service/federated or
    unknown based solely on the exported principal and resource ARNs. When the
    source does not provide enough data, the scope stays ``unknown``.
    """
    findings: list[dict[str, Any]] = []
    issues: list[dict[str, Any]] = []
    for item in _items(source, "Access Analyzer findings", "Findings", "findings"):
        resource = _text(item.get("Resource"))
        principal = item.get("Principal")
        if principal is None:
            principal = _mapping(item.get("ExternalPrincipalAccess")).get("Principal")
        account_id = _text(item.get("AccountId")) or None
        scope, principals = _principal_scope(principal, account_id, resource)
        status = _text(item.get("Status")).upper() or "UNKNOWN"
        finding_id = _text(item.get("Id"))
        findings.append({
            "id": finding_id,
            "status": status,
            "finding_type": item.get("FindingType") or item.get("Type"),
            "resource": resource,
            "resource_type": item.get("ResourceType"),
            "principal_scope": scope,
            "principals": principals,
            "actions": _str_list(item.get("Action")),
            "created_at": item.get("CreatedAt"),
            "updated_at": item.get("UpdatedAt"),
        })
        common = {"finding": finding_id, "resource": resource}
        if status == "ACTIVE":
            issues.append(_finding("ACTIVE_ANALYZER_FINDING", "MEDIUM", **common,
                                   detail=f"finding {finding_id} is active"))
        if scope == "public" and status == "ACTIVE":
            issues.append(_finding("PUBLIC_PRINCIPAL", "HIGH", **common,
                                   detail=f"finding {finding_id} is reachable by a public principal"))
        elif scope == "external" and status == "ACTIVE":
            issues.append(_finding("EXTERNAL_PRINCIPAL", "MEDIUM", **common,
                                   detail=f"finding {finding_id} reaches an external account"))
        elif scope == "unknown" and status == "ACTIVE":
            issues.append(_finding("UNKNOWN_PRINCIPAL_SCOPE", "INFORMATIONAL", **common,
                                   detail=f"finding {finding_id} lacks enough principal data for a scope verdict"))
    findings.sort(key=lambda item: item["id"])
    return {
        "findings": findings,
        "issues": _sorted_findings(issues, "finding", "code"),
        "counts": {
            "total": len(findings),
            "by_status": dict(sorted(Counter(item["status"] for item in findings).items())),
            "by_scope": dict(sorted(Counter(item["principal_scope"] for item in findings).items())),
            "by_resource_type": dict(sorted(
                Counter(_text(item["resource_type"]) or "unknown" for item in findings).items()
            )),
        },
    }



# ---------------------------------------------------------------------------
# G-0412/G-0413: KMS key policies and declared rotation
# ---------------------------------------------------------------------------

def _keys(source: Any) -> list[dict[str, Any]]:
    return _items(source, "KMS inventory", "Keys", "keys", "Metadata")

def _key_id(key: dict[str, Any], index: int) -> str:
    return _text(key.get("KeyId") or key.get("KeyArn") or key.get("key_id")) or f"#{index}"

def _key_policy_statements(
    key: dict[str, Any], key_id: str, owner_account: str | None,
) -> tuple[list[dict[str, Any]], list[str]]:
    policy = key.get("Policy") or key.get("KeyPolicy") or key.get("policy")
    if not policy:
        return [], ["POLICY_MISSING"]
    try:
        document = _policy_from(policy, f"key {key_id} policy")
    except ValidationError:
        return [], ["MALFORMED_KEY_POLICY"]
    result: list[dict[str, Any]] = []
    issues: list[str] = []
    for statement in _statements(document):
        principals = _principals(statement.get("Principal"))
        actions = _str_list(statement.get("Action"))
        if _is_public_principal(principals):
            issues.append("WILDCARD_PRINCIPAL")
        elif owner_account:
            principal_accounts = {_account_from_arn(value) for value in principals} - {None}
            if any(account != owner_account for account in principal_accounts):
                issues.append("EXTERNAL_PRINCIPAL")
        result.append({
            "sid": statement.get("Sid"),
            "effect": statement.get("Effect"),
            "principals": principals,
            "actions": actions,
            "resources": _str_list(statement.get("Resource")),
        })
    if not any(
        _text(entry["effect"]).upper() == "ALLOW"
        and any(action == "kms:*" or action.startswith("kms:Create") for action in entry["actions"])
        for entry in result
    ):
        issues.append("NO_KEY_ADMINISTRATOR")
    return result, sorted(set(issues))

def catalog_kms_keys(source: Any) -> dict[str, Any]:
    """Catalogue exported KMS key metadata and key policies, without key material.

    No cryptographic operation is performed: only the declared policy
    statements, grants, key state and manager are read from the export.
    """
    findings: list[dict[str, Any]] = []
    keys: list[dict[str, Any]] = []
    for index, key in enumerate(_keys(source)):
        key_id = _key_id(key, index)
        owner_account = (
            _text(key.get("AccountId")) or _account_from_arn(_text(key.get("KeyArn")))
            or _account_from_arn(key_id) or None
        )
        statements, issues = _key_policy_statements(key, key_id, owner_account)
        state = _text(key.get("KeyState")).upper() or "unknown"
        aliases = key.get("Aliases") or []
        alias = _text(key.get("AliasName"))
        if not alias and isinstance(aliases, list) and aliases:
            alias = _text(_mapping(aliases[0]).get("AliasName"))
        grants = key.get("Grants") or []
        for issue in issues:
            severity = "MEDIUM" if issue != "POLICY_MISSING" else "HIGH"
            findings.append(_finding(issue, severity, key=key_id,
                                     detail=f"key {key_id}: {issue}"))
        if state == "PENDINGDELETION" or state == "PENDING_DELETION":
            findings.append(_finding("KEY_PENDING_DELETION", "HIGH", key=key_id,
                                     detail=f"key {key_id} is pending deletion"))
        elif state and state not in ("ENABLED", "UNKNOWN"):
            findings.append(_finding("KEY_NOT_ENABLED", "MEDIUM", key=key_id, state=state,
                                     detail=f"key {key_id} is {state}"))
        keys.append({
            "key_id": key_id,
            "alias": alias or None,
            "key_state": state,
            "key_manager": _text(key.get("KeyManager")).upper() or "unknown",
            "creation_date": key.get("CreationDate"),
            "policy_statements": statements,
            "grants": grants if isinstance(grants, list) else [],
        })
    return {
        "keys": keys,
        "findings": _sorted_findings(findings, "key", "code"),
        "counts": _counts(findings),
    }

def check_key_rotation(source: Any) -> dict[str, Any]:
    """Check declared automatic rotation for customer-managed KMS keys.

    Rotation status comes only from exported ``KeyRotationStatus`` /
    ``KeyRotationEnabled`` / ``EnableKeyRotation`` fields. AWS-managed keys
    report ``ROTATION_MANAGED_BY_AWS``; a missing status is reported as
    unknown instead of being counted as enabled.
    """
    findings: list[dict[str, Any]] = []
    keys: list[dict[str, Any]] = []
    for index, key in enumerate(_keys(source)):
        key_id = _key_id(key, index)
        manager = _text(key.get("KeyManager")).upper() or "UNKNOWN"
        if manager in _AWS_MANAGERS:
            keys.append({"key_id": key_id, "manager": manager, "rotation": "aws_managed"})
            findings.append(_finding("ROTATION_MANAGED_BY_AWS", "INFORMATIONAL", key=key_id,
                                     detail=f"key {key_id} is managed by AWS"))
            continue
        declared = None
        for field in ("KeyRotationStatus", "KeyRotationEnabled", "EnableKeyRotation", "RotationEnabled"):
            declared = _bool_value(key.get(field))
            if declared is not None:
                break
        status = "enabled" if declared is True else ("disabled" if declared is False else "unknown")
        period = _to_int(key.get("RotationPeriodInDays"))
        if period is not None and not 7 <= period <= 3650:
            findings.append(_finding("INVALID_ROTATION_PERIOD", "MEDIUM", key=key_id, days=period,
                                     detail=f"key {key_id}: rotation period {period} is outside 7..3650"))
        if status == "unknown":
            findings.append(_finding("ROTATION_STATUS_UNKNOWN", "INFORMATIONAL", key=key_id,
                                     detail=f"key {key_id}: no rotation status was exported"))
        elif status == "disabled":
            findings.append(_finding("ROTATION_NOT_ENABLED", "MEDIUM", key=key_id,
                                     detail=f"key {key_id}: automatic rotation is not declared"))
        keys.append({"key_id": key_id, "manager": manager, "rotation": status, "period_days": period})
    return {
        "keys": keys,
        "findings": _sorted_findings(findings, "key", "code"),
        "counts": _counts(findings),
        "rotation_states": dict(sorted(Counter(item["rotation"] for item in keys).items())),
    }



# ---------------------------------------------------------------------------
# G-0414/G-0415: security groups and network ACLs
# ---------------------------------------------------------------------------

def _cidr_class(value: str, *, wide_v4: int, wide_v6: int) -> tuple[str, int | None]:
    network = _cidr(value)
    if network is None:
        return "invalid", None
    if network.prefixlen == 0:
        return "world", 0
    threshold = wide_v4 if network.version == 4 else wide_v6
    if network.prefixlen < threshold:
        return "wide", network.prefixlen
    return "specific", network.prefixlen

def audit_security_groups(
    source: Any,
    *,
    wide_ipv4_prefix: int = 16,
    wide_ipv6_prefix: int = 48,
    sensitive_ports: Iterable[int] = _SENSITIVE_PORTS,
) -> dict[str, Any]:
    """Flag excessively broad inbound rules in exported security groups.

    A source is "broad" when it is ``0.0.0.0/0``, ``::/0`` or a CIDR shorter
    than the configurable ``wide_ipv4_prefix`` / ``wide_ipv6_prefix``. Such a
    source combined with all traffic, all ports or a sensitive port produces a
    finding. Egress rules are intentionally out of scope.
    """
    v4 = _int_value(wide_ipv4_prefix, "wide_ipv4_prefix", minimum=1, maximum=32)
    v6 = _int_value(wide_ipv6_prefix, "wide_ipv6_prefix", minimum=1, maximum=128)
    ports = {_int_value(port, "sensitive_ports", minimum=0, maximum=65535) for port in sensitive_ports}
    findings: list[dict[str, Any]] = []
    groups: list[dict[str, Any]] = []
    for index, group in enumerate(_items(source, "security groups", "SecurityGroups", "security_groups")):
        group_id = _text(group.get("GroupId") or group.get("Id")) or f"#{index}"
        group_name = _text(group.get("GroupName") or group.get("name")) or None
        ingress = group.get("IpPermissions") or group.get("Ingress") or []
        for permission in ingress if isinstance(ingress, list) else []:
            if not isinstance(permission, dict):
                continue
            raw_protocol = permission.get("IpProtocol")
            protocol = _to_int(raw_protocol)
            protocol_text = _text(raw_protocol)
            protocol_label = protocol_text or ("all" if protocol in (None, -1) else "unknown")
            all_traffic = protocol == -1 or protocol_text.lower() in ("-1", "all")
            from_port = _to_int(permission.get("FromPort"))
            to_port = _to_int(permission.get("ToPort"))
            all_ports = all_traffic or (from_port in (None, 0) and to_port in (65535, -1))
            selected_ports = sorted(port for port in ports if from_port is not None and to_port is not None
                                    and from_port <= port <= to_port)
            ranges: list[tuple[str, str]] = []
            for entry in permission.get("IpRanges") or []:
                ranges.append((_text(_mapping(entry).get("CidrIp")), _text(_mapping(entry).get("Description"))))
            for entry in permission.get("Ipv6Ranges") or []:
                ranges.append((_text(_mapping(entry).get("CidrIpv6")), _text(_mapping(entry).get("Description"))))
            for cidr, description in ranges:
                kind, prefix = _cidr_class(cidr, wide_v4=v4, wide_v6=v6)
                common = {
                    "group": group_id, "group_name": group_name,
                    "protocol": protocol_label, "source": cidr or "unknown",
                    "ports": f"{from_port}-{to_port}" if from_port is not None and to_port is not None else None,
                    "description": description or None,
                }
                if kind == "invalid":
                    findings.append(_finding("INVALID_CIDR", "LOW", **common,
                                             detail=f"group {group_id}: invalid ingress CIDR '{cidr}'"))
                    continue
                if kind == "world":
                    code = "OPEN_TO_WORLD_IPV6" if ":" in cidr else "OPEN_TO_WORLD"
                    findings.append(_finding(code, "HIGH", **common,
                                             detail=f"group {group_id}: ingress from {cidr}"))
                elif kind == "wide":
                    findings.append(_finding("WIDE_IPV6_CIDR" if ":" in cidr else "WIDE_IPV4_CIDR",
                                             "MEDIUM", prefix=prefix, **common,
                                             detail=f"group {group_id}: ingress from broad CIDR {cidr}"))
                if kind in ("world", "wide"):
                    if all_traffic:
                        findings.append(_finding("ALL_TRAFFIC", "HIGH", **common,
                                                 detail=f"group {group_id}: all traffic allowed from {cidr}"))
                    elif all_ports:
                        findings.append(_finding("ALL_PORTS", "HIGH", **common,
                                                 detail=f"group {group_id}: all ports allowed from {cidr}"))
                    for port in selected_ports:
                        findings.append(_finding("SENSITIVE_PORT_OPEN", "HIGH", port=port, **common,
                                                 detail=f"group {group_id}: port {port} open from {cidr}"))
        groups.append({
            "group_id": group_id, "group_name": group_name,
            "vpc_id": group.get("VpcId"), "ingress_rules": len(ingress) if isinstance(ingress, list) else 0,
        })
    return {
        "groups": groups,
        "findings": _sorted_findings(findings, "group", "code", "source"),
        "counts": _counts(findings),
        "sensitive_ports": sorted(ports),
    }

def _acl_records(source: Any, label: str) -> dict[str, dict[str, Any]]:
    result: dict[str, dict[str, Any]] = {}
    for index, acl in enumerate(_items(source, label, "NetworkAcls", "network_acls")):
        acl_id = _text(acl.get("NetworkAclId") or acl.get("Id")) or f"#{index}"
        entries: dict[tuple[bool, int], dict[str, Any]] = {}
        for entry in acl.get("Entries") or []:
            if not isinstance(entry, dict):
                continue
            number = _to_int(entry.get("RuleNumber"))
            if number is None:
                continue
            egress = _bool_value(entry.get("Egress"), False) is True
            port_range = _mapping(entry.get("PortRange"))
            entries[(egress, number)] = {
                "rule_number": number,
                "egress": egress,
                "protocol": _to_int(entry.get("Protocol")),
                "action": _text(entry.get("RuleAction")).upper() or "UNKNOWN",
                "cidr": _text(entry.get("CidrBlock")),
                "ipv6_cidr": _text(entry.get("Ipv6CidrBlock")),
                "from_port": _to_int(port_range.get("From")),
                "to_port": _to_int(port_range.get("To")),
            }
        result[acl_id] = {"vpc_id": acl.get("VpcId"), "entries": entries}
    return result

def _entry_label(entry: dict[str, Any]) -> str:
    cidr = entry["cidr"] or entry["ipv6_cidr"] or "any"
    return f"{entry['action']} {entry['protocol']} {cidr}"

def compare_network_acls(before: Any, after: Any) -> dict[str, Any]:
    """Compare network ACL rules from two exported account snapshots.

    Entries are paired by ``(egress, rule_number)``. Changes to the allow/deny
    action, new broad allows and added/removed rules are reported; no ACL is
    queried or modified.
    """
    old = _acl_records(before, "before network ACLs")
    new = _acl_records(after, "after network ACLs")
    findings: list[dict[str, Any]] = []

    for acl_id in sorted(set(old) - set(new)):
        findings.append(_finding("ACL_REMOVED", "MEDIUM", acl=acl_id,
                                 detail=f"ACL {acl_id} is absent from the newer snapshot"))
    for acl_id in sorted(set(new) - set(old)):
        findings.append(_finding("ACL_ADDED", "INFORMATIONAL", acl=acl_id,
                                 detail=f"ACL {acl_id} is new in the newer snapshot"))
    for acl_id in sorted(set(old) & set(new)):
        old_entries, new_entries = old[acl_id]["entries"], new[acl_id]["entries"]
        for key in sorted(set(old_entries) - set(new_entries)):
            entry = old_entries[key]
            findings.append(_finding("ENTRY_REMOVED", "LOW", acl=acl_id, rule=key[1], egress=key[0],
                                     detail=f"ACL {acl_id}: removed {_entry_label(entry)}"))
        for key in sorted(set(new_entries) - set(old_entries)):
            entry = new_entries[key]
            findings.append(_finding("ENTRY_ADDED", "LOW", acl=acl_id, rule=key[1], egress=key[0],
                                     detail=f"ACL {acl_id}: added {_entry_label(entry)}"))
            cidr = entry["cidr"] or entry["ipv6_cidr"]
            if entry["action"] == "ALLOW" and _cidr_class(cidr, wide_v4=32, wide_v6=128)[0] == "world":
                findings.append(_finding("BROAD_ALLOW_ADDED", "HIGH", acl=acl_id, rule=key[1], egress=key[0],
                                         detail=f"ACL {acl_id}: new allow from {cidr}"))
        for key in sorted(set(old_entries) & set(new_entries)):
            old_entry, new_entry = old_entries[key], new_entries[key]
            if old_entry == new_entry:
                continue
            findings.append(_finding("ENTRY_CHANGED", "MEDIUM", acl=acl_id, rule=key[1], egress=key[0],
                                     before=_entry_label(old_entry), after=_entry_label(new_entry),
                                     detail=f"ACL {acl_id}: rule {key[1]} changed"))
            if old_entry["action"] != new_entry["action"]:
                findings.append(_finding("RULE_ACTION_CHANGED", "HIGH", acl=acl_id, rule=key[1], egress=key[0],
                                         before=old_entry["action"], after=new_entry["action"],
                                         detail=f"ACL {acl_id}: rule {key[1]} switched action"))
    return {
        "findings": _sorted_findings(findings, "acl", "code", "rule"),
        "counts": _counts(findings),
        "acls": {"before": sorted(old), "after": sorted(new), "compared": sorted(set(old) & set(new))},
    }



# ---------------------------------------------------------------------------
# G-0416: EC2 inventory tag coverage
# ---------------------------------------------------------------------------

def _ec2_resources(source: Any) -> list[dict[str, Any]]:
    records = _items(source, "EC2 inventory", "Reservations", "reservations", "Instances", "instances")
    flattened: list[dict[str, Any]] = []
    for record in records:
        reservations = record.get("Reservations") if isinstance(record.get("Reservations"), list) else None
        if reservations is not None:
            for reservation in reservations:
                for instance in _mapping(reservation).get("Instances") or []:
                    if isinstance(instance, dict):
                        flattened.append(instance)
            continue
        instances = record.get("Instances")
        if isinstance(instances, list):
            flattened.extend(item for item in instances if isinstance(item, dict))
            continue
        if any(key in record for key in ("InstanceId", "VolumeId", "SnapshotId", "ImageId", "VpcId", "SubnetId")):
            flattened.append(record)
    if len(flattened) > _MAX_ITEMS:
        raise ValidationError(f"too many EC2 resources (limit {_MAX_ITEMS})")
    return flattened

def _resource_identity(resource: dict[str, Any], index: int) -> tuple[str, str]:
    for key, kind in (
        ("InstanceId", "instance"), ("VolumeId", "volume"), ("SnapshotId", "snapshot"),
        ("ImageId", "image"), ("VpcId", "vpc"), ("SubnetId", "subnet"),
    ):
        if resource.get(key):
            return _text(resource[key]), kind
    return _text(resource.get("ResourceId")) or f"#{index}", "unknown"

def audit_ec2_tags(
    source: Any,
    *,
    required_tags: Iterable[str] = _DEFAULT_REQUIRED_EC2_TAGS,
) -> dict[str, Any]:
    """Identify exported EC2 resources missing operator-required tags.

    Tags are read from the snapshot only; no tag is written and no running
    instance is contacted. Duplicate and blank tag values are reported in
    addition to missing keys.
    """
    required = sorted(_str_list(required_tags))
    if not required:
        raise ValidationError("required_tags must not be empty")
    if len(required) > _MAX_REQUIRED_TAGS:
        raise ValidationError(f"too many required_tags (limit {_MAX_REQUIRED_TAGS})")
    if len(set(required)) != len(required):
        raise ValidationError("required_tags must not contain duplicates")

    findings: list[dict[str, Any]] = []
    resources: list[dict[str, Any]] = []
    for index, resource in enumerate(_ec2_resources(source)):
        resource_id, kind = _resource_identity(resource, index)
        tags: dict[str, Any] = {}
        duplicates: list[str] = []
        for tag in resource.get("Tags") or []:
            if not isinstance(tag, dict):
                continue
            key = _text(tag.get("Key"))
            if not key:
                continue
            if key in tags:
                duplicates.append(key)
            else:
                tags[key] = tag.get("Value")
        missing = [key for key in required if key not in tags]
        empty = sorted(key for key in required if key in tags and not _text(tags[key]).strip())
        for key in missing:
            findings.append(_finding("MISSING_TAG", "MEDIUM", resource=resource_id, tag=key,
                                     detail=f"{kind} {resource_id} has no {key} tag"))
        for key in empty:
            findings.append(_finding("EMPTY_TAG", "LOW", resource=resource_id, tag=key,
                                     detail=f"{kind} {resource_id} has an empty {key} tag"))
        for key in sorted(set(duplicates)):
            findings.append(_finding("DUPLICATE_TAG", "LOW", resource=resource_id, tag=key,
                                     detail=f"{kind} {resource_id} repeats the {key} tag"))
        resources.append({
            "resource_id": resource_id, "resource_type": kind, "tags": tags,
            "missing_tags": missing, "empty_tags": empty, "duplicate_tags": sorted(set(duplicates)),
        })
    return {
        "resources": resources,
        "findings": _sorted_findings(findings, "resource", "code", "tag"),
        "counts": _counts(findings),
        "required_tags": required,
        "compliant": sum(1 for item in resources if not item["missing_tags"] and not item["empty_tags"]),
        "total_resources": len(resources),
    }



# ---------------------------------------------------------------------------
# G-0417: VPC Flow Logs import and interval summaries
# ---------------------------------------------------------------------------

def _is_inline_flow_line(value: str) -> bool:
    """Recognise one in-memory flow-log record supplied as plain text.

    A single line has no trailing newline, so it is otherwise indistinguishable
    from a local path. Only digit-versioned records with at least three fields
    that do not name an existing file are treated as inline text.
    """
    stripped = value.strip()
    if not stripped or stripped.startswith(("{", "[", "#")) or "\n" in stripped or "://" in stripped:
        return False
    parts = stripped.split()
    if len(parts) < 3 or not re.fullmatch(r"\d+", parts[0]):
        return False
    try:
        return not Path(stripped).exists()
    except OSError:
        return True

def _flow_lines(source: Any) -> list[str]:
    if isinstance(source, (list, tuple)):
        raw_lines = list(source)[: _MAX_LINES + 1]
    elif isinstance(source, (bytes, bytearray)):
        data = bytes(source)
        if data[:2] == b"\x1f\x8b":
            if len(data) > _MAX_JSON_BYTES:
                raise ValidationError("flow log input too large")
            try:
                data = gzip.decompress(data)
            except (OSError, EOFError, zlib.error) as exc:
                raise ValidationError(f"invalid gzip flow log: {exc}") from exc
        raw_lines = data.decode("utf-8-sig", errors="replace").splitlines()[: _MAX_LINES + 1]
    elif isinstance(source, str) and "\n" in source and not source.strip().startswith(("{", "[")):
        raw_lines = source.splitlines()[: _MAX_LINES + 1]
    elif isinstance(source, str) and _is_inline_flow_line(source):
        raw_lines = [source.strip()]
    elif isinstance(source, (str, os.PathLike)):
        path = _local_path(source, "VPC Flow Logs")
        if path.is_dir():
            files = sorted(item for item in path.rglob("*")
                           if item.is_file() and not item.is_symlink())
            if len(files) > _MAX_FILES:
                raise ValidationError(f"too many flow log files (limit {_MAX_FILES})")
        elif path.is_file():
            files = [path]
        else:
            raise ValidationError(f"VPC Flow Logs not found: {path}")
        raw_lines = []
        for file in files:
            with file.open("rb") as handle:
                data = handle.read(_MAX_FLOW_BYTES + 1)
            if len(data) > _MAX_FLOW_BYTES:
                raise ValidationError(f"flow log file too large to review safely: {file}")
            if data[:2] == b"\x1f\x8b":
                try:
                    data = gzip.decompress(data)
                except (OSError, EOFError, zlib.error) as exc:
                    raise ValidationError(f"cannot read {file}: {exc}") from exc
            raw_lines.extend(data.decode("utf-8-sig", errors="replace").splitlines())
            if len(raw_lines) > _MAX_LINES:
                break
        raw_lines = raw_lines[: _MAX_LINES + 1]
    else:
        raise ValidationError("VPC Flow Logs must be text, lines, bytes or a local path")
    if len(raw_lines) > _MAX_LINES:
        raise ValidationError(f"too many flow log lines (limit {_MAX_LINES})")
    return [line for line in raw_lines if len(line) <= _MAX_LINE_BYTES]

def load_vpc_flow_logs(
    source: Any,
    *,
    fields: Iterable[str] | None = None,
    strict: bool = False,
) -> list[dict[str, Any]]:
    """Parse exported VPC Flow Log lines into bounded dictionaries.

    The default field order is the standard VPC Flow Logs v2 format; pass
    ``fields`` for a custom export. Malformed lines are skipped unless
    ``strict=True``, in which case a :class:`ValidationError` names the line.
    Nothing is streamed from CloudWatch or from any network endpoint.
    """
    names = tuple(_str_list(fields)) if fields is not None else _FLOW_FIELDS
    if not names or len(names) > 32 or len(set(names)) != len(names):
        raise ValidationError("fields must be a non-empty list of unique names (at most 32)")
    records: list[dict[str, Any]] = []
    for number, line in enumerate(_flow_lines(source), start=1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) != len(names):
            if strict:
                raise ValidationError(f"flow log line {number}: expected {len(names)} fields, got {len(parts)}")
            continue
        record: dict[str, Any] = {}
        valid = True
        for name, value in zip(names, parts):
            if name in _FLOW_INT_FIELDS:
                parsed = _to_int(value)
                if parsed is None:
                    valid = False
                    break
                record[name] = parsed
            else:
                record[name] = value
        if not valid:
            if strict:
                raise ValidationError(f"flow log line {number}: non-integer value in a numeric field")
            continue
        records.append(record)
        if len(records) > _MAX_LINES:
            raise ValidationError(f"too many flow log records (limit {_MAX_LINES})")
    return records

def summarize_flows(
    records: Iterable[dict[str, Any]],
    *,
    interval: str = "hour",
    top_n: int = 5,
) -> dict[str, Any]:
    """Summarise parsed flow records into fixed communication intervals.

    Buckets are aligned to UTC minute/hour/day boundaries using each record's
    ``start`` (falling back to ``end``). Each bucket reports flow, packet and
    byte totals, accept/reject counts, protocol distribution and the most
    frequent address pairs and destination ports.
    """
    if interval not in _INTERVAL_SECONDS:
        raise ValidationError("interval must be 'minute', 'hour' or 'day'")
    limit = _int_value(top_n, "top_n", minimum=1, maximum=_MAX_TOP)
    span = _INTERVAL_SECONDS[interval]
    aggregated: dict[int, dict[str, Any]] = {}
    undated = 0
    status_counts: Counter[str] = Counter()

    for record in records or ():
        if not isinstance(record, dict):
            continue
        status = _text(record.get("log_status")).upper() or "OK"
        status_counts[status] += 1
        moment = _parse_time(record.get("start")) or _parse_time(record.get("end"))
        if moment is None:
            undated += 1
            continue
        bucket = int(moment.timestamp()) // span * span
        state = aggregated.setdefault(bucket, {
            "flows": 0, "packets": 0, "bytes": 0, "accepted": 0, "rejected": 0,
            "protocols": Counter(), "pairs": Counter(), "pair_bytes": Counter(),
            "ports": Counter(), "port_bytes": Counter(),
        })
        state["flows"] += 1
        state["packets"] += _to_int(record.get("packets")) or 0
        state["bytes"] += _to_int(record.get("bytes")) or 0
        action = _text(record.get("action")).upper()
        if action.startswith("ACCEPT"):
            state["accepted"] += 1
        elif action.startswith("REJECT"):
            state["rejected"] += 1
        protocol = _text(record.get("protocol")) or "unknown"
        state["protocols"][protocol] += 1
        pair = (_text(record.get("srcaddr")), _text(record.get("dstaddr")))
        state["pairs"][pair] += 1
        state["pair_bytes"][pair] += _to_int(record.get("bytes")) or 0
        port = _text(record.get("dstport")) or "unknown"
        state["ports"][port] += 1
        state["port_bytes"][port] += _to_int(record.get("bytes")) or 0

    intervals: list[dict[str, Any]] = []
    totals = Counter()
    for bucket in sorted(aggregated):
        state = aggregated[bucket]
        pairs = sorted(state["pairs"], key=lambda key: (-state["pair_bytes"][key], key))
        ports = sorted(state["ports"], key=lambda key: (-state["port_bytes"][key], key))
        intervals.append({
            "interval_start": _iso(datetime.fromtimestamp(bucket, tz=timezone.utc)),
            "interval_end": _iso(datetime.fromtimestamp(bucket + span, tz=timezone.utc)),
            "flows": state["flows"],
            "packets": state["packets"],
            "bytes": state["bytes"],
            "accepted": state["accepted"],
            "rejected": state["rejected"],
            "protocols": dict(sorted(state["protocols"].items())),
            "top_pairs": [
                {"srcaddr": src, "dstaddr": dst, "flows": state["pairs"][(src, dst)],
                 "bytes": state["pair_bytes"][(src, dst)]}
                for src, dst in pairs[:limit]
            ],
            "top_ports": [
                {"port": port, "flows": state["ports"][port], "bytes": state["port_bytes"][port]}
                for port in ports[:limit]
            ],
        })
        totals.update({
            "flows": state["flows"], "packets": state["packets"], "bytes": state["bytes"],
            "accepted": state["accepted"], "rejected": state["rejected"],
        })
    return {
        "interval": interval,
        "intervals": intervals,
        "counts": dict(totals),
        "status_counts": dict(sorted(status_counts.items())),
        "records_without_time": undated,
    }

_MAX_BYTES = 64 * 1024 * 1024  # per file, after decompression

_MAX_ITEMS__w3_09b = 50_000

_MAX_NODES = 200_000

_MAX_NEST__w3_09b = 6

_REDACTED = "[REDACTED]"

_CONTAINER_KEYS__w3_09b = ("data", "payload", "response", "result", "body", "content", "value", "items")

_DEFAULT_SUFFIXES = (".json", ".gz", ".csv", ".ndjson")


# Personal data in Entra sign-in exports. The reviewer needs shapes and
# outcomes, not the identities themselves.
_SENSITIVE_SIGNIN_FIELDS = frozenset({
    "userprincipalname", "userdisplayname", "userid", "userobjectid",
    "useraccountid", "alternatesigninname", "email", "mail", "phonenumber",
    "ip", "ipaddress", "useragent", "sessionid", "correlationid",
    "deviceid", "devicename", "displayname", "city", "state", "zip",
    "countryorregion", "latitude", "longitude", "location", "locationdetails",
    "signinlocation", "department", "jobtitle",
})


# Static, curated hints. A hit is a prompt for review, never a verdict.
_HIGH_PRIVILEGE_GRAPH_PERMISSIONS = frozenset({
    "rolemanagement.readwrite.directory",
    "directory.readwrite.all",
    "application.readwrite.all",
    "approleassignment.readwrite.all",
    "user.readwrite.all",
    "group.readwrite.all",
    "devicereadwrite.all",
    "device.readwrite.all",
})

_INTERNET_PREFIXES = frozenset({"*", "internet", "0.0.0.0/0", "::/0", "any"})

_ALL_PORTS = frozenset({"*", "1-65535", "0-65535", "all", "any"})

_SENSITIVE_PORTS__w3_09b = frozenset({"22", "3389", "445", "1433", "3306", "5432"})


# Documented GCP primitive-role inheritance: Owner includes Editor includes
# Viewer. Custom roles do not inherit in IAM and are left as declared.
_GCP_ROLE_INHERITANCE: dict[str, tuple[str, ...]] = {
    "roles/owner": ("roles/editor", "roles/viewer"),
    "roles/editor": ("roles/viewer",),
}



# ---------------------------------------------------------------------------
# Shared loading and small extraction helpers
# ---------------------------------------------------------------------------

def _read_bounded(path: Path) -> str:
    """Read a local file (optionally gzip), returning bounded UTF-8 text."""
    try:
        with path.open("rb") as handle:
            magic = handle.read(2)
    except OSError as exc:
        raise ValidationError(f"cannot read {path}: {exc}") from exc
    opener = gzip.open if magic == b"\x1f\x8b" else open
    try:
        with opener(path, "rb") as handle:  # type: ignore[operator]
            raw = handle.read(_MAX_BYTES + 1)
    except (OSError, EOFError, gzip.BadGzipFile, zlib.error) as exc:
        raise ValidationError(f"cannot decode {path}: {exc}") from exc
    if len(raw) > _MAX_BYTES:
        raise ValidationError(f"file too large to review safely: {path}")
    try:
        return raw.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise ValidationError(f"file is not UTF-8: {path}") from exc

def _parse_ndjson(path: Path, text: str) -> list[Any]:
    """Parse an exported JSON Lines file, one bounded document per line."""
    rows: list[Any] = []
    for index, line in enumerate(text.splitlines()):
        if not line.strip():
            continue
        if index >= _MAX_ITEMS__w3_09b:
            raise ValidationError(f"too many NDJSON records in {path} (limit {_MAX_ITEMS__w3_09b})")
        try:
            rows.append(json.loads(line))
        except json.JSONDecodeError as exc:
            raise ValidationError(f"invalid NDJSON in {path}: {exc}") from exc
    return rows


def _parse_document(path: Path, text: str) -> Any:
    """Parse one exported file as CSV, JSON Lines or JSON."""
    name = path.name.lower()
    base = name[:-3] if name.endswith(".gz") else name
    if base.endswith(".ndjson"):
        # A single pretty-printed JSON object is also valid in such a file.
        try:
            return json.loads(text)
        except json.JSONDecodeError:
            return _parse_ndjson(path, text)
    if name.endswith(".csv") or name.endswith(".csv.gz"):
        try:
            reader = csv.DictReader(io.StringIO(text))
            rows = []
            for index, row in enumerate(reader):
                if index >= _MAX_ITEMS__w3_09b:
                    raise ValidationError(f"too many CSV rows in {path} (limit {_MAX_ITEMS__w3_09b})")
                rows.append({str(k): v for k, v in row.items() if k is not None})
            return rows
        except csv.Error as exc:
            raise ValidationError(f"invalid CSV in {path}: {exc}") from exc
    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValidationError(f"invalid JSON in {path}: {exc}") from exc

def documents(source: Any) -> list[Any]:
    """Normalise a source into a list of parsed documents.

    A path may name one local file or a directory (walked recursively, sorted,
    symlinks skipped). A mapping becomes a single document; a list is taken as
    a list of already-parsed documents. Remote paths and UNC names are refused.
    """
    if isinstance(source, (str, os.PathLike)):
        raw = os.fspath(source)
        if "://" in str(raw) or str(raw).startswith("\\\\"):
            raise ValidationError("only local cloud export files are accepted")
        path = Path(raw)
        try:
            exists = path.exists()
        except OSError as exc:
            raise ValidationError(f"cannot access {path}: {exc}") from exc
        if not exists:
            raise ValidationError(f"cloud export not found: {path}")
        if path.is_file():
            files = [path]
        elif path.is_dir():
            def candidate(item: Path) -> bool:
                if not item.is_file() or item.is_symlink():
                    return False
                name = item.name.lower()
                return item.suffix.lower() in _DEFAULT_SUFFIXES or name.endswith(".csv.gz")

            candidates = sorted(item for item in path.rglob("*") if candidate(item))
            files = candidates[:_MAX_FILES]
            if len(candidates) > _MAX_FILES:
                raise ValidationError(f"too many export files in {path} (limit {_MAX_FILES})")
        else:
            raise ValidationError(f"not a regular file or directory: {path}")
        return [_parse_document(file, _read_bounded(file)) for file in files]
    if isinstance(source, Mapping):
        return [source]
    if isinstance(source, (list, tuple)):
        if len(source) > _MAX_FILES:
            raise ValidationError(f"too many export documents (limit {_MAX_FILES})")
        return list(source)
    raise ValidationError("source must be a local path, a mapping or a list of mappings")

def _collect_grouped(docs: Iterable[Any], keys: Iterable[str]) -> dict[str, list[dict[str, Any]]]:
    """Gather mappings found under any of ``keys``, case-insensitively.

    The walk traverses wrapper objects such as ``{"value": [...]}`` as well as
    plain lists. The same object is never collected twice, and node visits are
    capped. Returned dictionaries are shallow copies so callers cannot mutate
    the operator's input through the result.
    """
    grouped: dict[str, list[dict[str, Any]]] = {key: [] for key in keys}
    aliases: dict[str, list[str]] = {}
    for key in keys:
        aliases.setdefault(key.lower(), []).append(key)
    visited: set[int] = set()
    collected: set[int] = set()
    nodes = 0

    def add(target: list[dict[str, Any]], item: Mapping[str, Any]) -> None:
        if id(item) in collected:
            return
        collected.add(id(item))
        target.append(dict(item))
        if len(target) > _MAX_ITEMS__w3_09b:
            raise ValidationError(f"too many exported items (limit {_MAX_ITEMS__w3_09b})")

    def walk(value: Any, depth: int) -> None:
        nonlocal nodes
        if not isinstance(value, (Mapping, list, tuple)):
            return
        # Silent truncation would turn a large export into a false "no
        # findings" report; the documented contract is a ValidationError.
        # Scalar leaves are not containers and do not consume the budget.
        if depth > _MAX_NEST__w3_09b:
            raise ValidationError(f"export nesting exceeds the review limit ({_MAX_NEST__w3_09b})")
        if nodes >= _MAX_NODES:
            raise ValidationError(f"too many nodes in export (limit {_MAX_NODES})")
        if isinstance(value, Mapping):
            if id(value) in visited:
                return
            visited.add(id(value))
            nodes += 1
            for key, item in value.items():
                canonicals = aliases.get(str(key).lower(), ())
                if not canonicals:
                    continue
                target = grouped[canonicals[0]]
                if isinstance(item, Mapping):
                    add(target, item)
                elif isinstance(item, list):
                    for element in item[:_MAX_ITEMS__w3_09b]:
                        if isinstance(element, Mapping):
                            add(target, element)
            for item in value.values():
                walk(item, depth + 1)
        elif isinstance(value, (list, tuple)):
            if id(value) in visited:
                return
            visited.add(id(value))
            nodes += 1
            for item in value[:_MAX_ITEMS__w3_09b]:
                walk(item, depth + 1)

    for doc in docs:
        walk(doc, 0)
    return grouped

def _fallback(
    docs: Iterable[Any],
    grouped: dict[str, list[dict[str, Any]]],
    markers_by_key: dict[str, tuple[str, ...]],
) -> None:
    """Classify bare records when no export wrapper supplied the usual keys.

    Only used when ``_collect_grouped`` found nothing, so a real export with
    named collections is never reclassified. Each record is assigned once,
    using the insertion order of ``markers_by_key`` as priority.
    """
    if any(grouped.values()):
        return
    roots: list[Mapping[str, Any]] = []
    for doc in docs:
        if isinstance(doc, Mapping):
            roots.append(doc)
        elif isinstance(doc, (list, tuple)):
            roots.extend(item for item in doc if isinstance(item, Mapping))
    assigned: set[int] = set()
    for item in roots:
        if id(item) in assigned:
            continue
        for key, markers in markers_by_key.items():
            if any(marker in item for marker in markers):
                grouped[key].append(dict(item))
                assigned.add(id(item))
                break

def _text__w3_09b(value: Any) -> str | None:
    """Return a scalar string, unwrapping Graph-style ``{"value": ...}``."""
    if isinstance(value, Mapping):
        value = value.get("value")
    if value is None or isinstance(value, (Mapping, list, tuple, bool)):
        return None
    text = str(value).strip()
    return text or None

def _first(item: Mapping[str, Any], *keys: str) -> Any:
    for key in keys:
        value = item.get(key)
        if value is not None:
            return value
    return None

def _text_list(value: Any) -> list[str]:
    """Normalise a scalar, a list or a list of ``{"value": ...}`` to strings."""
    if value is None:
        return []
    if isinstance(value, Mapping):
        value = [value]
    if not isinstance(value, (list, tuple, set)):
        value = [value]
    result: list[str] = []
    for item in value:
        text = _text__w3_09b(item)
        if text is not None:
            result.append(text)
    return result

def _sort_strings(values: Iterable[str]) -> list[str]:
    return sorted(set(values))

def _numbers(value: Any) -> list[int]:
    result: list[int] = []
    for text in _text_list(value):
        try:
            result.append(int(text))
        except ValueError:
            continue
    return result

def _iso_date(value: Any) -> date | None:
    text = _text__w3_09b(value)
    if text is None:
        return None
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed.date()

def _resource_tail(value: Any) -> str | None:
    text = _text__w3_09b(value)
    if text is None:
        return None
    return text.rstrip("/").rsplit("/", 1)[-1] or text

def _sorted_json(value: Any) -> list[Any] | dict[str, Any] | Any:
    """Recursively sort mappings/lists for deterministic reports."""
    if isinstance(value, Mapping):
        return {key: _sorted_json(value[key]) for key in sorted(value, key=str)}
    if isinstance(value, list):
        return [_sorted_json(item) for item in value]
    return value



# ---------------------------------------------------------------------------
# AWS
# ---------------------------------------------------------------------------

def map_load_balancer_relations(source: Any) -> dict[str, Any]:
    """G-0418: relate exported load balancers, listeners and target groups.

    Only ARN references present in the export are followed. Dangling listener
    or target-group references are listed as ``unresolved`` and as findings;
    they are never guessed from names. No Describe* call is made.
    """
    docs = documents(source)
    groups = _collect_grouped(docs, ("LoadBalancers", "Listeners", "TargetGroups"))
    _fallback(docs, groups, {
        "Listeners": ("ListenerArn", "DefaultActions"),
        "TargetGroups": ("TargetGroupArn", "TargetGroupName"),
        "LoadBalancers": ("LoadBalancerArn", "LoadBalancerName", "DNSName"),
    })
    lbs_raw = groups["LoadBalancers"]
    listeners_raw = groups["Listeners"]
    targets_raw = groups["TargetGroups"]

    load_balancers = []
    for item in lbs_raw:
        arn = _text__w3_09b(_first(item, "LoadBalancerArn", "ARN", "arn"))
        if arn is None and not _text__w3_09b(_first(item, "LoadBalancerName", "Name")):
            continue
        load_balancers.append({
            "arn": arn,
            "name": _text__w3_09b(_first(item, "LoadBalancerName", "Name")),
            "type": _text__w3_09b(item.get("Type")),
            "scheme": _text__w3_09b(item.get("Scheme")),
            "dns_name": _text__w3_09b(item.get("DNSName")),
        })

    listeners = []
    for item in listeners_raw:
        arn = _text__w3_09b(_first(item, "ListenerArn", "ARN", "arn"))
        if arn is None:
            continue
        actions = item.get("DefaultActions") or []
        if isinstance(actions, Mapping):
            actions = [actions]
        targets: list[str] = []
        kinds: list[str] = []
        for action in actions if isinstance(actions, list) else []:
            if not isinstance(action, Mapping):
                continue
            target = _text__w3_09b(action.get("TargetGroupArn"))
            if target:
                targets.append(target)
            kind = _text__w3_09b(action.get("Type"))
            if kind:
                kinds.append(kind)
        listeners.append({
            "arn": arn,
            "load_balancer_arn": _text__w3_09b(item.get("LoadBalancerArn")),
            "port": item.get("Port"),
            "protocol": _text__w3_09b(item.get("Protocol")),
            "target_group_arns": _sort_strings(targets),
            "action_types": _sort_strings(kinds),
        })

    target_groups = []
    for item in targets_raw:
        arn = _text__w3_09b(_first(item, "TargetGroupArn", "ARN", "arn"))
        if arn is None:
            continue
        target_groups.append({
            "arn": arn,
            "name": _text__w3_09b(item.get("TargetGroupName")),
            "target_type": _text__w3_09b(item.get("TargetType")),
            "protocol": _text__w3_09b(item.get("Protocol")),
            "port": item.get("Port"),
            "vpc_id": _text__w3_09b(item.get("VpcId")),
            "load_balancer_arns": _sort_strings(_text_list(item.get("LoadBalancerArns"))),
        })

    lb_arns = {item["arn"] for item in load_balancers if item["arn"]}
    tg_arns = {item["arn"] for item in target_groups}
    listener_arns = {item["arn"] for item in listeners}
    by_lb: dict[str, list[str]] = {}
    by_target: dict[str, list[str]] = {}
    for listener in listeners:
        parent = listener["load_balancer_arn"]
        if parent:
            by_lb.setdefault(parent, []).append(listener["arn"])
        for target in listener["target_group_arns"]:
            by_target.setdefault(target, []).append(listener["arn"])
    for group in target_groups:
        for arn in group["load_balancer_arns"]:
            by_lb.setdefault(arn, [])

    for item in load_balancers:
        item["listener_arns"] = _sort_strings(by_lb.get(item["arn"], [])) if item["arn"] else []
        related: set[str] = set()
        for listener_arn in item["listener_arns"]:
            for listener in listeners:
                if listener["arn"] == listener_arn:
                    related.update(listener["target_group_arns"])
        for group in target_groups:
            if item["arn"] and item["arn"] in group["load_balancer_arns"]:
                related.add(group["arn"])
        item["target_group_arns"] = sorted(related)

    unresolved = {
        "load_balancer_arns": _sort_strings(
            item["load_balancer_arn"] for item in listeners
            if item["load_balancer_arn"] and item["load_balancer_arn"] not in lb_arns
        ),
        "target_group_arns": _sort_strings(set(by_target) - tg_arns),
        "target_group_load_balancer_arns": _sort_strings(
            arn for group in target_groups
            for arn in group["load_balancer_arns"] if arn not in lb_arns
        ),
    }
    findings: list[str] = []
    for label, arns in unresolved.items():
        for arn in arns:
            findings.append(f"unresolved {label}: {arn}")
    for item in load_balancers:
        if not item["listener_arns"]:
            findings.append(f"no exported listener for load balancer {item['arn'] or item['name']}")
    result = {
        "load_balancers": sorted(load_balancers, key=lambda x: (x["name"] or "", x["arn"] or "")),
        "listeners": sorted(listeners, key=lambda x: x["arn"]),
        "target_groups": sorted(target_groups, key=lambda x: (x["name"] or "", x["arn"])),
        "unresolved": {key: _sort_strings(value) for key, value in unresolved.items()},
        "findings": _sort_strings(findings),
        "summary": {
            "load_balancers": len(load_balancers),
            "listeners": len(listeners),
            "target_groups": len(target_groups),
        },
    }
    return result

def inventory_cloudfront(source: Any) -> dict[str, Any]:
    """G-0419: inventory exported CloudFront distributions and cache policies.

    Distributions and ``CachePolicyList`` items can arrive in the same export
    or in separate files. Referenced cache policy IDs that were not exported
    are reported as unresolved instead of being described from guesswork.
    """
    docs = documents(source)
    groups = _collect_grouped(
        docs, ("DistributionList", "Distributions", "CachePolicyList", "CachePolicies"),
    )
    _fallback(docs, groups, {
        "Distributions": ("DefaultCacheBehavior", "DomainName", "Origins"),
        "CachePolicies": ("MinTTL", "MaxTTL", "DefaultTTL"),
    })
    raw_distributions: list[dict[str, Any]] = []
    raw_policies: list[dict[str, Any]] = []
    for wrapper in groups["DistributionList"]:
        for key in ("Items", "items"):
            value = wrapper.get(key)
            if isinstance(value, list):
                raw_distributions.extend(item for item in value if isinstance(item, Mapping))
                break
    for candidate in groups["Distributions"]:
        if "Items" in candidate or "items" in candidate:
            for key in ("Items", "items"):
                value = candidate.get(key)
                if isinstance(value, list):
                    raw_distributions.extend(item for item in value if isinstance(item, Mapping))
        elif _text__w3_09b(_first(candidate, "Id", "ARN")):
            raw_distributions.append(candidate)
    for wrapper in groups["CachePolicyList"] + groups["CachePolicies"]:
        if any(key in wrapper for key in ("Items", "items")):
            for key in ("Items", "items"):
                value = wrapper.get(key)
                if isinstance(value, list):
                    raw_policies.extend(item for item in value if isinstance(item, Mapping))
        elif _text__w3_09b(_first(wrapper, "Id", "Name")):
            raw_policies.append(wrapper)

    distributions = []
    referenced: set[str] = set()
    for item in raw_distributions:
        dist_id = _text__w3_09b(_first(item, "Id", "ARN"))
        if dist_id is None:
            continue
        default = item.get("DefaultCacheBehavior") or {}
        if not isinstance(default, Mapping):
            default = {}
        behaviors = []
        for behavior in item.get("CacheBehaviors") or []:
            if not isinstance(behavior, Mapping):
                continue
            policy = _text__w3_09b(behavior.get("CachePolicyId"))
            if policy:
                referenced.add(policy)
            behaviors.append({
                "path_pattern": _text__w3_09b(behavior.get("PathPattern")),
                "cache_policy_id": policy,
                "viewer_protocol_policy": _text__w3_09b(behavior.get("ViewerProtocolPolicy")),
            })
        default_policy = _text__w3_09b(default.get("CachePolicyId"))
        if default_policy:
            referenced.add(default_policy)
        origins = []
        for origin in item.get("Origins") or []:
            if isinstance(origin, Mapping):
                origins.append({
                    "id": _text__w3_09b(origin.get("Id")),
                    "domain_name": _text__w3_09b(origin.get("DomainName")),
                    "origin_path": _text__w3_09b(origin.get("OriginPath")),
                })
        distributions.append({
            "id": dist_id,
            "arn": _text__w3_09b(item.get("ARN")),
            "domain_name": _text__w3_09b(item.get("DomainName")),
            "status": _text__w3_09b(item.get("Status")),
            "enabled": item.get("Enabled") if isinstance(item.get("Enabled"), bool) else None,
            "comment": _text__w3_09b(item.get("Comment")),
            "default_cache_policy_id": default_policy,
            "viewer_protocol_policy": _text__w3_09b(default.get("ViewerProtocolPolicy")),
            "cache_behaviors": sorted(behaviors, key=lambda x: (x["path_pattern"] or "", x["cache_policy_id"] or "")),
            "origins": sorted(origins, key=lambda x: (x["id"] or "", x["domain_name"] or "")),
            "cache_policy_ids": _sort_strings(
                [p for p in [default_policy] + [b["cache_policy_id"] for b in behaviors] if p]
            ),
        })

    policies = []
    for item in raw_policies:
        policy_id = _text__w3_09b(_first(item, "Id", "ARN"))
        if policy_id is None:
            continue
        ttl = item.get("DefaultTTL")
        policies.append({
            "id": policy_id,
            "name": _text__w3_09b(item.get("Name")),
            "min_ttl": item.get("MinTTL") if isinstance(item.get("MinTTL"), int) else None,
            "default_ttl": ttl if isinstance(ttl, int) else None,
            "max_ttl": item.get("MaxTTL") if isinstance(item.get("MaxTTL"), int) else None,
        })
    declared = {item["id"] for item in policies}
    unresolved = sorted(referenced - declared)
    findings = [f"cache policy {policy_id} is referenced but was not exported" for policy_id in unresolved]
    return {
        "distributions": sorted(distributions, key=lambda x: x["id"]),
        "cache_policies": sorted(policies, key=lambda x: (x["name"] or "", x["id"])),
        "unresolved_cache_policy_ids": unresolved,
        "findings": _sort_strings(findings),
        "summary": {
            "distributions": len(distributions),
            "cache_policies": len(policies),
            "referenced_policy_ids": len(referenced),
        },
    }

def assess_cloudwatch_retention(source: Any) -> dict[str, Any]:
    """G-0420: assess declared CloudWatch log retention from DescribeLogGroups.

    A log group without ``retentionInDays`` never expires; that is reported,
    not silently treated as an unlimited retention chosen by the operator.
    """
    docs = documents(source)
    groups = _collect_grouped(docs, ("logGroups", "LogGroups", "log_groups"))
    _fallback(docs, groups, {"logGroups": ("logGroupName", "retentionInDays")})
    result: list[dict[str, Any]] = []
    for item in groups["logGroups"] + groups["LogGroups"] + groups["log_groups"]:
        name = _text__w3_09b(_first(item, "logGroupName", "name", "Name"))
        if name is None:
            continue
        raw = item.get("retentionInDays", item.get("RetentionInDays"))
        days: int | None = None
        if isinstance(raw, int) and not isinstance(raw, bool):
            days = raw
        elif isinstance(raw, str) and raw.strip().lstrip("-").isdigit():
            days = int(raw.strip())
        if days is None:
            status = "never_expires"
        elif days < 1:
            status = "invalid"
        elif days >= 365:
            status = "long_retention"
        else:
            status = "defined"
        result.append({
            "log_group": name,
            "retention_days": days,
            "status": status,
            "stored_bytes": item.get("storedBytes") if isinstance(item.get("storedBytes"), int) else None,
            "kms_key_id": _text__w3_09b(item.get("kmsKeyId")),
        })
    result.sort(key=lambda x: x["log_group"])
    findings: list[str] = []
    for item in result:
        if item["status"] == "never_expires":
            findings.append(f"{item['log_group']}: no retentionInDays declared (logs never expire)")
        elif item["status"] == "invalid":
            findings.append(f"{item['log_group']}: invalid retentionInDays {item['retention_days']}")
        elif item["status"] == "long_retention":
            findings.append(f"{item['log_group']}: retention of {item['retention_days']} days is long")
    return {
        "log_groups": result,
        "findings": findings,
        "summary": {
            "total": len(result),
            "never_expires": sum(1 for item in result if item["status"] == "never_expires"),
            "defined": sum(1 for item in result if item["status"] == "defined"),
            "long_retention": sum(1 for item in result if item["status"] == "long_retention"),
        },
    }



# ---------------------------------------------------------------------------
# Azure / Microsoft Entra
# ---------------------------------------------------------------------------

def import_azure_activity_logs(source: Any) -> dict[str, Any]:
    """G-0421: import an Activity Log export and group operations by resource/provider."""
    docs = documents(source)
    groups = _collect_grouped(docs, ("records", "Records", "events", "value", "data", "logs"))
    _fallback(docs, groups, {"records": ("operationName", "operationNameValue", "resourceId", "eventTimestamp")})
    events: list[dict[str, Any]] = []
    bucket: set[str] = set()
    for key, items in groups.items():
        for item in items:
            identity = id(item)
            if identity in bucket:
                continue
            bucket.add(identity)
            operation = _text__w3_09b(_first(item, "operationName", "operationNameValue", "operation"))
            if operation is None:
                continue
            events.append({
                "time": _text__w3_09b(_first(item, "eventTimestamp", "time", "eventTime")),
                "provider": _text__w3_09b(_first(item, "resourceProviderValue", "resourceProvider", "provider")) or "unknown",
                "resource_id": _text__w3_09b(_first(item, "resourceId", "resource")) or "unknown",
                "operation": operation,
                "category": _text__w3_09b(item.get("category")) or "unknown",
                "status": _text__w3_09b(item.get("status")) or _text__w3_09b(item.get("resultType")),
                "subscription": _text__w3_09b(item.get("subscriptionId")),
                "caller_present": _text__w3_09b(_first(item, "caller", "userId")) is not None,
            })
    events.sort(key=lambda x: ((x["time"] or ""), x["provider"], x["resource_id"], x["operation"]))

    by_provider: dict[str, dict[str, Any]] = {}
    by_resource: dict[str, dict[str, Any]] = {}
    for event in events:
        provider = by_provider.setdefault(event["provider"], {"count": 0, "operations": set(), "resources": set()})
        provider["count"] += 1
        provider["operations"].add(event["operation"])
        provider["resources"].add(event["resource_id"])
        resource = by_resource.setdefault(event["resource_id"], {"count": 0, "operations": set(), "providers": set()})
        resource["count"] += 1
        resource["operations"].add(event["operation"])
        resource["providers"].add(event["provider"])

    def finish(table: dict[str, dict[str, Any]]) -> dict[str, Any]:
        return {
            name: {
                "count": value["count"],
                "operations": sorted(value["operations"]),
                "resources": sorted(value["resources"]) if "resources" in value else [],
                "providers": sorted(value["providers"]) if "providers" in value else [],
            }
            for name, value in sorted(table.items())
        }

    return {
        "events": events,
        "by_provider": finish(by_provider),
        "by_resource": finish(by_resource),
        "summary": {
            "total": len(events),
            "providers": len(by_provider),
            "resources": len(by_resource),
        },
    }

def mask_sensitive_fields(record: Any, extra_fields: Iterable[str] = ()) -> Any:
    """Recursively redact personal fields of an already-parsed sign-in record.

    This is a convenience for operators who need a sanitised copy. The
    ``interpret_entra_signins`` report never emits raw records at all; it only
    keeps technical outcome fields and the names of the redacted field keys.
    """
    sensitive = set(_SENSITIVE_SIGNIN_FIELDS) | {str(item).lower() for item in extra_fields}

    def walk(value: Any) -> Any:
        if isinstance(value, Mapping):
            return {
                key: (_REDACTED if str(key).lower() in sensitive else walk(item))
                for key, item in value.items()
            }
        if isinstance(value, list):
            return [walk(item) for item in value]
        return value

    return walk(record)

def interpret_entra_signins(source: Any, *, extra_mask_fields: Iterable[str] = ()) -> dict[str, Any]:
    """G-0422: read Entra sign-in exports with sensitive fields masked.

    The report contains no user names, user IDs, IPs, device names or user
    agents. Those are redacted by name (see ``mask_sensitive_fields``) and, in
    the report itself, replaced by technical aggregates only. No user is
    authenticated and no token is requested.
    """
    docs = documents(source)
    groups = _collect_grouped(docs, ("value", "records", "Records", "events", "signIns"))
    _fallback(docs, groups, {"records": ("createdDateTime", "appDisplayName", "userPrincipalName")})
    seen: set[int] = set()
    events: list[dict[str, Any]] = []
    masked_keys: set[str] = set()
    extra = {str(item).lower() for item in extra_mask_fields}
    for items in groups.values():
        for item in items:
            if id(item) in seen:
                continue
            seen.add(id(item))
            # The caller may declare more personal fields; masking must
            # apply to the values emitted in the report, not only to the
            # list of field names below.
            safe = mask_sensitive_fields(item, extra_mask_fields)
            if not _text__w3_09b(_first(safe, "id", "createdDateTime", "appDisplayName")):
                continue
            for key in item:
                if str(key).lower() in _SENSITIVE_SIGNIN_FIELDS | extra:
                    masked_keys.add(str(key))
            status = safe.get("status") or {}
            if not isinstance(status, Mapping):
                status = {}
            risk = safe.get("riskState") or safe.get("riskLevelAggregated")
            events.append({
                "time": _text__w3_09b(safe.get("createdDateTime")),
                "application": _text__w3_09b(safe.get("appDisplayName")),
                "resource": _text__w3_09b(safe.get("resourceDisplayName")),
                "client": _text__w3_09b(safe.get("clientAppUsed")),
                "completion_status": _text__w3_09b(status.get("completionStatus")),
                "error_code": _text__w3_09b(status.get("errorCode")),
                "risk_state": _text__w3_09b(risk),
                "interactive": safe.get("isInteractive") if isinstance(safe.get("isInteractive"), bool) else None,
                "conditional_access": _text__w3_09b(safe.get("conditionalAccessStatus")),
            })
    events.sort(key=lambda x: ((x["time"] or ""), x["application"] or "", x["resource"] or ""))
    by_application = dict(Counter(event["application"] or "unknown" for event in events))
    by_status = dict(Counter(event["completion_status"] or "unknown" for event in events))
    by_risk = dict(Counter(event["risk_state"] or "unknown" for event in events))
    return {
        "events": events,
        "by_application": {key: by_application[key] for key in sorted(by_application)},
        "by_status": {key: by_status[key] for key in sorted(by_status)},
        "by_risk": {key: by_risk[key] for key in sorted(by_risk)},
        "summary": {
            "total": len(events),
            "failed": sum(1 for event in events if event["completion_status"] == "failure"),
            "masked_field_names": sorted(masked_keys),
        },
    }

def review_conditional_access(source: Any) -> dict[str, Any]:
    """G-0423: statically review exported Conditional Access policies.

    Only the declared state, conditions and controls are summarised. Nothing
    here evaluates a sign-in or changes a policy; broad policies are review
    flags, not conclusions about the tenant.
    """
    docs = documents(source)
    groups = _collect_grouped(
        docs,
        ("value", "policies", "conditionalAccessPolicies", "ConditionalAccessPolicies", "items"),
    )
    _fallback(docs, groups, {"policies": ("displayName", "conditions", "grantControls", "state")})
    seen: set[int] = set()
    policies: list[dict[str, Any]] = []
    for items in groups.values():
        for item in items:
            if id(item) in seen:
                continue
            seen.add(id(item))
            if not _text__w3_09b(_first(item, "id", "displayName")):
                continue
            conditions = item.get("conditions") or {}
            if not isinstance(conditions, Mapping):
                conditions = {}
            users = conditions.get("users") or {}
            applications = conditions.get("applications") or {}
            locations = conditions.get("locations") or {}
            grant = item.get("grantControls") or {}
            if not isinstance(users, Mapping):
                users = {}
            if not isinstance(applications, Mapping):
                applications = {}
            if not isinstance(locations, Mapping):
                locations = {}
            if not isinstance(grant, Mapping):
                grant = {}
            included_users = _text_list(users.get("includeUsers"))
            excluded_users = _text_list(users.get("excludeUsers"))
            included_apps = _text_list(applications.get("includeApplications"))
            excluded_apps = _text_list(applications.get("excludeApplications"))
            controls = _text_list(grant.get("builtInControls"))
            state = _text__w3_09b(item.get("state")) or "unknown"
            flags: list[str] = []
            if "All" in included_users and "All" in included_apps and not excluded_users and not excluded_apps:
                flags.append("all_users_all_applications_without_exclusions")
            if "All" in included_apps and "block" in controls and "All" in included_users:
                flags.append("broad_block")
            if "All" in _text_list(locations.get("includeLocations")):
                flags.append("all_locations")
            if not controls:
                flags.append("no_declared_grant_control")
            if state == "disabled":
                flags.append("disabled")
            elif state == "enabledForReportingButNotEnforced":
                flags.append("report_only")
            policies.append({
                "id": _text__w3_09b(item.get("id")),
                "display_name": _text__w3_09b(item.get("displayName")),
                "state": state,
                "included_users": _sort_strings(included_users),
                "excluded_users": _sort_strings(excluded_users),
                "included_groups": _sort_strings(_text_list(users.get("includeGroups"))),
                "included_applications": _sort_strings(included_apps),
                "excluded_applications": _sort_strings(excluded_apps),
                "included_locations": _sort_strings(_text_list(locations.get("includeLocations"))),
                "client_app_types": _sort_strings(_text_list(conditions.get("clientAppTypes"))),
                "sign_in_risk": _sort_strings(_text_list(conditions.get("signInRisk"))),
                "built_in_controls": _sort_strings(controls),
                "grant_operator": _text__w3_09b(grant.get("operator")),
                "session_controls": sorted(
                    str(key) for key in (item.get("sessionControls") or {})
                    if isinstance(item.get("sessionControls"), Mapping)
                ),
                "review_flags": _sort_strings(flags),
            })
    policies.sort(key=lambda x: (x["display_name"] or "", x["id"] or ""))
    return {
        "policies": policies,
        "findings": [
            f"{item['display_name'] or item['id']}: {flag}"
            for item in policies for flag in item["review_flags"]
        ],
        "summary": {
            "total": len(policies),
            "enabled": sum(1 for item in policies if item["state"] == "enabled"),
            "report_only": sum(1 for item in policies if item["state"] == "enabledForReportingButNotEnforced"),
        },
    }

def catalog_service_principals(source: Any) -> dict[str, Any]:
    """G-0424: catalogue exported service principals and their declared permissions."""
    docs = documents(source)
    groups = _collect_grouped(
        docs,
        ("value", "servicePrincipals", "ServicePrincipals", "appRoleAssignments", "items"),
    )
    _fallback(docs, groups, {"servicePrincipals": ("appId", "servicePrincipalType", "displayName")})
    seen: set[int] = set()
    seen_assignments: set[str] = set()
    principals: list[dict[str, Any]] = []
    assignments: list[dict[str, Any]] = []

    def add_assignment(item: Mapping[str, Any]) -> None:
        fingerprint = json.dumps(_sorted_json(dict(item)), sort_keys=True, default=str)
        if fingerprint in seen_assignments:
            return
        seen_assignments.add(fingerprint)
        assignments.append(item)

    for items in groups.values():
        for item in items:
            if id(item) in seen:
                continue
            seen.add(id(item))
            if "appId" in item or "servicePrincipalType" in item or "displayName" in item:
                principals.append(item)
            if "appRoleAssignments" in item:
                value = item["appRoleAssignments"]
                if isinstance(value, list):
                    for entry in value:
                        if isinstance(entry, Mapping):
                            add_assignment(entry)
            if _text__w3_09b(_first(item, "principalId", "id")) and _text__w3_09b(item.get("appRoleId")):
                add_assignment(item)

    entries: list[dict[str, Any]] = []
    permissions: list[dict[str, Any]] = []
    for item in principals:
        app_id = _text__w3_09b(item.get("appId"))
        entry_id = _text__w3_09b(item.get("id"))
        if app_id is None and entry_id is None:
            continue
        entry = {
            "id": entry_id,
            "app_id": app_id,
            "display_name": _text__w3_09b(item.get("displayName")),
            "type": _text__w3_09b(item.get("servicePrincipalType")),
            "enabled": item.get("accountEnabled") if isinstance(item.get("accountEnabled"), bool) else None,
            "assignment_count": 0,
        }
        for role in item.get("appRoles") or []:
            if not isinstance(role, Mapping):
                continue
            value = _text__w3_09b(role.get("value"))
            if value is None:
                continue
            permissions.append({
                "principal": entry_id or app_id,
                "kind": "application",
                "value": value,
                "display_name": _text__w3_09b(role.get("displayName")),
                "id": _text__w3_09b(role.get("id")),
            })
        for scope in item.get("oauth2PermissionScopes") or []:
            if not isinstance(scope, Mapping):
                continue
            value = _text__w3_09b(scope.get("value"))
            if value is None:
                continue
            permissions.append({
                "principal": entry_id or app_id,
                "kind": "delegated",
                "value": value,
                "display_name": _text__w3_09b(scope.get("displayName")),
                "id": _text__w3_09b(scope.get("id")),
            })
        for access in item.get("requiredResourceAccess") or []:
            if not isinstance(access, Mapping):
                continue
            resource = _text__w3_09b(access.get("resourceAppId"))
            for role in access.get("resourceAccess") or []:
                if isinstance(role, Mapping):
                    permissions.append({
                        "principal": entry_id or app_id,
                        "kind": "required",
                        "value": _text__w3_09b(role.get("id")),
                        "resource": resource,
                    })
        entries.append(entry)

    for assignment in assignments:
        principal = _text__w3_09b(assignment.get("principalId"))
        for entry in entries:
            if principal in (entry["id"], entry["app_id"]):
                entry["assignment_count"] += 1
    for permission in permissions:
        lowered = (permission.get("value") or "").lower()
        permission["high_privilege_hint"] = lowered in _HIGH_PRIVILEGE_GRAPH_PERMISSIONS
    entries.sort(key=lambda x: (x["display_name"] or "", x["app_id"] or "", x["id"] or ""))
    permissions.sort(key=lambda x: (x["principal"] or "", x["kind"], x["value"] or ""))
    high = [item for item in permissions if item["high_privilege_hint"]]
    return {
        "service_principals": entries,
        "permissions": permissions,
        "high_privilege_hints": [
            f"{item['principal']}: {item['value']} (static name hint; review the export)" for item in high
        ],
        "summary": {
            "total": len(entries),
            "disabled": sum(1 for item in entries if item["enabled"] is False),
            "permissions": len(permissions),
            "assignments": len(assignments),
        },
    }

def _role_assignment_key(item: Mapping[str, Any]) -> str:
    assignment_id = _text__w3_09b(item.get("id"))
    if assignment_id:
        return assignment_id.lower()
    return "|".join(
        str(_text__w3_09b(_first(item, key)) or "").lower()
        for key in ("principalId", "roleDefinitionId", "scope")
    )

def compare_azure_role_assignments(before: Any, after: Any) -> dict[str, Any]:
    """G-0425: diff two exported Azure role-assignment snapshots.

    Assignments are keyed by their exported id when present, otherwise by
    (principal, role definition, scope). Snapshots are read-only; changed
    assignments keep both sides so the operator can review the difference.
    """
    def snapshot(source: Any) -> dict[str, dict[str, Any]]:
        docs = documents(source)
        groups = _collect_grouped(docs, ("value", "roleAssignments", "RoleAssignments", "items"))
        _fallback(docs, groups, {"roleAssignments": ("principalId", "roleDefinitionId")})
        result: dict[str, dict[str, Any]] = {}
        for items in groups.values():
            for item in items:
                if not _text__w3_09b(_first(item, "principalId", "roleDefinitionId", "id")):
                    continue
                key = _role_assignment_key(item)
                result[key] = {
                    "principal_id": _text__w3_09b(item.get("principalId")),
                    "principal_type": _text__w3_09b(item.get("principalType")),
                    "role_definition_id": _text__w3_09b(item.get("roleDefinitionId")),
                    "scope": _text__w3_09b(item.get("scope")),
                    "condition": _text__w3_09b(item.get("condition")),
                    "condition_version": _text__w3_09b(item.get("conditionVersion")),
                }
        return result

    old = snapshot(before)
    new = snapshot(after)
    comparable = (
        "principal_id", "principal_type", "role_definition_id", "scope",
        "condition", "condition_version",
    )
    added = [dict(value, id=key) for key, value in new.items() if key not in old]
    removed = [dict(value, id=key) for key, value in old.items() if key not in new]
    changed = []
    for key in sorted(old.keys() & new.keys()):
        fields = [field for field in comparable if old[key][field] != new[key][field]]
        if fields:
            changed.append({
                "id": key,
                "fields": fields,
                "before": dict(old[key]),
                "after": dict(new[key]),
            })
    added.sort(key=lambda x: x["id"])
    removed.sort(key=lambda x: x["id"])
    return {
        "added": added,
        "removed": removed,
        "changed": changed,
        "summary": {
            "before": len(old),
            "after": len(new),
            "added": len(added),
            "removed": len(removed),
            "changed": len(changed),
            "unchanged": len(old.keys() & new.keys()) - len(changed),
        },
    }

def analyze_nsg_rules(source: Any) -> dict[str, Any]:
    """G-0426: list exported NSG rules with declared ports, scopes and flags."""
    docs = documents(source)
    groups = _collect_grouped(
        docs,
        ("value", "networkSecurityGroups", "NetworkSecurityGroups", "securityRules", "SecurityGroups", "items"),
    )
    _fallback(docs, groups, {
        "networkSecurityGroups": ("securityRules", "SecurityRules"),
        "securityRules": ("direction", "access", "protocol"),
    })
    seen: set[int] = set()
    seen_rules: set[str] = set()
    rules: list[dict[str, Any]] = []
    nsg_keys = ("networkSecurityGroups", "NetworkSecurityGroups", "SecurityGroups")
    nsgs = [item for key in nsg_keys for item in groups[key]]
    grouped_rules = any(
        isinstance(item.get("securityRules", item.get("SecurityRules")), (list, Mapping))
        for item in nsgs
    )
    # A rule nested in an NSG is also collected under "securityRules"; reading
    # both views would count it twice. Prefer the NSG view when it has rules.
    sources = [nsgs] if grouped_rules else [
        items for key, items in groups.items() if key not in nsg_keys
    ]
    for items in sources:
        for item in items:
            if id(item) in seen:
                continue
            seen.add(id(item))
            nsg = _text__w3_09b(_first(item, "networkSecurityGroupName", "name", "Name"))
            raw_rules = item.get("securityRules", item.get("SecurityRules"))
            if isinstance(raw_rules, Mapping):
                raw_rules = [raw_rules]
            if not isinstance(raw_rules, list):
                raw_rules = [item] if _text__w3_09b(item.get("direction")) else []
            for rule in raw_rules:
                if not isinstance(rule, Mapping):
                    continue
                fingerprint = json.dumps(
                    _sorted_json({"nsg": nsg, "rule": dict(rule)}), sort_keys=True, default=str
                )
                if fingerprint in seen_rules:
                    continue
                seen_rules.add(fingerprint)
                direction = _text__w3_09b(_first(rule, "direction", "Direction")) or "unknown"
                access = _text__w3_09b(_first(rule, "access", "Access")) or "unknown"
                protocol = _text__w3_09b(_first(rule, "protocol", "Protocol")) or "unknown"
                priority = rule.get("priority", rule.get("Priority"))
                if isinstance(priority, str) and priority.isdigit():
                    priority = int(priority)
                sources = _text_list(_first(rule, "sourceAddressPrefixes", "sourceAddressPrefix"))
                destinations = _text_list(_first(rule, "destinationAddressPrefixes", "destinationAddressPrefix"))
                source_ports = _text_list(_first(rule, "sourcePortRanges", "sourcePortRange"))
                dest_ports = _text_list(_first(rule, "destinationPortRanges", "destinationPortRange"))
                flags: list[str] = []
                any_source = any(value.lower() in _INTERNET_PREFIXES for value in sources)
                any_dest = any(value.lower() in _INTERNET_PREFIXES for value in destinations)
                all_ports = any(value.lower() in _ALL_PORTS for value in dest_ports)
                if any_source:
                    flags.append("any_source")
                if any_dest:
                    flags.append("any_destination")
                if all_ports:
                    flags.append("all_destination_ports")
                if isinstance(priority, int) and priority <= 100:
                    flags.append("evaluated_early")
                sensitive = sorted({port for port in dest_ports if port in _SENSITIVE_PORTS__w3_09b})
                if direction.lower() == "inbound" and access.lower() == "allow" and any_source:
                    if all_ports or sensitive:
                        flags.append("broad_inbound_allow")
                rules.append({
                    "nsg": nsg,
                    "name": _text__w3_09b(_first(rule, "name", "Name")),
                    "priority": priority if isinstance(priority, int) else None,
                    "direction": direction,
                    "access": access,
                    "protocol": protocol,
                    "source_prefixes": _sort_strings(sources),
                    "destination_prefixes": _sort_strings(destinations),
                    "source_ports": _sort_strings(source_ports),
                    "destination_ports": _sort_strings(dest_ports),
                    "review_flags": _sort_strings(flags),
                })
    rules.sort(key=lambda x: (x["nsg"] or "", x["priority"] if x["priority"] is not None else 1 << 30, x["name"] or ""))
    flagged = [
        f"{item['nsg'] or '?'}/{item['name'] or '?'}: {flag}"
        for item in rules for flag in item["review_flags"]
    ]
    return {
        "rules": rules,
        "findings": _sort_strings(flagged),
        "summary": {
            "total": len(rules),
            "allow": sum(1 for item in rules if item["access"].lower() == "allow"),
            "broad_inbound_allow": sum(1 for item in rules if "broad_inbound_allow" in item["review_flags"]),
        },
    }

def import_resource_graph_csv(source: Any) -> dict[str, Any]:
    """G-0427: read exported Azure Resource Graph CSV rows and rebuild declared edges.

    Dependencies are taken from a ``Dependencies``/``dependsOn``/``Properties``
    column (JSON array or delimited resource IDs). Targets absent from the
    export are reported as missing references; nothing is fetched to resolve
    them.
    """
    docs = documents(source)
    rows: list[Mapping[str, Any]] = []
    for doc in docs:
        if isinstance(doc, Mapping):
            rows.append(doc)
        elif isinstance(doc, list):
            rows.extend(item for item in doc if isinstance(item, Mapping))

    def field(row: Mapping[str, Any], *names: str) -> str | None:
        lowered = {str(key).lower(): value for key, value in row.items()}
        for name in names:
            value = lowered.get(name.lower())
            text = _text__w3_09b(value)
            if text is not None:
                return text
        return None

    resources: list[dict[str, Any]] = []
    edges: list[dict[str, str]] = []
    seen_ids: set[str] = set()
    for row in rows:
        rid = field(row, "ResourceId", "ResourceID", "id")
        if rid is None:
            continue
        raw_deps: Any = None
        for key in ("Dependencies", "dependsOn", "DependsOn", "Properties", "properties"):
            lowered = {str(k).lower(): v for k, v in row.items()}
            if key.lower() in lowered and lowered[key.lower()] not in (None, ""):
                raw_deps = lowered[key.lower()]
                break
        deps: list[str] = []

        def add_dependency(value: Any) -> None:
            text = _text__w3_09b(value.get("id") if isinstance(value, Mapping) else value)
            if text:
                deps.extend(part.strip() for part in text.replace("\n", ";").split(";") if part.strip())

        if isinstance(raw_deps, str):
            try:
                parsed = json.loads(raw_deps)
            except json.JSONDecodeError:
                parsed = None
            if isinstance(parsed, list):
                for item in parsed:
                    add_dependency(item)
            elif isinstance(parsed, Mapping):
                value = _first(parsed, "dependencies", "dependsOn")
                for item in value if isinstance(value, list) else [value]:
                    add_dependency(item)
            else:
                add_dependency(raw_deps)
        elif isinstance(raw_deps, list):
            for item in raw_deps:
                add_dependency(item)
        elif isinstance(raw_deps, Mapping):
            value = _first(raw_deps, "dependencies", "dependsOn")
            for item in value if isinstance(value, list) else [value]:
                add_dependency(item)
        deps = _sort_strings(deps)
        if rid in seen_ids:
            continue
        seen_ids.add(rid)
        resources.append({
            "resource_id": rid,
            "name": field(row, "Name", "name"),
            "type": field(row, "Type", "type"),
            "location": field(row, "Location", "location"),
            "subscription": field(row, "SubscriptionId", "subscriptionId"),
            "resource_group": field(row, "ResourceGroup", "resourceGroup"),
            "dependencies": deps,
        })
        edges.extend({"from": rid, "to": dep} for dep in deps)
    resources.sort(key=lambda x: x["resource_id"])
    edges.sort(key=lambda x: (x["from"], x["to"]))
    missing = _sort_strings(edge["to"] for edge in edges if edge["to"] not in seen_ids)
    by_type = dict(Counter(item["type"] or "unknown" for item in resources))
    return {
        "resources": resources,
        "edges": edges,
        "missing_references": missing,
        "by_type": {key: by_type[key] for key in sorted(by_type)},
        "summary": {
            "resources": len(resources),
            "edges": len(edges),
            "missing_references": len(missing),
        },
    }

def check_activity_log_retention(source: Any) -> dict[str, Any]:
    """G-0428: check declared Activity Log retention and diagnostic settings.

    Azure treats ``days: 0``/disabled retention as indefinite. Settings and
    log profiles are both accepted; a missing ``Administrative`` category is a
    review finding, not an inferred configuration change.
    """
    docs = documents(source)
    groups = _collect_grouped(
        docs,
        ("diagnosticSettings", "DiagnosticSettings", "value", "settings", "logProfiles", "LogProfiles"),
    )
    _fallback(docs, groups, {
        "settings": ("logs",),
        "logProfiles": ("retentionPolicy", "locations"),
    })
    seen: set[int] = set()
    settings: list[dict[str, Any]] = []
    profiles: list[dict[str, Any]] = []
    for items in groups.values():
        for item in items:
            if id(item) in seen:
                continue
            seen.add(id(item))
            logs = item.get("logs")
            if isinstance(logs, list):
                categories: list[dict[str, Any]] = []
                for entry in logs:
                    if not isinstance(entry, Mapping):
                        continue
                    policy = entry.get("retentionPolicy") or {}
                    if not isinstance(policy, Mapping):
                        policy = {}
                    enabled = policy.get("enabled") if isinstance(policy.get("enabled"), bool) else None
                    days = policy.get("days") if isinstance(policy.get("days"), int) else None
                    if enabled is False or days == 0:
                        status = "indefinite"
                    elif enabled is True and days is not None:
                        status = "days"
                    else:
                        status = "unknown"
                    categories.append({
                        "category": _text__w3_09b(_first(entry, "category", "categoryGroup")) or "unknown",
                        "enabled": entry.get("enabled") if isinstance(entry.get("enabled"), bool) else None,
                        "days": days,
                        "retention": status,
                    })
                categories.sort(key=lambda x: x["category"])
                settings.append({
                    "name": _text__w3_09b(item.get("name")),
                    "target": _text__w3_09b(_first(item, "workspaceId", "storageAccountId", "eventHubAuthorizationRuleId")),
                    "categories": categories,
                    "has_administrative": any(c["category"].lower() == "administrative" for c in categories),
                })
            elif "retentionPolicy" in item:
                policy = item.get("retentionPolicy") or {}
                if not isinstance(policy, Mapping):
                    policy = {}
                profiles.append({
                    "name": _text__w3_09b(item.get("name")),
                    "days": policy.get("days") if isinstance(policy.get("days"), int) else None,
                    "enabled": policy.get("enabled") if isinstance(policy.get("enabled"), bool) else None,
                    "categories": _sort_strings(_text_list(item.get("categories"))),
                    "locations": _sort_strings(_text_list(item.get("locations"))),
                })
    settings.sort(key=lambda x: (x["name"] or "", x["target"] or ""))
    profiles.sort(key=lambda x: x["name"] or "")
    findings: list[str] = []
    for setting in settings:
        if not setting["has_administrative"]:
            findings.append(f"{setting['name'] or '?'}: no Administrative diagnostic category")
        for category in setting["categories"]:
            if category["category"].lower() == "administrative" and category["retention"] == "indefinite":
                findings.append(f"{setting['name'] or '?'}: Administrative retention is indefinite")
    if not profiles:
        findings.append("no Activity Log profile with a declared retention policy was exported")
    elif not any(item["enabled"] and item["days"] for item in profiles):
        findings.append("no exported Activity Log profile has enabled retention")
    return {
        "settings": settings,
        "profiles": profiles,
        "findings": _sort_strings(findings),
        "summary": {"settings": len(settings), "profiles": len(profiles)},
    }



# ---------------------------------------------------------------------------
# Google Cloud
# ---------------------------------------------------------------------------

def import_gcp_audit_logs(source: Any) -> dict[str, Any]:
    """G-0429: group exported GCP audit entries by declared method and method type.

    Personal identifiers from ``authenticationInfo.principalEmail`` and caller
    metadata are deliberately not emitted; only a boolean records whether the
    export contained them. Method types are derived from the method name's
    final component (``Get*``, ``List*``, ``Create*`` and so on).
    """
    docs = documents(source)
    groups = _collect_grouped(docs, ("entries", "Entries", "logs", "records", "events", "value"))
    _fallback(docs, groups, {"entries": ("protoPayload", "logName", "insertId")})
    seen: set[int] = set()
    events: list[dict[str, Any]] = []
    for items in groups.values():
        for item in items:
            if id(item) in seen:
                continue
            seen.add(id(item))
            payload = item.get("protoPayload") or {}
            if not isinstance(payload, Mapping):
                payload = {}
            method = _text__w3_09b(_first(payload, "methodName", "method"))
            if method is None:
                continue
            final = method.rsplit(".", 1)[-1]
            method_type = next(
                (verb for verb in (
                    "Batch", "Create", "Delete", "Update", "Get", "List", "Set",
                    "Add", "Remove", "Patch", "Start", "Stop", "Enable", "Disable",
                ) if final.lower().startswith(verb.lower())),
                "other",
            )
            auth = payload.get("authenticationInfo") or {}
            if not isinstance(auth, Mapping):
                auth = {}
            events.append({
                "timestamp": _text__w3_09b(item.get("timestamp")),
                "service": _text__w3_09b(_first(payload, "serviceName", "service")) or "unknown",
                "method": method,
                "method_type": method_type,
                "resource": _text__w3_09b(_first(payload, "resourceName", "resource")) or "unknown",
                "severity": _text__w3_09b(item.get("severity")),
                "principal_present": _text__w3_09b(auth.get("principalEmail")) is not None,
            })
    events.sort(key=lambda x: ((x["timestamp"] or ""), x["method"], x["resource"]))

    by_method: dict[str, dict[str, Any]] = {}
    by_type: Counter[str] = Counter()
    for event in events:
        entry = by_method.setdefault(event["method"], {"count": 0, "services": set(), "resources": set(), "types": set()})
        entry["count"] += 1
        entry["services"].add(event["service"])
        entry["resources"].add(event["resource"])
        entry["types"].add(event["method_type"])
        by_type[event["method_type"]] += 1
    method_report = {
        name: {
            "count": value["count"],
            "services": sorted(value["services"]),
            "resources": sorted(value["resources"]),
            "types": sorted(value["types"]),
        }
        for name, value in sorted(by_method.items())
    }
    return {
        "events": events,
        "by_method": method_report,
        "by_method_type": {key: by_type[key] for key in sorted(by_type)},
        "summary": {
            "total": len(events),
            "methods": len(by_method),
            "principals_present": sum(1 for event in events if event["principal_present"]),
        },
    }

def analyze_gcp_iam_bindings(source: Any, *, scope: str | None = None) -> dict[str, Any]:
    """G-0430: list GCP IAM bindings and expand documented role inheritance.

    Only the primitive-role hierarchy documented by GCP (Owner -> Editor ->
    Viewer) is expanded. Custom roles are kept exactly as declared; an export
    that states ``inheritsFrom`` on a role object is honoured as a declared
    fact. Nothing is looked up at runtime.
    """
    docs = documents(source)
    groups = _collect_grouped(docs, ("bindings", "Bindings", "iamPolicy", "policy", "policies"))
    raw: list[Mapping[str, Any]] = []
    for key, items in groups.items():
        for item in items:
            if key.lower() in ("bindings",):
                raw.append(item)
            elif "bindings" in item:
                value = item["bindings"]
                if isinstance(value, list):
                    raw.extend(element for element in value if isinstance(element, Mapping))
    for doc in docs:
        if isinstance(doc, Mapping) and "role" in doc and "members" in doc:
            raw.append(doc)

    seen: set[int] = set()
    bindings: list[dict[str, Any]] = []
    per_member: dict[str, dict[str, set[str]]] = {}
    for item in raw:
        if id(item) in seen:
            continue
        seen.add(id(item))
        role_obj = item.get("role")
        role = _text__w3_09b(role_obj) if not isinstance(role_obj, Mapping) else _text__w3_09b(role_obj.get("name"))
        if role is None:
            continue
        members = _sort_strings(_text_list(item.get("members")))
        inherited = list(_GCP_ROLE_INHERITANCE.get(role, ()))
        if isinstance(role_obj, Mapping):
            inherited.extend(text for text in _text_list(role_obj.get("inheritsFrom")))
        implied = _sort_strings(inherited)
        condition = deepcopy(item.get("condition")) if isinstance(item.get("condition"), Mapping) else None
        bindings.append({
            "scope": scope,
            "role": role,
            "members": members,
            "condition": condition,
            "implied_roles": implied,
        })
        for member in members:
            record = per_member.setdefault(member, {"direct_roles": set(), "implied_roles": set()})
            record["direct_roles"].add(role)
            record["implied_roles"].update(implied)
    bindings.sort(key=lambda x: (x["role"], ",".join(x["members"])))
    members_report = {
        member: {
            "roles": sorted(value["direct_roles"] | value["implied_roles"]),
            "direct_roles": sorted(value["direct_roles"]),
            "inherited_roles": sorted(value["implied_roles"]),
        }
        for member, value in sorted(per_member.items())
    }
    return {
        "bindings": bindings,
        "by_member": members_report,
        "summary": {
            "bindings": len(bindings),
            "members": len(members_report),
            "inherited_roles": sum(1 for item in bindings if item["implied_roles"]),
        },
    }

def inactive_gcp_service_accounts(
    source: Any,
    *,
    reference_date: str | date | datetime | None = None,
    threshold_days: int = 90,
) -> dict[str, Any]:
    """G-0431: flag stale service accounts only when usage recency was exported.

    An account with no ``lastUsedTime``-style metric gets ``status: unknown``
    and is never listed as inactive. ``reference_date`` makes reports
    reproducible; by default today's UTC date is used.
    """
    if isinstance(threshold_days, bool) or not isinstance(threshold_days, int) or threshold_days < 0:
        raise ValidationError("threshold_days must be a non-negative integer")
    if reference_date is None:
        today = datetime.now(timezone.utc).date()
    elif isinstance(reference_date, datetime):
        today = reference_date.date()
    elif isinstance(reference_date, date):
        today = reference_date
    else:
        text = _text__w3_09b(reference_date)
        parsed = _iso_date(text)
        if parsed is None:
            raise ValidationError("reference_date must be an ISO-8601 date")
        today = parsed

    docs = documents(source)
    groups = _collect_grouped(
        docs,
        ("serviceAccounts", "ServiceAccounts", "accounts", "value",
         "serviceAccountLastUsed", "lastUsedTimes", "usage", "lastUsed"),
    )
    _fallback(docs, groups, {
        "serviceAccounts": ("uniqueId", "disabled", "displayName"),
        "serviceAccountLastUsed": ("lastUsedTime", "serviceAccountEmail"),
    })
    accounts: list[dict[str, Any]] = []
    metrics: list[Mapping[str, Any]] = []
    for item in groups["serviceAccounts"] + groups["ServiceAccounts"] + groups["accounts"] + groups["value"]:
        email = _text__w3_09b(_first(item, "email", "name"))
        if email and ("uniqueId" in item or "disabled" in item or "accountId" in item or "@" in email):
            accounts.append(item)
    for key in ("serviceAccountLastUsed", "lastUsedTimes", "usage", "lastUsed"):
        for item in groups[key]:
            if _text__w3_09b(_first(item, "serviceAccountEmail", "email", "name", "accountId")):
                metrics.append(item)

    def metric_for(account: Mapping[str, Any]) -> str | None:
        email = _text__w3_09b(account.get("email"))
        uid = _text__w3_09b(account.get("uniqueId"))
        raw: Any = _first(account, "lastUsedTime", "lastUsed", "lastAuthenticatedTime")
        for metric in metrics:
            candidate = _text__w3_09b(_first(metric, "serviceAccountEmail", "email", "accountId"))
            if email and candidate and candidate.lower() == email.lower():
                raw = _first(metric, "lastUsedTime", "lastUsed", "lastAuthenticatedTime")
                break
            candidate_id = _text__w3_09b(_first(metric, "serviceAccountUniqueId", "uniqueId"))
            if uid and candidate_id and candidate_id == uid:
                raw = _first(metric, "lastUsedTime", "lastUsed", "lastAuthenticatedTime")
                break
        return _text__w3_09b(raw)

    result: list[dict[str, Any]] = []
    for account in accounts:
        identifier = _text__w3_09b(account.get("email")) or _text__w3_09b(account.get("uniqueId")) or "unknown"
        last_used = metric_for(account)
        used = _iso_date(last_used)
        if used is None:
            status = "unknown"
            days = None
        else:
            days = (today - used).days
            if days < 0:
                status = "unknown"
            else:
                status = "inactive" if days >= threshold_days else "active"
        result.append({
            "email": _text__w3_09b(account.get("email")),
            "unique_id": _text__w3_09b(account.get("uniqueId")),
            "display_name": _text__w3_09b(account.get("displayName")),
            "disabled": account.get("disabled") if isinstance(account.get("disabled"), bool) else None,
            "last_used": last_used if used is not None else None,
            "days_since_use": days,
            "status": status,
        })
    result.sort(key=lambda x: (x["email"] or "", x["unique_id"] or ""))
    return {
        "accounts": result,
        "inactive": [item for item in result if item["status"] == "inactive"],
        "summary": {
            "total": len(result),
            "inactive": sum(1 for item in result if item["status"] == "inactive"),
            "active": sum(1 for item in result if item["status"] == "active"),
            "unknown": sum(1 for item in result if item["status"] == "unknown"),
            "reference_date": today.isoformat(),
            "threshold_days": threshold_days,
        },
    }

def _org_policy_scope(item: Mapping[str, Any], index: int) -> str:
    for key in ("projectId", "folderId", "organizationId", "scope", "parent", "name", "id"):
        text = _text__w3_09b(item.get(key))
        if text:
            return text
    return f"scope-{index}"

def _org_policy_value(item: Mapping[str, Any]) -> dict[str, Any]:
    boolean = item.get("booleanPolicy") or {}
    listing = item.get("listPolicy") or {}
    if not isinstance(boolean, Mapping):
        boolean = {}
    if not isinstance(listing, Mapping):
        listing = {}
    return {
        "enforced": boolean.get("enforced") if isinstance(boolean.get("enforced"), bool) else None,
        "allowed_values": _sort_strings(_text_list(listing.get("allowedValues"))),
        "denied_values": _sort_strings(_text_list(listing.get("deniedValues"))),
        "all_values": _text__w3_09b(listing.get("allValues")),
        "inherit_from_parent": item.get("inheritFromParent") if isinstance(item.get("inheritFromParent"), bool) else None,
        "restore_default": item.get("restoreDefault") if isinstance(item.get("restoreDefault"), bool) else None,
    }

def compare_org_policies(source: Any) -> dict[str, Any]:
    """G-0432: compare exported Organization Policies across scopes.

    Each scope contributes its declared constraint settings; variants of the
    same constraint become ``differences``. Scope labels come from the export
    (``projectId``, ``folderId``, ``name``, ...) and are never invented.
    """
    docs = documents(source)
    by_constraint: dict[str, dict[str, Any]] = {}
    for doc in docs:
        scopes: list[tuple[str, list[Mapping[str, Any]]]] = []
        if isinstance(doc, Mapping):
            raw_policies: Any = _first(doc, "policies", "orgPolicies", "constraints")
            if isinstance(raw_policies, Mapping):
                raw_policies = [raw_policies]
            if isinstance(raw_policies, list):
                scopes.append((_org_policy_scope(doc, 0), [p for p in raw_policies if isinstance(p, Mapping)]))
            elif "constraint" in doc:
                scopes.append((_org_policy_scope(doc, 0), [doc]))
            elif isinstance(doc.get("items"), list):
                for index, child in enumerate(doc["items"]):
                    if isinstance(child, Mapping):
                        value = _first(child, "policies", "orgPolicies")
                        if isinstance(value, list):
                            scopes.append((_org_policy_scope(child, index), [p for p in value if isinstance(p, Mapping)]))
        for label, policies in scopes:
            for policy in policies:
                constraint = _text__w3_09b(_first(policy, "constraint", "name"))
                if constraint is None:
                    continue
                entry = by_constraint.setdefault(constraint, {})
                if label in entry:
                    continue
                entry[label] = _org_policy_value(policy)

    report: dict[str, Any] = {}
    differences: list[dict[str, Any]] = []
    for constraint in sorted(by_constraint):
        scopes_report = {
            label: by_constraint[constraint][label] for label in sorted(by_constraint[constraint])
        }
        variants: dict[str, list[str]] = {}
        for label, value in scopes_report.items():
            variants.setdefault(json.dumps(_sorted_json(value), sort_keys=True), []).append(label)
        report[constraint] = {
            "scopes": scopes_report,
            "variant_count": len(variants),
            "divergent": len(variants) > 1,
        }
        if len(variants) > 1:
            differences.append({
                "constraint": constraint,
                "variants": [
                    {"scopes": sorted(labels), "setting": json.loads(encoded)}
                    for encoded, labels in sorted(variants.items())
                ],
            })
    return {
        "by_constraint": report,
        "differences": differences,
        "summary": {
            "constraints": len(report),
            "divergent_constraints": len(differences),
        },
    }

def inventory_gcp_firewall(source: Any) -> dict[str, Any]:
    """G-0433: inventory GCP VPC firewall rules, priorities and broad scopes."""
    docs = documents(source)
    groups = _collect_grouped(docs, ("firewalls", "Firewalls", "rules", "items"))
    _fallback(docs, groups, {"firewalls": ("direction", "action", "priority", "sourceRanges")})
    seen: set[int] = set()
    rules: list[dict[str, Any]] = []
    for items in groups.values():
        for item in items:
            if id(item) in seen:
                continue
            seen.add(id(item))
            if not _text__w3_09b(_first(item, "name", "Name")) or "direction" not in item:
                continue
            priority = item.get("priority")
            if isinstance(priority, str) and priority.isdigit():
                priority = int(priority)
            protocols: set[str] = set()
            ports: set[str] = set()
            for key in ("allowed", "denied"):
                for entry in item.get(key) or []:
                    if isinstance(entry, Mapping):
                        protocol = _text__w3_09b(entry.get("IPProtocol"))
                        if protocol:
                            protocols.add(protocol)
                        ports.update(_text_list(entry.get("ports")))
            sources = _sort_strings(_text_list(item.get("sourceRanges")))
            destinations = _sort_strings(_text_list(item.get("destinationRanges")))
            direction = _text__w3_09b(item.get("direction")) or "unknown"
            action = _text__w3_09b(item.get("action")) or "unknown"
            flags: list[str] = []
            from_any = any(value.lower() in _INTERNET_PREFIXES for value in sources)
            all_ports = any(value.lower() in _ALL_PORTS for value in ports) or "all" in protocols
            if from_any:
                flags.append("source_any")
            if all_ports:
                flags.append("all_ports")
            if direction.upper() == "INGRESS" and action.lower() == "allow" and from_any:
                if all_ports or any(port in _SENSITIVE_PORTS__w3_09b for port in ports):
                    flags.append("broad_ingress_allow")
            if isinstance(priority, int) and priority <= 100:
                flags.append("evaluated_early")
            if item.get("disabled") is True:
                flags.append("disabled")
            rules.append({
                "name": _text__w3_09b(item.get("name")),
                "id": _text__w3_09b(item.get("id")),
                "network": _resource_tail(item.get("network")),
                "direction": direction,
                "action": action,
                "priority": priority if isinstance(priority, int) else None,
                "disabled": item.get("disabled") if isinstance(item.get("disabled"), bool) else None,
                "source_ranges": sources,
                "destination_ranges": destinations,
                "source_tags": _sort_strings(_text_list(item.get("sourceTags"))),
                "target_tags": _sort_strings(_text_list(item.get("targetTags"))),
                "protocols": sorted(protocols),
                "ports": sorted(ports),
                "review_flags": _sort_strings(flags),
            })
    rules.sort(key=lambda x: (
        x["network"] or "", x["priority"] if x["priority"] is not None else 1 << 30, x["name"] or "",
    ))
    return {
        "rules": rules,
        "findings": [
            f"{item['name'] or '?'}: {flag}" for item in rules for flag in item["review_flags"]
        ],
        "summary": {
            "total": len(rules),
            "allow": sum(1 for item in rules if item["action"].lower() == "allow"),
            "broad_ingress_allow": sum(1 for item in rules if "broad_ingress_allow" in item["review_flags"]),
        },
    }

def analyze_cloud_storage_iam(source: Any) -> dict[str, Any]:
    """G-0434: review exported bucket IAM bindings and uniform bucket-level access."""
    docs = documents(source)
    groups = _collect_grouped(docs, ("buckets", "Buckets", "items"))
    _fallback(docs, groups, {"buckets": ("iamConfiguration", "storageClass", "acl", "location")})
    seen: set[int] = set()
    buckets: list[dict[str, Any]] = []
    for items in groups.values():
        for item in items:
            if id(item) in seen:
                continue
            seen.add(id(item))
            name = _text__w3_09b(_first(item, "name", "Name", "id"))
            if name is None:
                continue
            uniform = item.get("iamConfiguration") or {}
            if not isinstance(uniform, Mapping):
                uniform = {}
            access = uniform.get("uniformBucketLevelAccess") or {}
            if not isinstance(access, Mapping):
                access = {}
            enabled = access.get("enabled") if isinstance(access.get("enabled"), bool) else None
            policy = item.get("iamPolicy") or {}
            if not isinstance(policy, Mapping):
                policy = {}
            raw_bindings = _first(policy, "bindings", "Bindings") or item.get("bindings") or []
            if isinstance(raw_bindings, Mapping):
                raw_bindings = [raw_bindings]
            bindings: list[dict[str, Any]] = []
            public: set[str] = set()
            for binding in raw_bindings if isinstance(raw_bindings, list) else []:
                if not isinstance(binding, Mapping):
                    continue
                members = _sort_strings(_text_list(binding.get("members")))
                public.update(member for member in members if member.lower() in ("allusers", "allauthenticatedusers"))
                bindings.append({
                    "role": _text__w3_09b(binding.get("role")),
                    "members": members,
                    "condition": deepcopy(binding.get("condition")) if isinstance(binding.get("condition"), Mapping) else None,
                })
            bindings.sort(key=lambda x: ((x["role"] or ""), ",".join(x["members"])))
            acl = item.get("acl") or item.get("defaultObjectAcl") or []
            flags: list[str] = []
            if enabled is True:
                flags.append("uniform_bucket_level_access_enabled")
                if acl:
                    flags.append("acl_present_but_ignored")
            elif enabled is False:
                flags.append("uniform_bucket_level_access_disabled")
                if acl:
                    flags.append("legacy_acl_entries")
            else:
                flags.append("uniform_bucket_level_access_unknown")
            if public:
                flags.append("public_binding")
            buckets.append({
                "name": name,
                "location": _text__w3_09b(item.get("location")),
                "storage_class": _text__w3_09b(item.get("storageClass")),
                "uniform_bucket_level_access": enabled,
                "bindings": bindings,
                "public_members": sorted(public),
                "acl_entries": len(acl) if isinstance(acl, list) else None,
                "review_flags": _sort_strings(flags),
            })
    buckets.sort(key=lambda x: x["name"])
    return {
        "buckets": buckets,
        "public_buckets": [item["name"] for item in buckets if item["public_members"]],
        "findings": [
            f"{item['name']}: {flag}" for item in buckets for flag in item["review_flags"]
        ],
        "summary": {
            "total": len(buckets),
            "uniform_enabled": sum(1 for item in buckets if item["uniform_bucket_level_access"] is True),
            "uniform_disabled": sum(1 for item in buckets if item["uniform_bucket_level_access"] is False),
            "public": sum(1 for item in buckets if item["public_members"]),
        },
    }

_MAX_ITEMS__w3_09c = 100_000

_MAX_UNWRAP = 4

_MAX_BUCKETS = 5_000

_MAX_QUERY_RESULTS = 50_000

_GZIP_MAGIC = b"\x1f\x8b"

_REMOTE_SCHEME = re.compile(r"^[A-Za-z][A-Za-z0-9+.\-]*://")

_UNKNOWN = "unknown"

_TIME_KEYS = ("time", "eventTime", "timestamp", "datetime", "date", "@timestamp")

_SERVICE_KEYS = ("eventSource", "serviceName", "service", "source", "awsService", "providerService")

_OPERATION_KEYS = ("eventName", "action", "operation", "methodName", "operationName")

_ACCOUNT_KEYS = ("accountId", "awsAccountId", "account", "subscriptionId", "tenantId", "orgId")

_PROJECT_KEYS = ("projectId", "project", "gcpProjectId", "project_id")

_REGION_KEYS = ("region", "regionName", "awsRegion", "googleCloudRegion", "location", "regionId")

_COMPARTMENT_KEYS = ("compartmentId", "compartmentName", "compartment", "compartment_id")

_ID_KEYS = ("id", "resourceId", "arn", "ocid", "eventId", "eventID", "requestId", "name", "resourceName")

_TYPE_KEYS = ("resourceType", "type", "service", "eventSource", "eventName")

_PROVENANCE_KEYS = ("source", "origin", "provenance", "export", "sourceFile", "exportFile", "file", "path")

_OCI_EVENT_MARKERS = frozenset({
    "compartmentId", "compartmentName", "eventName", "action", "actorName",
    "actorPrincipalName", "requestId", "resourceName", "source", "time",
})

_OCI_POLICY_VERBS = frozenset({"inspect", "read", "use", "manage"})

_CIS_PROFILE_NAMES = {
    "aws": "CIS AWS Foundations Benchmark v1.5.0",
    "azure": "CIS Microsoft Azure Foundations Benchmark v2.0.0",
    "gcp": "CIS Google Cloud Platform Foundation Benchmark v2.0.0",
    "oci": "CIS Oracle Cloud Infrastructure Benchmark v1.2.0",
    "generic": "CIS Controls v8",
}


# Deliberately curated and heuristic.  A match is a suggestion for review, not
# an assertion that the benchmark control is violated; versions are explicit.
_CIS_RULES: tuple[dict[str, Any], ...] = (
    {"provider": "generic", "control": "8", "title": "Audit Log Management",
     "keywords": ("audit log", "logging disabled", "log retention", "cloudtrail", "activity log")},
    {"provider": "generic", "control": "5", "title": "Account Management",
     "keywords": ("root account", "service account key", "mfa", "multi-factor", "access key")},
    {"provider": "generic", "control": "6", "title": "Access Control Management",
     "keywords": ("iam policy", "public access", "overly permissive", "wildcard permission")},
    {"provider": "generic", "control": "13", "title": "Network Monitoring and Defense",
     "keywords": ("security group", "firewall", "0.0.0.0/0", "open port", "public ip")},
    {"provider": "aws", "control": "1.4", "title": "MFA for IAM users with console password",
     "keywords": ("mfa", "multi-factor", "console password")},
    {"provider": "aws", "control": "1.5", "title": "Rotate access keys regularly",
     "keywords": ("access key", "key rotation", "credential rotation")},
    {"provider": "aws", "control": "2.1", "title": "CloudTrail enabled in all regions",
     "keywords": ("cloudtrail", "all regions", "audit logging disabled")},
    {"provider": "aws", "control": "2.2", "title": "CloudTrail log file validation enabled",
     "keywords": ("log file validation", "log integrity")},
    {"provider": "aws", "control": "4.1", "title": "No unrestricted ingress in security groups",
     "keywords": ("security group", "0.0.0.0/0", "ingress", "port 22", "port 3389")},
    {"provider": "aws", "control": "5.1", "title": "KMS key rotation enabled",
     "keywords": ("kms", "key rotation", "encryption key")},
    {"provider": "azure", "control": "3.1", "title": "Activity log and diagnostic settings retained",
     "keywords": ("activity log", "diagnostic setting", "log retention", "audit log")},
    {"provider": "azure", "control": "4.1", "title": "Blob public access restricted",
     "keywords": ("blob public access", "public access", "storage account")},
    {"provider": "gcp", "control": "2.1", "title": "Cloud Audit Logging enabled",
     "keywords": ("audit log", "audit config", "cloud audit", "data_read", "data_write")},
    {"provider": "gcp", "control": "4.1", "title": "Default network restricted",
     "keywords": ("default network", "firewall rule", "vpc", "0.0.0.0/0")},
    {"provider": "gcp", "control": "5.1", "title": "Encryption key rotation enabled",
     "keywords": ("kms", "key rotation", "encryption key")},
    {"provider": "oci", "control": "2.1", "title": "Audit service enabled for the tenancy",
     "keywords": ("audit", "audit log", "compartment")},
    {"provider": "oci", "control": "3.1", "title": "IAM policies restrict broad access",
     "keywords": ("iam policy", "manage all-resources", "tenancy", "wildcard permission")},
)


# G-0450: documentation only.  These are the read APIs an operator would have
# to wire up (with their own credentials and consent) in a *future* integration.
REQUIRED_CLOUD_APIS: tuple[dict[str, Any], ...] = (
    {"provider": "aws", "api": "CloudTrail LookupEvents / DescribeTrails",
     "purpose": "audit trail export and trail coverage", "access": "read-only"},
    {"provider": "aws", "api": "IAM GetAccountAuthorizationDetails / ListPolicies / GetPolicyVersion",
     "purpose": "IAM policy and auditConfig review", "access": "read-only"},
    {"provider": "aws", "api": "Config ListDiscoveredResources / DescribeConfigRules",
     "purpose": "inventory snapshots and baseline comparison", "access": "read-only"},
    {"provider": "aws", "api": "SecurityHub GetFindings / AccessAnalyzer ListFindings",
     "purpose": "CSPM finding import", "access": "read-only"},
    {"provider": "azure", "api": "Activity Logs REST API / Monitor Diagnostic Settings",
     "purpose": "operator and platform audit events", "access": "read-only"},
    {"provider": "azure", "api": "Resource Graph query / Policy states / Defender for Cloud sub-assessments",
     "purpose": "inventory and findings", "access": "read-only"},
    {"provider": "gcp", "api": "Cloud Logging entries.list (Cloud Audit Logs)",
     "purpose": "admin and data audit events", "access": "read-only"},
    {"provider": "gcp", "api": "Cloud Asset Inventory assets.list / IAM getIamPolicy / Org Policy API",
     "purpose": "inventory and audit-log configuration", "access": "read-only"},
    {"provider": "gcp", "api": "Security Command Center findings.list",
     "purpose": "CSPM finding import", "access": "read-only"},
    {"provider": "oci", "api": "Audit listEvents / IAM listPolicies / Resource Search / Cloud Guard listFindings",
     "purpose": "audit events, policies, inventory and findings", "access": "read-only"},
)



# ---------------------------------------------------------------------------
# Small, shared helpers
# ---------------------------------------------------------------------------

def _label(value: Any, default: str = _UNKNOWN) -> str:
    """Return a short printable label without guessing at missing data."""
    if isinstance(value, str):
        text = value.strip()
        return text or default
    if isinstance(value, bool) or value is None:
        return default
    if isinstance(value, int):
        return str(value)
    return default

def _first__w3_09c(mapping: Any, keys: Iterable[str], default: Any = None) -> Any:
    if not isinstance(mapping, Mapping):
        return default
    for key in keys:
        if key in mapping and mapping[key] is not None and mapping[key] != "":
            return mapping[key]
    return default

def _text_list__w3_09c(value: Any) -> list[str]:
    """Flatten a scalar/list of strings, dropping blanks and duplicates."""
    if isinstance(value, str):
        values: Iterable[Any] = (value,)
    elif isinstance(value, (set, frozenset)):
        values = sorted(value, key=lambda item: str(item))
    elif isinstance(value, (list, tuple)):
        values = value
    else:
        return []
    result: list[str] = []
    for item in values:
        if isinstance(item, str) and item.strip() and item not in result:
            result.append(item.strip())
    return result

def _positive_int(value: Any, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ValidationError(f"{label} must be a positive integer")
    return value

def _provider_name(value: Any) -> str:
    text = _label(value).lower()
    for name in ("aws", "amazon", "azure", "gcp", "google", "oci", "oracle"):
        if name in text:
            return {"amazon": "aws", "google": "gcp", "oracle": "oci"}.get(name, name)
    return _UNKNOWN

def _parse_time__w3_09c(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if isinstance(value, date):
        return datetime(value.year, value.month, value.day, tzinfo=timezone.utc)
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip().replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)

def _parse_boundary(value: Any, label: str) -> datetime | None:
    if value is None:
        return None
    parsed = _parse_time__w3_09c(value)
    if parsed is None:
        raise ValidationError(f"{label} must be an ISO-8601 date or timestamp")
    return parsed

def _record_time(record: Mapping[str, Any]) -> datetime | None:
    """First parseable timestamp among the documented aliases."""
    for key in _TIME_KEYS:
        value = record.get(key)
        if isinstance(value, (str, datetime, date)):
            parsed = _parse_time__w3_09c(value)
            if parsed is not None:
                return parsed
    return None

def _read_json_file(path_text: str) -> Any:
    if _REMOTE_SCHEME.match(path_text) or path_text.startswith("\\\\") or path_text.startswith("//"):
        raise ValidationError(f"only local export files are accepted: {path_text}")
    path = Path(path_text)
    if path.is_symlink() or not path.is_file():
        raise ValidationError(f"export file not found or is a symbolic link: {path_text}")
    raw = path.read_bytes()
    if len(raw) > _MAX_JSON_BYTES:
        raise ValidationError(f"export file too large ({len(raw)} bytes): {path_text}")
    if raw[:2] == _GZIP_MAGIC:
        try:
            with gzip.GzipFile(fileobj=io.BytesIO(raw)) as handle:
                raw = handle.read(_MAX_JSON_BYTES + 1)
        except (OSError, EOFError, zlib.error) as exc:
            raise ValidationError(f"cannot decompress export {path_text}: {exc}") from exc
        if len(raw) > _MAX_JSON_BYTES:
            raise ValidationError(f"decompressed export too large: {path_text}")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValidationError(f"export is not UTF-8: {path_text}") from exc
    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValidationError(f"invalid JSON in {path_text}: {exc}") from exc

def _coerce_source(source: Any) -> tuple[Any, str | None]:
    if isinstance(source, (str, os.PathLike)):
        text = os.fspath(source)
        return _read_json_file(text), text
    return source, None

def _unwrap(data: Any, wrappers: Iterable[str]) -> Any:
    for _ in range(_MAX_UNWRAP):
        if not isinstance(data, Mapping):
            break
        for key in wrappers:
            if key in data:
                data = data[key]
                break
        else:
            break
    return data

def _record_items(data: Any, wrappers: Iterable[str] = ("records", "events", "items", "findings", "results", "data")) -> list[Any]:
    items = _unwrap(data, wrappers)
    if isinstance(items, Mapping):
        items = [items]
    if not isinstance(items, (list, tuple)):
        raise ValidationError("expected a list of records or a documented JSON wrapper")
    if len(items) > _MAX_ITEMS__w3_09c:
        raise ValidationError(f"too many records (limit {_MAX_ITEMS__w3_09c})")
    return list(items)

def _descriptor(record: Any) -> dict[str, Any]:
    """Compact, non-destructive summary of a cloud record."""
    if not isinstance(record, Mapping):
        return {"id": _UNKNOWN, "type": _UNKNOWN, "provider": _UNKNOWN,
                "account": _UNKNOWN, "project": _UNKNOWN, "region": _UNKNOWN}
    return {
        "id": _label(_first__w3_09c(record, _ID_KEYS)),
        "type": _label(_first__w3_09c(record, _TYPE_KEYS)),
        "provider": _provider_name(_first__w3_09c(record, ("provider", "cloudProvider", "cloud"))),
        "account": _label(_first__w3_09c(record, _ACCOUNT_KEYS)),
        "project": _label(_first__w3_09c(record, _PROJECT_KEYS)),
        "region": _label(_first__w3_09c(record, _REGION_KEYS)),
    }

def _identity(record: Mapping[str, Any], key_fields: tuple[str, ...] | None = None) -> tuple[str, str]:
    """Return ``(key, basis)`` for inventory comparison."""
    if key_fields:
        parts = [_label(record.get(field)) for field in key_fields]
        if all(part != _UNKNOWN for part in parts):
            return json.dumps(parts, ensure_ascii=False), "explicit"
    parts = [
        _provider_name(_first__w3_09c(record, ("provider", "cloudProvider", "cloud"))),
        _label(_first__w3_09c(record, _ACCOUNT_KEYS)),
        _label(_first__w3_09c(record, _PROJECT_KEYS)),
        _label(_first__w3_09c(record, ("compartmentId", "compartmentName"))),
        _label(_first__w3_09c(record, _REGION_KEYS)),
        _label(_first__w3_09c(record, _ID_KEYS)),
    ]
    if parts[-1] != _UNKNOWN:
        return json.dumps(parts, ensure_ascii=False), "id"
    canonical = json.dumps(record, sort_keys=True, ensure_ascii=False, default=str)
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:24]
    return json.dumps([*parts[:-1], f"content:{digest}"], ensure_ascii=False), "content"

def _explain_change(record: Mapping[str, Any], verb: str) -> str:
    info = _descriptor(record)
    place = info["region"] if info["region"] != _UNKNOWN else (
        info["project"] if info["project"] != _UNKNOWN else (
            info["account"] if info["account"] != _UNKNOWN else "unspecified location"))
    text = (f"{verb}: {info['provider']} {info['type']} "
            f"{info['id'] if info['id'] != _UNKNOWN else '(no identifier)'} in {place}")
    if verb == "removed":
        text += "; absence in the newer export is not proof of deletion"
    elif verb == "added":
        text += "; not present in the older export (may be newly discovered)"
    return text



# ---------------------------------------------------------------------------
# G-0435 - GCP audit log coverage
# ---------------------------------------------------------------------------

_GCP_LOG_TYPES = ("ADMIN_READ", "DATA_READ", "DATA_WRITE")

def _policy_projects(data: Any) -> list[Any]:
    if isinstance(data, Mapping):
        if any(key in data for key in ("auditConfigs", "audit_configs", "bindings", "projectId")):
            return [data]
        for key in ("projects", "items", "data", "policies"):
            if key in data:
                items = data[key]
                return items if isinstance(items, (list, tuple)) else [items]
        return [data]
    if isinstance(data, (list, tuple)):
        return list(data)
    raise ValidationError("GCP export must be an IAM policy, a project record or a list of them")

def gcp_audit_log_coverage(source: Any, *, expected_services: Any = None) -> dict[str, Any]:
    """G-0435: report audit logging enabled per service in exported GCP projects.

    ``source`` is an exported IAM policy (``auditConfigs``), a project record,
    a list of those, or a local JSON/gzip path.  ``allServices`` log types are
    propagated as *inherited*; an explicit config is never conflated with an
    inherited one.  Expected services without a config are still returned.
    """
    data, origin = _coerce_source(source)
    projects = _policy_projects(data)
    if len(projects) > _MAX_ITEMS__w3_09c:
        raise ValidationError(f"too many projects (limit {_MAX_ITEMS__w3_09c})")
    expected = _text_list__w3_09c(expected_services)
    problems: list[str] = []
    reported: list[dict[str, Any]] = []

    for index, item in enumerate(projects):
        if not isinstance(item, Mapping):
            problems.append(f"project {index}: expected an object, got {type(item).__name__}")
            continue
        project = _label(_first__w3_09c(item, ("projectId", "project", "project_id")))
        configs = _first__w3_09c(item, ("auditConfigs", "audit_configs"), [])
        if configs is None:
            configs = []
        if not isinstance(configs, (list, tuple)):
            problems.append(f"project {project}: auditConfigs must be a list")
            configs = []
        if len(configs) > _MAX_ITEMS__w3_09c:
            raise ValidationError(f"project {project}: too many auditConfigs (limit {_MAX_ITEMS__w3_09c})")

        services: dict[str, dict[str, Any]] = {}
        all_types: list[str] = []
        for cfg_index, cfg in enumerate(configs):
            if not isinstance(cfg, Mapping):
                problems.append(f"project {project}: auditConfigs[{cfg_index}] is not an object")
                continue
            service = _label(_first__w3_09c(cfg, ("service", "serviceName")))
            entries = _first__w3_09c(cfg, ("auditLogConfigs", "audit_log_configs"), [])
            if not isinstance(entries, (list, tuple)):
                problems.append(f"project {project}/{service}: auditLogConfigs must be a list")
                entries = []
            log_types: list[str] = []
            exemptions: list[str] = []
            for entry in entries:
                if not isinstance(entry, Mapping):
                    problems.append(f"project {project}/{service}: invalid audit log config entry")
                    continue
                log_type = _label(_first__w3_09c(entry, ("logType", "log_type")))
                if log_type != _UNKNOWN:
                    if log_type not in _GCP_LOG_TYPES:
                        problems.append(f"project {project}/{service}: unrecognised logType {log_type!r}")
                    elif log_type not in log_types:
                        log_types.append(log_type)
                for member in _text_list__w3_09c(_first__w3_09c(entry, ("exemptions", "exemptedMembers"))):
                    if member not in exemptions:
                        exemptions.append(member)
            record = services.setdefault(service, {
                "service": service, "log_types": [], "exemptions": [],
                "explicit": True, "config_indices": [],
            })
            for log_type in log_types:
                if log_type not in record["log_types"]:
                    record["log_types"].append(log_type)
            for member in exemptions:
                if member not in record["exemptions"]:
                    record["exemptions"].append(member)
            record["config_indices"].append(cfg_index)
            if service == "allServices":
                for log_type in log_types:
                    if log_type not in all_types:
                        all_types.append(log_type)

        for service, record in services.items():
            inherited = [item for item in all_types if item not in record["log_types"]]
            record["inherited_log_types"] = sorted(inherited) if service != "allServices" else []
            record["effective_log_types"] = sorted(set(record["log_types"]) | set(inherited))
            record["enabled"] = bool(record["effective_log_types"])
            record["exempted_members_count"] = len(record["exemptions"])
            record.pop("config_indices")
        for service in expected:
            if service not in services:
                services[service] = {
                    "service": service, "log_types": [], "exemptions": [],
                    "explicit": False, "inherited_log_types": sorted(all_types),
                    "effective_log_types": sorted(all_types),
                    "enabled": bool(all_types), "exempted_members_count": 0,
                    "missing_explicit_config": True,
                }
                problems.append(f"project {project}: no explicit auditConfig for expected service {service}")
        if not configs:
            problems.append(f"project {project}: export contains no auditConfigs")
        entries_out = [services[key] for key in sorted(services)]
        reported.append({
            "project": project, "services": entries_out,
            "counts": {
                "services": len(entries_out),
                "enabled": sum(1 for item in entries_out if item["enabled"]),
                "not_enabled": sum(1 for item in entries_out if not item["enabled"]),
                "explicit": sum(1 for item in entries_out if item["explicit"]),
            },
            "all_services_log_types": sorted(all_types),
        })

    return {
        "source": origin, "projects": reported, "problems": problems,
        "counts": {
            "projects": len(reported),
            "services": sum(item["counts"]["services"] for item in reported),
            "enabled": sum(item["counts"]["enabled"] for item in reported),
            "not_enabled": sum(item["counts"]["not_enabled"] for item in reported),
        },
    }



# ---------------------------------------------------------------------------
# G-0436 - OCI Audit import and grouping
# ---------------------------------------------------------------------------

def load_oci_audit(source: Any) -> list[dict[str, Any]]:
    """G-0436: load OCI Audit events from a local JSON/gzip export or object."""
    data, _ = _coerce_source(source)
    items = _record_items(data, ("events", "Records", "records", "data", "items", "results", "payload"))
    events: list[dict[str, Any]] = []
    for item in items:
        if isinstance(item, Mapping) and any(key in item for key in _OCI_EVENT_MARKERS):
            events.append(deepcopy(dict(item)))
    if len(events) > _MAX_ITEMS__w3_09c:
        raise ValidationError(f"too many OCI audit events (limit {_MAX_ITEMS__w3_09c})")
    return events

def group_by_compartment(events: Iterable[Mapping[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    """Group OCI Audit events by compartment id (fallback: name, then unknown)."""
    groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for event in events:
        if not isinstance(event, Mapping):
            continue
        key = _label(_first__w3_09c(event, ("compartmentId", "compartmentName", "compartment")))
        groups[key].append(deepcopy(dict(event)))
    return {key: groups[key] for key in sorted(groups)}

def summarize_compartments(groups: Mapping[str, Iterable[Mapping[str, Any]]]) -> dict[str, Any]:
    """Counts and action frequencies for :func:`group_by_compartment` output."""
    compartments: list[dict[str, Any]] = []
    for key in sorted(groups):
        events = list(groups[key])
        actions = Counter(_label(_first__w3_09c(event, _OPERATION_KEYS)) for event in events)
        compartments.append({
            "compartment": key,
            "count": len(events),
            "ids": sorted({_label(_first__w3_09c(event, ("compartmentId", "compartment")))
                           for event in events} - {_UNKNOWN}),
            "names": sorted({_label(_first__w3_09c(event, ("compartmentName", "compartment")))
                             for event in events} - {_UNKNOWN}),
            "actions": dict(sorted(actions.items())),
        })
    return {"compartments": compartments,
            "counts": {"compartments": len(compartments),
                       "events": sum(item["count"] for item in compartments)}}



# ---------------------------------------------------------------------------
# G-0437 - OCI IAM policy analysis
# ---------------------------------------------------------------------------

_OCI_POLICY_RE = re.compile(
    r"^\s*allow\s+(?P<principal>.+?)\s+to\s+(?P<verbs>.+?)"
    r"(?:\s+in\s+(?P<location>.+?))?"
    r"(?:\s+where\s+(?P<condition>.+?))?\s*$",
    re.IGNORECASE,
)

_OCI_CONDITION_RE = re.compile(
    r"(?P<key>[A-Za-z_][A-Za-z0-9_.]*)\s*(?P<operator>!=|=|<=|>=|<|>)\s*"
    r"(?P<value>'[^']*'|\"[^\"]*\"|\S+)"
)

def _policy_statements(source: Any) -> list[tuple[str | None, str]]:
    if isinstance(source, str):
        return [(None, source)]
    if isinstance(source, Mapping):
        text = _first__w3_09c(source, ("statement", "text", "policyText", "policy_statement"))
        if isinstance(text, str):
            name = _label(_first__w3_09c(source, ("name", "displayName", "policyName")))
            return [(None if name == _UNKNOWN else name, text)]
        items = _unwrap(source, ("policies", "statements", "items", "data", "results"))
        if isinstance(items, (list, tuple, Mapping)):
            parsed = _policy_statements(items)
            owner = _label(_first__w3_09c(source, ("name", "displayName", "policyName")))
            if owner != _UNKNOWN:
                parsed = [(owner if name is None else name, text) for name, text in parsed]
            return parsed
        raise ValidationError("OCI policy export has no statements")
    if isinstance(source, (list, tuple)):
        result: list[tuple[str | None, str]] = []
        for item in source:
            result.extend(_policy_statements(item))
        return result
    raise ValidationError("OCI policy export must be text, an object or a list of statements")

def _oci_conditions(raw: str | None) -> list[dict[str, Any]]:
    if not raw:
        return []
    conditions: list[dict[str, Any]] = []
    for match in _OCI_CONDITION_RE.finditer(raw):
        conditions.append({
            "raw": match.group(0).strip(), "key": match.group("key"),
            "operator": match.group("operator"),
            "value": match.group("value").strip("'\""),
        })
    if not conditions:
        conditions.append({"raw": raw.strip(), "key": None, "operator": None, "value": None})
    return conditions

def analyze_oci_policy(source: Any, *, known_verbs: Any = None) -> dict[str, Any]:
    """G-0437: parse exported OCI policy statements into verbs/resources/conditions.

    Statements that cannot be parsed are kept with ``valid=False`` instead of
    being dropped.  ``manage all-resources in tenancy`` is flagged as broad;
    a ``where`` clause is never treated as an enforced control without review.
    """
    statements = _policy_statements(source)
    if len(statements) > _MAX_ITEMS__w3_09c:
        raise ValidationError(f"too many OCI policy statements (limit {_MAX_ITEMS__w3_09c})")
    verbs_universe = set(_text_list__w3_09c(known_verbs)) if known_verbs is not None else set(_OCI_POLICY_VERBS)
    parsed: list[dict[str, Any]] = []
    problems: list[str] = []

    for index, (policy_name, raw) in enumerate(statements):
        match = _OCI_POLICY_RE.match(raw)
        if not match:
            parsed.append({
                "index": index, "policy": policy_name, "raw": raw, "valid": False,
                "problem": "statement does not match 'allow <principal> to <verbs> <resources> [in <location>] [where <condition>]'",
                "principal": None, "verbs": [], "resources": [], "location": None,
                "location_type": None, "conditions": [], "flags": [],
            })
            problems.append(f"statement {index}: unparseable policy statement")
            continue
        verb_chunk = match.group("verbs").strip()
        tokens = [token.strip(" ,") for token in re.split(r"[\s,]+", verb_chunk) if token.strip(" ,")]
        verbs: list[str] = []
        resources: list[str] = []
        for token in tokens:
            lowered = token.lower()
            if lowered in verbs_universe and not resources:
                if token not in verbs:
                    verbs.append(token)
            elif lowered in verbs_universe and resources:
                # A verb after the resource name, e.g. "buckets read" - keep it.
                if token not in verbs:
                    verbs.append(token)
            elif not verbs:
                verbs.append(token)
                problems.append(f"statement {index}: unrecognised verb {token!r}")
            elif token not in resources:
                resources.append(token)
        location = match.group("location")
        condition_raw = match.group("condition")
        if location and location.lower().startswith("compartment"):
            location_type = "compartment"
        elif location and location.strip().lower() == "tenancy":
            location_type = "tenancy"
        elif location:
            location_type = "other"
        else:
            location_type = None
        flags: list[str] = []
        if any(verb.lower() == "manage" for verb in verbs) and (
            any(resource in ("all-resources", "*") for resource in resources)
        ) and location_type == "tenancy":
            flags.append("broad_manage_all_resources_in_tenancy")
        if condition_raw:
            flags.append("has_condition")
        parsed.append({
            "index": index, "policy": policy_name, "raw": raw, "valid": True,
            "problem": None, "principal": match.group("principal").strip(),
            "verbs": verbs, "resources": resources,
            "location": location.strip() if location else None,
            "location_type": location_type,
            "conditions": _oci_conditions(condition_raw), "flags": flags,
        })

    return {
        "statements": parsed,
        "counts": {
            "statements": len(parsed),
            "valid": sum(1 for item in parsed if item["valid"]),
            "invalid": sum(1 for item in parsed if not item["valid"]),
            "with_conditions": sum(1 for item in parsed if item["conditions"]),
            "broad": sum(1 for item in parsed if "broad_manage_all_resources_in_tenancy" in item["flags"]),
        },
        "problems": problems,
    }



# ---------------------------------------------------------------------------
# G-0438 - region catalogue
# ---------------------------------------------------------------------------

def catalog_resources_by_region(source: Any, *, provider: Any = None) -> dict[str, Any]:
    """G-0438: catalogue exported resources by their declared region."""
    data, origin = _coerce_source(source)
    items = _record_items(data, ("resources", "items", "assets", "records", "results", "data"))
    regions: dict[str, dict[str, Any]] = {}
    problems: list[str] = []
    specified = 0

    for index, item in enumerate(items):
        if not isinstance(item, Mapping):
            problems.append(f"resource {index}: expected an object, skipped")
            continue
        field = next((key for key in _REGION_KEYS
                      if isinstance(item.get(key), str) and item[key].strip()), None)
        region = _label(item.get(field)) if field else _UNKNOWN
        key = region.casefold()
        bucket = regions.setdefault(key, {
            "region": region if field else _UNKNOWN,
            "spellings": set(), "count": 0, "by_type": Counter(),
            "by_provider": Counter(), "resources": [],
        })
        if field:
            specified += 1
            bucket["spellings"].add(region)
        info = _descriptor(item)
        if provider is not None and info["provider"] == _UNKNOWN:
            info["provider"] = _provider_name(provider)
        info["region_field"] = field
        bucket["count"] += 1
        bucket["by_type"][info["type"]] += 1
        bucket["by_provider"][info["provider"]] += 1
        bucket["resources"].append(info)

    for bucket in regions.values():
        bucket["spellings"] = sorted(bucket["spellings"])
        bucket["by_type"] = dict(sorted(bucket["by_type"].items()))
        bucket["by_provider"] = dict(sorted(bucket["by_provider"].items()))
    ordered = [regions[key] for key in sorted(regions)]
    return {
        "source": origin,
        "regions": ordered,
        "counts": {
            "resources": sum(item["count"] for item in ordered),
            "with_region": specified,
            "without_region": sum(item["count"] for item in ordered) - specified,
            "regions": len(ordered),
        },
        "problems": problems,
    }



# ---------------------------------------------------------------------------
# G-0439 - inventory comparison
# ---------------------------------------------------------------------------

def compare_inventories(
    before: Any,
    after: Any,
    *,
    key_fields: Any = None,
) -> dict[str, Any]:
    """G-0439: compare two exported inventories and explain additions/removals.

    ``key_fields`` may override the default identity (provider, account,
    project, compartment, region, id).  Records without an identifier are
    compared by a content digest; this is reported as a problem, not hidden.
    """
    fields = tuple(_text_list__w3_09c(key_fields))
    old_data, old_origin = _coerce_source(before)
    new_data, new_origin = _coerce_source(after)
    old_items = _record_items(old_data, ("resources", "items", "assets", "records", "results", "data"))
    new_items = _record_items(new_data, ("resources", "items", "assets", "records", "results", "data"))
    problems: list[str] = []

    def index(items: list[Any], label: str) -> dict[str, dict[str, Any]]:
        result: dict[str, dict[str, Any]] = {}
        for position, item in enumerate(items):
            if not isinstance(item, Mapping):
                problems.append(f"{label}: item {position} is not an object, skipped")
                continue
            key, basis = _identity(item, fields or None)
            if basis == "content":
                problems.append(f"{label}: item {position} has no identifier; compared by content digest")
            if key in result:
                problems.append(f"{label}: duplicate identity at items {result[key]['_position']} and {position}")
                continue
            result[key] = {"_position": position, "_basis": basis, "record": deepcopy(dict(item))}
        return result

    old = index(old_items, "older inventory")
    new = index(new_items, "newer inventory")
    added = [new[key]["record"] for key in sorted(new) if key not in old]
    removed = [old[key]["record"] for key in sorted(old) if key not in new]
    changed: list[dict[str, Any]] = []
    unchanged = 0
    for key in sorted(set(old) & set(new)):
        first, second = old[key]["record"], new[key]["record"]
        if first == second:
            unchanged += 1
            continue
        diffs = sorted({name for name in set(first) | set(second)
                        if first.get(name) != second.get(name)})
        changed.append({"key": key, "before": _descriptor(first), "after": _descriptor(second),
                        "changed_fields": diffs})

    return {
        "sources": {"before": old_origin, "after": new_origin},
        "added": [_descriptor(item) for item in added],
        "removed": [_descriptor(item) for item in removed],
        "changed": changed,
        "unchanged": unchanged,
        "explanations": (
            [_explain_change(item, "added") for item in added]
            + [_explain_change(item, "removed") for item in removed]
            + [f"changed: {item['after']['id']} ({', '.join(item['changed_fields'])})" for item in changed]
        ),
        "counts": {"before": len(old), "after": len(new), "added": len(added),
                   "removed": len(removed), "changed": len(changed), "unchanged": unchanged},
        "problems": problems,
    }



# ---------------------------------------------------------------------------
# G-0440 - orphan resources
# ---------------------------------------------------------------------------

_DEFAULT_DEPENDENCY_FIELDS = (
    "dependencies", "dependsOn", "parentId", "parent", "vpcId", "subnetId",
    "subnetIds", "networkId", "securityGroupIds", "securityGroupId",
    "loadBalancerArn", "targetGroupArn", "resourceGroup", "references",
)

def _dependency_values(record: Mapping[str, Any], fields: tuple[str, ...]) -> list[tuple[str, str]]:
    values: list[tuple[str, str]] = []
    for field in fields:
        if field not in record or record[field] is None:
            continue
        pending = deque([record[field]])
        while pending:
            value = pending.popleft()
            if isinstance(value, str):
                if value.strip():
                    values.append((field, value.strip()))
            elif isinstance(value, Mapping):
                nested = _first__w3_09c(value, ("id", "arn", "ocid", "name", "ref"))
                if nested is not None:
                    values.append((field, _label(nested)))
                else:
                    pending.extend(value.values())
            elif isinstance(value, (list, tuple, set, frozenset)):
                pending.extend(sorted(value, key=lambda item: str(item)) if isinstance(value, (set, frozenset)) else value)
    return values

def find_orphan_resources(
    source: Any,
    *,
    dependency_fields: Any = None,
) -> dict[str, Any]:
    """G-0440: report resources whose declared dependencies are absent.

    ``orphans`` are resources with dangling references (the export may simply
    be incomplete - this is a review hint, not proof of a broken deployment).
    ``unreferenced`` is informational: nothing in the export declares a
    dependency on those resources.
    """
    data, origin = _coerce_source(source)
    items = _record_items(data, ("resources", "items", "assets", "records", "results", "data"))
    fields = tuple(_text_list__w3_09c(dependency_fields)) if dependency_fields is not None else _DEFAULT_DEPENDENCY_FIELDS
    records = [item for item in items if isinstance(item, Mapping)]
    problems = [f"resource {index}: expected an object, skipped"
                for index, item in enumerate(items) if not isinstance(item, Mapping)]

    ids: dict[str, int] = {}
    for index, record in enumerate(records):
        for key in _ID_KEYS:
            value = _label(record.get(key))
            if value != _UNKNOWN:
                ids.setdefault(value, index)
    referenced: set[int] = set()
    orphans: list[dict[str, Any]] = []
    for index, record in enumerate(records):
        missing: list[dict[str, str]] = []
        for field, value in _dependency_values(record, fields):
            target = ids.get(value)
            if target is None:
                missing.append({"field": field, "reference": value})
            else:
                referenced.add(target)
        if missing:
            orphans.append({"index": index, "resource": _descriptor(record), "missing": missing})
    unreferenced = [
        {"index": index, "resource": _descriptor(record)}
        for index, record in enumerate(records)
        if any(_label(record.get(key)) != _UNKNOWN for key in _ID_KEYS) and index not in referenced
    ]
    return {
        "source": origin, "dependency_fields": list(fields),
        "orphans": orphans, "unreferenced": unreferenced,
        "counts": {"resources": len(records), "indexed_ids": len(ids),
                   "orphans": len(orphans), "unreferenced": len(unreferenced),
                   "dangling_references": sum(len(item["missing"]) for item in orphans)},
        "problems": problems,
        "note": "Both lists are review hints from this export only: a missing reference "
                "may mean an incomplete export and an unreferenced resource is not proven orphaned.",
    }



# ---------------------------------------------------------------------------
# G-0441 - evidence package
# ---------------------------------------------------------------------------

def _safe_filename(name: str, used: set[str]) -> str:
    base = Path(name).name
    cleaned = re.sub(r"[^A-Za-z0-9._-]", "_", base).lstrip(".") or "file"
    candidate = cleaned
    suffix = 2
    while candidate in used:
        candidate = f"{cleaned}-{suffix}"
        suffix += 1
    used.add(candidate)
    return candidate

def build_evidence_package(
    paths: Any,
    *,
    output_dir: Any,
    package_name: str = "cloud-evidence",
) -> dict[str, Any]:
    """G-0441: copy local exports into ``output_dir`` with a SHA-256 manifest.

    Original bytes are preserved verbatim under safe names.  Symlinks and
    remote paths are rejected; an existing output directory is reused and
    name collisions get a numeric suffix.  Nothing outside ``output_dir`` is
    written and no metadata is fetched from the cloud.
    """
    if isinstance(paths, (str, os.PathLike)):
        inputs: list[Any] = [paths]
    elif isinstance(paths, (list, tuple)):
        inputs = list(paths)
    else:
        raise ValidationError("paths must be a local path or a list of local paths")
    if len(inputs) > _MAX_ITEMS__w3_09c:
        raise ValidationError(f"too many evidence files (limit {_MAX_ITEMS__w3_09c})")
    out = Path(os.fspath(output_dir))
    if _REMOTE_SCHEME.match(str(out)):
        raise ValidationError("output_dir must be a local directory")
    out.mkdir(parents=True, exist_ok=True)
    if not out.is_dir():
        raise ValidationError(f"output_dir is not a directory: {out}")
    out_resolved = out.resolve()

    files: list[tuple[Path, str]] = []
    problems: list[str] = []
    for raw_path in inputs:
        if isinstance(raw_path, (str, os.PathLike)):
            text = os.fspath(raw_path)
        else:
            problems.append(f"evidence input {raw_path!r} is not a path, skipped")
            continue
        if _REMOTE_SCHEME.match(text) or text.startswith("\\\\") or text.startswith("//"):
            raise ValidationError(f"only local evidence files are accepted: {text}")
        path = Path(text)
        if path.is_symlink():
            raise ValidationError(f"symbolic links are not accepted as evidence: {text}")
        if path.is_dir():
            for child in sorted(path.rglob("*")):
                if child.is_file() and not child.is_symlink() and out_resolved not in child.resolve().parents:
                    files.append((child, text))
        elif path.is_file():
            files.append((path, text))
        else:
            problems.append(f"evidence file not found: {text}")

    # Reserve the manifest name and every pre-existing filename so that no
    # input can overwrite the manifest (or an unrelated file already present)
    # in output_dir (W4_AUDIT_04 A1).  The manifest itself is always written
    # to "manifest.json" (G-0443).
    manifest_name = "manifest.json"
    used: set[str] = {manifest_name}
    for existing in out.iterdir():
        used.add(existing.name)
    manifest_files: list[dict[str, Any]] = []
    for path, origin in files:
        data = path.read_bytes()
        if len(data) > _MAX_JSON_BYTES:
            raise ValidationError(f"evidence file too large ({len(data)} bytes): {path}")
        stored = _safe_filename(path.name, used)
        (out / stored).write_bytes(data)
        manifest_files.append({
            "source": str(path), "export_root": origin, "stored_as": stored,
            "size": len(data), "sha256": hashlib.sha256(data).hexdigest(),
        })
    digest_input = "".join(f"{item['stored_as']}\0{item['sha256']}\0" for item in manifest_files)
    manifest = {
        "package": package_name,
        "generator": "garbage_intel.cloud_posture",
        "files": manifest_files,
        "counts": {"files": len(manifest_files), "bytes": sum(item["size"] for item in manifest_files)},
        "package_sha256": hashlib.sha256(digest_input.encode("utf-8")).hexdigest(),
        "problems": problems,
    }
    manifest_path = out / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
                             encoding="utf-8")
    manifest["output_dir"] = str(out)
    manifest["manifest_path"] = str(manifest_path)
    return manifest



# ---------------------------------------------------------------------------
# G-0442 - CIS mapping
# ---------------------------------------------------------------------------

def _finding_text(item: Any) -> tuple[str, str]:
    if isinstance(item, str):
        return item.lower(), ""
    if not isinstance(item, Mapping):
        return "", ""
    parts: list[str] = []
    for key in ("ruleId", "rule", "id", "title", "name", "description", "message", "resource", "resourceType"):
        value = _first__w3_09c(item, (key,))
        if isinstance(value, Mapping):
            value = _first__w3_09c(value, ("text", "id", "name", "shortDescription"))
        if value is not None:
            parts.append(str(value))
    raw = item.get("raw")
    if isinstance(raw, Mapping):
        for key in ("title", "description", "ruleId", "resourceName"):
            value = raw.get(key)
            if value is not None:
                parts.append(str(value))
    joined = " ".join(parts)[:20_000].lower()
    provider = _provider_name(_first__w3_09c(item, ("provider", "cloudProvider", "cloud", "source")))
    if provider == _UNKNOWN and isinstance(raw, Mapping):
        provider = _provider_name(_first__w3_09c(raw, ("provider", "cloudProvider", "cloud", "source")))
    return joined, provider

def map_cis_controls(findings: Any, *, profile: str = "auto") -> dict[str, Any]:
    """G-0442: attach suggested CIS Benchmark controls to imported findings.

    The mapping is a keyword heuristic.  Controls are suggestions for a human
    reviewer: benchmark versions are part of the output and no claim of full
    coverage is made.  Findings with no match are kept with ``unmapped=True``.
    """
    items = _record_items(findings, ("findings", "results", "items", "data"))
    profile_key = profile.strip().lower() if isinstance(profile, str) else _UNKNOWN
    if profile_key != "auto" and profile_key not in _CIS_PROFILE_NAMES:
        raise ValidationError(
            f"unknown CIS profile {profile!r}; choose one of: auto, "
            + ", ".join(sorted(_CIS_PROFILE_NAMES)))
    mapped: list[dict[str, Any]] = []
    problems: list[str] = []
    for index, item in enumerate(items):
        text, provider = _finding_text(item)
        if not isinstance(item, Mapping):
            problems.append(f"finding {index}: expected an object, skipped")
            continue
        candidates = [rule for rule in _CIS_RULES
                      if (profile_key == "auto" or rule["provider"] == profile_key
                          or (profile_key in _CIS_PROFILE_NAMES and rule["provider"] == "generic"))]
        # Provider-specific benchmarks are the most precise suggestion; list
        # them before generic CIS Controls, which remain in the result.
        candidates.sort(key=lambda rule: rule["provider"] == "generic")
        controls: list[dict[str, Any]] = []
        matched_terms: list[str] = []
        for rule in candidates:
            terms = [term for term in rule["keywords"] if term in text]
            if not terms:
                continue
            if rule["provider"] != "generic" and rule["provider"] != provider and provider != _UNKNOWN:
                continue
            controls.append({
                # The benchmark belongs to the rule's catalogue, not to the
                # requested profile: generic CIS Controls keep CIS Controls v8.
                "benchmark": _CIS_PROFILE_NAMES[rule["provider"]],
                "control": rule["control"], "title": rule["title"],
                "matched_by": terms,
            })
            matched_terms.extend(terms)
        mapped.append({
            "index": index,
            "id": _label(_first__w3_09c(item, ("id", "findingId", "ruleId", "resultId"))),
            "provider": provider, "controls": controls,
            "unmapped": not controls, "matched_terms": sorted(set(matched_terms)),
        })
    return {
        "profile": profile,
        "findings": mapped,
        "counts": {"findings": len(mapped), "mapped": sum(1 for item in mapped if not item["unmapped"]),
                   "unmapped": sum(1 for item in mapped if item["unmapped"])},
        "problems": problems,
        "note": "Heuristic suggestions only, not a claim of full coverage and not confirmation "
                "that a control is violated; confirm each control against the benchmark version before use.",
    }



# ---------------------------------------------------------------------------
# G-0443 - CSPM import
# ---------------------------------------------------------------------------

def _sarif_findings(data: Mapping[str, Any]) -> tuple[list[dict[str, Any]], list[str]]:
    findings: list[dict[str, Any]] = []
    problems: list[str] = []
    for run_index, run in enumerate(data["runs"]):
        if not isinstance(run, Mapping):
            problems.append(f"SARIF run {run_index}: expected an object, skipped")
            continue
        driver = _first__w3_09c(_first__w3_09c(run, ("tool",)), ("driver",))
        tool_name = _label(_first__w3_09c(driver, ("name",)))
        rules = _first__w3_09c(driver, ("rules",), [])
        rule_index = {_label(_first__w3_09c(rule, ("id",))): rule for rule in rules
                      if isinstance(rule, Mapping)}
        results = _first__w3_09c(run, ("results",), [])
        if not isinstance(results, (list, tuple)):
            problems.append(f"SARIF run {run_index}: results must be a list")
            continue
        for result_index, result in enumerate(results):
            if not isinstance(result, Mapping):
                problems.append(f"SARIF run {run_index} result {result_index}: expected an object, skipped")
                continue
            rule_id = _label(_first__w3_09c(result, ("ruleId", "rule_id"))
                             or _first__w3_09c(_first__w3_09c(result, ("rule",)), ("id",)))
            rule = rule_index.get(rule_id, {}) if rule_id != _UNKNOWN else {}
            level = _label(_first__w3_09c(result, ("level",))
                           or _first__w3_09c(rule, ("defaultConfiguration", "level")))
            message = _first__w3_09c(result, ("message",))
            text = _first__w3_09c(message, ("text", "markdown", "id")) if isinstance(message, Mapping) else message
            locations = _first__w3_09c(result, ("locations",), [])
            uris: list[str] = []
            for location in locations if isinstance(locations, (list, tuple)) else []:
                physical = _first__w3_09c(location, ("physicalLocation",))
                artifact = _first__w3_09c(physical, ("artifactLocation",))
                uri = _first__w3_09c(artifact, ("uri", "uriBaseId"))
                if uri:
                    uris.append(str(uri))
            properties = _first__w3_09c(result, ("properties",), {})
            if not isinstance(properties, Mapping):
                properties = {}
            findings.append({
                "id": _label(_first__w3_09c(result, ("id", "guid"))) or None,
                "ruleId": rule_id if rule_id != _UNKNOWN else None,
                "title": str(text) if text else None,
                "severity": level if level != _UNKNOWN else None,
                "source": tool_name if tool_name != _UNKNOWN else None,
                "resource": uris[0] if uris else _label(_first__w3_09c(properties, _ID_KEYS, None)),
                "locations": uris,
                "properties": deepcopy(dict(properties)),
                "raw": deepcopy(dict(result)),
            })
    return findings, problems

def load_cspm_results(source: Any) -> dict[str, Any]:
    """G-0443: import documented SARIF 2.x or CSPM JSON results, offline.

    A SARIF document needs ``version`` starting with ``2.`` and a ``runs``
    list.  The JSON form is a list of finding objects or a wrapper with
    ``findings``/``results``/``items``.  Anything else is rejected with a
    ``ValidationError`` instead of being parsed by guesswork.
    """
    data, origin = _coerce_source(source)
    problems: list[str] = []
    if isinstance(data, Mapping):
        version = _label(_first__w3_09c(data, ("version", "Version")))
        if "runs" in data or version.startswith("2."):
            if not version.startswith("2.") or not isinstance(data.get("runs"), (list, tuple)):
                raise ValidationError("SARIF import requires version 2.x and a runs list")
            fmt = "sarif"
            findings, problems = _sarif_findings(data)
        else:
            wrapper_keys = ("findings", "results", "items")
            finding_markers = ("id", "ruleId", "findingId", "title", "name", "severity",
                               "level", "risk", "resource", "description", "message")
            if any(key in data for key in wrapper_keys):
                items = _unwrap(data, wrapper_keys)
            elif any(key in data for key in finding_markers):
                items = data
            else:
                raise ValidationError(
                    "unknown CSPM format: expected SARIF 2.x or a findings/results/items list")
            if not isinstance(items, (list, tuple, Mapping)):
                raise ValidationError(
                    "unknown CSPM format: expected SARIF 2.x or a findings/results/items list")
            fmt = "json"
            items = [items] if isinstance(items, Mapping) else list(items)
            findings = []
            for index, item in enumerate(items):
                if not isinstance(item, Mapping):
                    problems.append(f"finding {index}: expected an object, skipped")
                    continue
                value = deepcopy(dict(item))
                value["raw"] = deepcopy(dict(item))
                findings.append(value)
    elif isinstance(data, (list, tuple)):
        fmt = "json"
        findings = []
        for index, item in enumerate(data):
            if not isinstance(item, Mapping):
                problems.append(f"finding {index}: expected an object, skipped")
                continue
            value = deepcopy(dict(item))
            value["raw"] = deepcopy(dict(item))
            findings.append(value)
    else:
        raise ValidationError(
            "unknown CSPM format: expected SARIF 2.x or a documented findings list")
    if len(findings) > _MAX_ITEMS__w3_09c:
        raise ValidationError(f"too many CSPM findings (limit {_MAX_ITEMS__w3_09c})")
    return {
        "format": fmt, "source": origin, "findings": findings,
        "counts": {"findings": len(findings), "problems": len(problems)},
        "problems": problems,
    }



# ---------------------------------------------------------------------------
# G-0444 - finding normalisation
# ---------------------------------------------------------------------------

_SEVERITY_MAP = {
    "critical": "critical", "criticale": "critical", "severity1": "critical",
    "high": "high", "error": "high", "severe": "high", "severity2": "high",
    "medium": "medium", "warning": "medium", "moderate": "medium", "severity3": "medium",
    "low": "low", "note": "low", "minor": "low", "severity4": "low",
    "info": "info", "informational": "info", "none": "info",
}

def _lookup(item: Mapping[str, Any], aliases: Iterable[str]) -> Any:
    containers = [item]
    raw = item.get("raw")
    if isinstance(raw, Mapping):
        containers.append(raw)
    for container in containers:
        for key in aliases:
            value = container.get(key)
            if value is not None and value != "":
                if isinstance(value, Mapping):
                    nested = _first__w3_09c(value, ("text", "id", "name", "displayName", "value"))
                    if nested is not None:
                        return nested
                return value
        properties = container.get("properties")
        if isinstance(properties, Mapping):
            for key in aliases:
                value = properties.get(key)
                if value is not None and value != "":
                    return value
    return None

def normalize_cloud_findings(findings: Any, *, source: Any = None) -> dict[str, Any]:
    """G-0444: normalise cloud findings without discarding the original fields.

    Every result carries the full original object under ``raw``.  Missing
    values stay ``None``; unknown severities stay visible as ``unknown`` in
    the common field and keep their original spelling in ``raw``.
    """
    items = _record_items(findings, ("findings", "results", "items", "data"))
    source_label = _label(source) if source is not None else None
    problems: list[str] = []
    normalised: list[dict[str, Any]] = []
    for index, item in enumerate(items):
        if not isinstance(item, Mapping):
            problems.append(f"finding {index}: expected an object; kept in raw only")
            normalised.append({
                "id": None, "title": None, "severity": "unknown", "rule": None,
                "provider": None, "account": None, "project": None, "region": None,
                "resource": None, "status": None, "observed_at": None,
                "remediation": None, "description": None, "source": source_label,
                "raw": deepcopy(item),
            })
            continue
        severity_raw = _label(_lookup(item, ("severity", "level", "risk", "priority")))
        severity = _SEVERITY_MAP.get(severity_raw.casefold(), "unknown")
        resource = _lookup(item, ("resource", "resourceName", "resourceId", "arn", "ocid", "uri"))
        if isinstance(resource, Mapping):
            resource = _first__w3_09c(resource, ("id", "name", "arn", "uri"))
        description = _lookup(item, ("description", "message", "details", "shortDescription"))
        title = _lookup(item, ("title", "name", "shortDescription", "message"))
        record = {
            "id": _label(_lookup(item, ("id", "findingId", "finding_id", "ruleId", "resultId", "uuid"))),
            "title": str(title) if title is not None else None,
            "severity": severity,
            "rule": _label(_lookup(item, ("ruleId", "rule", "checkId", "check", "control"))),
            "provider": _provider_name(_lookup(item, ("provider", "cloudProvider", "cloud"))),
            "account": _label(_lookup(item, _ACCOUNT_KEYS)),
            "project": _label(_lookup(item, _PROJECT_KEYS)),
            "region": _label(_lookup(item, _REGION_KEYS)),
            "resource": _label(resource),
            "status": _label(_lookup(item, ("status", "state", "complianceState", "workflowState"))),
            "observed_at": _label(_lookup(item, ("observedAt", "firstObservedAt", "eventTime", "timestamp", "time", "createdAt"))),
            "remediation": _label(_lookup(item, ("remediation", "remediationSteps", "fix", "recommendation"))),
            "description": str(description) if description is not None else None,
            "source": source_label or _label(_lookup(item, ("source", "toolName", "scanner"))),
            "raw": deepcopy(dict(item)),
        }
        for key, value in record.items():
            if value == _UNKNOWN and key not in ("raw", "severity"):
                record[key] = None
        normalised.append(record)

    by_severity = Counter(item["severity"] for item in normalised)
    by_provider = Counter(item["provider"] or _UNKNOWN for item in normalised)
    return {
        "findings": normalised,
        "counts": {"total": len(normalised), "by_severity": dict(sorted(by_severity.items())),
                   "by_provider": dict(sorted(by_provider.items()))},
        "problems": problems,
    }



# ---------------------------------------------------------------------------
# G-0445 - provenance view
# ---------------------------------------------------------------------------

def describe_cloud_records(records: Any, *, provider: Any = None) -> dict[str, Any]:
    """G-0445: show source, account, project and region for every record."""
    data, origin = _coerce_source(records)
    items = _record_items(data, ("resources", "items", "records", "events", "findings", "results", "data"))
    described: list[dict[str, Any]] = []
    lines: list[str] = []
    problems: list[str] = []
    for index, item in enumerate(items):
        if not isinstance(item, Mapping):
            problems.append(f"record {index}: expected an object, skipped")
            continue
        source_value = _first__w3_09c(item, _PROVENANCE_KEYS)
        if isinstance(source_value, Mapping):
            source_value = _first__w3_09c(source_value, ("name", "file", "path", "type"))
        info = {
            "index": index,
            "source": _label(source_value) if source_value is not None else (origin or _UNKNOWN),
            "provider": _provider_name(_first__w3_09c(item, ("provider", "cloudProvider", "cloud"))),
            "account": _label(_first__w3_09c(item, _ACCOUNT_KEYS)),
            "project": _label(_first__w3_09c(item, _PROJECT_KEYS)),
            "region": _label(_first__w3_09c(item, _REGION_KEYS)),
            "compartment": _label(_first__w3_09c(item, _COMPARTMENT_KEYS)),
            "identifier": _label(_first__w3_09c(item, _ID_KEYS)),
            "type": _label(_first__w3_09c(item, _TYPE_KEYS)),
        }
        if provider is not None and info["provider"] == _UNKNOWN:
            info["provider"] = _provider_name(provider)
        described.append(info)
        lines.append(
            f"[{index}] {info['provider']} | source={info['source']} | account={info['account']} "
            f"| project={info['project']} | region={info['region']} "
            f"| compartment={info['compartment']} | id={info['identifier']}"
        )
    known = Counter()
    for info in described:
        for key in ("source", "account", "project", "region", "compartment"):
            if info[key] != _UNKNOWN:
                known[key] += 1
    return {
        "records": described, "lines": lines, "problems": problems,
        "counts": {"records": len(described), "with_source": known["source"],
                   "with_account": known["account"], "with_project": known["project"],
                   "with_region": known["region"], "with_compartment": known["compartment"]},
    }



# ---------------------------------------------------------------------------
# G-0446 - region conflicts
# ---------------------------------------------------------------------------

def _configured_map(configured_regions: Any, config: Any) -> dict[str, set[str]]:
    result: dict[str, set[str]] = {}
    if isinstance(configured_regions, Mapping):
        for key, value in configured_regions.items():
            label = "*" if str(key) in ("*", "all", "global") else _provider_name(key)
            result[label] = {item.casefold() for item in _text_list__w3_09c(value)}
    elif configured_regions is not None:
        values = _text_list__w3_09c(configured_regions)
        if values:
            result["*"] = {item.casefold() for item in values}
    if isinstance(config, Mapping):
        flat = _text_list__w3_09c(_first__w3_09c(config, ("region", "regions", "defaultRegion", "location")))
        if flat:
            provider = _provider_name(_first__w3_09c(config, ("provider", "cloudProvider", "cloud")))
            result.setdefault(provider if provider != _UNKNOWN else "*", set()).update(
                item.casefold() for item in flat)
        for key, value in config.items():
            if isinstance(value, Mapping):
                nested = _text_list__w3_09c(_first__w3_09c(value, ("region", "regions", "defaultRegion", "location")))
                if nested:
                    result[_provider_name(key)] = {item.casefold() for item in nested}
    return result

def detect_region_conflicts(
    records: Any,
    *,
    configured_regions: Any = None,
    config: Any = None,
) -> dict[str, Any]:
    """G-0446: compare configured regions with regions declared in exports.

    Both shapes are supported: a provider -> regions mapping passed by the
    operator, and per-record ``configuredRegion``/``expectedRegion`` fields.
    A record whose region fields disagree with each other is also reported.
    """
    data, origin = _coerce_source(records)
    items = _record_items(data, ("resources", "items", "records", "events", "findings", "data"))
    configured = _configured_map(configured_regions, config)
    conflicts: list[dict[str, Any]] = []
    problems: list[str] = []
    checked = 0
    for index, item in enumerate(items):
        if not isinstance(item, Mapping):
            problems.append(f"record {index}: expected an object, skipped")
            continue
        checked += 1
        provider = _provider_name(_first__w3_09c(item, ("provider", "cloudProvider", "cloud")))
        reported_raw: list[str] = []
        for key in _REGION_KEYS:
            reported_raw.extend(_text_list__w3_09c(item.get(key)))
        reported = list(dict.fromkeys(reported_raw))
        embedded = _text_list__w3_09c(_first__w3_09c(item, ("configuredRegion", "expectedRegion", "configRegion",
                                             "allowedRegions", "configuredRegions")))
        reasons: list[str] = []
        if len(reported) > 1:
            reasons.append("region fields disagree: " + ", ".join(reported))
        if embedded and any(value.casefold() not in {e.casefold() for e in embedded} for value in reported):
            reasons.append("reported region not in record's configured regions")
        allowed = configured.get(provider) or configured.get("*", set())
        if allowed and reported and any(value.casefold() not in allowed for value in reported):
            reasons.append("reported region not in configured regions for provider")
        if reasons:
            conflicts.append({
                "index": index, "resource": _descriptor(item), "provider": provider,
                "reported": reported, "configured": sorted(allowed) if allowed else sorted(embedded),
                "reasons": reasons,
            })
    return {
        "source": origin, "checked": checked, "conflicts": conflicts,
        "counts": {"checked": checked, "conflicts": len(conflicts), "clean": checked - len(conflicts)},
        "problems": problems,
        "note": "Only discrepancies between declared values are reported; no cloud API is queried.",
    }



# ---------------------------------------------------------------------------
# G-0447 - export completeness
# ---------------------------------------------------------------------------

def _bucket_key(moment: datetime, granularity: str) -> str:
    if granularity == "hour":
        return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H")
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%d")

def _bucket_utc(moment: datetime) -> datetime:
    """Normalise a boundary to UTC without reinterpreting naive timestamps.

    Naive boundaries are already understood as UTC by the rest of this
    module, so they are tagged directly instead of going through the host's
    local timezone.
    """
    if moment.tzinfo is None:
        return moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc)


def _bucket_range(start: datetime, end: datetime, granularity: str) -> list[str]:
    step = timedelta(hours=1) if granularity == "hour" else timedelta(days=1)
    start_utc = _bucket_utc(start)
    end_utc = _bucket_utc(end)
    first = datetime(start_utc.year, start_utc.month, start_utc.day,
                     start_utc.hour if granularity == "hour" else 0,
                     tzinfo=timezone.utc)
    last = datetime(end_utc.year, end_utc.month, end_utc.day,
                    end_utc.hour if granularity == "hour" else 0,
                    tzinfo=timezone.utc)
    if first > last:
        raise ValidationError("start must not be later than end")
    keys: list[str] = []
    current = first
    while current <= last:
        keys.append(_bucket_key(current, granularity))
        current += step
        if len(keys) > _MAX_BUCKETS:
            raise ValidationError(f"period too wide for {granularity} granularity (limit {_MAX_BUCKETS})")
    return keys

def validate_audit_export_completeness(
    records: Any,
    *,
    expected_services: Any = None,
    expected_accounts: Any = None,
    start: Any = None,
    end: Any = None,
    granularity: str = "day",
    required_fields: Any = None,
) -> dict[str, Any]:
    """G-0447: check an audit export against expectations supplied by the operator.

    ``complete`` means only "no gap against the expectations given": the
    function cannot know what an account actually produced.  Missing days or
    hours, absent expected services/accounts, malformed records and duplicate
    event ids are reported separately.
    """
    if granularity not in ("day", "hour"):
        raise ValidationError("granularity must be 'day' or 'hour'")
    data, origin = _coerce_source(records)
    items = _record_items(data, ("records", "events", "items", "findings", "results", "data"))
    required = tuple(_text_list__w3_09c(required_fields)) if required_fields is not None else ("time",)
    start_at = _parse_boundary(start, "start")
    end_at = _parse_boundary(end, "end")
    if start_at and end_at and start_at > end_at:
        raise ValidationError("start must not be later than end")

    problems: list[str] = []
    seen_services: set[str] = set()
    seen_accounts: set[str] = set()
    buckets: set[str] = set()
    event_ids: Counter[str] = Counter()
    valid = 0
    for index, item in enumerate(items):
        if not isinstance(item, Mapping):
            problems.append(f"record {index}: expected an object, skipped")
            continue
        present = set(item)
        for field in required:
            aliases = (field,) if field not in _TIME_KEYS else tuple(_TIME_KEYS)
            if not any(alias in present and item[alias] not in (None, "") for alias in aliases):
                problems.append(f"record {index}: missing required field {field}")
        moment = _record_time(item)
        if moment is None:
            problems.append(f"record {index}: no parseable timestamp")
        else:
            valid += 1
            buckets.add(_bucket_key(moment, granularity))
        service = _label(_first__w3_09c(item, _SERVICE_KEYS))
        if service != _UNKNOWN:
            seen_services.add(service)
        account = _label(_first__w3_09c(item, _ACCOUNT_KEYS + _COMPARTMENT_KEYS))
        if account != _UNKNOWN:
            seen_accounts.add(account)
        identifier = _label(_first__w3_09c(item, ("id", "eventId", "eventID")))
        if identifier != _UNKNOWN:
            event_ids[identifier] += 1

    expected_serv = _text_list__w3_09c(expected_services)
    expected_acc = _text_list__w3_09c(expected_accounts)
    missing_services = sorted(set(expected_serv) - seen_services)
    missing_accounts = sorted(set(expected_acc) - seen_accounts)
    if missing_services:
        problems.append("missing expected services: " + ", ".join(missing_services))
    if missing_accounts:
        problems.append("missing expected accounts: " + ", ".join(missing_accounts))
    duplicates = sorted(key for key, count in event_ids.items() if count > 1)
    if duplicates:
        problems.append(f"duplicate event ids: {', '.join(duplicates[:20])}")
    missing_buckets: list[str] = []
    if start_at and end_at:
        missing_buckets = [key for key in _bucket_range(start_at, end_at, granularity) if key not in buckets]
        if missing_buckets:
            problems.append(f"missing {granularity} buckets: {', '.join(missing_buckets[:20])}")
    return {
        "source": origin,
        "complete": not problems,
        "checks": {
            "records": len(items), "records_with_timestamp": valid,
            "required_fields": list(required),
            "expected_services": expected_serv, "missing_services": missing_services,
            "expected_accounts": expected_acc, "missing_accounts": missing_accounts,
            "period": {"start": start_at.isoformat() if start_at else None,
                       "end": end_at.isoformat() if end_at else None,
                       "granularity": granularity},
            "observed_buckets": sorted(buckets), "missing_buckets": missing_buckets,
            "duplicate_event_ids": duplicates,
        },
        "counts": {"records": len(items), "problems": len(problems),
                   "missing_buckets": len(missing_buckets)},
        "problems": problems,
        "note": "Completeness is relative to the expectations supplied by the operator.",
    }



# ---------------------------------------------------------------------------
# G-0448 - offline audit queries
# ---------------------------------------------------------------------------

_WRITE_OPERATIONS = ("create", "update", "delete", "put", "post", "patch", "remove",
                     "attach", "detach", "enable", "disable", "modify", "set")

def _operation_type(event: Mapping[str, Any]) -> str:
    explicit = _label(_first__w3_09c(event, ("operationType", "category", "managementEvent"))).casefold()
    if explicit in ("read", "write", "delete", "create", "update", "list"):
        return explicit
    name = _label(_first__w3_09c(event, _OPERATION_KEYS)).casefold()
    if _first__w3_09c(event, ("readOnly", "isReadOnly")) is True or name.startswith(
            ("describe", "get", "list", "lookup", "search", "view", "inspect")):
        return "read"
    if name.startswith(("delete", "remove", "revoke")):
        return "delete"
    if name.startswith(_WRITE_OPERATIONS):
        return "write"
    return "other"

def query_audit_trail(
    events: Any,
    *,
    start: Any = None,
    end: Any = None,
    operation: Any = None,
    operation_types: Any = None,
    service: Any = None,
    account: Any = None,
    limit: Any = None,
) -> dict[str, Any]:
    """G-0448: run in-memory period/operation queries over an exported trail."""
    items = _record_items(events, ("events", "records", "results", "items", "data"))
    start_at = _parse_boundary(start, "start")
    end_at = _parse_boundary(end, "end")
    op_pattern = _label(operation) if operation is not None else None
    types = {value.casefold() for value in _text_list__w3_09c(operation_types)}
    service_label = _label(service) if service is not None else None
    account_label = _label(account) if account is not None else None
    max_results = _positive_int(limit, "limit") if limit is not None else _MAX_QUERY_RESULTS

    selected: list[dict[str, Any]] = []
    for item in items:
        if not isinstance(item, Mapping):
            continue
        moment = _record_time(item)
        if start_at and (moment is None or moment < start_at):
            continue
        if end_at and (moment is None or moment > end_at):
            continue
        name = _label(_first__w3_09c(item, _OPERATION_KEYS))
        if op_pattern and not (fnmatchcase(name.casefold(), op_pattern.casefold())
                               or op_pattern.casefold() in name.casefold()):
            continue
        if types and _operation_type(item) not in types:
            continue
        if service_label:
            actual = _label(_first__w3_09c(item, _SERVICE_KEYS))
            if actual.casefold() != service_label.casefold():
                continue
        if account_label:
            actual_account = _label(_first__w3_09c(item, _ACCOUNT_KEYS + _COMPARTMENT_KEYS))
            if actual_account.casefold() != account_label.casefold():
                continue
        selected.append(deepcopy(dict(item)))

    matched = len(selected)
    truncated = matched > max_results
    selected = selected[:max_results]
    by_operation = Counter(_label(_first__w3_09c(item, _OPERATION_KEYS)) for item in selected)
    by_service = Counter(_label(_first__w3_09c(item, _SERVICE_KEYS)) for item in selected)
    moments = (_record_time(item) for item in selected)
    by_day = Counter(_bucket_key(moment, "day") for moment in moments if moment is not None)
    filters = {
        "start": start_at.isoformat() if start_at else None,
        "end": end_at.isoformat() if end_at else None,
        "operation": op_pattern, "operation_types": sorted(types),
        "service": service_label, "account": account_label, "limit": max_results,
    }
    return {
        "filters": filters, "events": selected, "truncated": truncated,
        "by_operation": dict(sorted(by_operation.items())),
        "by_service": dict(sorted(by_service.items())),
        "by_day": dict(sorted(by_day.items())),
        "counts": {"matched": matched, "returned": len(selected), "truncated": truncated},
        "note": "Queries run only over the records passed in; nothing is fetched from a provider.",
    }



# ---------------------------------------------------------------------------
# G-0449 - credential-free demo
# ---------------------------------------------------------------------------

def demo_exports() -> dict[str, Any]:
    """Return synthetic cloud exports: obvious placeholders, no real IDs."""
    return {
        "gcp_iam_policy": {
            "projectId": "demo-project-000",
            "bindings": [{"role": "roles/viewer", "members": ["user:demo@example.invalid"]}],
            "auditConfigs": [
                {"service": "allServices",
                 "auditLogConfigs": [{"logType": "ADMIN_READ"}, {"logType": "DATA_WRITE"}]},
                {"service": "storage.googleapis.com",
                 "auditLogConfigs": [{"logType": "DATA_READ"}]},
            ],
        },
        "oci_audit_events": [
            {"time": "2026-11-27T09:00:00Z", "eventName": "CreateBucket",
             "action": "CREATE", "compartmentId": "ocid1.compartment.oc1..demo-a",
             "compartmentName": "demo-a", "actorName": "demo-user", "source": "objectstorage"},
            {"time": "2026-11-27T10:30:00Z", "eventName": "UpdatePolicy",
             "action": "UPDATE", "compartmentId": "ocid1.compartment.oc1..demo-a",
             "compartmentName": "demo-a", "actorName": "demo-admin", "source": "iam"},
            {"time": "2026-11-28T11:00:00Z", "eventName": "DeleteUser",
             "action": "DELETE", "compartmentId": "ocid1.compartment.oc1..demo-b",
             "compartmentName": "demo-b", "actorName": "demo-admin", "source": "iam"},
        ],
        "oci_policies": [
            {"name": "demo-policy", "statements": [
                "Allow group demo-readers to read buckets in compartment demo-a",
                "Allow group demo-admins to manage all-resources in tenancy where request.region = 'us-demo-1'",
                "this is not a policy statement",
            ]},
        ],
        "inventory": [
            {"provider": "aws", "accountId": "demo-account-000", "region": "us-east-1",
             "id": "arn:aws:s3:::demo-bucket", "type": "s3", "source": "demo-export.json"},
            {"provider": "aws", "accountId": "demo-account-000", "region": "us-east-1",
             "id": "sg-demo-001", "type": "security_group", "source": "demo-export.json",
             "vpcId": "vpc-demo-000", "dependencies": ["vpc-demo-000", "subnet-demo-missing"]},
            {"provider": "gcp", "projectId": "demo-project-000", "region": "us-central1",
             "id": "demo-gce-001", "type": "compute", "source": "demo-export.json"},
        ],
        "inventory_older": [
            {"provider": "aws", "accountId": "demo-account-000", "region": "us-east-1",
             "id": "arn:aws:s3:::demo-bucket", "type": "s3", "source": "demo-export-old.json"},
            {"provider": "gcp", "projectId": "demo-project-000", "region": "us-central1",
             "id": "demo-gce-000", "type": "compute", "source": "demo-export-old.json"},
        ],
        "configured_regions": {"aws": ["us-east-1"], "gcp": ["us-central1"]},
        "cspm_sarif": {
            "version": "2.1.0",
            "runs": [{
                "tool": {"driver": {"name": "demo-scanner", "rules": [{"id": "DEMO001"}]}},
                "results": [{
                    "ruleId": "DEMO001", "level": "warning",
                    "message": {"text": "audit logging disabled for demo bucket"},
                    "locations": [{"physicalLocation": {"artifactLocation": {"uri": "arn:aws:s3:::demo-bucket"}}}],
                    "properties": {"provider": "aws", "region": "us-east-1", "accountId": "demo-account-000"},
                }],
            }],
        },
    }

def run_demo() -> dict[str, Any]:
    """Exercise G-0435..G-0450 on synthetic data, without files or credentials."""
    data = demo_exports()
    events = data["oci_audit_events"]
    inventory = data["inventory"]
    findings = load_cspm_results(data["cspm_sarif"])["findings"]
    events_query = query_audit_trail(events, start="2026-11-27", end="2026-11-28T23:59:59Z",
                                      operation_types=["write"])
    return {
        "mode": "synthetic-demo",
        "credentials_used": False,
        "network_used": False,
        "gcp_audit_log_coverage": gcp_audit_log_coverage(data["gcp_iam_policy"],
                                                        expected_services=["iam.googleapis.com"]),
        "oci_audit_loaded": len(load_oci_audit(events)),
        "oci_audit_groups": summarize_compartments(group_by_compartment(events)),
        "oci_policies": analyze_oci_policy(data["oci_policies"]),
        "region_catalogue": catalog_resources_by_region(inventory),
        "inventory_comparison": compare_inventories(data["inventory_older"], inventory),
        "orphans": find_orphan_resources(inventory),
        "cis_mapping": map_cis_controls(findings),
        "normalized_findings": normalize_cloud_findings(findings, source="demo-scanner"),
        "record_provenance": describe_cloud_records(inventory),
        "region_conflicts": detect_region_conflicts(
            inventory, configured_regions=data["configured_regions"]),
        "completeness": validate_audit_export_completeness(
            events, expected_services=["iam", "objectstorage"],
            expected_accounts=["ocid1.compartment.oc1..demo-a", "ocid1.compartment.oc1..demo-b"],
            start="2026-11-27", end="2026-11-28", required_fields=["time", "action"]),
        "audit_queries": events_query,
        "required_apis": describe_required_apis(),
    }



# ---------------------------------------------------------------------------
# G-0450 - documentation of future live APIs
# ---------------------------------------------------------------------------

def describe_required_apis() -> dict[str, Any]:
    """List APIs that would be required *before* any live integration exists."""
    return {
        "live_integration_implemented": False,
        "providers": sorted({item["provider"] for item in REQUIRED_CLOUD_APIS}),
        "apis": deepcopy(list(REQUIRED_CLOUD_APIS)),
        "notes": [
            "This module never authenticates, opens a socket or imports a cloud SDK.",
            "A future integration would need operator-supplied read-only credentials, "
            "explicit scope consent and rate-limit handling.",
            "Evidence and findings must remain attributable to an export; live results "
            "would need a documented provenance field before being trusted.",
        ],
    }



# ---------------------------------------------------------------------------
# w50-d - GCP IAM/resource tracking across successive exports
# ---------------------------------------------------------------------------

MAX_TRACK_ITEMS = 10_000
"""Maximum bindings/resources kept in a tracking state snapshot."""

MAX_TRACK_CHANGES = 2_000
"""Hard cap on changes returned in one tracking run."""

MAX_TRACK_STRING = 2_048
"""Maximum length of a tracked role, member, condition or identifier."""


def _reject_surrogates(value: Any, label: str) -> None:
    """Reject lone UTF-16 surrogates in exported cloud data.

    Digests use ``ensure_ascii=False`` followed by UTF-8 encoding, which cannot
    encode surrogates.  Rejecting them at the boundary keeps the failure a
    ``ValidationError`` instead of a raw ``UnicodeEncodeError``.
    """
    stack = [value]
    seen: set[int] = set()
    while stack:
        item = stack.pop()
        if isinstance(item, str):
            if any("\ud800" <= char <= "\udfff" for char in item):
                raise ValidationError(
                    f"{label} must not contain surrogate code points"
                )
        elif isinstance(item, Mapping):
            if id(item) in seen:
                continue
            seen.add(id(item))
            stack.extend(item.keys())
            stack.extend(item.values())
        elif isinstance(item, (list, tuple)):
            if id(item) in seen:
                continue
            seen.add(id(item))
            stack.extend(item)


def _track_text(value: Any, label: str) -> str:
    text = _text__w3_09b(value)
    if text is None or not text:
        raise ValidationError(f"{label} must be non-empty text")
    if any("\ud800" <= char <= "\udfff" for char in text):
        raise ValidationError(f"{label} must not contain surrogate code points")
    if len(text) > MAX_TRACK_STRING:
        raise ValidationError(f"{label} exceeds {MAX_TRACK_STRING} characters")
    return text


def _track_json(value: Any, label: str) -> str:
    _reject_surrogates(value, label)
    try:
        text = json.dumps(_sorted_json(value), sort_keys=True, ensure_ascii=False, default=str)
    except (TypeError, ValueError, RecursionError) as exc:
        raise ValidationError(f"{label} is not serialisable") from exc
    if len(text) > MAX_TRACK_STRING:
        raise ValidationError(f"{label} exceeds {MAX_TRACK_STRING} characters")
    return text


def _track_bindings(source: Any) -> list[dict[str, Any]]:
    """Stable, de-duplicated GCP IAM bindings for one export/state."""
    report = analyze_gcp_iam_bindings(source)
    merged: dict[str, dict[str, Any]] = {}
    members_total = 0
    for binding in report["bindings"]:
        role = _track_text(binding.get("role"), "binding role")
        condition = binding.get("condition")
        condition_key = _track_json(condition, "binding condition") if condition is not None else ""
        key = f"{role}|{condition_key}"
        entry = merged.setdefault(
            key,
            {"key": key, "role": role, "members": set(), "condition": deepcopy(condition)},
        )
        for member in binding.get("members") or []:
            entry["members"].add(_track_text(member, "binding member"))
            members_total += 1
            if members_total > MAX_TRACK_ITEMS:
                raise ValidationError(f"too many binding members (limit {MAX_TRACK_ITEMS})")
    if len(merged) > MAX_TRACK_ITEMS:
        raise ValidationError(f"too many bindings (limit {MAX_TRACK_ITEMS})")
    return [
        {**entry, "members": sorted(entry["members"])}
        for entry in (merged[key] for key in sorted(merged))
    ]


def _track_resources(source: Any) -> list[dict[str, Any]]:
    """Stable GCP resource identities plus a content digest for change detection."""
    data, _origin = _coerce_source(source)
    items = _record_items(data, ("resources", "items", "assets", "records", "results", "data"))
    if len(items) > MAX_TRACK_ITEMS:
        raise ValidationError(f"too many resources (limit {MAX_TRACK_ITEMS})")
    seen: dict[str, dict[str, Any]] = {}
    for position, item in enumerate(items):
        if not isinstance(item, Mapping):
            raise ValidationError(f"resource {position} is not an object")
        _reject_surrogates(item, f"resource {position}")
        # Tracking identity deliberately excludes region: a moved resource is
        # a change, not a removal plus an addition.
        parts = [
            _provider_name(_first__w3_09c(item, ("provider", "cloudProvider", "cloud"))),
            _label(_first__w3_09c(item, _ACCOUNT_KEYS)),
            _label(_first__w3_09c(item, _PROJECT_KEYS)),
            _label(_first__w3_09c(item, ("compartmentId", "compartmentName"))),
            _label(_first__w3_09c(item, _ID_KEYS)),
        ]
        basis = "id" if parts[-1] != _UNKNOWN else "content"
        key = json.dumps(parts, ensure_ascii=False)
        if key in seen:
            raise ValidationError(f"duplicate resource identity at item {position}: {key}")
        info = _descriptor(item)
        for field in ("id", "type", "provider", "account", "project", "region"):
            if len(info[field]) > MAX_TRACK_STRING:
                raise ValidationError(f"resource {field} exceeds {MAX_TRACK_STRING} characters")
        digest = item.get("digest")
        if not (isinstance(digest, str) and re.fullmatch(r"[0-9a-f]{64}", digest)):
            try:
                payload = json.dumps(
                    item, sort_keys=True, ensure_ascii=False, default=str
                )
            except (TypeError, ValueError, RecursionError) as exc:
                raise ValidationError(
                    f"resource {position} is not serialisable"
                ) from exc
            digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()
        seen[key] = {**info, "key": key, "basis": basis, "digest": digest}
    return [seen[key] for key in sorted(seen)]


def _track_state(source: Any) -> dict[str, list[dict[str, Any]]]:
    return {"bindings": _track_bindings(source), "resources": _track_resources(source)}


def track_gcp_iam_resources(
    previous: Any,
    current: Any,
    *,
    max_changes: int = MAX_TRACK_CHANGES,
) -> dict[str, Any]:
    """Track GCP IAM bindings and resources across successive exports.

    ``current`` is the newest operator-supplied GCP export; ``previous`` may be
    ``None`` (first run, a baseline) or the ``state`` returned by an earlier
    call.  Bindings are keyed by role plus canonical condition and compared by
    member set; resources are keyed by the declared identity and compared by a
    content digest.  The returned ``state`` is a bounded, JSON-ready snapshot
    to pass as ``previous`` next time.

    Everything is offline and deterministic: no GCP API, scheduler or socket
    is used, and ``max_changes`` only truncates the reported change feed (the
    real count stays in ``counts``).  Malformed or over-limit input raises
    :class:`ValidationError`.
    """
    if isinstance(max_changes, bool) or not isinstance(max_changes, int) or max_changes < 0:
        raise ValidationError("max_changes must be a non-negative integer")
    new_state = _track_state(current)
    if previous is None:
        return {
            "baseline": True,
            "changes": [],
            "state": new_state,
            "counts": {
                "bindings": len(new_state["bindings"]),
                "resources": len(new_state["resources"]),
                "changes": 0,
                "added": 0,
                "removed": 0,
                "changed": 0,
                "unchanged": 0,
            },
            "truncated": False,
            "summary": (
                f"baseline: {len(new_state['bindings'])} binding(s), "
                f"{len(new_state['resources'])} resource(s)."
            ),
        }

    old_state = _track_state(previous)
    changes: list[dict[str, Any]] = []
    unchanged = 0
    old_bindings = {item["key"]: item for item in old_state["bindings"]}
    new_bindings = {item["key"]: item for item in new_state["bindings"]}
    for key in sorted(set(new_bindings) - set(old_bindings)):
        changes.append({"kind": "binding", "status": "added", "key": key,
                        "after": new_bindings[key]})
    for key in sorted(set(old_bindings) - set(new_bindings)):
        changes.append({"kind": "binding", "status": "removed", "key": key,
                        "before": old_bindings[key]})
    for key in sorted(set(old_bindings) & set(new_bindings)):
        old, new = old_bindings[key], new_bindings[key]
        if old["members"] == new["members"]:
            unchanged += 1
            continue
        changes.append({
            "kind": "binding", "status": "changed", "key": key,
            "before": old, "after": new,
            "added_members": sorted(set(new["members"]) - set(old["members"])),
            "removed_members": sorted(set(old["members"]) - set(new["members"])),
        })
    old_resources = {item["key"]: item for item in old_state["resources"]}
    new_resources = {item["key"]: item for item in new_state["resources"]}
    for key in sorted(set(new_resources) - set(old_resources)):
        changes.append({"kind": "resource", "status": "added", "key": key,
                        "after": new_resources[key]})
    for key in sorted(set(old_resources) - set(new_resources)):
        changes.append({"kind": "resource", "status": "removed", "key": key,
                        "before": old_resources[key]})
    for key in sorted(set(old_resources) & set(new_resources)):
        old, new = old_resources[key], new_resources[key]
        if old["digest"] == new["digest"]:
            unchanged += 1
            continue
        fields = sorted(
            field for field in ("id", "type", "provider", "account", "project", "region")
            if old[field] != new[field]
        ) or ["content"]
        changes.append({
            "kind": "resource", "status": "changed", "key": key,
            "before": old, "after": new, "changed_fields": fields,
        })

    changes.sort(key=lambda item: (item["kind"], item["status"], item["key"]))
    effective = min(max_changes, MAX_TRACK_CHANGES)
    counts = {
        "bindings": len(new_state["bindings"]),
        "resources": len(new_state["resources"]),
        "changes": len(changes),
        "added": sum(item["status"] == "added" for item in changes),
        "removed": sum(item["status"] == "removed" for item in changes),
        "changed": sum(item["status"] == "changed" for item in changes),
        "unchanged": unchanged,
    }
    truncated = len(changes) > effective
    return {
        "baseline": False,
        "changes": changes[:effective],
        "state": new_state,
        "counts": counts,
        "truncated": truncated,
        "summary": (
            f"{counts['changes']} change(s): {counts['added']} added, "
            f"{counts['removed']} removed, {counts['changed']} changed, "
            f"{counts['unchanged']} unchanged."
        ),
    }



# ---------------------------------------------------------------------------
# w50-d - integrity of exported cloud configuration
# ---------------------------------------------------------------------------

MAX_INTEGRITY_RECORDS = 10_000
"""Maximum configuration records hashed in one integrity check."""

MAX_INTEGRITY_EXPECTED = 10_000
"""Maximum expected manifest entries accepted."""

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


def _config_digest(record: Mapping[str, Any]) -> str:
    try:
        payload = json.dumps(
            record, sort_keys=True, ensure_ascii=False, default=str
        )
    except (TypeError, ValueError, RecursionError) as exc:
        raise ValidationError("configuration record is not serialisable") from exc
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _expected_digests(expected: Any) -> dict[str, str]:
    if isinstance(expected, Mapping):
        items = list(expected.items())
    elif isinstance(expected, (list, tuple)):
        items = []
        for index, item in enumerate(expected):
            if not isinstance(item, Mapping):
                raise ValidationError(f"expected[{index}] must be an object with key and sha256")
            items.append((item.get("key"), item.get("sha256")))
    else:
        raise ValidationError("expected must be a mapping or a list of {key, sha256}")
    if len(items) > MAX_INTEGRITY_EXPECTED:
        raise ValidationError(f"expected exceeds {MAX_INTEGRITY_EXPECTED} entries")
    result: dict[str, str] = {}
    for key, value in items:
        if not isinstance(key, str) or not key:
            raise ValidationError("each expected key must be non-empty text")
        if isinstance(value, Mapping):
            value = value.get("sha256")
        if not isinstance(value, str) or not _SHA256_RE.match(value.lower()):
            raise ValidationError(f"expected digest for {key} must be a SHA-256 hex string")
        result[key] = value.lower()
    return result


def verify_cloud_config_integrity(records: Any, *, expected: Any = None) -> dict[str, Any]:
    """Hash exported cloud configuration and detect tampering against a manifest.

    ``records`` is an operator-supplied export (mapping/list, JSON text/bytes or
    a local JSON/gzip path).  Each record is keyed by its declared identity and
    hashed canonically.  ``expected`` is a prior ``manifest`` (mapping
    ``identity -> sha256`` or ``{key, sha256}`` records) from an earlier call;
    without it the function only builds the manifest (``verified`` is false).

    With a manifest, every identity is classified as ``match``, ``changed``,
    ``missing`` (expected but absent) or ``unexpected`` (present but not
    expected).  ``valid`` is true only when all four conditions are clean.
    Duplicate identities and non-object records raise :class:`ValidationError`
    instead of being silently skipped.
    """
    data, origin = _coerce_source(records)
    items = _record_items(data, ("resources", "items", "assets", "records", "results", "data"))
    if len(items) > MAX_INTEGRITY_RECORDS:
        raise ValidationError(f"too many configuration records (limit {MAX_INTEGRITY_RECORDS})")
    manifest: dict[str, dict[str, Any]] = {}
    problems: list[str] = []
    for position, item in enumerate(items):
        if not isinstance(item, Mapping):
            raise ValidationError(f"record {position} is not an object")
        _reject_surrogates(item, f"record {position}")
        try:
            key, basis = _identity(item)
        except (RecursionError, ValueError, TypeError) as exc:
            raise ValidationError(
                f"record {position} is too deeply nested or not serialisable"
            ) from exc
        if key in manifest:
            raise ValidationError(f"duplicate record identity at item {position}: {key}")
        if basis == "content":
            problems.append(f"record {position} has no identifier; compared by content digest")
        manifest[key] = {**_descriptor(item), "sha256": _config_digest(item), "basis": basis}

    expected_map = _expected_digests(expected) if expected is not None else None
    entries: list[dict[str, Any]] = []
    counts = {"records": len(manifest), "expected": len(expected_map or {}),
              "match": 0, "changed": 0, "missing": 0, "unexpected": 0}
    if expected_map is not None:
        for key in sorted(set(expected_map) | set(manifest)):
            want = expected_map.get(key)
            have = manifest.get(key, {}).get("sha256")
            if want is None:
                status = "unexpected"
            elif have is None:
                status = "missing"
            elif want == have:
                status = "match"
            else:
                status = "changed"
            counts[status] += 1
            entry: dict[str, Any] = {"key": key, "status": status,
                                     "expected": want, "actual": have}
            if status != "match":
                entry["record"] = manifest.get(key) or {}
                entries.append(entry)
                if status == "changed":
                    problems.append(f"changed: {key}")
                elif status == "missing":
                    problems.append(f"missing: {key}")
                else:
                    problems.append(f"unexpected: {key}")

    valid = not problems
    summary = (
        f"{counts['records']} record(s) hashed"
        + (f" against {counts['expected']} expected: {counts['match']} match, "
           f"{counts['changed']} changed, {counts['missing']} missing, "
           f"{counts['unexpected']} unexpected." if expected_map is not None else ".")
    )
    return {
        "source": origin,
        "verified": expected_map is not None,
        "valid": valid,
        "manifest": manifest,
        "items": entries,
        "counts": counts,
        "problems": problems,
        "summary": summary,
    }
