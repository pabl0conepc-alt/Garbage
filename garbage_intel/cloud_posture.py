"""Offline posture audit of exported cloud artifacts (catalogue area 09).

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
"""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import os
import re
import zlib
from collections import Counter, defaultdict, deque
from copy import deepcopy
from datetime import date, datetime, timedelta, timezone
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any, Iterable, Mapping

from .errors import ValidationError

_MAX_JSON_BYTES = 64 * 1024 * 1024
_MAX_ITEMS = 100_000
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


def _first(mapping: Any, keys: Iterable[str], default: Any = None) -> Any:
    if not isinstance(mapping, Mapping):
        return default
    for key in keys:
        if key in mapping and mapping[key] is not None and mapping[key] != "":
            return mapping[key]
    return default


def _text_list(value: Any) -> list[str]:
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


def _parse_time(value: Any) -> datetime | None:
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
    parsed = _parse_time(value)
    if parsed is None:
        raise ValidationError(f"{label} must be an ISO-8601 date or timestamp")
    return parsed


def _record_time(record: Mapping[str, Any]) -> datetime | None:
    """First parseable timestamp among the documented aliases."""
    for key in _TIME_KEYS:
        value = record.get(key)
        if isinstance(value, (str, datetime, date)):
            parsed = _parse_time(value)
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
    if len(items) > _MAX_ITEMS:
        raise ValidationError(f"too many records (limit {_MAX_ITEMS})")
    return list(items)


def _descriptor(record: Any) -> dict[str, Any]:
    """Compact, non-destructive summary of a cloud record."""
    if not isinstance(record, Mapping):
        return {"id": _UNKNOWN, "type": _UNKNOWN, "provider": _UNKNOWN,
                "account": _UNKNOWN, "project": _UNKNOWN, "region": _UNKNOWN}
    return {
        "id": _label(_first(record, _ID_KEYS)),
        "type": _label(_first(record, _TYPE_KEYS)),
        "provider": _provider_name(_first(record, ("provider", "cloudProvider", "cloud"))),
        "account": _label(_first(record, _ACCOUNT_KEYS)),
        "project": _label(_first(record, _PROJECT_KEYS)),
        "region": _label(_first(record, _REGION_KEYS)),
    }


def _identity(record: Mapping[str, Any], key_fields: tuple[str, ...] | None = None) -> tuple[str, str]:
    """Return ``(key, basis)`` for inventory comparison."""
    if key_fields:
        parts = [_label(record.get(field)) for field in key_fields]
        if all(part != _UNKNOWN for part in parts):
            return json.dumps(parts, ensure_ascii=False), "explicit"
    parts = [
        _provider_name(_first(record, ("provider", "cloudProvider", "cloud"))),
        _label(_first(record, _ACCOUNT_KEYS)),
        _label(_first(record, _PROJECT_KEYS)),
        _label(_first(record, ("compartmentId", "compartmentName"))),
        _label(_first(record, _REGION_KEYS)),
        _label(_first(record, _ID_KEYS)),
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
    if len(projects) > _MAX_ITEMS:
        raise ValidationError(f"too many projects (limit {_MAX_ITEMS})")
    expected = _text_list(expected_services)
    problems: list[str] = []
    reported: list[dict[str, Any]] = []

    for index, item in enumerate(projects):
        if not isinstance(item, Mapping):
            problems.append(f"project {index}: expected an object, got {type(item).__name__}")
            continue
        project = _label(_first(item, ("projectId", "project", "project_id")))
        configs = _first(item, ("auditConfigs", "audit_configs"), [])
        if configs is None:
            configs = []
        if not isinstance(configs, (list, tuple)):
            problems.append(f"project {project}: auditConfigs must be a list")
            configs = []
        if len(configs) > _MAX_ITEMS:
            raise ValidationError(f"project {project}: too many auditConfigs (limit {_MAX_ITEMS})")

        services: dict[str, dict[str, Any]] = {}
        all_types: list[str] = []
        for cfg_index, cfg in enumerate(configs):
            if not isinstance(cfg, Mapping):
                problems.append(f"project {project}: auditConfigs[{cfg_index}] is not an object")
                continue
            service = _label(_first(cfg, ("service", "serviceName")))
            entries = _first(cfg, ("auditLogConfigs", "audit_log_configs"), [])
            if not isinstance(entries, (list, tuple)):
                problems.append(f"project {project}/{service}: auditLogConfigs must be a list")
                entries = []
            log_types: list[str] = []
            exemptions: list[str] = []
            for entry in entries:
                if not isinstance(entry, Mapping):
                    problems.append(f"project {project}/{service}: invalid audit log config entry")
                    continue
                log_type = _label(_first(entry, ("logType", "log_type")))
                if log_type != _UNKNOWN:
                    if log_type not in _GCP_LOG_TYPES:
                        problems.append(f"project {project}/{service}: unrecognised logType {log_type!r}")
                    elif log_type not in log_types:
                        log_types.append(log_type)
                for member in _text_list(_first(entry, ("exemptions", "exemptedMembers"))):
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
    if len(events) > _MAX_ITEMS:
        raise ValidationError(f"too many OCI audit events (limit {_MAX_ITEMS})")
    return events


def group_by_compartment(events: Iterable[Mapping[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    """Group OCI Audit events by compartment id (fallback: name, then unknown)."""
    groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for event in events:
        if not isinstance(event, Mapping):
            continue
        key = _label(_first(event, ("compartmentId", "compartmentName", "compartment")))
        groups[key].append(deepcopy(dict(event)))
    return {key: groups[key] for key in sorted(groups)}


def summarize_compartments(groups: Mapping[str, Iterable[Mapping[str, Any]]]) -> dict[str, Any]:
    """Counts and action frequencies for :func:`group_by_compartment` output."""
    compartments: list[dict[str, Any]] = []
    for key in sorted(groups):
        events = list(groups[key])
        actions = Counter(_label(_first(event, _OPERATION_KEYS)) for event in events)
        compartments.append({
            "compartment": key,
            "count": len(events),
            "ids": sorted({_label(_first(event, ("compartmentId", "compartment")))
                           for event in events} - {_UNKNOWN}),
            "names": sorted({_label(_first(event, ("compartmentName", "compartment")))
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
        text = _first(source, ("statement", "text", "policyText", "policy_statement"))
        if isinstance(text, str):
            name = _label(_first(source, ("name", "displayName", "policyName")))
            return [(None if name == _UNKNOWN else name, text)]
        items = _unwrap(source, ("policies", "statements", "items", "data", "results"))
        if isinstance(items, (list, tuple, Mapping)):
            parsed = _policy_statements(items)
            owner = _label(_first(source, ("name", "displayName", "policyName")))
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
    if len(statements) > _MAX_ITEMS:
        raise ValidationError(f"too many OCI policy statements (limit {_MAX_ITEMS})")
    verbs_universe = set(_text_list(known_verbs)) if known_verbs is not None else set(_OCI_POLICY_VERBS)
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
    fields = tuple(_text_list(key_fields))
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
                nested = _first(value, ("id", "arn", "ocid", "name", "ref"))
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
    fields = tuple(_text_list(dependency_fields)) if dependency_fields is not None else _DEFAULT_DEPENDENCY_FIELDS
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
    if len(inputs) > _MAX_ITEMS:
        raise ValidationError(f"too many evidence files (limit {_MAX_ITEMS})")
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

    used: set[str] = set()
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
        value = _first(item, (key,))
        if isinstance(value, Mapping):
            value = _first(value, ("text", "id", "name", "shortDescription"))
        if value is not None:
            parts.append(str(value))
    raw = item.get("raw")
    if isinstance(raw, Mapping):
        for key in ("title", "description", "ruleId", "resourceName"):
            value = raw.get(key)
            if value is not None:
                parts.append(str(value))
    joined = " ".join(parts)[:20_000].lower()
    provider = _provider_name(_first(item, ("provider", "cloudProvider", "cloud", "source")))
    if provider == _UNKNOWN and isinstance(raw, Mapping):
        provider = _provider_name(_first(raw, ("provider", "cloudProvider", "cloud", "source")))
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
        controls: list[dict[str, Any]] = []
        matched_terms: list[str] = []
        for rule in candidates:
            terms = [term for term in rule["keywords"] if term in text]
            if not terms:
                continue
            if rule["provider"] != "generic" and rule["provider"] != provider and provider != _UNKNOWN:
                continue
            benchmark = profile_key if profile_key in _CIS_PROFILE_NAMES else provider
            if benchmark not in _CIS_PROFILE_NAMES:
                benchmark = "generic"
            controls.append({
                "benchmark": _CIS_PROFILE_NAMES[benchmark],
                "control": rule["control"], "title": rule["title"],
                "matched_by": terms,
            })
            matched_terms.extend(terms)
        mapped.append({
            "index": index,
            "id": _label(_first(item, ("id", "findingId", "ruleId", "resultId"))),
            "provider": provider, "controls": controls,
            "unmapped": not controls, "matched_terms": sorted(set(matched_terms)),
        })
    return {
        "profile": profile,
        "findings": mapped,
        "counts": {"findings": len(mapped), "mapped": sum(1 for item in mapped if not item["unmapped"]),
                   "unmapped": sum(1 for item in mapped if item["unmapped"])},
        "problems": problems,
        "note": "Heuristic suggestions only; confirm each control against the benchmark version before use.",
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
        driver = _first(_first(run, ("tool",)), ("driver",))
        tool_name = _label(_first(driver, ("name",)))
        rules = _first(driver, ("rules",), [])
        rule_index = {_label(_first(rule, ("id",))): rule for rule in rules
                      if isinstance(rule, Mapping)}
        results = _first(run, ("results",), [])
        if not isinstance(results, (list, tuple)):
            problems.append(f"SARIF run {run_index}: results must be a list")
            continue
        for result_index, result in enumerate(results):
            if not isinstance(result, Mapping):
                problems.append(f"SARIF run {run_index} result {result_index}: expected an object, skipped")
                continue
            rule_id = _label(_first(result, ("ruleId", "rule_id"))
                             or _first(_first(result, ("rule",)), ("id",)))
            rule = rule_index.get(rule_id, {}) if rule_id != _UNKNOWN else {}
            level = _label(_first(result, ("level",))
                           or _first(rule, ("defaultConfiguration", "level")))
            message = _first(result, ("message",))
            text = _first(message, ("text", "markdown", "id")) if isinstance(message, Mapping) else message
            locations = _first(result, ("locations",), [])
            uris: list[str] = []
            for location in locations if isinstance(locations, (list, tuple)) else []:
                physical = _first(location, ("physicalLocation",))
                artifact = _first(physical, ("artifactLocation",))
                uri = _first(artifact, ("uri", "uriBaseId"))
                if uri:
                    uris.append(str(uri))
            properties = _first(result, ("properties",), {})
            if not isinstance(properties, Mapping):
                properties = {}
            findings.append({
                "id": _label(_first(result, ("id", "guid"))) or None,
                "ruleId": rule_id if rule_id != _UNKNOWN else None,
                "title": str(text) if text else None,
                "severity": level if level != _UNKNOWN else None,
                "source": tool_name if tool_name != _UNKNOWN else None,
                "resource": uris[0] if uris else _label(_first(properties, _ID_KEYS, None)),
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
        version = _label(_first(data, ("version", "Version")))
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
    if len(findings) > _MAX_ITEMS:
        raise ValidationError(f"too many CSPM findings (limit {_MAX_ITEMS})")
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
                    nested = _first(value, ("text", "id", "name", "displayName", "value"))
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
            resource = _first(resource, ("id", "name", "arn", "uri"))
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
        source_value = _first(item, _PROVENANCE_KEYS)
        if isinstance(source_value, Mapping):
            source_value = _first(source_value, ("name", "file", "path", "type"))
        info = {
            "index": index,
            "source": _label(source_value) if source_value is not None else (origin or _UNKNOWN),
            "provider": _provider_name(_first(item, ("provider", "cloudProvider", "cloud"))),
            "account": _label(_first(item, _ACCOUNT_KEYS)),
            "project": _label(_first(item, _PROJECT_KEYS)),
            "region": _label(_first(item, _REGION_KEYS)),
            "compartment": _label(_first(item, _COMPARTMENT_KEYS)),
            "identifier": _label(_first(item, _ID_KEYS)),
            "type": _label(_first(item, _TYPE_KEYS)),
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
            result[label] = {item.casefold() for item in _text_list(value)}
    elif configured_regions is not None:
        values = _text_list(configured_regions)
        if values:
            result["*"] = {item.casefold() for item in values}
    if isinstance(config, Mapping):
        flat = _text_list(_first(config, ("region", "regions", "defaultRegion", "location")))
        if flat:
            provider = _provider_name(_first(config, ("provider", "cloudProvider", "cloud")))
            result.setdefault(provider if provider != _UNKNOWN else "*", set()).update(
                item.casefold() for item in flat)
        for key, value in config.items():
            if isinstance(value, Mapping):
                nested = _text_list(_first(value, ("region", "regions", "defaultRegion", "location")))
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
        provider = _provider_name(_first(item, ("provider", "cloudProvider", "cloud")))
        reported_raw: list[str] = []
        for key in _REGION_KEYS:
            reported_raw.extend(_text_list(item.get(key)))
        reported = list(dict.fromkeys(reported_raw))
        embedded = _text_list(_first(item, ("configuredRegion", "expectedRegion", "configRegion",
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


def _bucket_range(start: datetime, end: datetime, granularity: str) -> list[str]:
    step = timedelta(hours=1) if granularity == "hour" else timedelta(days=1)
    first = datetime(start.year, start.month, start.day, start.hour if granularity == "hour" else 0,
                     tzinfo=timezone.utc)
    last = datetime(end.year, end.month, end.day, end.hour if granularity == "hour" else 0,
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
    required = tuple(_text_list(required_fields)) if required_fields is not None else ("time",)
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
        service = _label(_first(item, _SERVICE_KEYS))
        if service != _UNKNOWN:
            seen_services.add(service)
        account = _label(_first(item, _ACCOUNT_KEYS + _COMPARTMENT_KEYS))
        if account != _UNKNOWN:
            seen_accounts.add(account)
        identifier = _label(_first(item, ("id", "eventId", "eventID")))
        if identifier != _UNKNOWN:
            event_ids[identifier] += 1

    expected_serv = _text_list(expected_services)
    expected_acc = _text_list(expected_accounts)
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
    explicit = _label(_first(event, ("operationType", "category", "managementEvent"))).casefold()
    if explicit in ("read", "write", "delete", "create", "update", "list"):
        return explicit
    name = _label(_first(event, _OPERATION_KEYS)).casefold()
    if _first(event, ("readOnly", "isReadOnly")) is True or name.startswith(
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
    types = {value.casefold() for value in _text_list(operation_types)}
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
        name = _label(_first(item, _OPERATION_KEYS))
        if op_pattern and not (fnmatchcase(name.casefold(), op_pattern.casefold())
                               or op_pattern.casefold() in name.casefold()):
            continue
        if types and _operation_type(item) not in types:
            continue
        if service_label:
            actual = _label(_first(item, _SERVICE_KEYS))
            if actual.casefold() != service_label.casefold():
                continue
        if account_label:
            actual_account = _label(_first(item, _ACCOUNT_KEYS + _COMPARTMENT_KEYS))
            if actual_account.casefold() != account_label.casefold():
                continue
        selected.append(deepcopy(dict(item)))

    matched = len(selected)
    truncated = matched > max_results
    selected = selected[:max_results]
    by_operation = Counter(_label(_first(item, _OPERATION_KEYS)) for item in selected)
    by_service = Counter(_label(_first(item, _SERVICE_KEYS)) for item in selected)
    moments = (_record_time(item) for item in selected)
    by_day = Counter(_bucket_key(moment, "day") for moment in moments if moment is not None)
    filters = {
        "start": start_at.isoformat() if start_at else None,
        "end": end_at.isoformat() if end_at else None,
        "operation": op_pattern, "operation_types": sorted(types),
        "service": service_label, "account": account_label,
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
