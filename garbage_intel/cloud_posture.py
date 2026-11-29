"""Offline posture review of exported cloud configuration (area 09, G-0418..G-0434).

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
"""

from __future__ import annotations

import csv
import gzip
import io
import json
import os
import zlib
from collections import Counter
from collections.abc import Iterable, Mapping
from copy import deepcopy
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any

from .errors import ValidationError

_MAX_BYTES = 64 * 1024 * 1024  # per file, after decompression
_MAX_FILES = 10_000
_MAX_ITEMS = 50_000
_MAX_NODES = 200_000
_MAX_NEST = 6
_REDACTED = "[REDACTED]"

_CONTAINER_KEYS = ("data", "payload", "response", "result", "body", "content", "value", "items")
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
_SENSITIVE_PORTS = frozenset({"22", "3389", "445", "1433", "3306", "5432"})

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


def _parse_document(path: Path, text: str) -> Any:
    """Parse one exported file as CSV when named so, otherwise as JSON."""
    name = path.name.lower()
    if name.endswith(".csv") or name.endswith(".csv.gz"):
        try:
            reader = csv.DictReader(io.StringIO(text))
            rows = []
            for index, row in enumerate(reader):
                if index >= _MAX_ITEMS:
                    raise ValidationError(f"too many CSV rows in {path} (limit {_MAX_ITEMS})")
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
        if len(target) > _MAX_ITEMS:
            raise ValidationError(f"too many exported items (limit {_MAX_ITEMS})")

    def walk(value: Any, depth: int) -> None:
        nonlocal nodes
        if depth > _MAX_NEST or nodes >= _MAX_NODES:
            return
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
                    for element in item[:_MAX_ITEMS]:
                        if isinstance(element, Mapping):
                            add(target, element)
            for item in value.values():
                walk(item, depth + 1)
        elif isinstance(value, (list, tuple)):
            if id(value) in visited:
                return
            visited.add(id(value))
            nodes += 1
            for item in value[:_MAX_ITEMS]:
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


def _text(value: Any) -> str | None:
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
        text = _text(item)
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
    text = _text(value)
    if text is None:
        return None
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed.date()


def _resource_tail(value: Any) -> str | None:
    text = _text(value)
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
        arn = _text(_first(item, "LoadBalancerArn", "ARN", "arn"))
        if arn is None and not _text(_first(item, "LoadBalancerName", "Name")):
            continue
        load_balancers.append({
            "arn": arn,
            "name": _text(_first(item, "LoadBalancerName", "Name")),
            "type": _text(item.get("Type")),
            "scheme": _text(item.get("Scheme")),
            "dns_name": _text(item.get("DNSName")),
        })

    listeners = []
    for item in listeners_raw:
        arn = _text(_first(item, "ListenerArn", "ARN", "arn"))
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
            target = _text(action.get("TargetGroupArn"))
            if target:
                targets.append(target)
            kind = _text(action.get("Type"))
            if kind:
                kinds.append(kind)
        listeners.append({
            "arn": arn,
            "load_balancer_arn": _text(item.get("LoadBalancerArn")),
            "port": item.get("Port"),
            "protocol": _text(item.get("Protocol")),
            "target_group_arns": _sort_strings(targets),
            "action_types": _sort_strings(kinds),
        })

    target_groups = []
    for item in targets_raw:
        arn = _text(_first(item, "TargetGroupArn", "ARN", "arn"))
        if arn is None:
            continue
        target_groups.append({
            "arn": arn,
            "name": _text(item.get("TargetGroupName")),
            "target_type": _text(item.get("TargetType")),
            "protocol": _text(item.get("Protocol")),
            "port": item.get("Port"),
            "vpc_id": _text(item.get("VpcId")),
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
        elif _text(_first(candidate, "Id", "ARN")):
            raw_distributions.append(candidate)
    for wrapper in groups["CachePolicyList"] + groups["CachePolicies"]:
        if any(key in wrapper for key in ("Items", "items")):
            for key in ("Items", "items"):
                value = wrapper.get(key)
                if isinstance(value, list):
                    raw_policies.extend(item for item in value if isinstance(item, Mapping))
        elif _text(_first(wrapper, "Id", "Name")):
            raw_policies.append(wrapper)

    distributions = []
    referenced: set[str] = set()
    for item in raw_distributions:
        dist_id = _text(_first(item, "Id", "ARN"))
        if dist_id is None:
            continue
        default = item.get("DefaultCacheBehavior") or {}
        if not isinstance(default, Mapping):
            default = {}
        behaviors = []
        for behavior in item.get("CacheBehaviors") or []:
            if not isinstance(behavior, Mapping):
                continue
            policy = _text(behavior.get("CachePolicyId"))
            if policy:
                referenced.add(policy)
            behaviors.append({
                "path_pattern": _text(behavior.get("PathPattern")),
                "cache_policy_id": policy,
                "viewer_protocol_policy": _text(behavior.get("ViewerProtocolPolicy")),
            })
        default_policy = _text(default.get("CachePolicyId"))
        if default_policy:
            referenced.add(default_policy)
        origins = []
        for origin in item.get("Origins") or []:
            if isinstance(origin, Mapping):
                origins.append({
                    "id": _text(origin.get("Id")),
                    "domain_name": _text(origin.get("DomainName")),
                    "origin_path": _text(origin.get("OriginPath")),
                })
        distributions.append({
            "id": dist_id,
            "arn": _text(item.get("ARN")),
            "domain_name": _text(item.get("DomainName")),
            "status": _text(item.get("Status")),
            "enabled": item.get("Enabled") if isinstance(item.get("Enabled"), bool) else None,
            "comment": _text(item.get("Comment")),
            "default_cache_policy_id": default_policy,
            "viewer_protocol_policy": _text(default.get("ViewerProtocolPolicy")),
            "cache_behaviors": sorted(behaviors, key=lambda x: (x["path_pattern"] or "", x["cache_policy_id"] or "")),
            "origins": sorted(origins, key=lambda x: (x["id"] or "", x["domain_name"] or "")),
            "cache_policy_ids": _sort_strings(
                [p for p in [default_policy] + [b["cache_policy_id"] for b in behaviors] if p]
            ),
        })

    policies = []
    for item in raw_policies:
        policy_id = _text(_first(item, "Id", "ARN"))
        if policy_id is None:
            continue
        ttl = item.get("DefaultTTL")
        policies.append({
            "id": policy_id,
            "name": _text(item.get("Name")),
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
        name = _text(_first(item, "logGroupName", "name", "Name"))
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
            "kms_key_id": _text(item.get("kmsKeyId")),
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
            operation = _text(_first(item, "operationName", "operationNameValue", "operation"))
            if operation is None:
                continue
            events.append({
                "time": _text(_first(item, "eventTimestamp", "time", "eventTime")),
                "provider": _text(_first(item, "resourceProviderValue", "resourceProvider", "provider")) or "unknown",
                "resource_id": _text(_first(item, "resourceId", "resource")) or "unknown",
                "operation": operation,
                "category": _text(item.get("category")) or "unknown",
                "status": _text(item.get("status")) or _text(item.get("resultType")),
                "subscription": _text(item.get("subscriptionId")),
                "caller_present": _text(_first(item, "caller", "userId")) is not None,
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
            if not _text(_first(item, "id", "createdDateTime", "appDisplayName")):
                continue
            for key in item:
                if str(key).lower() in _SENSITIVE_SIGNIN_FIELDS | extra:
                    masked_keys.add(str(key))
            status = item.get("status") or {}
            if not isinstance(status, Mapping):
                status = {}
            risk = item.get("riskState") or item.get("riskLevelAggregated")
            events.append({
                "time": _text(item.get("createdDateTime")),
                "application": _text(item.get("appDisplayName")),
                "resource": _text(item.get("resourceDisplayName")),
                "client": _text(item.get("clientAppUsed")),
                "completion_status": _text(status.get("completionStatus")),
                "error_code": _text(status.get("errorCode")),
                "risk_state": _text(risk),
                "interactive": item.get("isInteractive") if isinstance(item.get("isInteractive"), bool) else None,
                "conditional_access": _text(item.get("conditionalAccessStatus")),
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
            if not _text(_first(item, "id", "displayName")):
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
            state = _text(item.get("state")) or "unknown"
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
                "id": _text(item.get("id")),
                "display_name": _text(item.get("displayName")),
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
                "grant_operator": _text(grant.get("operator")),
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
            if _text(_first(item, "principalId", "id")) and _text(item.get("appRoleId")):
                add_assignment(item)

    entries: list[dict[str, Any]] = []
    permissions: list[dict[str, Any]] = []
    for item in principals:
        app_id = _text(item.get("appId"))
        entry_id = _text(item.get("id"))
        if app_id is None and entry_id is None:
            continue
        entry = {
            "id": entry_id,
            "app_id": app_id,
            "display_name": _text(item.get("displayName")),
            "type": _text(item.get("servicePrincipalType")),
            "enabled": item.get("accountEnabled") if isinstance(item.get("accountEnabled"), bool) else None,
            "assignment_count": 0,
        }
        for role in item.get("appRoles") or []:
            if not isinstance(role, Mapping):
                continue
            value = _text(role.get("value"))
            if value is None:
                continue
            permissions.append({
                "principal": entry_id or app_id,
                "kind": "application",
                "value": value,
                "display_name": _text(role.get("displayName")),
                "id": _text(role.get("id")),
            })
        for scope in item.get("oauth2PermissionScopes") or []:
            if not isinstance(scope, Mapping):
                continue
            value = _text(scope.get("value"))
            if value is None:
                continue
            permissions.append({
                "principal": entry_id or app_id,
                "kind": "delegated",
                "value": value,
                "display_name": _text(scope.get("displayName")),
                "id": _text(scope.get("id")),
            })
        for access in item.get("requiredResourceAccess") or []:
            if not isinstance(access, Mapping):
                continue
            resource = _text(access.get("resourceAppId"))
            for role in access.get("resourceAccess") or []:
                if isinstance(role, Mapping):
                    permissions.append({
                        "principal": entry_id or app_id,
                        "kind": "required",
                        "value": _text(role.get("id")),
                        "resource": resource,
                    })
        entries.append(entry)

    for assignment in assignments:
        principal = _text(assignment.get("principalId"))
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
    assignment_id = _text(item.get("id"))
    if assignment_id:
        return assignment_id.lower()
    return "|".join(
        str(_text(_first(item, key)) or "").lower()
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
                if not _text(_first(item, "principalId", "roleDefinitionId", "id")):
                    continue
                key = _role_assignment_key(item)
                result[key] = {
                    "principal_id": _text(item.get("principalId")),
                    "principal_type": _text(item.get("principalType")),
                    "role_definition_id": _text(item.get("roleDefinitionId")),
                    "scope": _text(item.get("scope")),
                    "condition": _text(item.get("condition")),
                    "condition_version": _text(item.get("conditionVersion")),
                }
        return result

    old = snapshot(before)
    new = snapshot(after)
    comparable = ("principal_id", "principal_type", "role_definition_id", "scope", "condition")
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
            nsg = _text(_first(item, "networkSecurityGroupName", "name", "Name"))
            raw_rules = item.get("securityRules", item.get("SecurityRules"))
            if isinstance(raw_rules, Mapping):
                raw_rules = [raw_rules]
            if not isinstance(raw_rules, list):
                raw_rules = [item] if _text(item.get("direction")) else []
            for rule in raw_rules:
                if not isinstance(rule, Mapping):
                    continue
                fingerprint = json.dumps(
                    _sorted_json({"nsg": nsg, "rule": dict(rule)}), sort_keys=True, default=str
                )
                if fingerprint in seen_rules:
                    continue
                seen_rules.add(fingerprint)
                direction = _text(_first(rule, "direction", "Direction")) or "unknown"
                access = _text(_first(rule, "access", "Access")) or "unknown"
                protocol = _text(_first(rule, "protocol", "Protocol")) or "unknown"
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
                sensitive = sorted({port for port in dest_ports if port in _SENSITIVE_PORTS})
                if direction.lower() == "inbound" and access.lower() == "allow" and any_source:
                    if all_ports or sensitive:
                        flags.append("broad_inbound_allow")
                rules.append({
                    "nsg": nsg,
                    "name": _text(_first(rule, "name", "Name")),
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
            text = _text(value)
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
            text = _text(value.get("id") if isinstance(value, Mapping) else value)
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
                        "category": _text(_first(entry, "category", "categoryGroup")) or "unknown",
                        "enabled": entry.get("enabled") if isinstance(entry.get("enabled"), bool) else None,
                        "days": days,
                        "retention": status,
                    })
                categories.sort(key=lambda x: x["category"])
                settings.append({
                    "name": _text(item.get("name")),
                    "target": _text(_first(item, "workspaceId", "storageAccountId", "eventHubAuthorizationRuleId")),
                    "categories": categories,
                    "has_administrative": any(c["category"].lower() == "administrative" for c in categories),
                })
            elif "retentionPolicy" in item:
                policy = item.get("retentionPolicy") or {}
                if not isinstance(policy, Mapping):
                    policy = {}
                profiles.append({
                    "name": _text(item.get("name")),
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
            method = _text(_first(payload, "methodName", "method"))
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
                "timestamp": _text(item.get("timestamp")),
                "service": _text(_first(payload, "serviceName", "service")) or "unknown",
                "method": method,
                "method_type": method_type,
                "resource": _text(_first(payload, "resourceName", "resource")) or "unknown",
                "severity": _text(item.get("severity")),
                "principal_present": _text(auth.get("principalEmail")) is not None,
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
        role = _text(role_obj) if not isinstance(role_obj, Mapping) else _text(role_obj.get("name"))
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
        text = _text(reference_date)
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
        email = _text(_first(item, "email", "name"))
        if email and ("uniqueId" in item or "disabled" in item or "accountId" in item or "@" in email):
            accounts.append(item)
    for key in ("serviceAccountLastUsed", "lastUsedTimes", "usage", "lastUsed"):
        for item in groups[key]:
            if _text(_first(item, "serviceAccountEmail", "email", "name", "accountId")):
                metrics.append(item)

    def metric_for(account: Mapping[str, Any]) -> str | None:
        email = _text(account.get("email"))
        uid = _text(account.get("uniqueId"))
        raw: Any = _first(account, "lastUsedTime", "lastUsed", "lastAuthenticatedTime")
        for metric in metrics:
            candidate = _text(_first(metric, "serviceAccountEmail", "email", "accountId"))
            if email and candidate and candidate.lower() == email.lower():
                raw = _first(metric, "lastUsedTime", "lastUsed", "lastAuthenticatedTime")
                break
            candidate_id = _text(_first(metric, "serviceAccountUniqueId", "uniqueId"))
            if uid and candidate_id and candidate_id == uid:
                raw = _first(metric, "lastUsedTime", "lastUsed", "lastAuthenticatedTime")
                break
        return _text(raw)

    result: list[dict[str, Any]] = []
    for account in accounts:
        identifier = _text(account.get("email")) or _text(account.get("uniqueId")) or "unknown"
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
            "email": _text(account.get("email")),
            "unique_id": _text(account.get("uniqueId")),
            "display_name": _text(account.get("displayName")),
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
        text = _text(item.get(key))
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
        "all_values": _text(listing.get("allValues")),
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
                constraint = _text(_first(policy, "constraint", "name"))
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
            if not _text(_first(item, "name", "Name")) or "direction" not in item:
                continue
            priority = item.get("priority")
            if isinstance(priority, str) and priority.isdigit():
                priority = int(priority)
            protocols: set[str] = set()
            ports: set[str] = set()
            for key in ("allowed", "denied"):
                for entry in item.get(key) or []:
                    if isinstance(entry, Mapping):
                        protocol = _text(entry.get("IPProtocol"))
                        if protocol:
                            protocols.add(protocol)
                        ports.update(_text_list(entry.get("ports")))
            sources = _sort_strings(_text_list(item.get("sourceRanges")))
            destinations = _sort_strings(_text_list(item.get("destinationRanges")))
            direction = _text(item.get("direction")) or "unknown"
            action = _text(item.get("action")) or "unknown"
            flags: list[str] = []
            from_any = any(value.lower() in _INTERNET_PREFIXES for value in sources)
            all_ports = any(value.lower() in _ALL_PORTS for value in ports) or "all" in protocols
            if from_any:
                flags.append("source_any")
            if all_ports:
                flags.append("all_ports")
            if direction.upper() == "INGRESS" and action.lower() == "allow" and from_any:
                if all_ports or any(port in _SENSITIVE_PORTS for port in ports):
                    flags.append("broad_ingress_allow")
            if isinstance(priority, int) and priority <= 100:
                flags.append("evaluated_early")
            if item.get("disabled") is True:
                flags.append("disabled")
            rules.append({
                "name": _text(item.get("name")),
                "id": _text(item.get("id")),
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
            name = _text(_first(item, "name", "Name", "id"))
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
                    "role": _text(binding.get("role")),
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
                "location": _text(item.get("location")),
                "storage_class": _text(item.get("storageClass")),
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
