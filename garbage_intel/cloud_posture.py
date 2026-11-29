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
"""

from __future__ import annotations

import fnmatch
import gzip
import ipaddress
import json
import os
import re
import zlib
from collections import Counter
from copy import deepcopy
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from .cloud_audit import expand_iam_policy
from .errors import ValidationError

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


def _flatten(value: Any, prefix: str = "", depth: int = 0) -> dict[str, Any]:
    """Flatten an exported configuration into bounded, dotted field paths."""
    result: dict[str, Any] = {}
    if isinstance(value, dict):
        for key in sorted(value):
            path = f"{prefix}.{key}" if prefix else _text(key)
            child = value[key]
            if isinstance(child, (dict, list)) and depth + 1 < _MAX_DEPTH:
                result.update(_flatten(child, path, depth + 1))
            else:
                result[path] = child
            if len(result) >= _MAX_PATHS:
                break
    elif isinstance(value, list):
        for index, child in enumerate(value):
            path = f"{prefix}[{index}]"
            if isinstance(child, (dict, list)) and depth + 1 < _MAX_DEPTH:
                result.update(_flatten(child, path, depth + 1))
            else:
                result[path] = child
            if len(result) >= _MAX_PATHS:
                break
    elif prefix:
        result[prefix] = value
    return result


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
        elif isinstance(compliance, list) and compliance:
            statuses = {
                _text(entry.get("ComplianceType")) for entry in compliance if isinstance(entry, dict)
            }
            status = sorted(statuses)[0] if statuses else None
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
        wanted_config = _flatten(expected[resource_id]["configuration"])
        actual_config = _flatten(record.get("configuration") or {})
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
        "baseline_fields": {key: sorted(_flatten(item["configuration"])) for key, item in sorted(expected.items())},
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
    return flattened[:_MAX_ITEMS]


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
    elif isinstance(source, str) and not source.strip().startswith("#") and "\n" in source:
        raw_lines = source.splitlines()[: _MAX_LINES + 1]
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
