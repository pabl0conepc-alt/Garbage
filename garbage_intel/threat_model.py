"""Offline threat modelling over declarative trust-boundary documents.

An analyst supplies a JSON document (mapping, JSON text or JSON bytes):

    {"system": "payments",
     "boundaries": [{"id": "tb-1", "name": "Internet", "trust": "untrusted",
                     "components": ["waf"],
                     "data_flows": [{"from": "waf", "to": "api",
                                     "data": ["session"], "direction": "in"}]}],
     "assets": [{"id": "a1", "name": "records", "sensitivity": "high",
                 "boundary": "tb-1"}]}

Nothing is scanned, resolved or executed: the document is data. Every function
is bounded (``MAX_*``) and deterministic (sorted mappings, stable lists).
``trust`` is one of ``untrusted``/``low``/``medium``/``high`` and a flow
``direction`` is ``in``/``out``/``bidirectional`` (default ``in``).
"""

from __future__ import annotations

import hashlib
import json
from collections import Counter, defaultdict
from collections.abc import Mapping
from typing import Any

from .errors import ValidationError

MAX_BOUNDARIES = 10_000
MAX_FLOWS = 100_000
MAX_ASSETS = 100_000
MAX_TEXT_CHARS = 4096
TRUST_LEVELS = ("untrusted", "low", "medium", "high")
DIRECTIONS = ("in", "out", "bidirectional")


def _text(value: Any, label: str, *, required: bool = True) -> str:
    if value is None:
        if required:
            raise ValidationError(f"{label} is required")
        return ""
    if not isinstance(value, str):
        raise ValidationError(f"{label} must be text")
    text = value.strip()
    if len(text) > MAX_TEXT_CHARS:
        raise ValidationError(f"{label} exceeds {MAX_TEXT_CHARS} characters")
    if required and not text:
        raise ValidationError(f"{label} must not be empty")
    return text


def _strings(value: Any, label: str) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, list):
        raise ValidationError(f"{label} must be a list")
    result = []
    for index, item in enumerate(value):
        result.append(_text(item, f"{label}[{index}]"))
    return result


def _flows(value: Any, label: str) -> list[dict[str, Any]]:
    if value is None:
        return []
    if not isinstance(value, list):
        raise ValidationError(f"{label} must be a list")
    if len(value) > MAX_FLOWS:
        raise ValidationError(f"{label} exceeds {MAX_FLOWS} entries")
    result = []
    for index, item in enumerate(value):
        if not isinstance(item, Mapping):
            raise ValidationError(f"{label}[{index}] must be an object")
        direction = _text(
            item.get("direction", "in"), f"{label}[{index}].direction"
        )
        if direction not in DIRECTIONS:
            raise ValidationError(
                f"{label}[{index}].direction must be one of: {', '.join(DIRECTIONS)}"
            )
        result.append(
            {
                "from": _text(item.get("from"), f"{label}[{index}].from"),
                "to": _text(item.get("to"), f"{label}[{index}].to"),
                "data": _strings(item.get("data"), f"{label}[{index}].data"),
                "direction": direction,
            }
        )
    return result


def _boundary(value: Any, index: int) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        raise ValidationError(f"boundaries[{index}] must be an object")
    label = f"boundaries[{index}]"
    trust = _text(value.get("trust"), f"{label}.trust")
    if trust not in TRUST_LEVELS:
        raise ValidationError(f"{label}.trust must be one of: {', '.join(TRUST_LEVELS)}")
    return {
        "id": _text(value.get("id"), f"{label}.id"),
        "name": _text(value.get("name"), f"{label}.name", required=False),
        "trust": trust,
        "components": _strings(value.get("components"), f"{label}.components"),
        "data_flows": _flows(value.get("data_flows"), f"{label}.data_flows"),
    }


def _asset(value: Any, index: int) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        raise ValidationError(f"assets[{index}] must be an object")
    label = f"assets[{index}]"
    return {
        "id": _text(value.get("id"), f"{label}.id"),
        "name": _text(value.get("name"), f"{label}.name", required=False),
        "sensitivity": _text(value.get("sensitivity"), f"{label}.sensitivity",
                             required=False),
        "boundary": _text(value.get("boundary"), f"{label}.boundary", required=False),
    }


def _reject_surrogates(value: Any, label: str) -> None:
    """Reject lone UTF-16 surrogates anywhere in an analyst-supplied value.

    ``json.dumps(..., ensure_ascii=False).encode("utf-8")`` cannot encode a
    surrogate, so digests and reports would leak ``UnicodeEncodeError``.  The
    walk is iterative and cycle-safe so hostile Python objects cannot recurse.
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


def _document(value: Any) -> tuple[Mapping[str, Any], list[Any], list[Any]]:
    """Return the document plus its raw boundary/asset lists (shape checked)."""
    if isinstance(value, (bytes, bytearray)):
        try:
            value = bytes(value).decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValidationError("document bytes must be UTF-8 JSON") from exc
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except (ValueError, RecursionError) as exc:
            raise ValidationError("document must be valid JSON") from exc
    if not isinstance(value, Mapping):
        raise ValidationError("document must be an object")
    _reject_surrogates(value, "document")
    boundaries = value.get("boundaries", [])
    if not isinstance(boundaries, list):
        raise ValidationError("boundaries must be a list")
    if len(boundaries) > MAX_BOUNDARIES:
        raise ValidationError(f"boundaries exceed {MAX_BOUNDARIES} entries")
    for index, item in enumerate(boundaries):
        if not isinstance(item, Mapping):
            raise ValidationError(f"boundaries[{index}] must be an object")
    assets = value.get("assets", [])
    if not isinstance(assets, list):
        raise ValidationError("assets must be a list")
    if len(assets) > MAX_ASSETS:
        raise ValidationError(f"assets exceed {MAX_ASSETS} entries")
    for index, item in enumerate(assets):
        if not isinstance(item, Mapping):
            raise ValidationError(f"assets[{index}] must be an object")
    return value, boundaries, assets


def _parsed(value: Any) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    _, boundaries, assets = _document(value)
    return (
        [_boundary(item, index) for index, item in enumerate(boundaries)],
        [_asset(item, index) for index, item in enumerate(assets)],
    )


def _canonical(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {str(key): _canonical(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_canonical(item) for item in value]
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return str(value)


def inventory_trust_boundaries(document: Any) -> dict[str, Any]:
    """Count boundaries, components, flows and assets by declared labels."""
    boundaries, assets = _parsed(document)
    components = {component for item in boundaries for component in item["components"]}
    flows = [flow for item in boundaries for flow in item["data_flows"]]
    return {
        "boundaries": len(boundaries),
        "by_trust": dict(sorted(Counter(item["trust"] for item in boundaries).items())),
        "components": len(components),
        "flows": len(flows),
        "by_direction": dict(sorted(Counter(flow["direction"] for flow in flows).items())),
        "assets": len(assets),
        "by_sensitivity": dict(
            sorted(Counter(item["sensitivity"] for item in assets if item["sensitivity"]).items())
        ),
    }


def validate_trust_boundaries(document: Any) -> dict[str, Any]:
    """Check every declared field and return all problems at once.

    A malformed document shape raises ``ValidationError``; problems inside a
    record are collected so one pass shows everything.
    """
    _, boundaries, assets = _document(document)
    problems: list[str] = []
    flows = 0
    for index, item in enumerate(boundaries):
        label = f"boundaries[{index}]"
        if not isinstance(item.get("id"), str) or not item.get("id", "").strip():
            problems.append(f"{label}.id is required")
        if item.get("trust") not in TRUST_LEVELS:
            problems.append(f"{label}.trust must be one of: {', '.join(TRUST_LEVELS)}")
        components = item.get("components", [])
        if not isinstance(components, list):
            problems.append(f"{label}.components must be a list")
        else:
            for position, component in enumerate(components):
                if not isinstance(component, str) or not component.strip():
                    problems.append(f"{label}.components[{position}] must be non-empty text")
        raw_flows = item.get("data_flows", [])
        if not isinstance(raw_flows, list):
            problems.append(f"{label}.data_flows must be a list")
            continue
        flows += len(raw_flows)
        for position, flow in enumerate(raw_flows):
            flow_label = f"{label}.data_flows[{position}]"
            if not isinstance(flow, Mapping):
                problems.append(f"{flow_label} must be an object")
                continue
            for key in ("from", "to"):
                if not isinstance(flow.get(key), str) or not flow.get(key, "").strip():
                    problems.append(f"{flow_label}.{key} is required")
            if flow.get("direction", "in") not in DIRECTIONS:
                problems.append(f"{flow_label}.direction must be one of: {', '.join(DIRECTIONS)}")
    for index, item in enumerate(assets):
        label = f"assets[{index}]"
        if not isinstance(item.get("id"), str) or not item.get("id", "").strip():
            problems.append(f"{label}.id is required")
        if not isinstance(item.get("boundary"), str) or not item.get("boundary", "").strip():
            problems.append(f"{label}.boundary is required")
    return {
        "valid": not problems,
        "problems": problems,
        "counts": {"boundaries": len(boundaries), "flows": flows, "assets": len(assets)},
    }


def verify_trust_boundaries_integrity(document: Any) -> dict[str, Any]:
    """Flag duplicate ids, dangling references and hash the content."""
    raw, boundaries, assets = _document(document)
    parsed = [_boundary(item, index) for index, item in enumerate(boundaries)]
    parsed_assets = [_asset(item, index) for index, item in enumerate(assets)]
    issues: list[str] = []
    seen: set[str] = set()
    known = {item["id"] for item in parsed}
    for item in parsed:
        if item["id"] in seen:
            issues.append(f"duplicate boundary id: {item['id']}")
        seen.add(item["id"])
    asset_seen: set[str] = set()
    for item in parsed_assets:
        if item["id"] in asset_seen:
            issues.append(f"duplicate asset id: {item['id']}")
        asset_seen.add(item["id"])
        if item["boundary"] and item["boundary"] not in known:
            issues.append(f"asset {item['id']} points to unknown boundary {item['boundary']}")
    components = {component for item in parsed for component in item["components"]}
    for item in parsed:
        for flow in item["data_flows"]:
            for key in ("from", "to"):
                if flow[key] not in components:
                    issues.append(
                        f"boundary {item['id']} flow {key} references unknown component {flow[key]}"
                    )
    try:
        canonical = json.dumps(_canonical(raw), sort_keys=True, ensure_ascii=False)
        digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    except (RecursionError, ValueError, TypeError) as exc:
        raise ValidationError(
            "document is too deeply nested or not serialisable"
        ) from exc
    return {"valid": not issues, "issues": issues, "digest": digest}


def index_trust_boundaries(document: Any) -> dict[str, Any]:
    """Deterministic indexes by id, component, trust level and asset boundary."""
    boundaries, assets = _parsed(document)
    by_component: dict[str, list[str]] = defaultdict(list)
    by_trust: dict[str, list[str]] = defaultdict(list)
    assets_by_boundary: dict[str, list[str]] = defaultdict(list)
    for item in boundaries:
        for component in item["components"]:
            if item["id"] not in by_component[component]:
                by_component[component].append(item["id"])
        by_trust[item["trust"]].append(item["id"])
    for item in assets:
        if item["boundary"] and item["id"] not in assets_by_boundary[item["boundary"]]:
            assets_by_boundary[item["boundary"]].append(item["id"])
    return {
        "by_id": {item["id"]: item for item in sorted(boundaries, key=lambda row: row["id"])},
        "by_component": {key: sorted(by_component[key]) for key in sorted(by_component)},
        "by_trust": {key: sorted(by_trust[key]) for key in sorted(by_trust)},
        "assets_by_boundary": {
            key: sorted(assets_by_boundary[key]) for key in sorted(assets_by_boundary)
        },
    }


def classify_trust_boundaries(document: Any) -> dict[str, Any]:
    """Classify each boundary as external/mixed/internal from declared facts.

    ``flags`` says whether the boundary sends (``outbound``) or receives
    (``inbound``) a declared flow, based on which boundary owns the endpoint
    components. This is a descriptive classification, not a risk score.
    """
    boundaries, _ = _parsed(document)
    owners: dict[str, set[str]] = defaultdict(set)
    for item in boundaries:
        for component in item["components"]:
            owners[component].add(item["id"])
    inbound: set[str] = set()
    outbound: set[str] = set()
    for item in boundaries:
        for flow in item["data_flows"]:
            outbound |= owners.get(flow["from"], set())
            inbound |= owners.get(flow["to"], set())
    result = []
    for item in sorted(boundaries, key=lambda row: row["id"]):
        if item["trust"] == "untrusted":
            klass = "external"
        elif item["trust"] == "high":
            klass = "internal"
        else:
            klass = "mixed"
        flags = []
        if item["id"] in inbound:
            flags.append("inbound")
        if item["id"] in outbound:
            flags.append("outbound")
        result.append(
            {"id": item["id"], "class": klass, "trust": item["trust"], "flags": flags}
        )
    totals = Counter(item["class"] for item in result)
    return {
        "boundaries": result,
        "counts": {key: totals.get(key, 0) for key in ("external", "internal", "mixed")},
    }


def compare_trust_boundaries(left: Any, right: Any) -> dict[str, Any]:
    """Compare two documents by boundary id: added, removed and changed fields."""
    old = {item["id"]: item for item in _parsed(left)[0]}
    new = {item["id"]: item for item in _parsed(right)[0]}
    added = sorted(set(new) - set(old))
    removed = sorted(set(old) - set(new))
    changed = []
    for key in sorted(set(old) & set(new)):
        fields = sorted(
            field
            for field in ("name", "trust", "components", "data_flows")
            if old[key][field] != new[key][field]
        )
        if fields:
            changed.append({"id": key, "fields": fields})
    return {
        "added": added,
        "removed": removed,
        "changed": changed,
        "counts": {
            "added": len(added),
            "removed": len(removed),
            "changed": len(changed),
            "unchanged": len(set(old) & set(new)) - len(changed),
        },
    }


def correlate_trust_boundaries(document: Any) -> dict[str, Any]:
    """Link flows, components and assets across boundaries."""
    boundaries, assets = _parsed(document)
    owners: dict[str, set[str]] = defaultdict(set)
    for item in boundaries:
        for component in item["components"]:
            owners[component].add(item["id"])
    crossing: list[dict[str, Any]] = []
    for item in boundaries:
        for flow in item["data_flows"]:
            source = owners.get(flow["from"], set())
            target = owners.get(flow["to"], set())
            if not source or not target or source & target:
                continue
            for from_boundary in sorted(source):
                for to_boundary in sorted(target):
                    crossing.append(
                        {
                            "from_boundary": from_boundary,
                            "to_boundary": to_boundary,
                            "from": flow["from"],
                            "to": flow["to"],
                            "data": flow["data"],
                        }
                    )
    shared = {
        component: sorted(items)
        for component, items in sorted(owners.items())
        if len(items) > 1
    }
    assets_by_boundary: dict[str, list[str]] = defaultdict(list)
    known = {item["id"] for item in boundaries}
    unreferenced = []
    for item in assets:
        if item["boundary"] in known:
            assets_by_boundary[item["boundary"]].append(item["id"])
        else:
            unreferenced.append(item["id"])
    reason_codes = set()
    if crossing:
        reason_codes.add("cross_boundary_flows")
    if shared:
        reason_codes.add("shared_components")
    if unreferenced:
        reason_codes.add("unreferenced_assets")
    if not any(item["data_flows"] for item in boundaries):
        reason_codes.add("no_flows")
    if assets:
        reason_codes.add("assets_present")
    return {
        "crossing_flows": crossing,
        "shared_components": shared,
        "assets_by_boundary": {key: sorted(assets_by_boundary[key]) for key in sorted(assets_by_boundary)},
        "unreferenced_assets": sorted(unreferenced),
        "counts": {
            "boundaries": len(boundaries),
            "crossing_flows": len(crossing),
            "shared_components": len(shared),
            "assets": len(assets),
            "unreferenced_assets": len(unreferenced),
        },
        "reason_codes": sorted(reason_codes),
    }


def detect_trust_boundary_changes(before: Any, after: Any) -> dict[str, Any]:
    """Per-id diff between two documents (field-level)."""
    comparison = compare_trust_boundaries(before, after)
    return {
        "added": comparison["added"],
        "removed": comparison["removed"],
        "changed": comparison["changed"],
        "counts": {
            "added": comparison["counts"]["added"],
            "removed": comparison["counts"]["removed"],
            "changed": comparison["counts"]["changed"],
        },
    }


def explain_trust_boundaries(document: Any) -> dict[str, Any]:
    """Join inventory, integrity, classification and correlation."""
    inventory = inventory_trust_boundaries(document)
    integrity = verify_trust_boundaries_integrity(document)
    classified = classify_trust_boundaries(document)
    correlated = correlate_trust_boundaries(document)
    boundaries, _ = _parsed(document)
    reason_codes = set(correlated["reason_codes"])
    if any(item["trust"] == "untrusted" for item in boundaries):
        reason_codes.add("external_boundary_present")
    if integrity["issues"]:
        reason_codes.add("integrity_issues")
    summary = (
        f"{inventory['boundaries']} boundary(ies) over {inventory['components']} component(s), "
        f"{inventory['flows']} flow(s), {inventory['assets']} asset(s)."
    )
    lines = [
        f"trust: {inventory['by_trust']}",
        f"classes: {classified['counts']}",
        f"digest: {integrity['digest']}",
    ]
    lines.extend(
        f"flow: {item['from']} -> {item['to']} "
        f"({item['from_boundary']} -> {item['to_boundary']})"
        for item in correlated["crossing_flows"]
    )
    lines.extend(f"issue: {issue}" for issue in integrity["issues"])
    return {
        "summary": summary,
        "lines": lines,
        "facts": {
            "boundaries": inventory["boundaries"],
            "trust": inventory["by_trust"],
            "components": inventory["components"],
            "flows": inventory["flows"],
            "assets": inventory["assets"],
            "classes": classified["counts"],
            "digest": integrity["digest"],
        },
        "reason_codes": sorted(reason_codes),
    }


def export_trust_boundaries(document: Any, *, fmt: str = "json") -> str:
    """Export the normalised document as deterministic JSON or JSON Lines.

    ``jsonl`` writes one boundary per line, sorted by id; ``json`` writes the
    whole normalised document with sorted keys.
    """
    if fmt not in ("json", "jsonl"):
        raise ValidationError("fmt must be 'json' or 'jsonl'")
    boundaries, assets = _parsed(document)
    normalised = {
        "system": _text(_document(document)[0].get("system"), "system", required=False),
        "boundaries": boundaries,
        "assets": assets,
    }
    if fmt == "jsonl":
        return "\n".join(
            json.dumps(item, sort_keys=True, ensure_ascii=False)
            for item in sorted(normalised["boundaries"], key=lambda row: row["id"])
        )
    return json.dumps(normalised, sort_keys=True, ensure_ascii=False, indent=1)


MAX_SNAPSHOTS = 1_000


def track_trust_boundaries(snapshots: Any) -> dict[str, Any]:
    """Track boundaries across successive documents.

    Each snapshot is the document itself or ``{"label": str, "document": doc}``.
    Between consecutive snapshots, ids that appear are ``new``, ids that vanish
    are ``resolved`` and common ids with changed fields are ``changed``.
    """
    if not isinstance(snapshots, (list, tuple)):
        raise ValidationError("snapshots must be a list")
    if len(snapshots) > MAX_SNAPSHOTS:
        raise ValidationError(f"snapshots exceed {MAX_SNAPSHOTS} entries")
    records: list[dict[str, Any]] = []
    new_all: list[str] = []
    resolved_all: list[str] = []
    changed_all: list[dict[str, Any]] = []
    previous: dict[str, dict[str, Any]] | None = None
    for index, snapshot in enumerate(snapshots):
        if not isinstance(snapshot, Mapping):
            raise ValidationError(f"snapshots[{index}] must be an object")
        label = snapshot.get("label", f"snapshot-{index + 1}")
        if not isinstance(label, str) or not label.strip():
            raise ValidationError(f"snapshots[{index}].label must be non-empty text")
        boundaries, _ = _parsed(snapshot.get("document", snapshot))
        current = {item["id"]: item for item in boundaries}
        if previous is not None:
            new_all.extend(sorted(set(current) - set(previous)))
            resolved_all.extend(sorted(set(previous) - set(current)))
            for key in sorted(set(current) & set(previous)):
                fields = sorted(
                    field
                    for field in ("name", "trust", "components", "data_flows")
                    if current[key][field] != previous[key][field]
                )
                if fields:
                    changed_all.append({"id": key, "fields": fields})
        records.append({"label": label.strip(), "boundaries": len(boundaries)})
        previous = current
    reason_codes = set()
    if len(records) == 1:
        reason_codes.add("single_snapshot")
    if new_all:
        reason_codes.add("new_boundaries")
    if resolved_all:
        reason_codes.add("resolved_boundaries")
    if changed_all:
        reason_codes.add("changed_boundaries")
    return {
        "snapshots": records,
        "new": new_all,
        "resolved": resolved_all,
        "changed": changed_all,
        "counts": {
            "snapshots": len(records),
            "new": len(new_all),
            "resolved": len(resolved_all),
            "changed": len(changed_all),
        },
        "reason_codes": sorted(reason_codes),
    }


def trust_boundary_report(document: Any) -> dict[str, Any]:
    """Build a sectioned report: inventory, classification, correlation, integrity."""
    inventory = inventory_trust_boundaries(document)
    classified = classify_trust_boundaries(document)
    correlated = correlate_trust_boundaries(document)
    integrity = verify_trust_boundaries_integrity(document)
    explained = explain_trust_boundaries(document)
    sections = [
        {
            "name": "inventory",
            "lines": [
                f"boundaries: {inventory['boundaries']}",
                f"trust: {inventory['by_trust']}",
                f"components: {inventory['components']}",
                f"flows: {inventory['flows']} ({inventory['by_direction']})",
                f"assets: {inventory['assets']} ({inventory['by_sensitivity']})",
            ],
        },
        {
            "name": "classification",
            "lines": [
                f"{item['id']}: {item['class']} ({item['trust']}) flags={item['flags']}"
                for item in classified["boundaries"]
            ]
            + [f"counts: {classified['counts']}"],
        },
        {
            "name": "correlation",
            "lines": [
                f"crossing: {item['from_boundary']} -> {item['to_boundary']} "
                f"({item['from']} -> {item['to']})"
                for item in correlated["crossing_flows"]
            ]
            + [
                f"shared component: {key} in {value}"
                for key, value in correlated["shared_components"].items()
            ]
            + [f"unreferenced assets: {correlated['unreferenced_assets']}"],
        },
        {
            "name": "integrity",
            "lines": [f"digest: {integrity['digest']}"]
            + [f"issue: {issue}" for issue in integrity["issues"]],
        },
    ]
    return {
        "summary": explained["summary"],
        "sections": sections,
        "reason_codes": explained["reason_codes"],
    }
