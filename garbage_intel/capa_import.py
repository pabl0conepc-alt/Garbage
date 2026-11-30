"""Read CAPA reports as leads, never as proof of what a sample does.

CAPA (mandiant/capa) matches static rules against a binary and points at the
addresses that triggered them. This module parses a CAPA JSON report: it never
loads, unpacks, imports or executes the sample. Every match is normalised into
a capability with ``rule``, ``namespace``, ``attack`` ids, ``evidence``
(addresses and descriptions) and an explicit ``confidence``.

A matched rule is an indication for manual review, not a confirmation.
Confidence is copied from the report (``unknown`` when absent) instead of being
guessed from the rule name, and every result carries a ``limitation`` stating
that the evidence must be checked by an analyst.
"""

from __future__ import annotations

import json
from typing import Any, Iterator

from .errors import ValidationError

CAPA_LIMITATION = (
    "CAPA associa regras a trechos da amostra: uma regra correspondida é um "
    "indício, não uma confirmação. Endereços e descrições exigem revisão manual "
    "e nenhuma amostra é executada."
)
UNKNOWN_CONFIDENCE = "unknown"


def _limitation(value: Any) -> str:
    """Keep the mandatory "indício, não confirmação" notice first.

    A report supplied by an operator may add context, but it cannot replace
    or weaken the warning attached to every capability.
    """
    extra = _text(value)
    if not extra or extra in CAPA_LIMITATION or extra.startswith(CAPA_LIMITATION):
        return CAPA_LIMITATION
    return f"{CAPA_LIMITATION} {extra[:500]}"


# Defensive caps for unusually large or hostile reports (parsing only).
MAX_EVIDENCE_ITEMS = 200
MAX_TREE_NODES = 5000


def _text(value: Any) -> str:
    """Return a short plain string; never coerce containers into text."""
    if isinstance(value, str):
        return value.strip()
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return str(value)
    return ""


def _strings(value: Any) -> list[str]:
    """Flatten strings, numbers, lists and {'value': ...} nodes into strings."""
    if isinstance(value, str):
        return [value.strip()] if value.strip() else []
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return [str(value)]
    if isinstance(value, (list, tuple, set)):
        result: list[str] = []
        for item in value:
            result.extend(_strings(item))
        return result
    if isinstance(value, dict):
        for key in ("value", "address", "id", "name"):
            if key in value:
                return _strings(value[key])
    return []


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, (list, tuple, set)):
        return list(value)
    return [value]


def _iter_nodes(match: Any) -> Iterator[tuple[dict[str, Any], dict[str, Any]]]:
    """Yield (entry, node) for each match-tree item, with a node budget."""
    stack = [match]
    seen = 0
    while stack:
        item = stack.pop()
        if isinstance(item, list):
            stack.extend(reversed(item))
            continue
        if not isinstance(item, dict):
            continue
        if seen >= MAX_TREE_NODES:
            return
        seen += 1
        node = item.get("node")
        yield item, node if isinstance(node, dict) else {}
        children = item.get("children")
        if isinstance(children, list):
            stack.extend(reversed(children))
        elif children is not None:
            stack.append(children)


def _namespace(meta: dict[str, Any]) -> str:
    names = sorted(set(_strings(meta.get("namespace"))))
    return names[0] if names else ""


def _attack(meta: dict[str, Any]) -> list[str]:
    """Keep ATT&CK technique ids (T1234 / T1234.001), not marketing names."""
    ids: set[str] = set()
    for item in _as_list(meta.get("attack")):
        if isinstance(item, dict):
            identifier = _text(item.get("id"))
            alternative = _text(item.get("technique"))
            if not identifier and alternative.upper().startswith("T") and alternative[1:2].isdigit():
                identifier = alternative
        else:
            identifier = _text(item)
        identifier = identifier.strip().upper()
        head, _, tail = identifier.partition(".")
        if head.startswith("T") and head[1:].isdigit() and (not tail or tail.isdigit()):
            ids.add(identifier if not tail else f"{head}.{tail}")
    return sorted(ids)


def _confidence(body: dict[str, Any], meta: dict[str, Any]) -> str:
    """Copy the report's confidence; never infer one from the rule name."""
    value = _text(meta.get("confidence")) or _text(body.get("confidence"))
    if not value:
        for entry, node in _iter_nodes(body.get("match")):
            value = _text(node.get("confidence")) or _text(entry.get("confidence"))
            if value:
                break
    return value.lower() or UNKNOWN_CONFIDENCE


def _evidence(body: dict[str, Any], warnings: list[str]) -> list[dict[str, str]]:
    """Collect (address, description) pairs from match trees and flat lists."""
    found: set[tuple[str, str]] = set()

    for entry, node in _iter_nodes(body.get("match")):
        for source in (node, entry):
            addresses = _strings(source.get("addresses") or source.get("address"))
            description = _text(source.get("description")) or _text(source.get("value"))
            for address in addresses or [""]:
                if address or description:
                    found.add((address, description))

    for item in _as_list(body.get("evidence")):
        if isinstance(item, dict):
            description = _text(item.get("description")) or _text(item.get("value"))
            for address in _strings(item.get("addresses") or item.get("address")) or [""]:
                if address or description:
                    found.add((address, description))
        else:
            for value in _strings(item):
                found.add(("", value))

    items = [
        {"address": address, "description": description}
        for address, description in sorted(found)
    ]
    if len(items) > MAX_EVIDENCE_ITEMS:
        warnings.append(
            f"evidence for '{_text(body.get('rule')) or _text(body.get('name'))}' "
            f"truncated to {MAX_EVIDENCE_ITEMS} items"
        )
        items = items[:MAX_EVIDENCE_ITEMS]
    return items


def _capability_pairs(data: dict[str, Any]) -> list[tuple[str, Any]]:
    result = data.get("result")
    raw = result.get("capabilities") if isinstance(result, dict) else None
    if raw is None:
        raw = data.get("capabilities")
    if isinstance(raw, dict):
        return list(raw.items())
    if isinstance(raw, list):
        pairs: list[tuple[str, Any]] = []
        for index, body in enumerate(raw):
            name = ""
            if isinstance(body, dict):
                name = _text(body.get("rule")) or _text(body.get("name")) or _text(body.get("capability"))
            pairs.append((name or f"capability-{index + 1}", body))
        return pairs
    raise ValidationError("CAPA report has no capabilities object")


def import_capa_json(data: Any) -> dict[str, Any]:
    """Normalise a CAPA report; the sample itself is never touched."""
    if isinstance(data, (str, bytes, bytearray)):
        try:
            data = json.loads(data)
        except (ValueError, UnicodeDecodeError) as exc:
            raise ValidationError(f"invalid CAPA JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise ValidationError("CAPA report must be a JSON object")

    meta = data.get("meta")
    meta = meta if isinstance(meta, dict) else {}
    sample_raw = meta.get("sample")
    sample_raw = sample_raw if isinstance(sample_raw, dict) else {}
    sample = {key: _text(sample_raw.get(key)) for key in ("md5", "sha1", "sha256", "path")}

    warnings: list[str] = []
    capabilities: list[dict[str, Any]] = []
    for name, body in _capability_pairs(data):
        if not isinstance(body, dict):
            warnings.append(f"capability '{name}' ignored: unexpected shape")
            continue
        rule = _text(name) or _text(body.get("rule")) or _text(body.get("name"))
        if not rule:
            warnings.append(f"capability '{name}' ignored: no rule name")
            continue
        cap_meta = body.get("meta")
        cap_meta = cap_meta if isinstance(cap_meta, dict) else {}
        limitation = _limitation(cap_meta.get("limitation") or body.get("limitation"))
        capabilities.append(
            {
                "rule": rule,
                "namespace": _namespace(cap_meta) or _text(body.get("namespace")),
                "attack": _attack(cap_meta) or sorted(
                    {value.upper() for value in _strings(body.get("attack")) if value}
                ),
                "evidence": _evidence(body, warnings),
                "confidence": _confidence(body, cap_meta),
                "limitation": limitation,
            }
        )

    return {
        "tool": "capa",
        "version": _text(meta.get("version")),
        "sample": sample,
        "capabilities": capabilities,
        "total": len(capabilities),
        "warnings": warnings,
        "limitation": _limitation(meta.get("limitation")),
    }


def capability_evidence(capability: dict[str, Any]) -> dict[str, Any]:
    """Render one capability for display, always as a lead and never as proof."""
    if not isinstance(capability, dict):
        raise ValidationError("capability must be an object")
    rule = _text(capability.get("rule")) or _text(capability.get("name"))
    if not rule:
        raise ValidationError("capability has no rule")

    pairs: set[tuple[str, str]] = set()
    for item in _as_list(capability.get("evidence")):
        if isinstance(item, dict):
            address = _text(item.get("address"))
            description = _text(item.get("description")) or _text(item.get("value"))
        else:
            address, description = "", _text(item)
        if address or description:
            pairs.add((address, description))
    evidence = [
        {"address": address, "description": description}
        for address, description in sorted(pairs)
    ]

    addresses = sorted({item["address"] for item in evidence if item["address"]})
    descriptions = sorted({item["description"] for item in evidence if item["description"]})
    confidence = _text(capability.get("confidence")).lower() or UNKNOWN_CONFIDENCE
    limitation = _limitation(capability.get("limitation"))
    return {
        "rule": rule,
        "namespace": _text(capability.get("namespace")),
        "attack": sorted({value.upper() for value in _strings(capability.get("attack")) if value}),
        "confidence": confidence,
        "evidence": evidence,
        "addresses": addresses,
        "descriptions": descriptions,
        "confirmed": False,
        "is_confirmation": False,
        "limitation": limitation,
        "summary": (
            f"Regra '{rule}': {len(addresses)} endereço(s) e {len(descriptions)} "
            f"descrição(ões) para revisão; confiança {confidence}. Indício, não confirmação."
        ),
    }


def _capabilities(report: Any) -> list[dict[str, Any]]:
    if isinstance(report, dict):
        items = report.get("capabilities")
        if isinstance(items, list) and all(
            isinstance(item, dict) and ("rule" in item or "name" in item) for item in items
        ):
            return items
    return import_capa_json(report)["capabilities"]


def _key(capability: dict[str, Any]) -> tuple[str, str]:
    return (
        _text(capability.get("namespace")).casefold(),
        (_text(capability.get("rule")) or _text(capability.get("name"))).casefold(),
    )


def _signature(capability: dict[str, Any]) -> tuple[Any, ...]:
    evidence = tuple(
        (_text(item.get("address")), _text(item.get("description")))
        if isinstance(item, dict)
        else ("", _text(item))
        for item in _as_list(capability.get("evidence"))
    )
    return (
        _key(capability),
        tuple(sorted({value.upper() for value in _strings(capability.get("attack")) if value})),
        tuple(sorted(set(evidence))),
        _text(capability.get("confidence")).lower() or UNKNOWN_CONFIDENCE,
    )


def compare_capa(old: Any, new: Any) -> dict[str, Any]:
    """Diff two versions of a sample (imported reports or raw reports)."""
    old_caps = _capabilities(old)
    new_caps = _capabilities(new)
    old_by = {_key(capability): capability for capability in old_caps}
    new_by = {_key(capability): capability for capability in new_caps}

    def sort_key(key: tuple[str, str]) -> tuple[str, str]:
        return (key[0], key[1])

    added_keys = sorted(set(new_by) - set(old_by), key=sort_key)
    removed_keys = sorted(set(old_by) - set(new_by), key=sort_key)
    unchanged: list[dict[str, Any]] = []
    changed: list[dict[str, Any]] = []
    for key in sorted(set(old_by) & set(new_by), key=sort_key):
        if _signature(old_by[key]) == _signature(new_by[key]):
            unchanged.append(new_by[key])
        else:
            previous, current = old_by[key], new_by[key]
            changed.append(
                {
                    "rule": _text(current.get("rule")) or _text(current.get("name")),
                    "namespace": _text(current.get("namespace")),
                    "old": previous,
                    "new": current,
                }
            )

    added = [new_by[key] for key in added_keys]
    removed = [old_by[key] for key in removed_keys]
    return {
        "added": added,
        "removed": removed,
        "unchanged": unchanged,
        "changed": changed,
        "counts": {
            "added": len(added),
            "removed": len(removed),
            "unchanged": len(unchanged),
            "changed": len(changed),
        },
        "limitation": CAPA_LIMITATION,
    }
