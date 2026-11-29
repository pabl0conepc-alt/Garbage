"""Ciclo de vida de detecções: testes, compatibilidade, aprovação e alertas.

Módulo novo, autocontido e somente stdlib para os itens **G-0854 a G-0875** da
área 18 do catálogo. Os itens G-0851..G-0853 já são cobertos por
``garbage_intel.sigma_validator`` e não são reimplementados aqui.

Limites deliberados:

* nenhuma rede, nenhum clone, nenhum download e nenhuma dependência externa;
* a avaliação de regras cobre o subconjunto usual de Sigma (seleções nomeadas,
  operadores ``AND``/``OR``/``NOT``, listas de valores, curingas e os
  modificadores ``contains``/``startswith``/``endswith``/``re``/``all``);
  agregações (``1 of them``, ``| count()``) não são avaliadas;
* as consultas convertidas são representações textuais para revisão humana:
  nenhum backend real é contatado e a validação de conversão usa os mesmos
  eventos sintéticos das regras;
* registros persistentes (datasets, aprovações, estados, alertas e supressões)
  ficam em umarquivo JSON local, nunca em banco de dados ou serviço externo.
"""

from __future__ import annotations

import difflib
import fnmatch
import hashlib
import json
import os
import re
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from .sigma_validator import (
    SigmaValidatorError,
    _load_rule,
    parse_condition,
    validate_rule,
)

__all__ = [
    "DetectionLifecycleError",
    "LIFECYCLE_STATES",
    "STATE_TRANSITIONS",
    "BACKENDS",
    "run_rule_tests",
    "register_dataset",
    "dataset_balance",
    "record_expected_false_positives",
    "render_false_positive_doc",
    "required_log_fields",
    "check_logsource_inventory",
    "attack_mapping",
    "parse_correlation_rule",
    "correlation_windows",
    "backend_field_matrix",
    "unsupported_condition_operators",
    "convert_rule",
    "diff_conversion",
    "validate_conversion",
    "approve_rule",
    "export_package",
    "change_state",
    "rule_state",
    "retire_rule",
    "import_siem_alerts",
    "list_alerts",
    "alert_frequency",
    "rules_without_alerts",
    "noisy_rules",
    "register_suppression",
    "list_suppressions",
    "active_suppressions",
]

MAX_TEXT = 4096
MAX_RULES = 500
MAX_EVENTS = 1000
MAX_FIELDS = 200
MAX_ALERTS = 5000
MAX_ENTRIES = 500
MAX_REGISTRY_BYTES = 4 * 1024 * 1024
MAX_DURATION_SECONDS = 30 * 24 * 3600
MIN_JUSTIFICATION = 8

DEFAULT_REGISTRY = Path(".garbage") / "detection_lifecycle" / "records.json"

LIFECYCLE_STATES = ("draft", "test", "approved", "obsolete", "retired")
STATE_TRANSITIONS: dict[str, tuple[str, ...]] = {
    "draft": ("test", "obsolete"),
    "test": ("draft", "approved", "obsolete"),
    "approved": ("obsolete", "retired"),
    "obsolete": ("draft", "retired"),
    "retired": (),
}

BACKENDS: dict[str, dict[str, Any]] = {
    "generic": {
        "operators": ("AND", "OR", "NOT"),
        "modifiers": ("contains", "startswith", "endswith", "re", "all"),
        "style": "where",
        "table": "events",
        "field_aliases": {},
    },
    "splunk": {
        "operators": ("AND", "OR", "NOT"),
        "modifiers": ("contains", "startswith", "endswith", "re", "all"),
        "style": "splunk",
        "table": "events",
        "field_aliases": {},
    },
    "elasticsearch": {
        "operators": ("AND", "OR", "NOT"),
        "modifiers": ("contains", "startswith", "endswith", "all"),
        "style": "querystring",
        "table": "events",
        "field_aliases": {},
    },
    "kusto": {
        "operators": ("AND", "OR", "NOT"),
        "modifiers": ("contains", "startswith", "endswith", "all"),
        "style": "kusto",
        "table": "Events",
        "field_aliases": {},
    },
    "sql": {
        "operators": ("AND", "OR", "NOT"),
        "modifiers": ("contains", "startswith", "endswith", "all"),
        "style": "sql",
        "table": "events",
        "field_aliases": {},
    },
}

_TECHNIQUE_TAG = re.compile(r"(?i)(?:attack\.)?(t\d{4}(?:\.\d{3})?)")
_DURATION = re.compile(r"^(\d+)([smhd]?)$", re.I)
_EMPTY_RECORDS: dict[str, Any] = {
    "version": 1,
    "datasets": {},
    "false_positives": {},
    "approvals": {},
    "states": {},
    "alerts": [],
    "suppressions": [],
}


class DetectionLifecycleError(ValueError):
    """Invalid input or unreadable local lifecycle registry."""


def _text(value: Any) -> str:
    if isinstance(value, str):
        return value.strip()
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    return ""


def _required_text(value: Any, field: str, *, limit: int = MAX_TEXT) -> str:
    text = _text(value)
    if not text:
        raise DetectionLifecycleError(f"{field} must not be empty")
    if len(text) > limit:
        raise DetectionLifecycleError(f"{field} exceeds {limit} characters")
    return text


def _bounded(items: Any, field: str, limit: int) -> list[Any]:
    if not isinstance(items, (list, tuple)):
        raise DetectionLifecycleError(f"{field} must be a list")
    if len(items) > limit:
        raise DetectionLifecycleError(f"{field} exceeds {limit} items")
    return list(items)


def _load(data: Any) -> dict[str, Any]:
    try:
        rule = _load_rule(data)
    except SigmaValidatorError as exc:
        raise DetectionLifecycleError(str(exc)) from exc
    return rule


def _rule_id(rule: dict[str, Any], explicit: Any = None) -> str:
    return (
        _required_text(explicit, "rule_id")
        if explicit is not None
        else _text(rule.get("id")) or _text(rule.get("title"))
    )


def _ids(rules: Any) -> list[str]:
    result: list[str] = []
    for item in _bounded(rules, "rules", MAX_RULES):
        if isinstance(item, dict):
            result.append(_rule_id(_load(item)))
        else:
            result.append(_required_text(item, "rule id"))
    if any(not item for item in result):
        raise DetectionLifecycleError("every rule must have an id")
    return result


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).isoformat(timespec="seconds").replace(
        "+00:00", "Z"
    )


def _parse_time(value: Any, field: str) -> datetime:
    if isinstance(value, datetime):
        moment = value
    else:
        text = _required_text(value, field, limit=64)
        try:
            moment = datetime.fromisoformat(text.replace("Z", "+00:00"))
        except ValueError as exc:
            raise DetectionLifecycleError(f"invalid {field}: {text!r}") from exc
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc)


def _parse_duration(value: Any, field: str = "duration") -> int:
    if isinstance(value, bool):
        raise DetectionLifecycleError(f"{field} must be a duration")
    if isinstance(value, int):
        seconds = value
    elif isinstance(value, str):
        match = _DURATION.fullmatch(_required_text(value, field, limit=32).lower())
        if not match:
            raise DetectionLifecycleError(
                f"{field} must look like '30s', '15m', '1h', '7d' or seconds"
            )
        multiplier = {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400}[match.group(2)]
        seconds = int(match.group(1)) * multiplier
    else:
        raise DetectionLifecycleError(f"{field} must be a duration")
    if not 0 < seconds <= MAX_DURATION_SECONDS:
        raise DetectionLifecycleError(
            f"{field} must be between 1 and {MAX_DURATION_SECONDS} seconds"
        )
    return seconds


def _digest(*parts: Any) -> str:
    payload = "\x1f".join(_text(part) for part in parts).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()[:16]


def _registry_path(registry: Any = None) -> Path:
    raw = os.fspath(registry) if isinstance(registry, (str, os.PathLike)) else None
    if raw is None or not raw.strip():
        raw = os.fspath(DEFAULT_REGISTRY)
    path = Path(os.path.abspath(os.path.expanduser(raw)))
    if path.is_symlink():
        raise DetectionLifecycleError("registry must not be a symbolic link")
    return path


def _read_records(registry: Any = None) -> dict[str, Any]:
    path = _registry_path(registry)
    if not path.exists():
        return json.loads(json.dumps(_EMPTY_RECORDS))
    if path.is_symlink() or not path.is_file():
        raise DetectionLifecycleError("registry must be a regular file")
    if path.stat().st_size > MAX_REGISTRY_BYTES:
        raise DetectionLifecycleError("registry is too large")
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise DetectionLifecycleError(f"invalid registry: {exc}") from exc
    if not isinstance(payload, dict):
        raise DetectionLifecycleError("invalid registry: expected an object")
    for key, default in _EMPTY_RECORDS.items():
        if key == "version":
            continue
        current = payload.setdefault(key, json.loads(json.dumps(default)))
        if not isinstance(current, type(default)):
            raise DetectionLifecycleError(f"invalid registry field: {key}")
    payload["version"] = 1
    return payload


def _write_records(payload: dict[str, Any], registry: Any = None) -> str:
    path = _registry_path(registry)
    temporary = ""
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        handle_fd, temporary = tempfile.mkstemp(
            dir=str(path.parent), prefix=".detections-", suffix=".tmp"
        )
        with os.fdopen(handle_fd, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, indent=2, sort_keys=True, ensure_ascii=False)
            handle.write("\n")
        os.replace(temporary, path)
    except OSError as exc:
        raise DetectionLifecycleError(f"could not write registry: {exc}") from exc
    finally:
        if temporary and os.path.exists(temporary):
            os.unlink(temporary)
    return str(path)


# ---------------------------------------------------------------------------
# Selecções e avaliação local de regras (G-0854)
# ---------------------------------------------------------------------------


def _clauses(mapping: dict[str, Any], prefix: str = "") -> list[dict[str, Any]]:
    result: list[dict[str, Any]] = []
    for key, value in mapping.items():
        parts = str(key).split("|")
        field = parts[0].strip()
        modifiers = [part.strip().lower() for part in parts[1:] if part.strip()]
        if not field:
            continue
        path = f"{prefix}.{field}" if prefix else field
        if isinstance(value, dict) and not modifiers:
            result.extend(_clauses(value, path))
            continue
        values = list(value) if isinstance(value, (list, tuple)) else [value]
        result.append({"field": path, "modifiers": modifiers, "values": values})
    return result


def _alternatives(value: Any) -> list[list[dict[str, Any]]]:
    if isinstance(value, dict):
        return [_clauses(value)]
    if isinstance(value, list):
        groups: list[list[dict[str, Any]]] = []
        for item in value:
            if isinstance(item, dict):
                groups.extend(_alternatives(item))
        return groups
    return []


def _selections(rule: dict[str, Any]) -> dict[str, Any]:
    detection = rule.get("detection")
    if not isinstance(detection, dict):
        return {}
    return {
        str(name): value
        for name, value in detection.items()
        if name not in ("condition", "timeframe")
    }


def _conditions(rule: dict[str, Any]) -> list[dict[str, Any]]:
    detection = rule.get("detection")
    raw = detection.get("condition") if isinstance(detection, dict) else None
    expressions = [raw] if isinstance(raw, str) else []
    if isinstance(raw, (list, tuple)):
        expressions = [item for item in raw if isinstance(item, str) and item.strip()]
    return [parse_condition(expression) for expression in expressions]


def _lookup(event: dict[str, Any], field: str) -> tuple[bool, Any]:
    if field in event:
        return True, event[field]
    lowered = {str(key).lower(): key for key in event}
    if field.lower() in lowered:
        return True, event[lowered[field.lower()]]
    if "." in field:
        head, rest = field.split(".", 1)
        if head.lower() in lowered:
            nested = event[lowered[head.lower()]]
            if isinstance(nested, dict):
                return _lookup(nested, rest)
    return False, None


def _field_values(event: dict[str, Any], field: str) -> list[Any]:
    found, value = _lookup(event, field)
    if not found:
        return []
    if isinstance(value, (list, tuple)):
        return list(value)
    return [value]


def _match_scalar(actual: Any, expected: Any, modifiers: list[str]) -> bool:
    if expected is None:
        return actual is None
    if actual is None:
        return False
    actual_text = _text(actual)
    expected_text = _text(expected)
    if "re" in modifiers:
        try:
            return re.search(expected_text, actual_text) is not None
        except re.error:
            return False
    if "contains" in modifiers:
        return expected_text.lower() in actual_text.lower()
    if "startswith" in modifiers:
        return actual_text.lower().startswith(expected_text.lower())
    if "endswith" in modifiers:
        return actual_text.lower().endswith(expected_text.lower())
    if "*" in expected_text or "?" in expected_text:
        return fnmatch.fnmatchcase(actual_text.lower(), expected_text.lower())
    return actual_text.lower() == expected_text.lower()


def _eval_clause(clause: dict[str, Any], event: dict[str, Any]) -> bool:
    values = _field_values(event, _text(clause.get("field")))
    expected = clause.get("values")
    if not isinstance(expected, list):
        expected = [expected]
    if not values:
        return any(item is None for item in expected)
    modifiers = [str(item) for item in clause.get("modifiers", [])]
    if "all" in modifiers:
        return bool(expected) and all(
            any(_match_scalar(value, item, modifiers) for value in values)
            for item in expected
        )
    return any(
        any(_match_scalar(value, item, modifiers) for value in values)
        for item in expected
    )


def _eval_selection(groups: list[list[dict[str, Any]]], event: dict[str, Any]) -> bool:
    return any(
        bool(group) and all(_eval_clause(clause, event) for clause in group)
        for group in groups
    )


def _eval_ast(ast: Any, results: dict[str, bool]) -> bool:
    if not isinstance(ast, dict):
        return False
    kind = ast.get("type")
    if kind == "identifier":
        return bool(results.get(str(ast.get("name")), False))
    if kind == "not":
        return not _eval_ast(ast.get("operand"), results)
    if kind == "and":
        return _eval_ast(ast.get("left"), results) and _eval_ast(
            ast.get("right"), results
        )
    if kind == "or":
        return _eval_ast(ast.get("left"), results) or _eval_ast(
            ast.get("right"), results
        )
    return False


def _eval_rule_event(rule: dict[str, Any], event: dict[str, Any]) -> bool:
    selections = _selections(rule)
    groups = {name: _alternatives(value) for name, value in selections.items()}
    results = {
        name: _eval_selection(value, event) for name, value in groups.items()
    }
    conditions = _conditions(rule)
    if not conditions:
        return False
    return all(
        parsed["valid"] and _eval_ast(parsed["ast"], results)
        for parsed in conditions
    )


def _dataset_cases(dataset: Any) -> tuple[str, list[dict[str, Any]], list[dict[str, Any]]]:
    if not isinstance(dataset, dict):
        raise DetectionLifecycleError("dataset must be a mapping")
    name = (
        _text(dataset.get("name"))
        or _text(dataset.get("id"))
        or "dataset"
    )
    positive = _bounded(
        dataset.get("positive", dataset.get("positives", [])),
        "positive cases",
        MAX_EVENTS,
    )
    negative = _bounded(
        dataset.get("negative", dataset.get("negatives", [])),
        "negative cases",
        MAX_EVENTS,
    )
    for cases in (positive, negative):
        if any(not isinstance(case, dict) for case in cases):
            raise DetectionLifecycleError("every synthetic event must be a mapping")
    if not positive and not negative:
        raise DetectionLifecycleError("dataset has no events")
    return name, positive, negative


def dataset_balance(dataset: Any) -> dict[str, Any]:
    """G-0856: proportion of positive and negative cases in a test dataset."""
    _, positive, negative = _dataset_cases(dataset)
    total = len(positive) + len(negative)
    positive_ratio = round(len(positive) / total, 4)
    negative_ratio = round(len(negative) / total, 4)
    warnings: list[str] = []
    if not positive:
        warnings.append("dataset has no positive cases")
    if not negative:
        warnings.append("dataset has no negative cases")
    return {
        "total": total,
        "positive": len(positive),
        "negative": len(negative),
        "positive_ratio": positive_ratio,
        "negative_ratio": negative_ratio,
        "ratio": (
            round(len(positive) / len(negative), 4) if negative else None
        ),
        "balanced": bool(positive and negative and 0.2 <= positive_ratio <= 0.8),
        "warnings": warnings,
    }


def run_rule_tests(rule: Any, dataset: Any, *, rule_id: Any = None) -> dict[str, Any]:
    """G-0854: run a rule against known synthetic positive/negative events."""
    loaded = _load(rule)
    name, positive, negative = _dataset_cases(dataset)
    validation = validate_rule(loaded)
    report: dict[str, Any] = {
        "rule_id": _rule_id(loaded, rule_id),
        "dataset": name,
        "valid": validation["valid"],
        "errors": list(validation["errors"]),
        "balance": dataset_balance(dataset),
        "counts": {
            "true_positive": 0,
            "false_positive": 0,
            "true_negative": 0,
            "false_negative": 0,
        },
        "total": 0,
        "passed": 0,
        "failed": 0,
        "results": [],
    }
    if not validation["valid"]:
        return report
    cases = [(event, True) for event in positive] + [
        (event, False) for event in negative
    ]
    for index, (event, expected) in enumerate(cases):
        matched = _eval_rule_event(loaded, event)
        if expected and matched:
            outcome = "true_positive"
        elif not expected and matched:
            outcome = "false_positive"
        elif not expected and not matched:
            outcome = "true_negative"
        else:
            outcome = "false_negative"
        passed = outcome in ("true_positive", "true_negative")
        report["counts"][outcome] += 1
        report["passed" if passed else "failed"] += 1
        report["results"].append(
            {
                "index": index,
                "expected": expected,
                "matched": matched,
                "outcome": outcome,
                "passed": passed,
            }
        )
    report["total"] = len(cases)
    return report


def register_dataset(
    rule_id: Any, dataset: Any, *, registry: Any = None
) -> dict[str, Any]:
    """G-0855: associate a named synthetic test dataset with a rule."""
    rid = _required_text(rule_id, "rule_id")
    name, positive, negative = _dataset_cases(dataset)
    payload = _read_records(registry)
    bucket = payload["datasets"].setdefault(rid, {})
    dataset_id = _digest(rid, name)
    previous = bucket.get(dataset_id)
    bucket[dataset_id] = {
        "dataset_id": dataset_id,
        "rule_id": rid,
        "name": name,
        "positive": positive,
        "negative": negative,
        "balance": dataset_balance(dataset),
        "registered_at": _iso(_utc_now()),
    }
    path = _write_records(payload, registry)
    return {
        "rule_id": rid,
        "dataset_id": dataset_id,
        "name": name,
        "counts": {"positive": len(positive), "negative": len(negative)},
        "previous": previous,
        "registry": path,
        "registered": True,
    }


# ---------------------------------------------------------------------------
# Documentação, campos e inventário (G-0857 a G-0860)
# ---------------------------------------------------------------------------


def render_false_positive_doc(rule_id: Any, entries: Any) -> str:
    """G-0857: render expected-false-positive documentation as Markdown."""
    rid = _required_text(rule_id, "rule_id")
    lines = [
        f"# Falsos positivos esperados — {rid}",
        "",
        "| Contexto | Motivo | Mitigação |",
        "| --- | --- | --- |",
    ]
    for entry in _bounded(entries, "entries", MAX_ENTRIES):
        if not isinstance(entry, dict):
            raise DetectionLifecycleError("every false-positive entry must be a mapping")
        context = _required_text(entry.get("context"), "entry.context")
        reason = _required_text(entry.get("reason"), "entry.reason")
        mitigation = _text(entry.get("mitigation")) or "nenhuma registrada"
        escaped = [
            value.replace("|", "\\|").replace("\n", " ")
            for value in (context, reason, mitigation)
        ]
        lines.append("| " + " | ".join(escaped) + " |")
    lines.append("")
    return "\n".join(lines)


def record_expected_false_positives(
    rule_id: Any, entries: Any, *, registry: Any = None
) -> dict[str, Any]:
    """G-0857: store and document the expected false positives of a rule."""
    rid = _required_text(rule_id, "rule_id")
    normalized: list[dict[str, str]] = []
    for entry in _bounded(entries, "entries", MAX_ENTRIES):
        if not isinstance(entry, dict):
            raise DetectionLifecycleError("every false-positive entry must be a mapping")
        normalized.append(
            {
                "context": _required_text(entry.get("context"), "entry.context"),
                "reason": _required_text(entry.get("reason"), "entry.reason"),
                "mitigation": _text(entry.get("mitigation")),
                "example": _text(entry.get("example")),
            }
        )
    normalized.sort(key=lambda item: (item["context"], item["reason"]))
    payload = _read_records(registry)
    previous = payload["false_positives"].get(rid, {}).get("entries", [])
    payload["false_positives"][rid] = {
        "entries": normalized,
        "recorded_at": _iso(_utc_now()),
    }
    path = _write_records(payload, registry)
    return {
        "rule_id": rid,
        "entries": normalized,
        "previous": previous,
        "document": render_false_positive_doc(rid, normalized),
        "registry": path,
        "recorded": True,
    }


def required_log_fields(rule: Any) -> dict[str, Any]:
    """G-0858: list the mandatory log fields used by a rule's selections."""
    loaded = _load(rule)
    logsource = loaded.get("logsource")
    if not isinstance(logsource, dict):
        logsource = {}
    by_selection: dict[str, list[str]] = {}
    modifiers: set[str] = set()
    for name, value in _selections(loaded).items():
        fields: list[str] = []
        for group in _alternatives(value):
            for clause in group:
                field = _text(clause.get("field"))
                if field and field not in fields:
                    fields.append(field)
                modifiers.update(str(item) for item in clause.get("modifiers", []))
        by_selection[name] = sorted(fields)
    all_fields = sorted({field for fields in by_selection.values() for field in fields})
    if len(all_fields) > MAX_FIELDS:
        raise DetectionLifecycleError(f"rule uses more than {MAX_FIELDS} fields")
    return {
        "rule_id": _rule_id(loaded),
        "logsource": {
            str(key): _text(value)
            for key, value in logsource.items()
            if key in ("product", "category", "service")
        },
        "count": len(all_fields),
        "fields": all_fields,
        "by_selection": by_selection,
        "modifiers": sorted(modifiers),
    }


def _inventory_sources(inventory: Any) -> list[dict[str, str]]:
    items = inventory.get("logsources", []) if isinstance(inventory, dict) else inventory
    sources: list[dict[str, str]] = []
    for item in _bounded(items, "inventory", MAX_RULES):
        if not isinstance(item, dict):
            raise DetectionLifecycleError("inventory entries must be mappings")
        source = {
            key: _text(item.get(key)).lower()
            for key in ("product", "category", "service")
            if _text(item.get(key))
        }
        if source:
            sources.append(source)
    return sources


def check_logsource_inventory(rules: Any, inventory: Any) -> dict[str, Any]:
    """G-0859: find rules whose logsource is absent from the local inventory."""
    sources = _inventory_sources(inventory)
    matched: list[dict[str, Any]] = []
    missing: list[dict[str, Any]] = []
    for item in _bounded(rules, "rules", MAX_RULES):
        loaded = _load(item)
        logsource = loaded.get("logsource")
        if not isinstance(logsource, dict):
            logsource = {}
        hints = {
            key: _text(logsource.get(key)).lower()
            for key in ("product", "category", "service")
            if _text(logsource.get(key))
        }
        entry = {
            "rule_id": _rule_id(loaded),
            "logsource": hints,
        }
        if not hints:
            missing.append({**entry, "reason": "no logsource hints"})
            continue
        found = [
            source
            for source in sources
            if all(source.get(key) == value for key, value in hints.items())
        ]
        if found:
            matched.append({**entry, "matches": len(found)})
        else:
            missing.append({**entry, "reason": "logsource not in inventory"})
    return {
        "checked": len(matched) + len(missing),
        "inventory_size": len(sources),
        "matched": matched,
        "missing": missing,
    }


def attack_mapping(
    rule: Any,
    techniques: Any,
    *,
    now: Any = None,
    stale_after_days: int = 180,
) -> dict[str, Any]:
    """G-0860: map Sigma tags to ATT&CK and highlight outdated tags."""
    loaded = _load(rule)
    if isinstance(techniques, dict):
        raw_records: list[Any] = []
        for key, value in techniques.items():
            if isinstance(value, dict):
                raw_records.append({**value, "id": _text(value.get("id")) or key})
            else:
                raw_records.append({"id": key, "name": value})
    else:
        raw_records = _bounded(techniques, "techniques", MAX_ENTRIES)
    catalog: dict[str, dict[str, Any]] = {}
    for raw in raw_records:
        if not isinstance(raw, dict):
            continue
        tech_id = _text(raw.get("id")).upper()
        if not tech_id:
            continue
        record = dict(raw)
        record["id"] = tech_id
        catalog[tech_id] = record
        for alias in raw.get("old_ids", raw.get("synonyms", [])):
            if isinstance(alias, str) and _text(alias):
                catalog.setdefault(_text(alias).upper(), record)
    if not isinstance(stale_after_days, int) or isinstance(
        stale_after_days, bool
    ) or stale_after_days < 0:
        raise DetectionLifecycleError("stale_after_days must be a non-negative int")
    moment = _parse_time(now, "now") if now is not None else _utc_now()

    tags = loaded.get("tags", [])
    if not isinstance(tags, (list, tuple)):
        tags = []
    mappings: list[dict[str, Any]] = []
    seen: set[str] = set()
    for tag in _bounded(tags, "tags", MAX_ENTRIES):
        text = _text(tag)
        for match in _TECHNIQUE_TAG.finditer(text):
            tech_id = match.group(1).upper()
            if tech_id in seen:
                continue
            seen.add(tech_id)
            record = catalog.get(tech_id)
            reasons: list[str] = []
            if record is None:
                status = "unknown"
                reasons.append("technique not present in local catalog")
            else:
                status = _text(record.get("status")).lower() or "active"
                if status in ("deprecated", "revoked"):
                    reasons.append(f"technique status is {status}")
                replacement = _text(record.get("replaced_by"))
                if replacement:
                    reasons.append(f"replaced by {replacement.upper()}")
                updated = record.get("updated")
                if updated is not None and stale_after_days:
                    try:
                        updated_at = _parse_time(updated, "updated")
                    except DetectionLifecycleError:
                        pass
                    else:
                        age = (moment - updated_at).days
                        if age > stale_after_days:
                            reasons.append(f"catalog entry is {age} days old")
            mappings.append(
                {
                    "tag": text,
                    "technique_id": tech_id,
                    "name": _text(record.get("name")) if record else "",
                    "status": status,
                    "replaced_by": (
                        _text(record.get("replaced_by")).upper() if record else ""
                    ),
                    "stale": bool(reasons),
                    "reasons": reasons,
                }
            )
    mappings.sort(key=lambda item: item["technique_id"])
    return {
        "rule_id": _rule_id(loaded),
        "mappings": mappings,
        "stale": [item for item in mappings if item["stale"]],
        "unknown": [item for item in mappings if item["status"] == "unknown"],
        "counts": {
            "tags": len(tags),
            "techniques": len(mappings),
            "stale": sum(1 for item in mappings if item["stale"]),
        },
    }


# ---------------------------------------------------------------------------
# Correlação (G-0861, G-0862)
# ---------------------------------------------------------------------------


def _version_tuple(value: str) -> tuple[int, ...]:
    numbers = re.findall(r"\d+", value)
    return tuple(int(part) for part in numbers[:3])


def parse_correlation_rule(data: Any) -> dict[str, Any]:
    """G-0861: parse a Sigma correlation rule when the format version allows it."""
    loaded = _load(data)
    errors: list[str] = []
    warnings: list[str] = []
    spec = _text(loaded.get("spec_version"))
    if not spec:
        errors.append("spec_version must be declared for correlation rules")
    elif _version_tuple(spec) < (2, 1):
        errors.append(
            f"spec_version {spec!r} does not support correlation rules (needs >= 2.1)"
        )
    correlation = loaded.get("correlation")
    if not isinstance(correlation, dict) or not correlation:
        return {
            "valid": False,
            "errors": errors + ["missing required field: correlation"],
            "warnings": warnings,
            "spec_version": spec or None,
            "rule_id": _rule_id(loaded),
        }
    kind = _text(correlation.get("type"))
    if not kind:
        errors.append("missing correlation.type")
    elif kind not in ("event_count", "value_count", "unique_count"):
        errors.append(f"unsupported correlation type: {kind!r}")
    elif kind == "unique_count":
        warnings.append("unique_count needs a recent Sigma specification")
    timespan = correlation.get("timespan")
    seconds = None
    try:
        seconds = _parse_duration(timespan, "correlation.timespan")
    except DetectionLifecycleError as exc:
        errors.append(str(exc))
    raw_groups = correlation.get("group-by", correlation.get("group_by"))
    if isinstance(raw_groups, str):
        groups = [raw_groups] if raw_groups.strip() else []
    elif isinstance(raw_groups, (list, tuple)):
        groups = [_text(item) for item in raw_groups if _text(item)]
    else:
        groups = []
        errors.append("correlation.group-by must be a field or a list of fields")
    condition = correlation.get("condition")
    if condition is None or (isinstance(condition, str) and not condition.strip()):
        errors.append("missing correlation.condition")
    condition_text = (
        condition
        if isinstance(condition, str)
        else json.dumps(condition, sort_keys=True, ensure_ascii=False)
        if isinstance(condition, dict)
        else ""
    )
    fields = list(groups)
    if isinstance(condition, dict):
        fields.extend(str(key) for key in condition)
    return {
        "valid": not errors,
        "errors": sorted(set(errors)),
        "warnings": warnings,
        "spec_version": spec or None,
        "rule_id": _rule_id(loaded),
        "type": kind,
        "timespan": timespan if isinstance(timespan, (str, int)) else None,
        "timespan_seconds": seconds,
        "group_by": groups,
        "condition": condition_text,
        "fields": sorted(set(fields)),
    }


def correlation_windows(data: Any) -> dict[str, Any]:
    """G-0862: render the declared correlation windows and groupings."""
    parsed = parse_correlation_rule(data)
    if not parsed["valid"]:
        raise DetectionLifecycleError(
            "invalid correlation rule: " + "; ".join(parsed["errors"])
        )
    seconds = int(parsed["timespan_seconds"])
    groups = parsed["group_by"]
    window = f"{seconds}s"
    render = "\n".join(
        [
            f"rule: {parsed['rule_id']}",
            f"correlation: {parsed['type']}",
            f"window: {window}",
            f"group-by: {', '.join(groups) if groups else '(none)'}",
            f"condition: {parsed['condition']}",
            f"timeline: [0000s] |{'-' * 24}| [{seconds:04d}s]",
        ]
    )
    return {
        "rule_id": parsed["rule_id"],
        "type": parsed["type"],
        "timespan_seconds": seconds,
        "group_by": groups,
        "condition": parsed["condition"],
        "render": render,
    }


# ---------------------------------------------------------------------------
# Compatibilidade e conversão (G-0863 a G-0867)
# ---------------------------------------------------------------------------


def _backend(value: Any) -> dict[str, Any]:
    if isinstance(value, dict):
        name = _text(value.get("name")) or "custom"
        backend = dict(BACKENDS.get(name.lower(), BACKENDS["generic"]))
        backend["name"] = name
        for key in ("style", "table"):
            if key in value:
                backend[key] = _required_text(value[key], f"backend.{key}", limit=64)
        if "fields" in value:
            backend["fields"] = value["fields"]
        for key in ("operators", "modifiers"):
            if key in value:
                backend[key] = tuple(
                    _text(item).upper() if key == "operators" else _text(item).lower()
                    for item in _bounded(value[key], f"backend.{key}", MAX_ENTRIES)
                )
        aliases = value.get("field_aliases", {})
        if aliases is not None and not isinstance(aliases, dict):
            raise DetectionLifecycleError("backend.field_aliases must be a mapping")
        backend["field_aliases"] = dict(aliases or {})
        return backend
    name = _required_text(value, "backend", limit=64).lower()
    if name not in BACKENDS:
        raise DetectionLifecycleError(
            f"unknown backend {name!r}; available: {', '.join(sorted(BACKENDS))}"
        )
    return {**BACKENDS[name], "name": name}


def _all_clauses(rule: dict[str, Any]) -> list[dict[str, Any]]:
    result: list[dict[str, Any]] = []
    for value in _selections(rule).values():
        for group in _alternatives(value):
            result.extend(group)
    return result


def backend_field_matrix(rules: Any, backends: Any) -> dict[str, Any]:
    """G-0863: field compatibility matrix for rules and destination backends."""
    if isinstance(backends, dict) and "fields" not in backends:
        names = sorted(backends)
    elif isinstance(backends, (list, tuple)):
        names = [_required_text(item, "backend") for item in _bounded(backends, "backends", MAX_ENTRIES)]
    else:
        names = [_required_text(backends, "backend")]
    prepared: list[tuple[str, set[str]]] = []
    for name in names:
        backend = _backend(name if isinstance(backends, (list, tuple)) or isinstance(backends, str) else {**backends[name], "name": name})
        fields = backend.get("fields")
        supported: set[str] | None = None
        if fields is None:
            # No local declaration: compatibility is unknown, do not flag gaps.
            pass
        elif isinstance(fields, (list, tuple)):
            supported = {_text(item).lower() for item in fields if _text(item)}
        elif isinstance(fields, dict):
            supported = {str(key).lower() for key in fields}
        else:
            raise DetectionLifecycleError("backend.fields must be a list or mapping")
        prepared.append((_text(backend.get("name")), supported))
    rows: list[dict[str, Any]] = []
    for item in _bounded(rules, "rules", MAX_RULES):
        loaded = _load(item)
        for clause in _all_clauses(loaded):
            field = _text(clause.get("field"))
            if not field:
                continue
            support = {
                name: True if fields is None else field.lower() in fields
                for name, fields in prepared
            }
            rows.append(
                {
                    "rule_id": _rule_id(loaded),
                    "field": field,
                    "support": support,
                    "supported_everywhere": all(support.values()) if support else True,
                }
            )
    return {
        "backends": [name for name, _ in prepared],
        "fields": sorted({row["field"] for row in rows}),
        "rows": rows,
        "summary": {
            "rules": len(_bounded(rules, "rules", MAX_RULES)),
            "fields": len({row["field"] for row in rows}),
            "unsupported": sum(1 for row in rows if not row["supported_everywhere"]),
        },
    }


def unsupported_condition_operators(rule: Any, backend: Any) -> dict[str, Any]:
    """G-0864: detect condition operators unsupported by the destination."""
    loaded = _load(rule)
    target = _backend(backend)
    operators = {str(item).upper() for item in target.get("operators", ())}
    modifiers = {str(item).lower() for item in target.get("modifiers", ())}
    seen: list[str] = []
    unsupported: list[dict[str, str]] = []
    for parsed in _conditions(loaded):
        for token in parsed["tokens"]:
            if token["type"] in ("AND", "OR", "NOT"):
                if token["value"].upper() not in seen:
                    seen.append(token["value"].upper())
                if token["value"].upper() not in operators:
                    unsupported.append(
                        {
                            "kind": "operator",
                            "value": token["value"].upper(),
                            "reason": "operator not supported by backend",
                        }
                    )
        for error in parsed["errors"]:
            if "unexpected character" in error:
                unsupported.append(
                    {"kind": "aggregation", "value": error, "reason": error}
                )
    used_modifiers = {str(item) for clause in _all_clauses(loaded) for item in clause.get("modifiers", [])}
    for modifier in sorted(used_modifiers):
        if modifier not in modifiers:
            unsupported.append(
                {
                    "kind": "modifier",
                    "value": modifier,
                    "reason": "field modifier not supported by backend",
                }
            )
    return {
        "rule_id": _rule_id(loaded),
        "backend": _text(target.get("name")),
        "operators_seen": sorted(seen),
        "unsupported": unsupported,
        "supported": not unsupported,
    }


def _render_value(value: Any, modifiers: list[str], style: str) -> str:
    text = _text(value)
    if "re" in modifiers and style in ("sql", "kusto", "querystring"):
        return text
    wildcard = "*" in text or "?" in text
    like = style in ("sql", "kusto") and ("contains" in modifiers or "startswith" in modifiers or "endswith" in modifiers or wildcard)
    if like:
        if "contains" in modifiers:
            pattern = f"%{text}%"
        elif "startswith" in modifiers:
            pattern = f"{text}%"
        elif "endswith" in modifiers:
            pattern = f"%{text}"
        else:
            pattern = text.replace("*", "%").replace("?", "_")
        return pattern.replace("'", "''")
    if style == "querystring":
        if "contains" in modifiers:
            return f"*{text}*"
        if "startswith" in modifiers:
            return f"{text}*"
        if "endswith" in modifiers:
            return f"*{text}"
        return text
    if style in ("where", "splunk"):
        if "contains" in modifiers:
            return f"*{text}*"
        if "startswith" in modifiers:
            return f"{text}*"
        if "endswith" in modifiers:
            return f"*{text}"
    return text.replace("'", "''")


def _render_clause(
    clause: dict[str, Any], backend: dict[str, Any]
) -> dict[str, Any]:
    field = _text(clause.get("field"))
    aliases = backend.get("field_aliases", {})
    backend_field = _text(aliases.get(field, field)) if isinstance(aliases, dict) else field
    modifiers = [str(item).lower() for item in clause.get("modifiers", [])]
    supported = {str(item).lower() for item in backend.get("modifiers", ())}
    for modifier in modifiers:
        if modifier not in supported:
            return {
                "field": backend_field,
                "original_field": field,
                "modifiers": modifiers,
                "values": clause.get("values", []),
                "expression": None,
                "reason": f"modifier {modifier!r} not supported",
            }
    style = _text(backend.get("style"))
    operator = " =" if style in ("sql", "kusto") else "="
    quote = "'" if style == "sql" else '"' if style == "kusto" else ""
    parts: list[str] = []
    for value in clause.get("values", []):
        if value is None:
            parts.append(f"{backend_field} IS NULL" if style == "sql" else f"NOT {backend_field} EXISTS")
            continue
        rendered = _render_value(value, modifiers, style)
        if "re" in modifiers and style in ("sql", "kusto"):
            parts.append(f"{backend_field} MATCHES {quote}{rendered}{quote}")
        elif "re" in modifiers and style == "querystring":
            parts.append(f"{backend_field}:/{rendered}/")
        elif style in ("sql", "kusto") and (
            "contains" in modifiers
            or "startswith" in modifiers
            or "endswith" in modifiers
            or "*" in _text(value)
            or "?" in _text(value)
        ):
            parts.append(f"{backend_field} LIKE {quote}{rendered}{quote}")
        else:
            parts.append(
                f"{backend_field}{operator}{quote}{rendered}{quote}"
                if quote
                else f"{backend_field}{operator}{rendered}"
            )
    if not parts:
        return {
            "field": backend_field,
            "original_field": field,
            "modifiers": modifiers,
            "values": [],
            "expression": None,
            "reason": "empty selection",
        }
    joiner = " OR " if "all" not in modifiers else " AND "
    return {
        "field": backend_field,
        "original_field": field,
        "modifiers": modifiers,
        "values": clause.get("values", []),
        "expression": f"({joiner.join(parts)})",
        "reason": None,
    }


def _ast_expression(ast: Any, mapping: dict[str, str], warnings: list[str]) -> str:
    if not isinstance(ast, dict):
        return "<invalid>"
    kind = ast.get("type")
    if kind == "identifier":
        name = str(ast.get("name"))
        if name not in mapping:
            warnings.append(f"condition references unsupported selection: {name}")
            return f"<{name}>"
        return mapping[name]
    if kind == "not":
        return f"NOT {_ast_expression(ast.get('operand'), mapping, warnings)}"
    if kind in ("and", "or"):
        token = "AND" if kind == "and" else "OR"
        return (
            f"({_ast_expression(ast.get('left'), mapping, warnings)} "
            f"{token} {_ast_expression(ast.get('right'), mapping, warnings)})"
        )
    return "<invalid>"


def convert_rule(rule: Any, backend: Any) -> dict[str, Any]:
    """G-0865: convert a rule into a reviewable query for a named backend."""
    loaded = _load(rule)
    validation = validate_rule(loaded)
    if not validation["valid"]:
        raise DetectionLifecycleError(
            "cannot convert an invalid rule: " + "; ".join(validation["errors"])
        )
    target = _backend(backend)
    conditions = _conditions(loaded)
    if len(conditions) > 1:
        validation["warnings"].append(
            "multiple conditions are not supported by the converter; using the first"
        )
    parsed = conditions[0]
    if not parsed["valid"]:
        raise DetectionLifecycleError(
            "unsupported condition: " + "; ".join(parsed["errors"])
        )
    mapping: dict[str, str] = {}
    predicates: list[dict[str, Any]] = []
    dropped: list[dict[str, str]] = []
    for name, value in _selections(loaded).items():
        rendered_groups: list[list[dict[str, Any]]] = []
        expressions: list[str] = []
        for group in _alternatives(value):
            rendered = []
            parts: list[str] = []
            for clause in group:
                item = _render_clause(clause, target)
                if item["expression"] is None:
                    dropped.append(
                        {
                            "selection": name,
                            "field": item["field"],
                            "reason": item["reason"] or "unrenderable clause",
                        }
                    )
                else:
                    parts.append(item["expression"])
                rendered.append(item)
            rendered_groups.append(rendered)
            expressions.append(" AND ".join(parts) if parts else "<unsupported>")
        expression = " OR ".join(
            f"({item})" for item in expressions if item != "<unsupported>"
        )
        mapping[name] = expression or "<unsupported>"
        predicates.append({"selection": name, "groups": rendered_groups})
    warnings = list(validation["warnings"])
    expression = _ast_expression(parsed["ast"], mapping, warnings)
    style = _text(target.get("style"))
    table = _text(target.get("table")) or "events"
    if style == "splunk":
        query = f"index=* {expression}"
    elif style == "querystring":
        query = expression
    elif style == "kusto":
        query = f"{table} | where {expression}"
    elif style == "sql":
        query = f"SELECT * FROM {table} WHERE {expression}"
    else:
        query = f"WHERE {expression}"
    return {
        "rule_id": _rule_id(loaded),
        "backend": _text(target.get("name")),
        "query": query,
        "expression": expression,
        "ast": parsed["ast"],
        "predicates": predicates,
        "field_map": dict(target.get("field_aliases", {})),
        "dropped": dropped,
        "warnings": warnings,
        "converted": True,
    }


def diff_conversion(
    rule: Any, conversion: Any, *, original: Any = None
) -> dict[str, Any]:
    """G-0866: show a unified diff between a rule and its converted query."""
    loaded = _load(rule)
    if not isinstance(conversion, dict):
        raise DetectionLifecycleError("conversion must be a mapping")
    original_text = (
        _text(original)
        if original is not None
        else json.dumps(loaded, indent=2, sort_keys=True, ensure_ascii=False)
    )
    converted_text = _text(conversion.get("query"))
    diff = list(
        difflib.unified_diff(
            original_text.splitlines(),
            converted_text.splitlines(),
            fromfile="rule",
            tofile="query",
            lineterm="",
        )
    )
    changes = sum(1 for line in diff if line[:1] in ("+", "-") and line[:3] not in ("+++", "---"))
    return {
        "rule_id": _rule_id(loaded, conversion.get("rule_id")),
        "backend": _text(conversion.get("backend")),
        "original_lines": len(original_text.splitlines()),
        "converted_lines": len(converted_text.splitlines()),
        "unified_diff": diff,
        "diff_text": "\n".join(diff),
        "changes": changes,
        "similarity": round(
            difflib.SequenceMatcher(None, original_text, converted_text).ratio(), 4
        ),
    }


def validate_conversion(
    rule: Any, conversion: Any, events: Any
) -> dict[str, Any]:
    """G-0867: validate a conversion with equivalent synthetic event fixtures."""
    loaded = _load(rule)
    if not isinstance(conversion, dict) or not isinstance(conversion.get("predicates"), list):
        raise DetectionLifecycleError("conversion must come from convert_rule()")
    fixtures = _bounded(events, "events", MAX_EVENTS)
    if any(not isinstance(event, dict) for event in fixtures):
        raise DetectionLifecycleError("every fixture event must be a mapping")
    ast = conversion.get("ast")
    if not isinstance(ast, dict):
        conditions = _conditions(loaded)
        ast = conditions[0]["ast"] if conditions else None
    results: list[dict[str, Any]] = []
    equivalent = 0
    for index, event in enumerate(fixtures):
        rule_match = _eval_rule_event(loaded, event)
        selection_results: dict[str, bool] = {}
        for predicate in conversion["predicates"]:
            if not isinstance(predicate, dict):
                continue
            name = _text(predicate.get("selection"))
            groups = predicate.get("groups")
            if not isinstance(groups, list):
                groups = []
            selection_results[name] = _eval_selection(groups, event)
        converted_match = _eval_ast(ast, selection_results)
        same = rule_match == converted_match
        equivalent += int(same)
        results.append(
            {
                "index": index,
                "rule_match": rule_match,
                "converted_match": converted_match,
                "equivalent": same,
            }
        )
    warnings = [item["reason"] for item in conversion.get("dropped", []) if item.get("reason")]
    return {
        "rule_id": _rule_id(loaded, conversion.get("rule_id")),
        "backend": _text(conversion.get("backend")),
        "total": len(fixtures),
        "equivalent": equivalent,
        "mismatches": len(fixtures) - equivalent,
        "valid": equivalent == len(fixtures),
        "warnings": warnings,
        "results": results,
    }


# ---------------------------------------------------------------------------
# Aprovação, estados e retirada (G-0868 a G-0870)
# ---------------------------------------------------------------------------


def approve_rule(
    rule_id: Any,
    reviewer: Any,
    *,
    revision: Any,
    registry: Any = None,
    note: Any = None,
    state: Any = None,
) -> dict[str, Any]:
    """G-0868: record a technical review approval before package export."""
    rid = _required_text(rule_id, "rule_id")
    who = _required_text(reviewer, "reviewer", limit=128)
    rev = _required_text(revision, "revision", limit=128)
    current = _text(state) or rule_state(rid, registry=registry)["state"]
    if current not in LIFECYCLE_STATES:
        raise DetectionLifecycleError(f"invalid rule state: {current!r}")
    if current in ("draft", "obsolete", "retired"):
        raise DetectionLifecycleError(
            f"a rule in state {current!r} cannot be approved before testing"
        )
    payload = _read_records(registry)
    previous = payload["approvals"].get(rid)
    record = {
        "rule_id": rid,
        "reviewer": who,
        "revision": rev,
        "note": _text(note),
        "state_at_approval": current,
        "approved_at": _iso(_utc_now()),
        "previous": previous,
    }
    payload["approvals"][rid] = record
    path = _write_records(payload, registry)
    if current != "approved":
        _set_state(
            rid,
            "approved",
            registry=registry,
            justification="technical review approval",
            deployed=bool(_read_records(registry)["states"].get(rid, {}).get("deployed", False)),
        )
    return {**record, "registry": path, "approved": True}


def export_package(
    rules: Any, *, registry: Any = None
) -> dict[str, Any]:
    """G-0868: export only rules with a recorded technical approval."""
    payload = _read_records(registry)
    approvals = payload["approvals"]
    included: list[dict[str, Any]] = []
    excluded: list[dict[str, Any]] = []
    for item in _bounded(rules, "rules", MAX_RULES):
        loaded = _load(item)
        rid = _rule_id(loaded)
        approval = approvals.get(rid)
        state = payload["states"].get(rid, {}).get("state", "draft")
        reasons: list[str] = []
        if not approval:
            reasons.append("no technical approval recorded")
        if state != "approved":
            reasons.append(f"state is {state!r}, not 'approved'")
        if reasons:
            excluded.append({"rule_id": rid, "reasons": reasons})
        else:
            included.append(
                {
                    "rule_id": rid,
                    "rule": loaded,
                    "approval": {
                        "reviewer": approval["reviewer"],
                        "revision": approval["revision"],
                        "approved_at": approval["approved_at"],
                    },
                }
            )
    return {
        "included": included,
        "excluded": excluded,
        "exportable": not excluded,
        "counts": {"included": len(included), "excluded": len(excluded)},
    }


def rule_state(rule_id: Any, *, registry: Any = None) -> dict[str, Any]:
    """G-0869: read the current lifecycle state of a rule."""
    rid = _required_text(rule_id, "rule_id")
    record = _read_records(registry)["states"].get(rid)
    if record is None:
        return {
            "rule_id": rid,
            "state": "draft",
            "previous": None,
            "deployed": False,
            "justification": "",
            "changed_at": None,
        }
    return {**record, "rule_id": rid}


def _set_state(
    rid: str,
    target: str,
    *,
    registry: Any,
    justification: str,
    deployed: bool,
) -> dict[str, Any]:
    payload = _read_records(registry)
    previous = payload["states"].get(
        rid,
        {"state": "draft", "previous": None, "deployed": False},
    )
    record = {
        "state": target,
        "previous": previous.get("state"),
        "deployed": deployed,
        "justification": justification,
        "changed_at": _iso(_utc_now()),
    }
    payload["states"][rid] = record
    path = _write_records(payload, registry)
    return {**record, "rule_id": rid, "registry": path, "changed": True}


def change_state(
    rule_id: Any,
    target: Any,
    *,
    registry: Any = None,
    justification: Any = None,
    deployed: Any = None,
) -> dict[str, Any]:
    """G-0869: move a rule through draft/test/approved/obsolete/retired."""
    rid = _required_text(rule_id, "rule_id")
    state = _required_text(target, "target state").lower()
    if state not in LIFECYCLE_STATES:
        raise DetectionLifecycleError(
            f"invalid target state {state!r}; allowed: {', '.join(LIFECYCLE_STATES)}"
        )
    current = rule_state(rid, registry=registry)
    if state == current["state"]:
        return {**current, "changed": False, "registry": ""}
    if state not in STATE_TRANSITIONS.get(current["state"], ()):
        raise DetectionLifecycleError(
            f"illegal transition {current['state']!r} -> {state!r}"
        )
    reason = _text(justification)
    if state == "retired" and not reason and current.get("deployed", False):
        raise DetectionLifecycleError(
            "retiring a deployed rule requires a justification"
        )
    next_deployed = (
        bool(deployed)
        if deployed is not None
        else bool(current.get("deployed", False)) and state != "retired"
    )
    return _set_state(
        rid, state, registry=registry, justification=reason, deployed=next_deployed
    )


def retire_rule(
    rule_id: Any,
    *,
    justification: Any = None,
    registry: Any = None,
) -> dict[str, Any]:
    """G-0870: retire a rule, requiring justification when it was deployed."""
    rid = _required_text(rule_id, "rule_id")
    current = rule_state(rid, registry=registry)
    reason = _text(justification)
    deployed = bool(current.get("deployed", False))
    if deployed and len(reason) < MIN_JUSTIFICATION:
        raise DetectionLifecycleError(
            f"retiring a deployed rule requires a justification of at least "
            f"{MIN_JUSTIFICATION} characters"
        )
    record = change_state(
        rid, "retired", registry=registry, justification=reason
    )
    return {
        **record,
        "deployed_before_retirement": deployed,
        "justification_required": deployed,
    }


# ---------------------------------------------------------------------------
# Alertas importados (G-0871 a G-0874)
# ---------------------------------------------------------------------------


def import_siem_alerts(alerts: Any, *, registry: Any = None) -> dict[str, Any]:
    """G-0871: import SIEM alerts and associate each one with its rule."""
    payload = _read_records(registry)
    stored = payload["alerts"]
    known = {_text(item.get("alert_id")) for item in stored}
    imported: list[dict[str, Any]] = []
    skipped: list[dict[str, str]] = []
    for index, item in enumerate(_bounded(alerts, "alerts", MAX_ALERTS)):
        if not isinstance(item, dict):
            skipped.append({"index": index, "id": "", "reason": "alert must be a mapping"})
            continue
        alert_id = _required_text(
            item.get("alert_id", item.get("id")), f"alerts[{index}].id", limit=128
        )
        rid = _required_text(item.get("rule_id"), f"alerts[{index}].rule_id")
        try:
            moment = _parse_time(
                item.get("timestamp", item.get("time")),
                f"alerts[{index}].timestamp",
            )
        except DetectionLifecycleError as exc:
            skipped.append({"index": index, "id": alert_id, "reason": str(exc)})
            continue
        if alert_id in known:
            skipped.append({"index": index, "id": alert_id, "reason": "duplicate alert id"})
            continue
        known.add(alert_id)
        record = {
            "alert_id": alert_id,
            "rule_id": rid,
            "timestamp": _iso(moment),
            "severity": _text(item.get("severity")).lower() or "unknown",
            "source": _text(item.get("source")),
            "imported_at": _iso(_utc_now()),
        }
        imported.append(record)
        stored.append(record)
    stored.sort(key=lambda item: (item["timestamp"], item["alert_id"]))
    path = _write_records(payload, registry)
    by_rule: dict[str, int] = {}
    for item in stored:
        by_rule[item["rule_id"]] = by_rule.get(item["rule_id"], 0) + 1
    return {
        "imported": len(imported),
        "skipped": skipped,
        "total_stored": len(stored),
        "by_rule": dict(sorted(by_rule.items())),
        "registry": path,
    }


def list_alerts(*, registry: Any = None) -> list[dict[str, Any]]:
    """Return the alerts stored in the local registry."""
    return [dict(item) for item in _read_records(registry)["alerts"]]


def alert_frequency(
    alerts: Any,
    *,
    bucket: Any = "day",
    start: Any = None,
    end: Any = None,
) -> dict[str, Any]:
    """G-0872: count alerts per rule and time interval."""
    kind = _required_text(bucket, "bucket").lower()
    if kind not in ("hour", "day", "week"):
        raise DetectionLifecycleError("bucket must be 'hour', 'day' or 'week'")
    start_at = _parse_time(start, "start") if start is not None else None
    end_at = _parse_time(end, "end") if end is not None else None
    buckets: set[str] = set()
    by_rule: dict[str, dict[str, Any]] = {}
    total = 0
    for item in _bounded(alerts, "alerts", MAX_ALERTS):
        if not isinstance(item, dict):
            raise DetectionLifecycleError("alerts must be mappings")
        rid = _required_text(item.get("rule_id"), "alert.rule_id")
        moment = _parse_time(item.get("timestamp"), "alert.timestamp")
        if start_at is not None and moment < start_at:
            continue
        if end_at is not None and moment > end_at:
            continue
        if kind == "hour":
            key = moment.strftime("%Y-%m-%dT%H:00Z")
        elif kind == "day":
            key = moment.strftime("%Y-%m-%d")
        else:
            iso = moment.isocalendar()
            key = f"{iso.year}-W{iso.week:02d}"
        entry = by_rule.setdefault(rid, {"buckets": {}, "total": 0, "peak": 0})
        entry["buckets"][key] = entry["buckets"].get(key, 0) + 1
        entry["total"] += 1
        entry["peak"] = max(entry["peak"], entry["buckets"][key])
        buckets.add(key)
        total += 1
    for entry in by_rule.values():
        entry["buckets"] = dict(sorted(entry["buckets"].items()))
    return {
        "bucket": kind,
        "start": _iso(start_at) if start_at else None,
        "end": _iso(end_at) if end_at else None,
        "buckets": sorted(buckets),
        "total_alerts": total,
        "by_rule": dict(sorted(by_rule.items())),
    }


def rules_without_alerts(rules: Any, alerts: Any) -> dict[str, Any]:
    """G-0873: list rules with no alerts, without labelling them as useless."""
    ids = _ids(rules)
    counts: dict[str, int] = {}
    for item in _bounded(alerts, "alerts", MAX_ALERTS):
        if isinstance(item, dict):
            rid = _text(item.get("rule_id"))
            counts[rid] = counts.get(rid, 0) + 1
    silent = [rid for rid in ids if counts.get(rid, 0) == 0]
    with_alerts = [rid for rid in ids if counts.get(rid, 0) > 0]
    return {
        "checked": len(ids),
        "silent": [{"rule_id": rid, "alerts": 0} for rid in silent],
        "with_alerts": [
            {"rule_id": rid, "alerts": counts[rid]} for rid in with_alerts
        ],
        "automatic_useless_classification": False,
        "classifications": [],
        "note": (
            "Regras sem alertas apenas sinalizam revisão de contexto; "
            "não são classificadas automaticamente como inúteis."
        ),
    }


def _max_in_window(moments: list[datetime], seconds: int) -> tuple[int, str | None]:
    moments.sort()
    left = 0
    best = 0
    best_start: datetime | None = None
    for right, moment in enumerate(moments):
        while (moment - moments[left]).total_seconds() > seconds:
            left += 1
        count = right - left + 1
        if count > best:
            best = count
            best_start = moments[left]
    return best, _iso(best_start) if best_start else None


def noisy_rules(
    rules: Any,
    alerts: Any,
    *,
    threshold: Any = 20,
    window_seconds: Any = 3600,
) -> dict[str, Any]:
    """G-0874: flag high-rate rules for noise review, never auto-disable."""
    if isinstance(threshold, bool) or not isinstance(threshold, int) or threshold < 1:
        raise DetectionLifecycleError("threshold must be a positive integer")
    seconds = _parse_duration(window_seconds, "window_seconds")
    ids = _ids(rules)
    moments: dict[str, list[datetime]] = {rid: [] for rid in ids}
    for item in _bounded(alerts, "alerts", MAX_ALERTS):
        if not isinstance(item, dict):
            raise DetectionLifecycleError("alerts must be mappings")
        rid = _text(item.get("rule_id"))
        if rid not in moments:
            continue
        moments[rid].append(_parse_time(item.get("timestamp"), "alert.timestamp"))
    review: list[dict[str, Any]] = []
    below: list[dict[str, Any]] = []
    for rid in ids:
        peak, peak_start = _max_in_window(moments[rid], seconds)
        entry = {
            "rule_id": rid,
            "peak": peak,
            "total": len(moments[rid]),
            "window_start": peak_start,
        }
        (review if peak >= threshold else below).append(entry)
    return {
        "threshold": threshold,
        "window_seconds": seconds,
        "checked": len(ids),
        "review": review,
        "below": below,
        "note": "Regras com pico acima do limite entram apenas em revisão de ruído.",
    }


# ---------------------------------------------------------------------------
# Supressões temporárias (G-0875)
# ---------------------------------------------------------------------------


def register_suppression(
    rule_id: Any,
    scope: Any,
    expires_at: Any,
    justification: Any,
    *,
    registry: Any = None,
    now: Any = None,
) -> dict[str, Any]:
    """G-0875: register a scoped, expiring and justified temporary suppression."""
    rid = _required_text(rule_id, "rule_id")
    if not isinstance(scope, dict) or not scope:
        raise DetectionLifecycleError("scope must be a non-empty mapping")
    normalized: dict[str, list[str]] = {}
    for key, value in scope.items():
        name = _required_text(key, "scope key", limit=64)
        values = value if isinstance(value, (list, tuple)) else [value]
        normalized[name] = sorted(
            {
                _required_text(item, f"scope.{name}", limit=256)
                for item in _bounded(values, f"scope.{name}", MAX_ENTRIES)
            }
        )
    expires = _parse_time(expires_at, "expires_at")
    moment = _parse_time(now, "now") if now is not None else _utc_now()
    if expires <= moment:
        raise DetectionLifecycleError("expires_at must be in the future")
    reason = _required_text(
        justification, "justification", limit=MAX_TEXT
    )
    if len(reason) < MIN_JUSTIFICATION:
        raise DetectionLifecycleError(
            f"justification must have at least {MIN_JUSTIFICATION} characters"
        )
    payload = _read_records(registry)
    suppression_id = _digest(rid, json.dumps(normalized, sort_keys=True), _iso(expires))
    previous = next(
        (
            item
            for item in payload["suppressions"]
            if item.get("suppression_id") == suppression_id
        ),
        None,
    )
    record = {
        "suppression_id": suppression_id,
        "rule_id": rid,
        "scope": normalized,
        "expires_at": _iso(expires),
        "justification": reason,
        "registered_at": _iso(moment),
    }
    payload["suppressions"] = [
        item
        for item in payload["suppressions"]
        if item.get("suppression_id") != suppression_id
    ]
    payload["suppressions"].append(record)
    path = _write_records(payload, registry)
    return {**record, "previous": previous, "registry": path, "registered": True}


def list_suppressions(*, registry: Any = None) -> list[dict[str, Any]]:
    """Return all locally registered suppressions."""
    return [dict(item) for item in _read_records(registry)["suppressions"]]


def active_suppressions(
    suppressions: Any, *, at: Any = None, rule_id: Any = None
) -> dict[str, Any]:
    """G-0875: separate active from expired suppressions at a given instant."""
    moment = _parse_time(at, "at") if at is not None else _utc_now()
    wanted = _text(rule_id) if rule_id is not None else ""
    active: list[dict[str, Any]] = []
    expired: list[dict[str, Any]] = []
    for item in _bounded(suppressions, "suppressions", MAX_ENTRIES):
        if not isinstance(item, dict):
            raise DetectionLifecycleError("suppressions must be mappings")
        if wanted and _text(item.get("rule_id")) != wanted:
            continue
        expires = _parse_time(item.get("expires_at"), "expires_at")
        record = dict(item)
        if expires > moment:
            record["remaining_seconds"] = int((expires - moment).total_seconds())
            active.append(record)
        else:
            expired.append(record)
    active.sort(
        key=lambda item: (
            item.get("expires_at", ""),
            item.get("suppression_id", ""),
        )
    )
    expired.sort(
        key=lambda item: (
            item.get("expires_at", ""),
            item.get("suppression_id", ""),
        )
    )
    return {
        "at": _iso(moment),
        "active": active,
        "expired": expired,
        "counts": {"active": len(active), "expired": len(expired)},
    }
