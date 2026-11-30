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

Unified offline implementations from:
- w3_18b
Ciclo de vida de conteúdo de detecção (área 18, G-0876 a G-0900).

Módulo novo, autônomo e offline: todas as entradas são fornecidas pelo
operador (dicts, JSON, texto YARA/Sigma simplificado ou arquivos locais
explícitos). Nenhuma rede é acessada, nenhum repositório é clonado, nenhuma
regra é instalada, implantada ou copiada entre ambientes, e nenhuma amostra é
detonada. Nenhuma API pública existente é alterada.

As funções abaixo produzem relatórios descritivos. Quando uma conclusão não
pode ser extraída dos dados fornecidos, o campo correspondente é marcado como
``pending``/``unverifiable`` em vez de ser inferido. A avaliação YARA (G-0881)
usa apenas o motor local em ``garbage_intel.modules.yara_engine`` sobre cópias
limitadas de bytes fornecidos; se o motor não estiver disponível, o relatório
indica ``evaluated=False``."""

from __future__ import annotations

import base64
import binascii
import copy
import difflib
import fnmatch
import hashlib
import json
import os
import re
import tempfile

from .sigma_validator import SigmaValidatorError, _load_rule, parse_condition, validate_rule
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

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
    if registry is not None and not isinstance(registry, (str, os.PathLike)):
        raise DetectionLifecycleError("registry must be a path or None")
    raw = os.fspath(registry) if registry is not None else ""
    if not raw.strip():
        raw = os.fspath(DEFAULT_REGISTRY)
    path = Path(os.path.abspath(os.path.expanduser(raw)))
    if path.is_symlink():
        raise DetectionLifecycleError("registry must not be a symbolic link")
    return path

def _validate_registry_entries(payload: dict[str, Any]) -> None:
    """Reject corrupted persisted entries before they reach a raw ``KeyError``.

    The registry is local data and may have been edited by hand or truncated by
    an interrupted write.  Every reader is entitled to a
    :class:`DetectionLifecycleError`, never a ``KeyError``/``AttributeError``
    raised from deep inside an unrelated operation.
    """
    for key in ("datasets", "false_positives", "approvals", "states"):
        bucket = payload.get(key)
        if not isinstance(bucket, dict):
            raise DetectionLifecycleError(f"invalid registry field: {key}")
        for name, record in bucket.items():
            label = f"{key}[{_text(name)!r}]"
            if not isinstance(record, dict):
                raise DetectionLifecycleError(f"invalid registry entry: {label}")
    for name, record in payload["states"].items():
        state = _text(record.get("state"))
        if state not in LIFECYCLE_STATES:
            raise DetectionLifecycleError(
                f"invalid registry entry: states[{_text(name)!r}].state"
            )
    for name, record in payload["approvals"].items():
        for field in ("rule_id", "reviewer", "revision", "approved_at"):
            if not _text(record.get(field)):
                raise DetectionLifecycleError(
                    f"invalid registry entry: approvals[{_text(name)!r}].{field}"
                )
    for key in ("alerts", "suppressions"):
        for index, record in enumerate(payload[key]):
            label = f"{key}[{index}]"
            if not isinstance(record, dict):
                raise DetectionLifecycleError(f"invalid registry entry: {label}")
    for index, record in enumerate(payload["alerts"]):
        for field in ("alert_id", "rule_id", "timestamp"):
            if not _text(record.get(field)):
                raise DetectionLifecycleError(
                    f"invalid registry entry: alerts[{index}].{field}"
                )
    for index, record in enumerate(payload["suppressions"]):
        for field in ("suppression_id", "rule_id"):
            if not _text(record.get(field)):
                raise DetectionLifecycleError(
                    f"invalid registry entry: suppressions[{index}].{field}"
                )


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
    _validate_registry_entries(payload)
    payload["version"] = 1
    return payload

def _write_records(payload: dict[str, Any], registry: Any = None) -> str:
    path = _registry_path(registry)
    text = json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    if len(text.encode("utf-8")) > MAX_REGISTRY_BYTES:
        raise DetectionLifecycleError("registry is too large")
    temporary = ""
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        handle_fd, temporary = tempfile.mkstemp(
            dir=str(path.parent), prefix=".detections-", suffix=".tmp"
        )
        with os.fdopen(handle_fd, "w", encoding="utf-8") as handle:
            handle.write(text)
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
        # Sigma ``|all`` constrains the *field values*: every value present in
        # the event must match at least one of the expected patterns.  The old
        # implementation reversed the quantifiers and matched a subset of the
        # patterns against a subset of the values.
        return bool(expected) and all(
            any(_match_scalar(value, item, modifiers) for item in expected)
            for value in values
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

def _eval_rendered_selection(
    groups: list[dict[str, Any]], event: dict[str, Any]
) -> bool:
    """Evaluate only clauses that the backend could actually render (G-0867)."""
    for group in groups:
        if not isinstance(group, list) or not group:
            continue
        if any(
            not isinstance(clause, dict) or clause.get("expression") is None
            for clause in group
        ):
            # A dropped clause has no query representation, so this branch of
            # the selection can never match in the converted query.
            continue
        if all(_eval_clause(clause, event) for clause in group):
            return True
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
    if not groups:
        errors.append("missing correlation.group-by")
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
    spec_keys = {
        "name", "fields", "operators", "modifiers", "style", "table", "field_aliases"
    }
    is_spec = isinstance(backends, dict) and (
        ("name" in backends and isinstance(backends["name"], str))
        or any(
            key in spec_keys and not isinstance(value, (dict, str))
            for key, value in backends.items()
        )
    )
    if is_spec:
        # A single custom backend declaration, not a name -> declaration map.
        specs: list[tuple[str, Any]] = [
            (_text(backends.get("name")) or "custom", backends)
        ]
    elif isinstance(backends, dict):
        specs = []
        for key in sorted(backends):
            name = _required_text(key, "backend")
            value = backends[key]
            if isinstance(value, dict):
                specs.append((name, {**value, "name": name}))
            elif isinstance(value, str):
                specs.append((name, value))
            else:
                raise DetectionLifecycleError(
                    f"backend {name!r} must be a mapping or a name"
                )
    elif isinstance(backends, (list, tuple)):
        specs = [
            (_required_text(item, "backend"), item)
            for item in _bounded(backends, "backends", MAX_ENTRIES)
        ]
    else:
        name = _required_text(backends, "backend")
        specs = [(name, name)]
    prepared: list[tuple[str, set[str] | None]] = []
    for name, spec in specs:
        backend = _backend(spec)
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
        prepared.append((_text(backend.get("name")) or name, supported))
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

def _eval_rendered_clause(clause: dict[str, Any], event: dict[str, Any]) -> bool:
    """Evaluate one clause as it was actually rendered by ``convert_rule``.

    ``convert_rule`` stores the backend field in ``field`` and the rule field in
    ``original_field``; fixtures are written in rule-space fields, so the lookup
    must use the original name.  A clause whose rendering was dropped (no
    ``expression``) is absent from the emitted query and contributes no match.
    """
    expression = clause.get("expression")
    if not isinstance(expression, str) or not expression:
        return False
    field = _text(clause.get("original_field")) or _text(clause.get("field"))
    probe = {
        "field": field,
        "modifiers": [str(item).lower() for item in clause.get("modifiers", [])],
        "values": clause.get("values", []),
    }
    return _eval_clause(probe, event)


def _eval_rendered_selection(
    groups: list[dict[str, Any]], event: dict[str, Any]
) -> bool:
    """Evaluate the rendered alternatives of one selection against a fixture."""
    return any(
        bool(group)
        and all(
            isinstance(clause, dict) and _eval_rendered_clause(clause, event)
            for clause in group
        )
        for group in groups
    )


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
            selection_results[name] = _eval_rendered_selection(groups, event)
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
    dropped = [
        item for item in conversion.get("dropped", []) if isinstance(item, dict)
    ]
    warnings = [item["reason"] for item in dropped if item.get("reason")]
    return {
        "rule_id": _rule_id(loaded, conversion.get("rule_id")),
        "backend": _text(conversion.get("backend")),
        "total": len(fixtures),
        "equivalent": equivalent,
        "mismatches": len(fixtures) - equivalent,
        "dropped": len(dropped),
        "valid": equivalent == len(fixtures) and not dropped,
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
    recorded = rule_state(rid, registry=registry)["state"]
    current = _text(state).lower() or recorded
    if state is not None and current != recorded:
        raise DetectionLifecycleError(
            f"state {current!r} does not match recorded state {recorded!r}"
        )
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

def export_package__w3_18a(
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
        try:
            alert_id = _required_text(
                item.get("alert_id", item.get("id")), f"alerts[{index}].id", limit=128
            )
        except DetectionLifecycleError as exc:
            skipped.append({"index": index, "id": "", "reason": str(exc)})
            continue
        try:
            rid = _required_text(item.get("rule_id"), f"alerts[{index}].rule_id")
        except DetectionLifecycleError as exc:
            skipped.append({"index": index, "id": alert_id, "reason": str(exc)})
            continue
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

SCHEMA_VERSION = "detection-lifecycle-1"

SUPPORTED_SIGMA_VERSIONS = ("2.0",)

LEGACY_SIGMA_PREFIX = "0."

KNOWN_SIGMA_VERSIONS = ("0.19", "0.20", "0.21", "2.0")

MAX_ITEMS = 5000

MAX_TEXT__w3_18b = 256 * 1024

MAX_SAMPLE_BYTES = 1024 * 1024

MAX_FILE_BYTES = 8 * 1024 * 1024

MAX_EXAMPLES = 20

SUPPRESSION_COMPARE_FIELDS = (
    "scope",
    "expires_at",
    "justification",
    "owner",
)

FORK_EDITABLE_FIELDS = frozenset(
    {
        "title",
        "description",
        "detection",
        "tags",
        "level",
        "status",
        "falsepositives",
        "references",
    }
)

FORK_IMMUTABLE_FIELDS = frozenset(
    {"id", "spec_version", "author", "license", "source", "upstream"}
)

DEFAULT_FIELD_MAP: dict[str, dict[str, str]] = {
    "zeek": {
        "id.orig_h": "source.ip",
        "id.orig_p": "source.port",
        "id.resp_h": "destination.ip",
        "id.resp_p": "destination.port",
        "proto": "network.transport",
        "ts": "event.start",
        "service": "network.protocol",
        "http.host": "url.domain",
        "http.uri": "url.path",
        "ssl.server_name": "tls.client.server_name",
    },
    "suricata": {
        "src_ip": "source.ip",
        "src_port": "source.port",
        "dest_ip": "destination.ip",
        "dest_port": "destination.port",
        "proto": "network.transport",
        "timestamp": "event.start",
        "http.hostname": "url.domain",
        "http.url": "url.path",
        "tls.sni": "tls.client.server_name",
        "alert.signature_id": "rule.id",
        "alert.rev": "rule.revision",
        "alert.signature": "rule.name",
    },
}

SYNTHETIC_TEMPLATES: dict[tuple[str, str], dict[str, Any]] = {
    ("windows", "process_creation"): {
        "EventID": 4688,
        "Image": "C:\\Windows\\System32\\cmd.exe",
        "CommandLine": "whoami /all",
        "User": "EXAMPLE\\synthetic-user",
        "LogonId": "0x3e7",
    },
    ("windows", "security"): {
        "EventID": 4624,
        "TargetUserName": "synthetic-user",
        "IpAddress": "198.51.100.10",
        "LogonType": 10,
    },
    ("linux", "auth"): {
        "program": "sshd",
        "message": (
            "Accepted publickey for synthetic-user from 198.51.100.10 "
            "port 54321 ssh2: ED25519 SHA256:example"
        ),
    },
    ("macos", "process"): {
        "process": "osascript",
        "args": "-e 'return 1'",
        "user": "synthetic-user",
    },
    ("zeek", "conn"): {
        "ts": "2024-01-01T00:00:00Z",
        "id.orig_h": "198.51.100.10",
        "id.orig_p": 54321,
        "id.resp_h": "203.0.113.20",
        "id.resp_p": 443,
        "proto": "tcp",
        "service": "ssl",
    },
    ("suricata", "alert"): {
        "timestamp": "2024-01-01T00:00:00Z",
        "src_ip": "198.51.100.10",
        "src_port": 54321,
        "dest_ip": "203.0.113.20",
        "dest_port": 443,
        "proto": "tcp",
        "alert": {
            "signature_id": 9900001,
            "rev": 1,
            "signature": "SYNTHETIC EXAMPLE signature",
        },
    },
}

LIMITATIONS = {
    "no_network": "Nenhuma fonte remota é consultada; dados ausentes não são buscados.",
    "declarative": "Relações e decisões são declarações do operador, não verificações automáticas.",
    "no_auto_apply": "Nenhuma regra, exceção, supressão ou pacote é aplicado automaticamente.",
    "synthetic": "Logs sintéticos usam apenas valores fictícios (RFC 5737/example.invalid).",
    "no_detonation": "Nenhuma amostra é executada, descompactada para execução ou detonada.",
}

_YARA_RULE = re.compile(
    r"(?m)^\s*(?:(?:private|global)\s+)*rule\s+([A-Za-z_]\w*)\s*"
    r"(?::\s*([^\{\n]+?))?\s*\{"
)

_META_LINE = re.compile(r"^\s*([A-Za-z_]\w*)\s*=\s*(.+?)\s*$")

_STRING_LINE = re.compile(r"^\s*\$([A-Za-z_]\w*|\__anonymous\w*)\s*=")

_SHA256 = re.compile(r"^[0-9a-f]{64}$", re.I)

_HEX = re.compile(r"^[0-9a-fA-F\s]+$")

_CONDITION_TOKEN = re.compile(r"[A-Za-z_][A-Za-z0-9_]*|[()]")



# ---------------------------------------------------------------------------
# Auxiliares
# ---------------------------------------------------------------------------


def _text__w3_18b(value: Any) -> str:
    if isinstance(value, str):
        return value.strip()
    if isinstance(value, os.PathLike):
        return str(value)
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return str(value)
    if isinstance(value, bool):
        return "true" if value else "false"
    return ""

def _dict(value: Any, field: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise DetectionLifecycleError(f"{field} deve ser um mapeamento")
    return value

def _list(value: Any, field: str) -> list[Any]:
    if value is None:
        return []
    if not isinstance(value, (list, tuple)):
        raise DetectionLifecycleError(f"{field} deve ser uma lista")
    if len(value) > MAX_ITEMS:
        raise DetectionLifecycleError(f"{field} excede o limite de {MAX_ITEMS} itens")
    return list(value)

def _strings(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value.strip()] if value.strip() else []
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return [str(value)]
    if isinstance(value, (list, tuple, set)):
        result: list[str] = []
        for item in value:
            result.extend(_strings(item))
        return result
    return []

def _canonical(value: Any) -> str:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str
    )

def _digest__w3_18b(value: Any) -> str:
    return hashlib.sha256(_canonical(value).encode("utf-8")).hexdigest()

def _cap_text(value: Any, field: str = "text") -> str:
    text = _text__w3_18b(value)
    if len(text) > MAX_TEXT__w3_18b:
        raise DetectionLifecycleError(f"{field} excede {MAX_TEXT__w3_18b} caracteres")
    return text

def _normalize_rule(item: dict[str, Any], index: int) -> dict[str, Any]:
    rule = copy.deepcopy(item)
    rule_id = _text__w3_18b(rule.get("id"))
    if not rule_id:
        rule_id = _text__w3_18b(rule.get("title")) or f"rule-{index + 1}"
    rule["id"] = rule_id
    rule["title"] = _text__w3_18b(rule.get("title")) or rule_id
    return rule

def _iter_rules(value: Any, field: str = "rules") -> list[dict[str, Any]]:
    if value is None:
        return []
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except (ValueError, TypeError) as exc:
            raise DetectionLifecycleError(f"{field}: JSON inválido: {exc}") from exc
    if isinstance(value, dict):
        if field in value:
            value = value[field]
        elif all(isinstance(item, dict) for item in value.values()):
            value = [dict({"id": key}, **item) for key, item in value.items()]
        else:
            value = [value]
    items = _list(value, field)
    return [_normalize_rule(_dict(item, f"{field}[{i}]"), i) for i, item in enumerate(items)]

def _rule_fingerprint(rule: dict[str, Any]) -> str:
    return _digest__w3_18b(rule)

def _resolve_path(path: Any, base_dir: Any) -> Path:
    base = Path(_cap_text(base_dir, "base_dir")).resolve()
    raw = _cap_text(path, "path")
    if not raw or Path(raw).is_absolute():
        raise DetectionLifecycleError("caminho relativo obrigatório dentro de base_dir")
    candidate = (base / raw).resolve()
    if candidate != base and base not in candidate.parents:
        raise DetectionLifecycleError("caminho fora de base_dir")
    return candidate

def _decode_sample(sample: dict[str, Any]) -> bytes:
    data = sample.get("data")
    if isinstance(data, bytes):
        raw = data
    elif isinstance(data, str):
        encoding = _text__w3_18b(sample.get("encoding")).lower()
        if encoding == "utf-8" or (not encoding and not _HEX.fullmatch(data)):
            raw = data.encode("utf-8")
        elif encoding == "hex" or (not encoding and len(data) % 2 == 0):
            try:
                raw = bytes.fromhex("".join(data.split()))
            except ValueError as exc:
                raise DetectionLifecycleError(f"hex inválido: {exc}") from exc
        elif encoding == "base64":
            try:
                raw = base64.b64decode(data, validate=True)
            except (ValueError, binascii.Error) as exc:
                raise DetectionLifecycleError(f"base64 inválido: {exc}") from exc
        else:
            raise DetectionLifecycleError(f"encoding não suportado: {encoding}")
    else:
        raise DetectionLifecycleError("sample.data deve ser bytes ou texto")
    if len(raw) > MAX_SAMPLE_BYTES:
        raise DetectionLifecycleError(f"amostra excede {MAX_SAMPLE_BYTES} bytes")
    return raw

def _mask_yara_noncode(text: str) -> str:
    """Apaga comentários e literais para contar chaves apenas no código."""
    out = list(text)
    index = 0
    size = len(text)
    while index < size:
        if text.startswith("//", index):
            end = text.find("\n", index)
            end = size if end < 0 else end
            for pos in range(index, end):
                out[pos] = " "
            index = end
            continue
        if text.startswith("/*", index):
            end = text.find("*/", index + 2)
            end = size if end < 0 else end + 2
            for pos in range(index, end):
                if out[pos] != "\n":
                    out[pos] = " "
            index = end
            continue
        if text[index] in "\"'":
            quote = text[index]
            index += 1
            while index < size:
                if text[index] == "\\":
                    out[index] = " "
                    if index + 1 < size:
                        out[index + 1] = " "
                    index += 2
                    continue
                if text[index] == quote:
                    out[index] = " "
                    index += 1
                    break
                if text[index] != "\n":
                    out[index] = " "
                index += 1
            continue
        index += 1
    return "".join(out)

def _meta_value(raw: str) -> str:
    value = raw.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        return value[1:-1].strip()
    return value



# ---------------------------------------------------------------------------
# G-0876 a G-0879: pacotes, supressões e release notes
# ---------------------------------------------------------------------------


def compare_suppressions(environments: Any, *, fields: Any = None) -> dict[str, Any]:
    """G-0876: compara supressões entre ambientes sem copiar exceções.

    ``environments`` é ``{nome: [supressões]}``. Cada supressão pode conter
    ``id``, ``rule_id``, ``scope``, ``expires_at``, ``justification`` e
    ``owner``. A chave de comparação é ``(rule_id, scope)``. Nenhuma diferença
    é corrigida: o relatório apenas sugere revisão humana.
    """
    source = _dict(environments, "environments")
    compared = list(_strings(fields)) or list(SUPPRESSION_COMPARE_FIELDS)
    names = sorted(_text__w3_18b(key) for key in source)
    if not names:
        raise DetectionLifecycleError("environments está vazio")
    entries: dict[str, dict[str, Any]] = {}
    duplicates: list[dict[str, Any]] = []
    for name in names:
        seen: set[str] = set()
        for index, raw in enumerate(_list(source[name], f"environments[{name}]")):
            item = _dict(raw, f"environments[{name}][{index}]")
            rule_id = _text__w3_18b(item.get("rule_id")) or _text__w3_18b(item.get("rule")) or _text__w3_18b(item.get("id"))
            if not rule_id:
                duplicates.append({"environment": name, "index": index, "error": "rule_id ausente"})
                continue
            scope = item.get("scope", "")
            scope_key = _canonical(scope)
            key = _canonical([rule_id, scope_key])
            if key in seen:
                duplicates.append(
                    {"environment": name, "index": index, "error": "supressão duplicada", "key": key}
                )
                continue
            seen.add(key)
            record = entries.setdefault(
                key,
                {
                    "key": key,
                    "rule_id": rule_id,
                    "scope": scope,
                    "raw": {},
                    "present": {},
                },
            )
            record["present"][name] = {
                field: copy.deepcopy(item.get(field)) for field in compared
            }
    results: list[dict[str, Any]] = []
    for key in sorted(entries):
        record = entries[key]
        present = record["present"]
        differences: list[dict[str, Any]] = []
        for field in compared:
            values = {name: present[name][field] for name in names if name in present}
            distinct = {_canonical(value) for value in values.values()}
            if len(distinct) > 1:
                differences.append({"field": field, "values": values})
        only_in = sorted(present)
        missing_in = [name for name in names if name not in present]
        shared = len(present) == len(names)
        status = (
            "divergent"
            if differences
            else "shared" if shared else "environment_specific"
        )
        results.append(
            {
                "key": key,
                "rule_id": record["rule_id"],
                "scope": record["scope"],
                "present_in": only_in,
                "only_in": only_in,
                "missing_in": missing_in,
                "differences": differences,
                "status": status,
                "review_required": bool(differences or missing_in),
            }
        )
    return {
        "schema_version": SCHEMA_VERSION,
        "environments": names,
        "fields": compared,
        "entries": results,
        "invalid": duplicates,
        "summary": {
            "total": len(results),
            "shared": sum(1 for item in results if item["status"] == "shared"),
            "divergent": sum(1 for item in results if item["status"] == "divergent"),
            "environment_specific": sum(
                1 for item in results if item["status"] == "environment_specific"
            ),
        },
        "copy_actions": [],
        "limitations": [LIMITATIONS["declarative"], LIMITATIONS["no_auto_apply"]],
    }

def build_content_package(
    name: Any,
    version: Any,
    environment: Any,
    rules: Any,
    *,
    generated_at: Any = None,
    source: Any = None,
    tags: Any = None,
) -> dict[str, Any]:
    """G-0877: descreve um pacote versionado de conteúdo por ambiente."""
    rule_list = _iter_rules(rules)
    manifest: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "name": _cap_text(name, "name"),
        "version": _cap_text(version, "version"),
        "environment": _cap_text(environment, "environment"),
        "generated_at": _text__w3_18b(generated_at),
        "source": _text__w3_18b(source),
        "tags": sorted(set(_strings(tags))),
        "rule_count": len(rule_list),
        "rules": [
            {"id": rule["id"], "digest": _rule_fingerprint(rule)} for rule in rule_list
        ],
    }
    if not manifest["name"] or not manifest["version"] or not manifest["environment"]:
        raise DetectionLifecycleError("name, version e environment são obrigatórios")
    manifest["rules_digest"] = _digest__w3_18b(manifest["rules"])
    manifest["manifest_digest"] = _digest__w3_18b(manifest)
    return {
        "manifest": manifest,
        "rules": rule_list,
        "limitations": [LIMITATIONS["no_auto_apply"], LIMITATIONS["declarative"]],
    }

def _package_rules(value: Any) -> list[dict[str, Any]]:
    return _iter_rules(value)

def release_notes(previous: Any, current: Any, *, version: Any = None) -> dict[str, Any]:
    """G-0878: gera notas com regras adicionadas, alteradas e removidas."""
    before = {rule["id"]: rule for rule in _package_rules(previous)}
    after = {rule["id"]: rule for rule in _package_rules(current)}
    added: list[dict[str, Any]] = []
    modified: list[dict[str, Any]] = []
    removed: list[dict[str, Any]] = []
    unchanged: list[str] = []
    for rule_id in sorted(set(before) | set(after)):
        old, new = before.get(rule_id), after.get(rule_id)
        if old is None:
            added.append({"id": rule_id, "title": new["title"], "digest": _rule_fingerprint(new)})
            continue
        if new is None:
            removed.append({"id": rule_id, "title": old["title"], "digest": _rule_fingerprint(old)})
            continue
        old_digest, new_digest = _rule_fingerprint(old), _rule_fingerprint(new)
        if old_digest == new_digest:
            unchanged.append(rule_id)
            continue
        keys = sorted(set(old) | set(new))
        changes = [
            {"field": key, "before": _digest__w3_18b(old.get(key)), "after": _digest__w3_18b(new.get(key))}
            for key in keys
            if _digest__w3_18b(old.get(key)) != _digest__w3_18b(new.get(key))
        ]
        modified.append(
            {
                "id": rule_id,
                "title": new["title"],
                "digest_before": old_digest,
                "digest_after": new_digest,
                "changes": changes,
            }
        )
    return {
        "schema_version": SCHEMA_VERSION,
        "version": _text__w3_18b(version),
        "added": added,
        "modified": modified,
        "removed": removed,
        "unchanged": unchanged,
        "summary": {
            "added": len(added),
            "modified": len(modified),
            "removed": len(removed),
            "unchanged": len(unchanged),
        },
        "limitations": [LIMITATIONS["declarative"]],
    }

def verify_detection_package(package: Any, *, base_dir: Any = None) -> dict[str, Any]:
    """G-0879: valida integridade declarada e, se houver base local, hashes reais.

    ``package`` pode conter ``manifest``, ``rules`` e ``files``
    (``{caminho: sha256 | {"sha256": ...}}``). Com ``base_dir``, cada arquivo
    é lido apenas dentro daquele diretório; sem ele, apenas a forma do hash e a
    coerência entre manifesto e regras são verificadas.
    """
    data = _dict(package, "package")
    # ``export_package`` returns an envelope with the real package under
    # ``export``.  Accept that composition directly: reporting ``files=[]``
    # and ``integrity=True`` for it would certify a package without checking
    # any of its declared hashes or manifest digests.
    if "export" in data and isinstance(data["export"], dict) and not any(
        key in data for key in ("manifest", "files", "rules", "tests")
    ):
        data = _dict(data["export"], "export")
    manifest = data.get("manifest") if isinstance(data.get("manifest"), dict) else {}
    declared_files = data.get("files", manifest.get("files", {}))
    if declared_files is None:
        declared_files = {}
    if not isinstance(declared_files, dict):
        raise DetectionLifecycleError("files deve ser um mapeamento")
    results: list[dict[str, Any]] = []
    for name in sorted(_text__w3_18b(key) for key in declared_files):
        entry = declared_files[name]
        expected = entry.get("sha256") if isinstance(entry, dict) else entry
        expected = _text__w3_18b(expected).lower().removeprefix("sha256:")
        valid_shape = bool(_SHA256.fullmatch(expected))
        status = "invalid_hash" if not valid_shape else "unverifiable"
        observed = ""
        if valid_shape and base_dir is not None:
            target = _resolve_path(name, base_dir)
            if not target.is_file():
                status = "missing"
            else:
                try:
                    if target.stat().st_size > MAX_FILE_BYTES:
                        status = "unreadable"
                    else:
                        observed = hashlib.sha256(target.read_bytes()).hexdigest()
                        status = "ok" if observed == expected else "mismatch"
                except OSError:
                    status = "unreadable"
        results.append(
            {
                "path": name,
                "expected_sha256": expected,
                "observed_sha256": observed,
                "status": status,
            }
        )
    manifest_checks: list[dict[str, Any]] = []
    rules = data.get("rules")
    if rules is not None and isinstance(manifest, dict) and "rules_digest" in manifest:
        actual = _digest__w3_18b(
            [
                {"id": rule["id"], "digest": _rule_fingerprint(rule)}
                for rule in _iter_rules(rules)
            ]
        )
        manifest_checks.append(
            {
                "field": "rules_digest",
                "status": "ok" if actual == manifest["rules_digest"] else "mismatch",
            }
        )
    if isinstance(manifest, dict) and "manifest_digest" in manifest:
        copy_manifest = dict(manifest)
        copy_manifest.pop("manifest_digest", None)
        actual_manifest = _digest__w3_18b(copy_manifest)
        manifest_checks.append(
            {
                "field": "manifest_digest",
                "status": (
                    "ok"
                    if actual_manifest == manifest["manifest_digest"]
                    else "mismatch"
                ),
            }
        )
    problems = [
        item for item in results if item["status"] not in ("ok", "unverifiable")
    ] + [item for item in manifest_checks if item["status"] != "ok"]
    return {
        "schema_version": SCHEMA_VERSION,
        "files": results,
        "manifest_checks": manifest_checks,
        "verified_locally": base_dir is not None,
        "integrity": not problems,
        "problem_count": len(problems),
        "limitations": [
            "Sem base_dir, hashes declarados não comprovam o conteúdo dos arquivos.",
            LIMITATIONS["no_network"],
        ],
    }
verify_package = verify_detection_package  # W8-FIX-01: compat alias for the pre-disambiguation name



# ---------------------------------------------------------------------------
# G-0880 a G-0883: YARA, Sigma, controles
# ---------------------------------------------------------------------------


def import_yara_rules(source: Any, *, evidence: Any = None) -> dict[str, Any]:
    """G-0880: importa metadados de regras YARA e anexa evidência estática.

    O texto é lido como dados: apenas cabeçalhos, meta, tags, strings e a
    presença de ``condition`` são registrados. Tags e referências são
    declarações da regra; a evidência vem do operador e nunca é inferida.
    """
    text = _cap_text(source, "source")
    if not text:
        raise DetectionLifecycleError("source está vazio")
    masked = _mask_yara_noncode(text)
    rules: list[dict[str, Any]] = []
    for match in _YARA_RULE.finditer(masked):
        name = match.group(1)
        tags = sorted(
            {tag for tag in re.split(r"[,\s]+", _text__w3_18b(match.group(2))) if tag}
        )
        start = match.end()
        depth = 1
        index = start
        while index < len(masked) and depth:
            if masked[index] == "{":
                depth += 1
            elif masked[index] == "}":
                depth -= 1
            index += 1
        if depth:
            raise DetectionLifecycleError(f"regra {name} sem chave de fechamento")
        body = text[start : index - 1]
        meta: dict[str, str] = {}
        string_count = 0
        condition = False
        section = "meta"
        for line in body.splitlines():
            stripped = line.strip()
            lowered = stripped.lower()
            if lowered.startswith("strings:"):
                section = "strings"
                continue
            if lowered.startswith("condition:"):
                section = "condition"
                condition = True
                continue
            if section == "meta":
                item = _META_LINE.match(line)
                if item:
                    meta[item.group(1)] = _meta_value(item.group(2))
            elif section == "strings" and _STRING_LINE.match(line):
                string_count += 1
        references: list[str] = []
        for key, value in meta.items():
            lowered = key.lower()
            if "ref" in lowered or lowered in {"url", "source", "attack", "mitre"}:
                references.extend(_strings(value))
        evidence_source: dict[str, Any] = {}
        if isinstance(evidence, dict):
            evidence_source = dict(evidence)
        elif isinstance(evidence, list):
            for item in evidence:
                ref = _text__w3_18b(_dict(item, "evidence").get("reference"))
                if ref:
                    evidence_source.setdefault(ref, []).append(item)
        linked: list[dict[str, Any]] = []
        for key in sorted(set(references) | set(tags)):
            for item in _list(evidence_source.get(key, []), "evidence"):
                record = _dict(item, "evidence")
                linked.append(
                    {
                        "reference": key,
                        "matched_by": (
                            "tag" if key in tags and key not in references else "reference"
                        ),
                        "source": _text__w3_18b(record.get("source")),
                        "location": _text__w3_18b(record.get("location")),
                        "sha256": _text__w3_18b(record.get("sha256")),
                        "note": _text__w3_18b(record.get("note")),
                    }
                )
        rules.append(
            {
                "name": name,
                "tags": tags,
                "meta": meta,
                "references": sorted(set(references)),
                "strings_count": string_count,
                "has_condition": condition,
                "evidence": linked,
                "unmatched_references": sorted(
                    ref for ref in set(references) if not evidence_source.get(ref)
                ),
            }
        )
    if not rules:
        raise DetectionLifecycleError("nenhuma regra YARA reconhecida")
    return {
        "schema_version": SCHEMA_VERSION,
        "rule_count": len(rules),
        "rules": rules,
        "limitations": [
            "A leitura cobre apenas o subconjunto estrutural de YARA documentado.",
            LIMITATIONS["no_detonation"],
            LIMITATIONS["declarative"],
        ],
    }

def validate_yara_rules(
    source: Any,
    *,
    benign_corpus: Any = None,
    test_samples: Any = None,
) -> dict[str, Any]:
    """G-0881: valida regras importadas contra corpus benigno e amostras fornecidas.

    Usa o motor local ``modules.yara_engine`` (subconjunto documentado) sobre
    bytes fornecidos pelo operador. Amostras podem declarar ``expect`` como
    ``match`` ou ``no_match``. Nenhum arquivo é buscado ou executado fora do
    motor determinístico local.
    """
    imported = import_yara_rules(source)
    names = [rule["name"] for rule in imported["rules"]]
    benign = _list(benign_corpus, "benign_corpus")
    tests = _list(test_samples, "test_samples")
    report: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "rules": names,
        "evaluated": False,
        "compile_errors": [],
        "samples": [],
        "summary": {
            "benign_samples": len(benign),
            "test_samples": len(tests),
            "false_positives": 0,
            "unexpected_matches": 0,
            "missed_matches": 0,
        },
        "limitations": [
            "O motor local cobre apenas um subconjunto da linguagem YARA.",
            LIMITATIONS["no_detonation"],
            LIMITATIONS["no_network"],
        ],
    }
    if not benign and not tests:
        report["compile_errors"].append("nenhuma amostra fornecida: validação não executada")
        return report
    try:
        from .modules import yara_engine
    except Exception as exc:  # pragma: no cover - dependência local indisponível
        report["compile_errors"].append(f"motor YARA local indisponível: {exc}")
        return report
    try:
        ruleset = yara_engine.compile_rules(_text__w3_18b(source))
    except Exception as exc:
        report["compile_errors"].append(f"compilação falhou: {exc}")
        return report
    report["evaluated"] = True
    for kind, items in (("benign", benign), ("test", tests)):
        for index, raw in enumerate(items):
            sample = _dict(raw, f"{kind}[{index}]")
            data = _decode_sample(sample)
            expect = _text__w3_18b(sample.get("expect")).lower() or (
                "no_match" if kind == "benign" else "match"
            )
            if expect not in ("match", "no_match"):
                raise DetectionLifecycleError(f"expect inválido: {expect}")
            try:
                scan = yara_engine.scan(ruleset, data)
            except Exception as exc:
                report["samples"].append(
                    {
                        "kind": kind,
                        "name": _text__w3_18b(sample.get("name")) or f"{kind}-{index}",
                        "status": "error",
                        "error": str(exc),
                    }
                )
                continue
            matched = sorted(
                item["rule"] for item in scan.get("matches", []) if item.get("rule") in names
            )
            observed = "match" if matched else "no_match"
            ok = observed == expect
            status = "ok" if ok else ("false_positive" if kind == "benign" else "mismatch")
            if kind == "benign" and not ok:
                report["summary"]["false_positives"] += 1
            elif kind == "test" and not ok:
                if expect == "match":
                    report["summary"]["missed_matches"] += 1
                else:
                    report["summary"]["unexpected_matches"] += 1
            report["samples"].append(
                {
                    "kind": kind,
                    "name": _text__w3_18b(sample.get("name")) or f"{kind}-{index}",
                    "expect": expect,
                    "observed": observed,
                    "matched_rules": matched,
                    "status": status,
                }
            )
    report["passed"] = not any(
        item["status"] not in ("ok",) for item in report["samples"]
    )
    return report

def _logsource_key(rule: dict[str, Any]) -> tuple[str, str, str]:
    source = rule.get("logsource")
    source = source if isinstance(source, dict) else {}
    return (
        _text__w3_18b(source.get("product")),
        _text__w3_18b(source.get("category")),
        _text__w3_18b(source.get("service")),
    )

def sigma_coverage_report(rules: Any, inventory: Any, *, formats_field: str = "formats") -> dict[str, Any]:
    """G-0882: cobertura de formatos de log por fonte/regra Sigma.

    ``inventory`` é ``{chave: formatos}`` ou uma lista de registros com
    ``product``/``category``/``service`` e ``formats``. A chave de uma regra é
    ``service`` > ``category`` > ``product``; correspondência por produto é
    aceita como parcial e sinalizada.
    """
    rule_list = _package_rules(rules)
    entries: dict[str, dict[str, Any]] = {}
    if isinstance(inventory, dict):
        for key, value in inventory.items():
            record = value if isinstance(value, dict) else {formats_field: value}
            entries[_text__w3_18b(key)] = {
                "formats": sorted(set(_strings(record.get(formats_field)))),
                "product": _text__w3_18b(record.get("product")),
                "category": _text__w3_18b(record.get("category")),
                "service": _text__w3_18b(record.get("service")),
            }
    else:
        for index, raw in enumerate(_list(inventory, "inventory")):
            record = _dict(raw, f"inventory[{index}]")
            key = (
                _text__w3_18b(record.get("service"))
                or _text__w3_18b(record.get("category"))
                or _text__w3_18b(record.get("product"))
                or f"source-{index + 1}"
            )
            entries[key] = {
                "formats": sorted(set(_strings(record.get(formats_field)))),
                "product": _text__w3_18b(record.get("product")),
                "category": _text__w3_18b(record.get("category")),
                "service": _text__w3_18b(record.get("service")),
            }
    covered = 0
    results: list[dict[str, Any]] = []
    for rule in rule_list:
        product, category, service = _logsource_key(rule)
        key = service or category or product
        exact = entries.get(key) if key else None
        partial = None
        if exact is None and product:
            candidates = [
                {"key": name, **entry}
                for name, entry in entries.items()
                if entry["product"] == product or name == product
            ]
            if candidates:
                partial = min(candidates, key=lambda item: item["key"])
        match = exact or partial
        formats = sorted(set(match["formats"])) if match else []
        is_covered = bool(formats)
        covered += int(is_covered)
        results.append(
            {
                "id": rule["id"],
                "title": rule["title"],
                "logsource": {"product": product, "category": category, "service": service},
                "source_key": key,
                "covered": is_covered,
                "match_type": "exact" if exact else ("partial" if partial else "none"),
                "formats": formats,
                "required_formats": sorted(set(_strings(rule.get("required_formats")))),
            }
        )
    return {
        "schema_version": SCHEMA_VERSION,
        "rules": results,
        "inventory_sources": sorted(entries),
        "format_index": {
            fmt: sorted(name for name, entry in entries.items() if fmt in entry["formats"])
            for fmt in sorted({fmt for entry in entries.values() for fmt in entry["formats"]})
        },
        "summary": {
            "rules": len(results),
            "covered": covered,
            "uncovered": len(results) - covered,
            "coverage_ratio": round(covered / len(results), 4) if results else 0.0,
        },
        "limitations": [LIMITATIONS["declarative"], LIMITATIONS["no_network"]],
    }

def map_controls(rules: Any, controls: Any, *, mapping: Any = None) -> dict[str, Any]:
    """G-0883: associa regras a requisitos de auditoria e controles internos.

    ``controls`` é uma lista de ``{"id", "name", "source", "tags"}``.
    ``mapping`` é um mapeamento explícito ``{rule_id: [control_id]}``. Sem
    mapeamento explícito, apenas correspondências literais entre tags da regra
    e identificadores/tags de controle são registradas (``method: tag``).
    """
    rule_list = _package_rules(rules)
    control_list = _list(controls, "controls")
    known: dict[str, dict[str, Any]] = {}
    for index, raw in enumerate(control_list):
        item = _dict(raw, f"controls[{index}]")
        control_id = _text__w3_18b(item.get("id"))
        if not control_id:
            raise DetectionLifecycleError(f"controls[{index}].id é obrigatório")
        known[control_id] = {
            "id": control_id,
            "name": _text__w3_18b(item.get("name")),
            "source": _text__w3_18b(item.get("source")),
            "tags": sorted(set(_strings(item.get("tags")))),
        }
    explicit = _dict(mapping, "mapping") if mapping is not None else {}
    results: list[dict[str, Any]] = []
    used: set[str] = set()
    for rule in rule_list:
        declared = sorted(set(_strings(rule.get("controls"))))
        declared.extend(
            _strings((rule.get("meta") or {}).get("controls"))
            if isinstance(rule.get("meta"), dict)
            else []
        )
        explicit_ids = sorted(set(_strings(explicit.get(rule["id"]))))
        tags = {tag.lower() for tag in _strings(rule.get("tags"))}
        tag_ids = [
            control_id
            for control_id, item in known.items()
            if control_id.lower() in tags
            or any(tag.lower() in tags for tag in item["tags"])
        ]
        matched = sorted(set(declared + explicit_ids + tag_ids))
        used.update(matched)
        results.append(
            {
                "id": rule["id"],
                "title": rule["title"],
                "controls": matched,
                "explicit": explicit_ids,
                "by_tag": sorted(set(tag_ids)),
                "unknown_controls": sorted(set(matched) - set(known)),
                "method": "explicit" if explicit_ids else ("tag" if tag_ids else ("declared" if declared else "none")),
            }
        )
    return {
        "schema_version": SCHEMA_VERSION,
        "rules": results,
        "controls": [
            {**known[control_id], "rules": sorted(rule["id"] for rule in results if control_id in rule["controls"])}
            for control_id in sorted(known)
        ],
        "unmapped_rules": [rule["id"] for rule in results if not rule["controls"]],
        "unused_controls": sorted(set(known) - used),
        "limitations": [
            "Associações não provam conformidade; apenas registram o que foi declarado.",
            LIMITATIONS["declarative"],
        ],
    }



# ---------------------------------------------------------------------------
# G-0884 a G-0890: campos, sensores e captura
# ---------------------------------------------------------------------------


def parser_catalog(backends: Any) -> dict[str, Any]:
    """G-0884: catálogo de parsers aceitos por backend de consulta."""
    source = _dict(backends, "backends")
    catalog: list[dict[str, Any]] = []
    conflicts: list[dict[str, Any]] = []
    for backend_name in sorted(_text__w3_18b(key) for key in source):
        raw = _dict(source[backend_name], f"backends[{backend_name}]")
        parsers = raw.get("parsers", raw.get("formats", []))
        seen: set[str] = set()
        for index, item in enumerate(_list(parsers, f"backends[{backend_name}].parsers")):
            record = _dict(item, f"parser[{index}]")
            name = _text__w3_18b(record.get("name")) or _text__w3_18b(record.get("id"))
            if not name:
                raise DetectionLifecycleError("parser sem nome")
            if name in seen:
                conflicts.append(
                    {"backend": backend_name, "kind": "duplicate_parser", "name": name}
                )
            seen.add(name)
            catalog.append(
                {
                    "backend": backend_name,
                    "name": name,
                    "format": _text__w3_18b(record.get("format")),
                    "version": _text__w3_18b(record.get("version")),
                    "fields": sorted(set(_strings(record.get("fields")))),
                    "notes": _text__w3_18b(record.get("notes")),
                }
            )
    by_format: dict[str, list[str]] = {}
    by_field: dict[str, list[str]] = {}
    signatures: dict[tuple[str, str], set[str]] = {}
    for item in catalog:
        label = f"{item['backend']}:{item['name']}"
        if item["format"]:
            by_format.setdefault(item["format"], []).append(label)
        for field in item["fields"]:
            by_field.setdefault(field, []).append(label)
        if item["format"]:
            signatures.setdefault((item["format"], item["version"]), set()).add(label)
    for (fmt, version), labels in sorted(signatures.items(), key=lambda pair: _canonical(pair[0])):
        if len(labels) > 1:
            conflicts.append(
                {
                    "backend": "*",
                    "kind": "overlapping_format_version",
                    "format": fmt,
                    "version": version,
                    "parsers": sorted(labels),
                }
            )
    return {
        "schema_version": SCHEMA_VERSION,
        "parsers": catalog,
        "by_format": {key: sorted(value) for key, value in sorted(by_format.items())},
        "by_field": {key: sorted(value) for key, value in sorted(by_field.items())},
        "conflicts": conflicts,
        "limitations": [LIMITATIONS["declarative"]],
    }

def detect_field_renames(versions: Any, *, threshold: float = 0.6) -> dict[str, Any]:
    """G-0885: detecta campos renomeados entre versões de agentes.

    ``versions`` é uma lista ordenada de ``{"version", "fields": [...]}``.
    Renames explícitos são declarados em ``{"version", "renames": [{"from",
    "to"}]}``; os demais são apenas candidatos por similaridade de nomes.
    """
    if not isinstance(threshold, (int, float)) or isinstance(threshold, bool) or not 0 < threshold <= 1:
        raise DetectionLifecycleError("threshold deve estar em (0, 1]")
    items = _list(versions, "versions")
    parsed: list[dict[str, Any]] = []
    for index, raw in enumerate(items):
        record = raw if isinstance(raw, dict) else {"version": f"v{index + 1}", "fields": raw}
        fields = sorted(set(_strings(record.get("fields"))))
        renames: dict[str, str] = {}
        for entry in _list(record.get("renames"), f"versions[{index}].renames"):
            pair = _dict(entry, "rename")
            old, new = _text__w3_18b(pair.get("from")), _text__w3_18b(pair.get("to"))
            if old and new:
                renames[old] = new
        parsed.append(
            {"version": _text__w3_18b(record.get("version")) or f"v{index + 1}", "fields": fields, "renames": renames}
        )
    transitions: list[dict[str, Any]] = []
    for previous, current in zip(parsed, parsed[1:]):
        removed = [field for field in previous["fields"] if field not in current["fields"]]
        added = [field for field in current["fields"] if field not in previous["fields"]]
        candidates: list[dict[str, Any]] = []
        used: set[str] = set()
        for old in removed:
            if old in current["renames"]:
                new = current["renames"][old]
                candidates.append({"from": old, "to": new, "status": "declared", "score": 1.0})
                used.add(new)
        for old in removed:
            scores = [
                (difflib.SequenceMatcher(None, old.lower(), new.lower()).ratio(), new)
                for new in added
                if new not in used
            ]
            if not scores:
                continue
            score, new = max(scores, key=lambda item: (item[0], item[1]))
            if score >= threshold:
                candidates.append(
                    {"from": old, "to": new, "status": "inferred", "score": round(score, 4)}
                )
                used.add(new)
        transitions.append(
            {
                "from_version": previous["version"],
                "to_version": current["version"],
                "removed": removed,
                "added": added,
                "renames": candidates,
            }
        )
    return {
        "schema_version": SCHEMA_VERSION,
        "threshold": threshold,
        "transitions": transitions,
        "limitations": [
            "Renames inferidos por similaridade são candidatos, não fatos.",
            LIMITATIONS["declarative"],
        ],
    }

def _mapping_pairs(mapping: Any, schema: str) -> list[tuple[str, str]]:
    pairs: list[tuple[str, str]] = []
    if isinstance(mapping, dict):
        iterator: Any = (
            [{**value, "from": key} for key, value in mapping.items()]
            if all(isinstance(value, dict) for value in mapping.values())
            else [{"from": key, "to": value} for key, value in mapping.items()]
        )
    else:
        iterator = _list(mapping, "mapping")
    for index, raw in enumerate(iterator):
        item = _dict(raw, f"mapping[{index}]")
        declared_schema = _text__w3_18b(item.get("schema")).lower()
        if schema and declared_schema and declared_schema != schema.lower():
            continue
        old, new = _text__w3_18b(item.get("from")), _text__w3_18b(item.get("to"))
        if old and new:
            pairs.append((old, new))
    return pairs

def _map_field(field: str, pairs: list[tuple[str, str]]) -> str:
    base, separator, modifier = field.partition("|")
    for old, new in pairs:
        if base == old:
            return new + (separator + modifier if separator else "")
    return field

def normalize_fields(events: Any, mapping: Any, *, rules: Any = None, schema: str = "") -> dict[str, Any]:
    """G-0886: normaliza campos ECS/OCSF em eventos e regras importadas.

    ``mapping`` é ``{campo_origem: campo_canônico}`` ou uma lista de
    ``{"from", "to", "schema"}``. Os campos originais são preservados; nenhuma
    regra é avaliada nesta função.
    """
    pairs = _mapping_pairs(mapping, schema)
    normalized_events: list[dict[str, Any]] = []
    for index, raw in enumerate(_list(events, "events")):
        event = copy.deepcopy(_dict(raw, f"events[{index}]"))
        result: dict[str, Any] = {}
        mapped: list[dict[str, str]] = []
        for field in sorted(event):
            target = _map_field(field, pairs)
            if target == field:
                result[field] = copy.deepcopy(event[field])
            else:
                result[target] = copy.deepcopy(event[field])
                mapped.append({"from": field, "to": target})
        normalized_events.append(
            {"original": event, "normalized": result, "mapped": mapped}
        )
    normalized_rules: list[dict[str, Any]] = []
    unmapped_rule_fields: list[dict[str, str]] = []
    for rule in _package_rules(rules):
        converted = copy.deepcopy(rule)
        detection = converted.get("detection")
        if isinstance(detection, dict):
            for name, selection in detection.items():
                if not isinstance(selection, dict):
                    continue
                replacement: dict[str, Any] = {}
                for field in selection:
                    target = _map_field(field, pairs)
                    if target != field:
                        unmapped_rule_fields.append(
                            {"rule": converted["id"], "from": field, "to": target}
                        )
                    replacement[target] = copy.deepcopy(selection[field])
                detection[name] = replacement
        normalized_rules.append(converted)
    return {
        "schema_version": SCHEMA_VERSION,
        "schema_filter": schema,
        "mapping": sorted(pairs),
        "events": normalized_events,
        "rules": normalized_rules,
        "rule_fields_remapped": unmapped_rule_fields,
        "limitations": [
            "Esta função não avalia regras; apenas reescreve nomes de campos.",
            LIMITATIONS["declarative"],
        ],
    }

def map_sensor_fields(fields: Any = None, *, overrides: Any = None) -> dict[str, Any]:
    """G-0887: mapeador Zeek/Suricata -> schema interno.

    O mapa padrão é um ponto de partida documentado, não uma autoridade.
    ``fields`` é ``{sensor: [campos observados]}``; ``overrides`` segue o mesmo
    formato do mapa padrão e substitui entradas por sensor.
    """
    sensor_map = copy.deepcopy(DEFAULT_FIELD_MAP)
    if overrides is not None:
        for sensor, pairs in _dict(overrides, "overrides").items():
            name = _text__w3_18b(sensor).lower()
            if not isinstance(pairs, dict):
                raise DetectionLifecycleError("overrides deve mapear sensores para campos")
            sensor_map.setdefault(name, {}).update(
                {_text__w3_18b(key): _text__w3_18b(value) for key, value in pairs.items() if _text__w3_18b(key) and _text__w3_18b(value)}
            )
    observed = fields if isinstance(fields, dict) else {}
    result: dict[str, Any] = {}
    conflicts: list[dict[str, Any]] = []
    for sensor in sorted(sensor_map):
        mapping = sensor_map[sensor]
        reversed_index: dict[str, list[str]] = {}
        for source, internal in mapping.items():
            reversed_index.setdefault(internal, []).append(source)
        for internal, sources in reversed_index.items():
            if len(sources) > 1:
                conflicts.append({"sensor": sensor, "internal": internal, "sources": sorted(sources)})
        seen = observed.get(sensor, observed.get(sensor.upper(), []))
        unmapped = sorted(set(_strings(seen)) - set(mapping))
        result[sensor] = {
            "mapping": {key: mapping[key] for key in sorted(mapping)},
            "observed_fields": sorted(set(_strings(seen))),
            "unmapped": unmapped,
        }
    by_internal: dict[str, list[dict[str, str]]] = {}
    for sensor, entry in result.items():
        for source, internal in entry["mapping"].items():
            by_internal.setdefault(internal, []).append({"sensor": sensor, "field": source})
    return {
        "schema_version": SCHEMA_VERSION,
        "sensors": result,
        "by_internal": {key: sorted(value, key=_canonical) for key, value in sorted(by_internal.items())},
        "conflicts": sorted(conflicts, key=_canonical),
        "limitations": [
            "O mapa embutido é um exemplo documentado; confirme os nomes com o exportador.",
            LIMITATIONS["declarative"],
        ],
    }

def import_ids_alerts(alerts: Any, *, source: Any = None) -> dict[str, Any]:
    """G-0888: importa alertas IDS preservando revisão e metadados da assinatura.

    Cada alerta é copiado integralmente em ``raw``. Campos ausentes geram
    avisos, nunca valores inventados.
    """
    items = _list(alerts, "alerts")
    normalized: list[dict[str, Any]] = []
    invalid: list[dict[str, Any]] = []
    for index, raw in enumerate(items):
        item = _dict(raw, f"alerts[{index}]")
        signature_id = _text__w3_18b(item.get("signature_id")) or _text__w3_18b(item.get("sid"))
        if not signature_id:
            invalid.append({"index": index, "error": "signature_id ausente"})
            continue
        revision = item.get("signature_revision", item.get("signature_rev", item.get("rev")))
        timestamp = item.get("timestamp", item.get("ts", ""))
        metadata = item.get("metadata", item.get("meta", {}))
        if not isinstance(metadata, dict):
            metadata = {"value": metadata}
        warnings: list[str] = []
        if revision in (None, ""):
            warnings.append("signature_revision ausente")
        if not timestamp:
            warnings.append("timestamp ausente")
        normalized.append(
            {
                "signature_id": signature_id,
                "signature_revision": _text__w3_18b(revision) or None,
                "signature": _text__w3_18b(item.get("signature", item.get("alert", {}).get("signature") if isinstance(item.get("alert"), dict) else "")),
                "timestamp": _text__w3_18b(timestamp),
                "sensor": _text__w3_18b(item.get("sensor", item.get("sensor_name"))),
                "source": _text__w3_18b(source or item.get("source")),
                "flow": {
                    "src_ip": _text__w3_18b(item.get("src_ip", item.get("id.orig_h"))),
                    "src_port": item.get("src_port", item.get("id.orig_p")),
                    "dst_ip": _text__w3_18b(item.get("dest_ip", item.get("dst_ip", item.get("id.resp_h")))),
                    "dst_port": item.get("dest_port", item.get("id.resp_p")),
                    "proto": _text__w3_18b(item.get("proto")),
                },
                "metadata": copy.deepcopy(metadata),
                "references": sorted(set(_strings(item.get("references", item.get("ref"))))),
                "warnings": warnings,
                "raw": copy.deepcopy(item),
            }
        )
    by_signature: dict[str, int] = {}
    by_sensor: dict[str, int] = {}
    for alert in normalized:
        by_signature[alert["signature_id"]] = by_signature.get(alert["signature_id"], 0) + 1
        if alert["sensor"]:
            by_sensor[alert["sensor"]] = by_sensor.get(alert["sensor"], 0) + 1
    return {
        "schema_version": SCHEMA_VERSION,
        "source": _text__w3_18b(source),
        "alerts": normalized,
        "invalid": invalid,
        "summary": {
            "imported": len(normalized),
            "invalid": len(invalid),
            "by_signature": dict(sorted(by_signature.items())),
            "by_sensor": dict(sorted(by_sensor.items())),
        },
        "limitations": [
            "Alertas são registros fornecidos, não confirmação da atividade.",
            LIMITATIONS["no_network"],
        ],
    }

def _flow_key(alert: dict[str, Any]) -> str:
    flow = alert.get("flow") if isinstance(alert.get("flow"), dict) else {}
    return _canonical(
        [
            _text__w3_18b(flow.get("src_ip")),
            _text__w3_18b(flow.get("src_port")),
            _text__w3_18b(flow.get("dst_ip")),
            _text__w3_18b(flow.get("dst_port")),
            _text__w3_18b(flow.get("proto")),
        ]
    )

def compare_sensor_alerts(alerts: Any, *, window_seconds: Any = None) -> dict[str, Any]:
    """G-0889: compara alertas de múltiplos sensores para o mesmo fluxo.

    Entrada aceita uma lista de alertas normalizados ou a saída de
    ``import_ids_alerts``. Agrupa por tupla de fluxo; ``window_seconds`` é
    informativo (registrado no relatório) e nunca causa fusão de eventos.
    """
    if window_seconds is not None and (
        not isinstance(window_seconds, int) or isinstance(window_seconds, bool) or window_seconds <= 0
    ):
        raise DetectionLifecycleError("window_seconds deve ser inteiro positivo")
    if isinstance(alerts, dict) and "alerts" in alerts:
        alerts = alerts["alerts"]
    groups: dict[str, list[dict[str, Any]]] = {}
    for index, raw in enumerate(_list(alerts, "alerts")):
        alert = _dict(raw, f"alerts[{index}]")
        for field in ("sensor", "signature_id", "signature_revision", "timestamp"):
            value = alert.get(field)
            if value is not None and not isinstance(
                value, (str, int, float, bool, os.PathLike)
            ):
                raise DetectionLifecycleError(
                    f"alerts[{index}].{field} deve ser um valor escalar"
                )
        groups.setdefault(_flow_key(alert), []).append(alert)
    flows: list[dict[str, Any]] = []
    for key in sorted(groups):
        members = groups[key]
        sensors = sorted(
            {
                _text__w3_18b(alert.get("sensor"))
                for alert in members
                if _text__w3_18b(alert.get("sensor"))
            }
        )
        signatures = sorted({_text__w3_18b(alert.get("signature_id")) for alert in members})
        revisions = sorted(
            {_text__w3_18b(alert.get("signature_revision")) for alert in members}
        )
        if len(sensors) < 2:
            agreement = "single_sensor"
        elif len(signatures) == 1:
            agreement = "consistent"
        else:
            agreement = "divergent"
        flows.append(
            {
                "flow_key": key,
                "flow": members[0].get("flow", {}),
                "alerts": [
                    {
                        "sensor": _text__w3_18b(alert.get("sensor")),
                        "signature_id": _text__w3_18b(alert.get("signature_id")),
                        "signature_revision": _text__w3_18b(alert.get("signature_revision")) or None,
                        "timestamp": _text__w3_18b(alert.get("timestamp")),
                    }
                    for alert in members
                ],
                "sensors": sensors,
                "signature_ids": signatures,
                "signature_revisions": revisions,
                "agreement": agreement,
            }
        )
    return {
        "schema_version": SCHEMA_VERSION,
        "window_seconds": window_seconds,
        "flows": flows,
        "divergent_flows": [flow["flow_key"] for flow in flows if flow["agreement"] == "divergent"],
        "summary": {
            "flows": len(flows),
            "multi_sensor": sum(1 for flow in flows if len(flow["sensors"]) > 1),
            "divergent": sum(1 for flow in flows if flow["agreement"] == "divergent"),
        },
        "limitations": [
            "Alertas de sensores distintos não são fundidos nem deduplicados.",
            LIMITATIONS["declarative"],
        ],
    }

def capture_context(data: Any, *, required: Any = None) -> dict[str, Any]:
    """G-0890: registra versão do sensor e conjunto de regras no instante da captura.

    Todos os valores são declarações do operador. Campos obrigatórios ausentes
    são listados em ``missing``; nada é preenchido com palpite.
    """
    source = _dict(data, "data")
    fields = (
        list(_strings(required))
        if required is not None
        else ["sensor", "sensor_version", "ruleset", "ruleset_version", "captured_at"]
    )
    record: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "sensor": _text__w3_18b(source.get("sensor")),
        "sensor_version": _text__w3_18b(source.get("sensor_version")),
        "ruleset": _text__w3_18b(source.get("ruleset")),
        "ruleset_version": _text__w3_18b(source.get("ruleset_version")),
        "captured_at": _text__w3_18b(source.get("captured_at")),
        "capture_sha256": _text__w3_18b(source.get("capture_sha256", source.get("sha256"))).lower(),
        "notes": _text__w3_18b(source.get("notes")),
        "evidence": copy.deepcopy(source.get("evidence", {})),
    }
    missing = [field for field in fields if not record.get(field)]
    warnings: list[str] = []
    if record["capture_sha256"] and not _SHA256.fullmatch(record["capture_sha256"]):
        warnings.append("capture_sha256 não possui formato SHA-256")
    return {
        "record": record,
        "required_fields": fields,
        "completeness": {"complete": not missing, "missing": missing},
        "warnings": warnings,
        "limitations": [
            "Versões e horários são os declarados pelo operador, não são verificados.",
            LIMITATIONS["declarative"],
        ],
    }



# ---------------------------------------------------------------------------
# G-0891 a G-0895: governança de regras
# ---------------------------------------------------------------------------


def ruleset_drift(approved: Any, observed: Any, *, key: str = "id") -> dict[str, Any]:
    """G-0891: relatório de drift entre pacote aprovado e pacote observado."""
    field = _cap_text(key, "key") or "id"
    def index_rules(value: Any) -> dict[str, dict[str, Any]]:
        result: dict[str, dict[str, Any]] = {}
        for rule in _package_rules(value):
            rule_key = _text__w3_18b(rule.get(field)) or _text__w3_18b(rule.get("id"))
            result[rule_key] = rule
        return result

    before, after = index_rules(approved), index_rules(observed)
    added, removed, changed, unchanged = [], [], [], []
    for name in sorted(set(before) | set(after)):
        old, new = before.get(name), after.get(name)
        if old is None:
            added.append({"id": name, "title": new["title"], "digest": _rule_fingerprint(new)})
        elif new is None:
            removed.append({"id": name, "title": old["title"], "digest": _rule_fingerprint(old)})
        elif _rule_fingerprint(old) == _rule_fingerprint(new):
            unchanged.append(name)
        else:
            changed.append(
                {
                    "id": name,
                    "title": new["title"],
                    "digest_before": _rule_fingerprint(old),
                    "digest_after": _rule_fingerprint(new),
                }
            )
    return {
        "schema_version": SCHEMA_VERSION,
        "key": field,
        "added": added,
        "removed": removed,
        "changed": changed,
        "unchanged": unchanged,
        "unapproved": added,
        "summary": {
            "approved": len(before),
            "observed": len(after),
            "unapproved_count": len(added),
            "missing_approved": len(removed),
            "changed": len(changed),
        },
        "limitations": [
            "Drift é detectado por hash; a causa da mudança exige revisão humana.",
            LIMITATIONS["no_auto_apply"],
        ],
    }

def _approval_ids(value: Any) -> set[str]:
    if isinstance(value, dict):
        if "approvals" in value:
            return _approval_ids(value["approvals"])
        result: set[str] = set()
        for key, item in value.items():
            if isinstance(item, dict):
                result.add(_text__w3_18b(item.get("rule_id")) or _text__w3_18b(key))
            else:
                result.add(_text__w3_18b(key))
        return result
    result = set()
    for index, raw in enumerate(_list(value, "approvals")):
        item = _dict(raw, f"approvals[{index}]")
        result.add(_text__w3_18b(item.get("rule_id")) or _text__w3_18b(item.get("id")))
    return result

def update_checklist(
    package: Any,
    *,
    approvals: Any = None,
    tests: Any = None,
    inventory: Any = None,
    attribution: Any = None,
    rationale: Any = None,
    reviewed_diff: Any = None,
) -> dict[str, Any]:
    """G-0892: checklist de validação antes da atualização de regras."""
    rules = _package_rules(package)
    rule_ids = [rule["id"] for rule in rules]
    checks: list[dict[str, Any]] = []

    def add(check_id: str, ok: bool, detail: str, *, pending: bool = False) -> None:
        checks.append(
            {
                "id": check_id,
                "status": "pending" if pending else ("pass" if ok else "fail"),
                "detail": detail,
            }
        )

    manifest = package.get("manifest") if isinstance(package, dict) else None
    add(
        "manifest_present",
        isinstance(manifest, dict) and bool(manifest.get("rules_digest")),
        "manifesto com rules_digest é obrigatório",
    )
    integrity = verify_detection_package(package)
    add(
        "manifest_integrity",
        integrity["integrity"],
        f"problemas: {integrity['problem_count']}",
    )
    if approvals is None:
        add("approvals_recorded", False, "aprovações não fornecidas", pending=True)
    else:
        approved = _approval_ids(approvals)
        missing = sorted(set(rule_ids) - approved)
        add("approvals_recorded", not missing, f"sem aprovação: {missing}")
    if tests is None:
        add("tests_recorded", False, "testes não fornecidos", pending=True)
    else:
        tested = _approval_ids(tests)
        missing = sorted(set(rule_ids) - tested)
        add("tests_recorded", not missing, f"sem teste registrado: {missing}")
    if inventory is None:
        add("field_coverage", False, "inventário de fontes não fornecido", pending=True)
    else:
        coverage = sigma_coverage_report(rules, inventory)
        add(
            "field_coverage",
            coverage["summary"]["uncovered"] == 0,
            f"fontes descobertas: {coverage['summary']['uncovered']}",
        )
    if attribution is None:
        add("attribution_complete", False, "atribuição não fornecida", pending=True)
    else:
        report = attribution_report(package) if isinstance(attribution, bool) else attribution_report({"rules": attribution})
        add(
            "attribution_complete",
            not report["missing"],
            f"regras sem licença/autor: {len(report['missing'])}",
        )
    if rationale is None:
        add("rationale_present", False, "justificativas não fornecidas", pending=True)
    else:
        recorded = record_rationale(rules, rationale)
        add(
            "rationale_present",
            not recorded["gaps"],
            f"regras sem justificativa: {len(recorded['gaps'])}",
        )
    add(
        "diff_reviewed",
        isinstance(reviewed_diff, dict) and bool(_text__w3_18b(reviewed_diff.get("reviewer"))),
        "revisão técnica explícita é obrigatória",
        pending=reviewed_diff is None,
    )
    blocking = [check["id"] for check in checks if check["status"] != "pass"]
    return {
        "schema_version": SCHEMA_VERSION,
        "rule_count": len(rules),
        "checks": checks,
        "ready": not blocking,
        "blocking": blocking,
        "limitations": [LIMITATIONS["no_auto_apply"], LIMITATIONS["declarative"]],
    }

def record_rationale(rules: Any, rationales: Any, *, as_of: Any = None) -> dict[str, Any]:
    """G-0893: armazena justificativas de thresholds e exceções por regra.

    O armazenamento é em memória, no relatório retornado: nenhum arquivo é
    gravado e nenhuma regra é alterada. Exceções temporárias exigem
    ``expires_at``.
    """
    rule_list = _package_rules(rules)
    ids = {rule["id"] for rule in rule_list}
    source = _dict(rationales, "rationales")
    stored: dict[str, list[dict[str, Any]]] = {}
    gaps: list[dict[str, Any]] = []
    for rule_id in sorted(ids):
        entries = _list(source.get(rule_id, []), f"rationales[{rule_id}]")
        valid: list[dict[str, Any]] = []
        for index, raw in enumerate(entries):
            item = _dict(raw, f"rationales[{rule_id}][{index}]")
            kind = _text__w3_18b(item.get("kind")) or "threshold"
            reason, owner = _text__w3_18b(item.get("reason")), _text__w3_18b(item.get("owner"))
            expires = _text__w3_18b(item.get("expires_at"))
            problems: list[str] = []
            if not reason:
                problems.append("reason ausente")
            if not owner:
                problems.append("owner ausente")
            if kind == "exception" and not expires:
                problems.append("expires_at obrigatório para exceção")
            valid.append(
                {
                    "kind": kind,
                    "reason": reason,
                    "owner": owner,
                    "created_at": _text__w3_18b(item.get("created_at")),
                    "expires_at": expires,
                    "scope": _text__w3_18b(item.get("scope")),
                    "issues": problems,
                }
            )
        stored[rule_id] = valid
        if not valid or any(entry["issues"] for entry in valid):
            gaps.append({"rule_id": rule_id, "reason": "ausente ou incompleto"})
    unknown = sorted(set(source) - ids)
    return {
        "schema_version": SCHEMA_VERSION,
        "as_of": _text__w3_18b(as_of),
        "rationales": stored,
        "gaps": gaps,
        "unknown_rule_ids": unknown,
        "limitations": ["Relatório em memória; nada é persistido em disco."],
    }

def fork_rule(
    rule: Any,
    *,
    fork_id: Any,
    changes: Any = None,
    upstream_id: Any = None,
    note: Any = None,
) -> dict[str, Any]:
    """G-0894: fork local de regra upstream sem sobrescrever o original."""
    original = _normalize_rule(_dict(rule, "rule"), 0)
    fork_name = _cap_text(fork_id, "fork_id")
    if not fork_name:
        raise DetectionLifecycleError("fork_id é obrigatório")
    edits = _dict(changes, "changes") if changes is not None else {}
    rejected = sorted(set(edits) & FORK_IMMUTABLE_FIELDS)
    unknown = sorted(set(edits) - FORK_EDITABLE_FIELDS - FORK_IMMUTABLE_FIELDS)
    if rejected or unknown:
        raise DetectionLifecycleError(
            f"alterações não permitidas: {rejected + unknown}"
        )
    fork = copy.deepcopy(original)
    for key, value in edits.items():
        fork[key] = copy.deepcopy(value)
    fork["id"] = fork_name
    fork["upstream"] = original["id"]
    lineage = {
        "fork_id": fork_name,
        "upstream_id": _text__w3_18b(upstream_id) or original["id"],
        "upstream_digest": _rule_fingerprint(original),
        "fork_digest": _rule_fingerprint(fork),
        "note": _text__w3_18b(note),
    }
    return {
        "upstream": original,
        "fork": fork,
        "lineage": lineage,
        "limitations": [
            "O objeto original é copiado, nunca modificado.",
            LIMITATIONS["no_auto_apply"],
        ],
    }

def attribution_report(package: Any) -> dict[str, Any]:
    """G-0895: exibe licença e atribuição das regras importadas por pacote."""
    rules = _package_rules(package)
    raw_manifest = package.get("manifest", {}) if isinstance(package, dict) else {}
    manifest = raw_manifest if isinstance(raw_manifest, dict) else {}
    entries: list[dict[str, Any]] = []
    missing: list[str] = []
    for rule in rules:
        license_name = _text__w3_18b(rule.get("license"))
        author = _text__w3_18b(rule.get("author"))
        source = _text__w3_18b(rule.get("source")) or _text__w3_18b(rule.get("project"))
        if not license_name or not author:
            missing.append(rule["id"])
        entries.append(
            {
                "id": rule["id"],
                "title": rule["title"],
                "license": license_name or None,
                "author": author or None,
                "source": source or None,
                "references": sorted(set(_strings(rule.get("references")))),
            }
        )
    by_license: dict[str, list[str]] = {}
    for entry in entries:
        by_license.setdefault(entry["license"] or "unknown", []).append(entry["id"])
    notice = [
        f"{entry['id']}: licença={entry['license'] or 'não declarada'}; "
        f"autor={entry['author'] or 'não declarado'}; fonte={entry['source'] or 'não declarada'}"
        for entry in entries
    ]
    return {
        "schema_version": SCHEMA_VERSION,
        "package": {
            "name": _text__w3_18b(manifest.get("name")),
            "version": _text__w3_18b(manifest.get("version")),
            "environment": _text__w3_18b(manifest.get("environment")),
        },
        "entries": entries,
        "by_license": {key: sorted(value) for key, value in sorted(by_license.items())},
        "missing": missing,
        "notice_lines": notice,
        "limitations": [
            "O texto integral da licença não é reproduzido; o operador deve obtê-lo da fonte.",
            LIMITATIONS["no_network"],
        ],
    }



# ---------------------------------------------------------------------------
# G-0896 a G-0900: equivalência, exemplos e exportação
# ---------------------------------------------------------------------------


def _condition_tokens(expression: str) -> list[str]:
    tokens = [match.group(0) for match in _CONDITION_TOKEN.finditer(expression)]
    covered = "".join(tokens)
    left = expression
    for token in tokens:
        left = left.replace(token, "", 1)
    if left.strip():
        raise DetectionLifecycleError(f"condição contém caractere não suportado: {left.strip()!r}")
    return tokens

def _condition_ast(expression: str) -> Any:
    tokens = _condition_tokens(expression)
    position = 0

    def peek() -> str | None:
        return tokens[position] if position < len(tokens) else None

    def take() -> str:
        nonlocal position
        token = tokens[position]
        position += 1
        return token

    def combine(operator: str, nodes: list[Any]) -> Any:
        flat: list[Any] = []
        for node in nodes:
            if isinstance(node, tuple) and node[0] == operator:
                flat.extend(node[1])
            else:
                flat.append(node)
        unique = sorted({_canonical(node): node for node in flat}.values())
        if len(unique) == 1:
            return unique[0]
        return (operator, unique)

    def parse_not() -> Any:
        token = peek()
        if token and token.upper() == "NOT":
            take()
            inner = parse_not()
            if isinstance(inner, tuple) and inner[0] == "not":
                return inner[1]
            return ("not", inner)
        if token == "(":
            take()
            node = parse_or()
            if peek() != ")":
                raise DetectionLifecycleError("parêntese sem fechamento")
            take()
            return node
        if token is None:
            raise DetectionLifecycleError("condição terminou antes de um identificador")
        value = take()
        if value in ("(", ")"):
            raise DetectionLifecycleError(f"token inesperado: {value}")
        if value.upper() in ("AND", "OR", "NOT"):
            raise DetectionLifecycleError(f"operador sem operando: {value}")
        return ("ident", value)

    def parse_and() -> Any:
        nodes = [parse_not()]
        while peek() and peek().upper() == "AND":
            take()
            nodes.append(parse_not())
        return combine("and", nodes)

    def parse_or() -> Any:
        nodes = [parse_and()]
        while peek() and peek().upper() == "OR":
            take()
            nodes.append(parse_and())
        return combine("or", nodes)

    ast = parse_or()
    if position != len(tokens):
        raise DetectionLifecycleError(f"token não consumido: {tokens[position]}")
    return ast

def _ast_text(node: Any) -> str:
    if isinstance(node, tuple) and node[0] == "ident":
        return f"id({node[1]})"
    if isinstance(node, tuple) and node[0] == "not":
        return f"not({_ast_text(node[1])})"
    if isinstance(node, tuple) and node[0] in ("and", "or"):
        return f"{node[0]}({', '.join(_ast_text(item) for item in node[1])})"
    return _canonical(node)

def _selection_canonical(selection: Any) -> Any:
    if isinstance(selection, dict):
        return [{"field": key, "value": _selection_canonical(selection[key])} for key in sorted(selection)]
    if isinstance(selection, list):
        return [_selection_canonical(item) for item in selection]
    if isinstance(selection, bool):
        return "true" if selection else "false"
    if isinstance(selection, (int, float)) and not isinstance(selection, bool):
        return str(selection)
    return _text__w3_18b(selection)

def normalize_rule_ast(rule: Any) -> dict[str, Any]:
    """G-0896: normaliza seleções e condição em uma assinatura comparável.

    A normalização é sintática e documentada como heurística: AND/OR são
    comutativos e associativos, operandos repetidos são removidos e dupla
    negação é eliminada. Nomes de regra e identificadores de seleção são
    preservados (a equivalência é de lógica declarada, não de semântica).
    """
    item = _normalize_rule(_dict(rule, "rule"), 0)
    detection = item.get("detection")
    if not isinstance(detection, dict):
        raise DetectionLifecycleError("detection deve ser um mapeamento")
    selections = {
        name: _selection_canonical(value)
        for name, value in detection.items()
        if name not in ("condition", "timeframe")
    }
    raw_conditions = detection.get("condition")
    if raw_conditions is None:
        conditions: list[Any] = []
    elif isinstance(raw_conditions, str):
        conditions = [raw_conditions]
    else:
        conditions = _list(raw_conditions, "detection.condition")
    if not conditions:
        conditions = [""]
    asts: list[Any] = []
    errors: list[str] = []
    for expression in conditions:
        text = _text__w3_18b(expression)
        if not text:
            errors.append("condition vazia")
            continue
        try:
            asts.append(_condition_ast(text))
        except DetectionLifecycleError as exc:
            errors.append(str(exc))
    canonical = {
        "selections": [selections[key] for key in sorted(selections)],
        "condition": [_ast_text(ast) for ast in asts],
    }
    signature = _digest__w3_18b(canonical)
    return {
        "id": item["id"],
        "title": item["title"],
        "canonical": canonical,
        "ast_text": list(canonical["condition"]),
        "signature": signature,
        "valid": not errors,
        "errors": errors,
        "limitations": [
            "Comparação sintática: valores e nomes diferentes podem ser semanticamente iguais.",
        ],
    }

def compare_rule_asts(left: Any, right: Any) -> dict[str, Any]:
    """G-0896: compara duas regras por AST normalizada."""
    a, b = normalize_rule_ast(left), normalize_rule_ast(right)
    equivalent = a["valid"] and b["valid"] and a["signature"] == b["signature"]
    differences: list[dict[str, Any]] = []
    if a["canonical"]["selections"] != b["canonical"]["selections"]:
        differences.append({"field": "selections", "left": a["canonical"]["selections"], "right": b["canonical"]["selections"]})
    if a["canonical"]["condition"] != b["canonical"]["condition"]:
        differences.append({"field": "condition", "left": a["canonical"]["condition"], "right": b["canonical"]["condition"]})
    return {
        "schema_version": SCHEMA_VERSION,
        "left": {"id": a["id"], "signature": a["signature"]},
        "right": {"id": b["id"], "signature": b["signature"]},
        "equivalent": equivalent,
        "differences": differences,
        "errors": a["errors"] + b["errors"],
        "limitations": a["limitations"],
    }

def find_duplicate_rules(rules: Any) -> dict[str, Any]:
    """G-0897: encontra regras com nomes distintos e condições equivalentes."""
    normalized = [normalize_rule_ast(rule) for rule in _package_rules(rules)]
    groups: dict[str, list[dict[str, str]]] = {}
    for item in normalized:
        if item["valid"]:
            groups.setdefault(item["signature"], []).append(
                {"id": item["id"], "title": item["title"]}
            )
    duplicates = [
        {"signature": signature, "members": sorted(members, key=_canonical)}
        for signature, members in sorted(groups.items())
        if len(members) > 1
    ]
    return {
        "schema_version": SCHEMA_VERSION,
        "duplicates": duplicates,
        "invalid_rules": [item["id"] for item in normalized if not item["valid"]],
        "summary": {
            "rules": len(normalized),
            "duplicate_groups": len(duplicates),
            "rules_in_duplicates": sum(len(group["members"]) for group in duplicates),
        },
        "limitations": [
            "Duplicatas são candidatas à revisão; nenhuma regra é removida ou fundida.",
        ],
    }

def synthetic_log_examples(
    product: Any, *, category: Any = None, count: int = 2, fields: Any = None
) -> dict[str, Any]:
    """G-0898: eventos sintéticos por sistema operacional e produto.

    Todos os valores são fictícios e determinísticos; nenhum dado real é
    carregado. Produtos conhecidos: windows, linux, macos, zeek, suricata.
    """
    if not isinstance(count, int) or isinstance(count, bool) or not 1 <= count <= MAX_EXAMPLES:
        raise DetectionLifecycleError(f"count deve estar entre 1 e {MAX_EXAMPLES}")
    name = _text__w3_18b(product).lower()
    kind = _text__w3_18b(category).lower()
    keys = [key for key in SYNTHETIC_TEMPLATES if key[0] == name]
    if kind:
        exact = [key for key in keys if key[1] == kind]
        keys = exact or keys
    if not keys:
        template = {"product": name or "generic", "value": "synthetic-example"}
        used_category = kind or "generic"
    else:
        selected = keys[0]
        used_category = selected[1]
        template = SYNTHETIC_TEMPLATES[selected]
    overrides = _dict(fields, "fields") if fields is not None else {}
    events = []
    for index in range(count):
        event = copy.deepcopy(template)
        event.update(copy.deepcopy(overrides))
        event.update(
            {
                "example_id": f"synthetic-{name or 'generic'}-{used_category}-{index + 1}",
                "synthetic": True,
            }
        )
        events.append(event)
    return {
        "schema_version": SCHEMA_VERSION,
        "product": name,
        "category": used_category,
        "events": events,
        "limitations": [LIMITATIONS["synthetic"], LIMITATIONS["declarative"]],
    }

def sigma_compatibility(rules: Any, *, supported: Any = None) -> dict[str, Any]:
    """G-0899: compatibilidade declarada entre regras e versões Sigma.

    Nenhuma conversão é executada: o relatório compara apenas a versão
    declarada com as versões suportadas localmente e sinaliza recursos cuja
    compatibilidade não pode ser afirmada.
    """
    versions = tuple(_strings(supported)) if supported is not None else SUPPORTED_SIGMA_VERSIONS
    entries: list[dict[str, Any]] = []
    for rule in _package_rules(rules):
        declared = _text__w3_18b(rule.get("spec_version"))
        if not declared:
            status, reason = "unknown", "spec_version não declarada"
        elif declared.lower() in {item.lower() for item in versions}:
            status, reason = "compatible", ""
        elif declared.lower().startswith(LEGACY_SIGMA_PREFIX):
            status, reason = "legacy", f"versão {declared} anterior ao formato suportado"
        else:
            status, reason = "unsupported", f"versão {declared} não suportada localmente"
        notes: list[str] = []
        if reason:
            notes.append(reason)
        if "correlation" in rule:
            notes.append("correlação declarada: formato não avaliado por este módulo")
        if declared and declared not in KNOWN_SIGMA_VERSIONS and status == "compatible":
            notes.append("versão fora da lista de versões conhecidas pelo módulo")
        entries.append(
            {
                "id": rule["id"],
                "title": rule["title"],
                "declared_spec_version": declared or None,
                "status": status,
                "notes": notes,
            }
        )
    summary: dict[str, int] = {}
    for entry in entries:
        summary[entry["status"]] = summary.get(entry["status"], 0) + 1
    return {
        "schema_version": SCHEMA_VERSION,
        "supported_versions": list(versions),
        "rules": entries,
        "summary": summary,
        "limitations": [
            "Compatibilidade é declarada, não validada contra um conversor externo.",
            LIMITATIONS["no_network"],
        ],
    }

def _write_json_atomic(path: Path, payload: Any) -> None:
    descriptor, temporary = tempfile.mkstemp(prefix=".detection-", suffix=".tmp", dir=path.parent)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
        os.replace(temporary, path)
    except Exception:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise

def export_package__w3_18b(package: Any, *, tests: Any = None, output_dir: Any = None) -> dict[str, Any]:
    """G-0900: exporta pacote aprovado em estrutura simples com manifesto e testes.

    A estrutura retornada contém ``manifest.json``, ``rules.json`` e
    ``tests.json``. Se ``output_dir`` for informado, os três arquivos são
    gravados de forma atômica apenas dentro daquele diretório local.
    """
    source = _dict(package, "package")
    rules = _package_rules(source)
    test_list = _package_rules(tests) if tests is not None else []
    manifest_source = source.get("manifest") if isinstance(source.get("manifest"), dict) else {}
    manifest: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "name": _text__w3_18b(manifest_source.get("name")) or _text__w3_18b(source.get("name")),
        "version": _text__w3_18b(manifest_source.get("version")) or _text__w3_18b(source.get("version")),
        "environment": _text__w3_18b(manifest_source.get("environment")) or _text__w3_18b(source.get("environment")),
        "rules": [
            {"id": rule["id"], "digest": _rule_fingerprint(rule)} for rule in rules
        ],
        "tests": [
            {"id": rule["id"], "digest": _rule_fingerprint(rule)} for rule in test_list
        ],
    }
    manifest["rules_digest"] = _digest__w3_18b(manifest["rules"])
    manifest["tests_digest"] = _digest__w3_18b(manifest["tests"])
    manifest["manifest_digest"] = _digest__w3_18b(manifest)
    files = {
        "manifest.json": _digest__w3_18b(manifest),
        "rules.json": _digest__w3_18b(rules),
        "tests.json": _digest__w3_18b(test_list),
    }
    export = {"manifest": manifest, "rules": rules, "tests": test_list, "files": files}
    written: list[str] = []
    if output_dir is not None:
        base = Path(_cap_text(output_dir, "output_dir")).resolve()
        base.mkdir(parents=True, exist_ok=True)
        if not base.is_dir():
            raise DetectionLifecycleError("output_dir não é um diretório")
        payloads = {
            "manifest.json": manifest,
            "rules.json": rules,
            "tests.json": test_list,
        }
        for name in sorted(payloads):
            target = _resolve_path(name, base)
            _write_json_atomic(target, payloads[name])
            written.append(str(target))
    return {
        "schema_version": SCHEMA_VERSION,
        "export": export,
        "written": written,
        "limitations": [
            "A exportação não implica aprovação nem implantação.",
            LIMITATIONS["no_auto_apply"],
        ],
    }

__all__ = [
    'DetectionLifecycleError',
    'LIFECYCLE_STATES',
    'STATE_TRANSITIONS',
    'BACKENDS',
    'run_rule_tests',
    'register_dataset',
    'dataset_balance',
    'record_expected_false_positives',
    'render_false_positive_doc',
    'required_log_fields',
    'check_logsource_inventory',
    'attack_mapping',
    'parse_correlation_rule',
    'correlation_windows',
    'backend_field_matrix',
    'unsupported_condition_operators',
    'convert_rule',
    'diff_conversion',
    'validate_conversion',
    'approve_rule',
    'export_package',
    'change_state',
    'rule_state',
    'retire_rule',
    'import_siem_alerts',
    'list_alerts',
    'alert_frequency',
    'rules_without_alerts',
    'noisy_rules',
    'register_suppression',
    'list_suppressions',
    'active_suppressions',
    'compare_suppressions',
    'build_content_package',
    'release_notes',
    'verify_detection_package', 'verify_package',
    'import_yara_rules',
    'validate_yara_rules',
    'sigma_coverage_report',
    'map_controls',
    'parser_catalog',
    'detect_field_renames',
    'normalize_fields',
    'map_sensor_fields',
    'import_ids_alerts',
    'compare_sensor_alerts',
    'capture_context',
    'ruleset_drift',
    'update_checklist',
    'record_rationale',
    'fork_rule',
    'attribution_report',
    'normalize_rule_ast',
    'compare_rule_asts',
    'find_duplicate_rules',
    'synthetic_log_examples',
    'sigma_compatibility',
]


def export_package(*args: Any, **kwargs: Any) -> dict[str, Any]:
    """Compatibility dispatcher for the two offline export APIs.

    ``G-0868`` (w3-18a) exports approved Sigma rules with a lifecycle
    registry: ``export_package(rules, registry=...)``.  ``G-0900`` (w3-18b)
    exports a packaged rule set with manifest and optional local files:
    ``export_package(package, tests=..., output_dir=...)``.  Both original
    implementations are preserved as ``export_package__w3_18a`` and
    ``export_package__w3_18b``; this wrapper keeps both public call shapes.
    """
    if "registry" in kwargs or (args and isinstance(args[0], (list, tuple))):
        return export_package__w3_18a(*args, **kwargs)
    return export_package__w3_18b(*args, **kwargs)


__all__.extend(["export_package__w3_18a", "export_package__w3_18b"])
