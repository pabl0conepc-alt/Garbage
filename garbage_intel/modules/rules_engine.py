"""Motor de regras de automação da workstation.

Regras ``se-então`` sobre eventos: cada regra tem uma condição (campo,
operador, valor, com combinadores ``and``/``or``) e uma ação a executar
quando a condição casa. Regras vivem em dicionários em memória; a
execução de ações cabe ao chamador — este módulo só decide e registra.

Ações são apenas descritores (``{"type": ..., "params": ...}``); nada
aqui executa comandos, rede ou escrita externa.
"""

from __future__ import annotations

import copy
import re
import uuid
from datetime import datetime, timezone
from typing import Any

from ..errors import ValidationError

__all__ = [
    "create_automation_rule",
    "evaluate_automation_rule",
    "list_automation_rules",
    "enable_automation_rule",
    "disable_automation_rule",
    "test_automation_rule",
    "version_automation_rule",
]

_OPERATORS = frozenset({"eq", "ne", "gt", "gte", "lt", "lte", "contains", "in", "regex"})
_ACTION_TYPES = frozenset({"notificar", "rotular", "arquivar", "escalar", "registrar"})


def _now_iso() -> str:
    """Devolve o instante atual em ISO 8601 UTC."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _validate_condition(condition: dict[str, Any]) -> list[str]:
    """Confere uma condição (simples ou combinada) e lista problemas."""
    problems: list[str] = []
    if not isinstance(condition, dict):
        return ["condição deve ser um dicionário"]
    if "all" in condition or "any" in condition:
        key = "all" if "all" in condition else "any"
        subs = condition[key]
        if not isinstance(subs, list) or not subs:
            problems.append(f"condição '{key}' precisa de lista não vazia")
        else:
            for sub in subs:
                problems.extend(_validate_condition(sub))
        return problems
    if not condition.get("field"):
        problems.append("condição precisa de 'field'")
    if condition.get("operator") not in _OPERATORS:
        problems.append(f"operador inválido: {condition.get('operator')!r}")
    if "value" not in condition:
        problems.append("condição precisa de 'value'")
    if condition.get("operator") == "regex":
        try:
            re.compile(str(condition.get("value", "")))
        except re.error as exc:
            problems.append(f"regex inválida: {exc}")
    return problems


def create_automation_rule(
    name: str,
    condition: dict[str, Any],
    action: dict[str, Any],
    *,
    description: str = "",
    store: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Cria uma regra se-então sobre eventos da workstation.

    ``condition`` é ``{"field", "operator", "value"}`` ou
    ``{"all": [...]}`` / ``{"any": [...]}``. ``action`` é
    ``{"type", "params"}`` com tipo conhecido. A regra nasce
    ``desativada`` (só entra em vigor após revisão do operador).
    """
    if not isinstance(name, str) or not name.strip():
        raise ValidationError("name é obrigatório", field="name")
    problems = _validate_condition(condition)
    if problems:
        raise ValidationError("condição inválida: " + "; ".join(problems), field="condition")
    if not isinstance(action, dict) or action.get("type") not in _ACTION_TYPES:
        raise ValidationError(
            f"ação inválida; tipos: {sorted(_ACTION_TYPES)}", field="action"
        )
    rule = {
        "id": f"rule-{uuid.uuid4().hex[:12]}",
        "name": name.strip(),
        "description": description,
        "condition": copy.deepcopy(condition),
        "action": copy.deepcopy(action),
        "enabled": False,
        "status": "desativada",
        "created_at": _now_iso(),
        "last_run_at": None,
        "run_count": 0,
        "match_count": 0,
        "versions": [],
    }
    if store is not None:
        store.setdefault("rules", {})[rule["id"]] = rule
    return rule


def _match_condition(condition: dict[str, Any], event: dict[str, Any]) -> bool:
    """Avalia uma condição (simples ou combinada) contra um evento."""
    if "all" in condition:
        return all(_match_condition(sub, event) for sub in condition["all"])
    if "any" in condition:
        return any(_match_condition(sub, event) for sub in condition["any"])
    actual = event.get(condition["field"])
    operator = condition["operator"]
    expected = condition["value"]
    if operator == "eq":
        return actual == expected
    if operator == "ne":
        return actual != expected
    if operator == "gt":
        return isinstance(actual, (int, float)) and actual > expected
    if operator == "gte":
        return isinstance(actual, (int, float)) and actual >= expected
    if operator == "lt":
        return isinstance(actual, (int, float)) and actual < expected
    if operator == "lte":
        return isinstance(actual, (int, float)) and actual <= expected
    if operator == "contains":
        return isinstance(actual, str) and str(expected) in actual
    if operator == "in":
        return actual in expected if isinstance(expected, (list, tuple, set)) else False
    if operator == "regex":
        return isinstance(actual, str) and re.search(str(expected), actual) is not None
    return False


def evaluate_automation_rule(
    rule: dict[str, Any], event: dict[str, Any]
) -> dict[str, Any]:
    """Avalia a regra contra um evento e decide a ação.

    Devolve ``{"matched": bool, "action": ...}``; a ação só é devolvida
    quando a regra está ativa e a condição casa. Regras desativadas
    nunca disparam. Atualiza os contadores da regra.
    """
    if not isinstance(rule, dict) or not isinstance(event, dict):
        raise ValidationError("rule e event devem ser dicionários")
    problems = _validate_condition(rule.get("condition", {}))
    if problems:
        raise ValidationError("condição inválida: " + "; ".join(problems), field="condition")
    rule["run_count"] = int(rule.get("run_count", 0)) + 1
    rule["last_run_at"] = _now_iso()
    matched = bool(rule.get("enabled")) and _match_condition(rule["condition"], event)
    if matched:
        rule["match_count"] = int(rule.get("match_count", 0)) + 1
        return {"matched": True, "action": copy.deepcopy(rule["action"]), "rule_id": rule.get("id")}
    return {"matched": False, "action": None, "rule_id": rule.get("id")}


def list_automation_rules(
    store: dict[str, Any], *, enabled_only: bool = False
) -> list[dict[str, Any]]:
    """Lista as regras com estado, gatilho e última execução."""
    if not isinstance(store, dict):
        raise ValidationError("store deve ser um dicionário", field="store")
    rules = list(store.get("rules", {}).values())
    if enabled_only:
        rules = [rule for rule in rules if rule.get("enabled")]
    return [
        {
            "id": rule.get("id"),
            "name": rule.get("name"),
            "enabled": bool(rule.get("enabled")),
            "status": rule.get("status"),
            "condition": rule.get("condition"),
            "action_type": (rule.get("action") or {}).get("type"),
            "last_run_at": rule.get("last_run_at"),
            "run_count": rule.get("run_count", 0),
            "match_count": rule.get("match_count", 0),
        }
        for rule in sorted(rules, key=lambda r: str(r.get("name", "")))
    ]


def enable_automation_rule(rule: dict[str, Any]) -> dict[str, Any]:
    """Ativa a regra após revisão do operador."""
    if not isinstance(rule, dict):
        raise ValidationError("rule inválida", field="rule")
    problems = _validate_condition(rule.get("condition", {}))
    if problems:
        raise ValidationError("não é possível ativar regra inválida: " + "; ".join(problems))
    rule["enabled"] = True
    rule["status"] = "ativa"
    rule["enabled_at"] = _now_iso()
    return rule


def disable_automation_rule(rule: dict[str, Any]) -> dict[str, Any]:
    """Desativa a regra sem apagá-la."""
    if not isinstance(rule, dict):
        raise ValidationError("rule inválida", field="rule")
    rule["enabled"] = False
    rule["status"] = "desativada"
    rule["disabled_at"] = _now_iso()
    return rule


def test_automation_rule(
    rule: dict[str, Any], events: list[dict[str, Any]]
) -> dict[str, Any]:
    """Simula a regra contra eventos passados sem executar ações.

    Avalia a condição de cada evento (mesmo com a regra desativada) e
    devolve quantos casaram e quais. Nenhuma ação é executada.
    """
    if not isinstance(rule, dict):
        raise ValidationError("rule inválida", field="rule")
    if not isinstance(events, list):
        raise ValidationError("events deve ser uma lista", field="events")
    problems = _validate_condition(rule.get("condition", {}))
    if problems:
        raise ValidationError("condição inválida: " + "; ".join(problems), field="condition")
    matches: list[int] = []
    for index, event in enumerate(events):
        if not isinstance(event, dict):
            raise ValidationError(f"evento {index} deve ser um dicionário", field="events")
        if _match_condition(rule["condition"], event):
            matches.append(index)
    return {
        "rule_id": rule.get("id"),
        "tested_events": len(events),
        "matches": len(matches),
        "matched_indexes": matches,
        "dry_run": True,
    }


def version_automation_rule(
    rule: dict[str, Any], *, revert_to: int | None = None
) -> dict[str, Any]:
    """Versiona a regra e permite reverter para uma versão anterior.

    Sem ``revert_to``, salva um snapshot da versão atual. Com
    ``revert_to`` (índice da versão), restaura condição e ação daquele
    snapshot e registra a reversão como nova versão.
    """
    if not isinstance(rule, dict):
        raise ValidationError("rule inválida", field="rule")
    versions = rule.setdefault("versions", [])
    if revert_to is None:
        versions.append(
            {
                "version": len(versions) + 1,
                "saved_at": _now_iso(),
                "condition": copy.deepcopy(rule.get("condition")),
                "action": copy.deepcopy(rule.get("action")),
            }
        )
        return {"rule_id": rule.get("id"), "version": len(versions), "action": "snapshot"}
    if not isinstance(revert_to, int) or not 0 <= revert_to < len(versions):
        raise ValidationError("revert_to fora do intervalo", field="revert_to")
    snapshot = versions[revert_to]
    rule["condition"] = copy.deepcopy(snapshot["condition"])
    rule["action"] = copy.deepcopy(snapshot["action"])
    versions.append(
        {
            "version": len(versions) + 1,
            "saved_at": _now_iso(),
            "condition": copy.deepcopy(rule["condition"]),
            "action": copy.deepcopy(rule["action"]),
            "reverted_from": snapshot["version"],
        }
    )
    return {"rule_id": rule.get("id"), "version": len(versions), "action": "revert"}
