"""Conversão de regras Sigma para backends de consulta (SPL, KQL, Elastic, SQL, OpenSearch).

Funções puras e offline que interpretam regras Sigma fornecidas pelo
operador (dicts no formato Sigma), aplicam mapeamentos de campo, verificam
o logsource contra um catálogo local e convertem a detecção para os
dialetos de destino. Regras de correlação e condições de agregação também
são interpretadas e validadas. Nenhuma função acessa a rede nem executa
consultas: só gera o texto/estrutura da consulta.

Limitação LGPD: as regras tratam apenas campos de log e metadados de
detecção; nada aqui identifica pessoas nem usa dados pessoais restritos.
"""

from __future__ import annotations

import re
from typing import Any

from ..errors import ValidationError

__all__ = [
    "sigma_logsource_match",
    "sigma_field_mapping_apply",
    "sigma_convert_splunk",
    "sigma_convert_kql",
    "sigma_convert_elastic",
    "sigma_convert_sql",
    "sigma_convert_opensearch",
    "sigma_correlation_parse",
    "sigma_correlation_validate",
    "sigma_aggregation_analyze",
    "sigma_rule_collection_build",
]

MAX_LIST = 10_000
_TIMESPAN_RE = re.compile(r"^(\d+)([smhd])$")
_CONDITION_COUNT_RE = re.compile(
    r"^count\(\s*([A-Za-z0-9_.\-]*)\s*\)(?:\s+by\s+([A-Za-z0-9_.,\s\-]+))?\s*(>|>=|<|<=|==|=)\s*(\d+)$"
)
_TIMESPAN_SECONDS = {"s": 1, "m": 60, "h": 3600, "d": 86400}


def _require_dict(value: Any, field: str) -> dict[str, Any]:
    """Exige um dict e devolve-o."""
    if not isinstance(value, dict):
        raise ValidationError(f"{field} deve ser um dict", field=field)
    return value


def _require_list(value: Any, field: str) -> list[Any]:
    """Exige uma lista (limitada) e devolve-a."""
    if not isinstance(value, list):
        raise ValidationError(f"{field} deve ser uma lista", field=field)
    if len(value) > MAX_LIST:
        raise ValidationError(f"{field} excede {MAX_LIST} itens", field=field)
    return value


def _require_text(value: Any, field: str) -> str:
    """Valida um texto não vazio e devolve-o sem espaços nas bordas."""
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"{field} deve ser um texto não vazio", field=field)
    return value.strip()


def _require_rule(rule: Any, field: str = "rule") -> dict[str, Any]:
    """Valida a estrutura mínima de uma regra Sigma."""
    rule = _require_dict(rule, field)
    _require_text(rule.get("title"), f"{field}.title")
    detection = _require_dict(rule.get("detection"), f"{field}.detection")
    selections = {k: v for k, v in detection.items() if k != "condition"}
    if not selections:
        raise ValidationError(f"{field}.detection precisa de ao menos uma seleção", field=field)
    return rule


def _parse_timespan(value: Any, field: str = "timespan") -> int:
    """Converte um timespan Sigma (``5m``, ``1h``) em segundos."""
    if not isinstance(value, str):
        raise ValidationError(f"{field} deve ser um texto como '5m'", field=field)
    match = _TIMESPAN_RE.match(value.strip())
    if not match:
        raise ValidationError(f"{field} inválido: use número + s/m/h/d (ex.: 5m)", field=field)
    return int(match.group(1)) * _TIMESPAN_SECONDS[match.group(2)]


def _selection_predicates(selection: dict[str, Any], mapping: dict[str, str]) -> tuple[list[dict[str, Any]], list[str]]:
    """Achata uma seleção Sigma em predicados (campo, operador, valor)."""
    predicates: list[dict[str, Any]] = []
    unmapped: list[str] = []
    for field, raw in selection.items():
        target = mapping.get(field, field)
        if field not in mapping:
            unmapped.append(field)
        values = raw if isinstance(raw, list) else [raw]
        for value in values:
            if isinstance(value, bool) or value is None:
                predicates.append({"field": target, "op": "eq", "value": value, "or_group": field})
            elif isinstance(value, (int, float)):
                predicates.append({"field": target, "op": "eq", "value": value, "or_group": field})
            elif isinstance(value, str):
                if "*" in value:
                    predicates.append({"field": target, "op": "wildcard", "value": value, "or_group": field})
                else:
                    predicates.append({"field": target, "op": "eq", "value": value, "or_group": field})
            else:
                raise ValidationError(f"valor de seleção inválido para o campo {field}", field="detection")
    return predicates, unmapped


def _selection_groups(predicates: list[dict[str, Any]]) -> list[list[dict[str, Any]]]:
    """Agrupa predicados do mesmo campo (OR) preservando a ordem."""
    groups: list[list[dict[str, Any]]] = []
    index: dict[str, int] = {}
    for pred in predicates:
        key = pred["or_group"]
        if key not in index:
            index[key] = len(groups)
            groups.append([])
        groups[index[key]].append(pred)
    return groups


def _condition_names(condition: str, selections: dict[str, Any]) -> list[str]:
    """Extrai os nomes de seleção referenciados por uma condição Sigma."""
    names = re.findall(r"[A-Za-z_][A-Za-z0-9_]*", condition)
    keywords = {"and", "or", "not", "of", "all", "by"}
    return [n for n in names if n.lower() not in keywords and not n.isdigit()]


def _build_expression(condition: str, selections: dict[str, Any], mapping: dict[str, str], fmt: str) -> tuple[str, list[str]]:
    """Constrói a expressão de busca no formato pedido a partir da condição.

    Suporta ``selection``, ``a and b``, ``a or b``, ``not x``,
    ``1 of selection*``, ``all of selection*`` e ``a and not b``.
    ``fmt`` é ``splunk``, ``kql`` ou ``sql``.
    """
    all_predicates: dict[str, list[dict[str, Any]]] = {}
    unmapped: list[str] = []
    for name, selection in selections.items():
        if not isinstance(selection, dict):
            raise ValidationError(f"seleção {name} deve ser um dict", field="detection")
        preds, missing = _selection_predicates(selection, mapping)
        all_predicates[name] = preds
        unmapped.extend(missing)

    def _value_literal(pred: dict[str, Any]) -> str:
        value = pred["value"]
        if isinstance(value, bool):
            return "true" if value else "false"
        if isinstance(value, (int, float)):
            return str(value)
        escaped = str(value).replace('"', '\\"')
        return f'"{escaped}"'

    def _pred_text(pred: dict[str, Any]) -> str:
        field = pred["field"]
        if fmt == "kql":
            if pred["op"] == "wildcard":
                inner = str(pred["value"]).strip("*")
                return f'{field} contains "{inner}"'
            return f"{field} == {_value_literal(pred)}"
        if fmt == "sql":
            if isinstance(pred["value"], bool):
                return f"{field} = {1 if pred['value'] else 0}"
            if isinstance(pred["value"], (int, float)):
                return f"{field} = {pred['value']}"
            if pred["op"] == "wildcard":
                like = str(pred["value"]).replace("*", "%").replace("'", "''")
                return f"{field} LIKE '{like}'"
            return f"{field} = '{str(pred['value']).replace(chr(39), chr(39) * 2)}'"
        # splunk
        return f"{field}={_value_literal(pred)}"

    def _selection_text(name: str) -> str:
        preds = all_predicates.get(name, [])
        groups = _selection_groups(preds)
        parts = []
        for group in groups:
            if len(group) == 1:
                parts.append(_pred_text(group[0]))
            else:
                joiner = " OR " if fmt != "sql" else " OR "
                parts.append("(" + joiner.join(_pred_text(p) for p in group) + ")")
        joiner = " AND " if fmt != "splunk" else " "
        if fmt == "splunk":
            return " ".join(parts)
        return joiner.join(parts)

    def _join(parts: list[str], op: str) -> str:
        if fmt == "splunk" and op == "AND":
            return " ".join(parts)
        return f" {op} ".join(parts)

    condition = (condition or "").strip()
    if not condition:
        names = list(selections)
        return _join([_selection_text(n) for n in names], "AND"), unmapped
    lowered = condition.lower()
    match = re.match(r"^(\d+)\s+of\s+([A-Za-z_][A-Za-z0-9_]*)\*$", lowered)
    if match:
        count = int(match.group(1))
        prefix = match.group(2)
        names = [n for n in selections if n.startswith(prefix)]
        if not names:
            raise ValidationError(f"condição referencia prefixo sem seleções: {prefix}*", field="detection.condition")
        if count == 1:
            return _join([f"({_selection_text(n)})" for n in names], "OR"), unmapped
        if count == len(names):
            return _join([_selection_text(n) for n in names], "AND"), unmapped
        raise ValidationError("só são suportados '1 of' e 'all of' em condições", field="detection.condition")
    if lowered.startswith("all of "):
        rest = condition[7:].strip()
        if rest.endswith("*"):
            prefix = rest[:-1]
            names = [n for n in selections if n.startswith(prefix)]
        else:
            names = [rest]
        if not names:
            raise ValidationError("condição 'all of' sem seleções correspondentes", field="detection.condition")
        return _join([_selection_text(n) for n in names], "AND"), unmapped
    # Forma geral: tokens com and/or/not sobre nomes de seleção.
    tokens = re.findall(r"\(|\)|\bAND\b|\bOR\b|\bNOT\b|[A-Za-z_][A-Za-z0-9_]*", condition, flags=re.IGNORECASE)
    out: list[str] = []
    for token in tokens:
        upper = token.upper()
        if upper in ("AND", "OR"):
            if fmt == "splunk" and upper == "AND":
                continue
            out.append(upper)
        elif upper == "NOT":
            out.append("NOT" if fmt != "sql" else "NOT")
        elif token in ("(", ")"):
            out.append(token)
        elif token in selections:
            out.append(f"({_selection_text(token)})")
        else:
            raise ValidationError(f"condição referencia seleção desconhecida: {token}", field="detection.condition")
    if fmt == "sql":
        expr = " ".join(out).replace("( ", "(").replace(" )", ")")
    else:
        expr = " ".join(out)
    return expr, unmapped


def _elastic_query(condition: str, selections: dict[str, Any], mapping: dict[str, str]) -> tuple[dict[str, Any], list[str]]:
    """Constrói a Query DSL do Elasticsearch/OpenSearch a partir da condição."""
    all_predicates: dict[str, list[dict[str, Any]]] = {}
    unmapped: list[str] = []
    for name, selection in selections.items():
        if not isinstance(selection, dict):
            raise ValidationError(f"seleção {name} deve ser um dict", field="detection")
        preds, missing = _selection_predicates(selection, mapping)
        all_predicates[name] = preds
        unmapped.extend(missing)

    def _clause(pred: dict[str, Any]) -> dict[str, Any]:
        if pred["op"] == "wildcard":
            return {"wildcard": {pred["field"]: {"value": str(pred["value"])}}}
        return {"term": {pred["field"]: pred["value"]}}

    def _selection_clause(name: str) -> dict[str, Any]:
        groups = _selection_groups(all_predicates.get(name, []))
        clauses = []
        for group in groups:
            if len(group) == 1:
                clauses.append(_clause(group[0]))
            else:
                clauses.append({"bool": {"should": [_clause(p) for p in group], "minimum_should_match": 1}})
        if len(clauses) == 1:
            return clauses[0]
        return {"bool": {"must": clauses}}

    condition = (condition or "").strip()
    if not condition:
        names = list(selections)
        must = [_selection_clause(n) for n in names]
        return {"query": {"bool": {"must": must}}}, unmapped
    lowered = condition.lower()
    match = re.match(r"^(\d+)\s+of\s+([A-Za-z_][A-Za-z0-9_]*)\*$", lowered)
    if match:
        count = int(match.group(1))
        prefix = match.group(2)
        names = [n for n in selections if n.startswith(prefix)]
        if not names:
            raise ValidationError(f"condição referencia prefixo sem seleções: {prefix}*", field="detection.condition")
        if count == 1:
            return {"query": {"bool": {"should": [_selection_clause(n) for n in names], "minimum_should_match": 1}}}, unmapped
        if count == len(names):
            return {"query": {"bool": {"must": [_selection_clause(n) for n in names]}}}, unmapped
        raise ValidationError("só são suportados '1 of' e 'all of' em condições", field="detection.condition")
    if lowered.startswith("all of "):
        rest = condition[7:].strip()
        names = [n for n in selections if n.startswith(rest[:-1])] if rest.endswith("*") else [rest]
        if not names:
            raise ValidationError("condição 'all of' sem seleções correspondentes", field="detection.condition")
        return {"query": {"bool": {"must": [_selection_clause(n) for n in names]}}}, unmapped
    tokens = re.findall(r"\(|\)|\bAND\b|\bOR\b|\bNOT\b|[A-Za-z_][A-Za-z0-9_]*", condition, flags=re.IGNORECASE)
    # Avaliação simples sem parênteses aninhados: AND tem precedência sobre OR.
    must: list[dict[str, Any]] = []
    must_not: list[dict[str, Any]] = []
    should: list[dict[str, Any]] = []
    pending_not = False
    pending_or = False
    for token in tokens:
        upper = token.upper()
        if upper == "AND":
            pending_or = False
        elif upper == "OR":
            pending_or = True
        elif upper == "NOT":
            pending_not = True
        elif token in ("(", ")"):
            continue
        elif token in selections:
            clause = _selection_clause(token)
            if pending_not:
                must_not.append(clause)
            elif pending_or:
                should.append(clause)
            else:
                must.append(clause)
            pending_not = False
            pending_or = False
        else:
            raise ValidationError(f"condição referencia seleção desconhecida: {token}", field="detection.condition")
    bool_query: dict[str, Any] = {}
    if must:
        bool_query["must"] = must
    if should:
        bool_query["should"] = should
        bool_query["minimum_should_match"] = 1
    if must_not:
        bool_query["must_not"] = must_not
    return {"query": {"bool": bool_query}}, unmapped


def sigma_logsource_match(rule: dict[str, Any], catalog: list[dict[str, Any]]) -> dict[str, Any]:
    """Verifica se o logsource de uma regra Sigma existe no catálogo local de fontes."""
    rule = _require_rule(rule)
    catalog = _require_list(catalog, "catalog")
    logsource = rule.get("logsource") or {}
    if not isinstance(logsource, dict) or not logsource:
        raise ValidationError("rule.logsource deve ser um dict não vazio", field="rule")
    wanted = {k: str(v).lower() for k, v in logsource.items() if v is not None}
    for entry in catalog:
        entry = _require_dict(entry, "catalog")
        fields = {k: str(v).lower() for k, v in entry.items() if v is not None}
        if all(fields.get(k) == v for k, v in wanted.items()):
            return {
                "matched": True,
                "logsource": dict(logsource),
                "catalog_entry": dict(entry),
                "missing_attributes": [],
            }
    missing = []
    for key in ("product", "category", "service"):
        if key in wanted and not any(
            isinstance(e, dict) and str(e.get(key) or "").lower() == wanted[key] for e in catalog
        ):
            missing.append(key)
    return {
        "matched": False,
        "logsource": dict(logsource),
        "catalog_entry": None,
        "missing_attributes": missing,
    }


def sigma_field_mapping_apply(rule: dict[str, Any], mapping: dict[str, str]) -> dict[str, Any]:
    """Aplica um mapeamento de campos ao transformar uma regra Sigma para um alvo."""
    rule = _require_rule(rule)
    if not isinstance(mapping, dict):
        raise ValidationError("mapping deve ser um dict", field="mapping")
    mapping = {str(k): str(v) for k, v in mapping.items()}
    detection = rule["detection"]
    new_detection: dict[str, Any] = {}
    unmapped: list[str] = []
    mapped: dict[str, str] = {}
    for name, selection in detection.items():
        if name == "condition":
            new_detection["condition"] = selection
            continue
        if not isinstance(selection, dict):
            raise ValidationError(f"seleção {name} deve ser um dict", field="rule")
        new_selection: dict[str, Any] = {}
        for field, value in selection.items():
            if field in mapping:
                mapped[field] = mapping[field]
                new_selection[mapping[field]] = value
            else:
                unmapped.append(field)
                new_selection[field] = value
        new_detection[name] = new_selection
    mapped_rule = dict(rule)
    mapped_rule["detection"] = new_detection
    return {
        "rule": mapped_rule,
        "mapped_fields": mapped,
        "unmapped_fields": sorted(set(unmapped)),
    }


def _convert(rule: dict[str, Any], mapping: dict[str, str], fmt: str, table: str = "logs") -> dict[str, Any]:
    """Núcleo comum de conversão textual (splunk/kql/sql)."""
    rule = _require_rule(rule)
    if not isinstance(mapping, dict):
        raise ValidationError("mapping deve ser um dict", field="mapping")
    detection = rule["detection"]
    selections = {k: v for k, v in detection.items() if k != "condition"}
    condition = str(detection.get("condition") or "")
    mapping = {str(k): str(v) for k, v in mapping.items()}
    expression, unmapped = _build_expression(condition, selections, mapping, fmt)
    logsource = rule.get("logsource") or {}
    source = str(logsource.get("product") or logsource.get("category") or "*")
    if fmt == "splunk":
        query = f"index={source} {expression}" if expression else f"index={source}"
    elif fmt == "kql":
        query = f"{source}\n| where {expression}" if expression else source
    else:
        query = f"SELECT * FROM {table} WHERE {expression}" if expression else f"SELECT * FROM {table}"
    return {
        "title": rule["title"],
        "backend": fmt,
        "query": query,
        "logsource": dict(logsource),
        "unmapped_fields": sorted(set(unmapped)),
    }


def sigma_convert_splunk(rule: dict[str, Any], mapping: dict[str, str] | None = None) -> dict[str, Any]:
    """Converte uma regra Sigma para consulta Splunk SPL."""
    return _convert(rule, mapping or {}, "splunk")


def sigma_convert_kql(rule: dict[str, Any], mapping: dict[str, str] | None = None) -> dict[str, Any]:
    """Converte uma regra Sigma para consulta KQL (Microsoft Sentinel)."""
    return _convert(rule, mapping or {}, "kql")


def sigma_convert_elastic(rule: dict[str, Any], mapping: dict[str, str] | None = None) -> dict[str, Any]:
    """Converte uma regra Sigma para consulta Elasticsearch Query DSL."""
    rule = _require_rule(rule)
    mapping = {str(k): str(v) for k, v in (mapping or {}).items()}
    detection = rule["detection"]
    selections = {k: v for k, v in detection.items() if k != "condition"}
    condition = str(detection.get("condition") or "")
    query, unmapped = _elastic_query(condition, selections, mapping)
    return {
        "title": rule["title"],
        "backend": "elastic",
        "query": query,
        "logsource": dict(rule.get("logsource") or {}),
        "unmapped_fields": sorted(set(unmapped)),
    }


def sigma_convert_sql(rule: dict[str, Any], mapping: dict[str, str] | None = None, *, table: str = "logs") -> dict[str, Any]:
    """Converte uma regra Sigma para consulta SQL genérica sobre logs."""
    if not isinstance(table, str) or not re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", table):
        raise ValidationError("table deve ser um nome de tabela válido", field="table")
    return _convert(rule, mapping or {}, "sql", table)


def sigma_convert_opensearch(rule: dict[str, Any], mapping: dict[str, str] | None = None) -> dict[str, Any]:
    """Converte uma regra Sigma para consulta OpenSearch."""
    result = sigma_convert_elastic(rule, mapping)
    result["backend"] = "opensearch"
    return result


def sigma_correlation_parse(correlation: dict[str, Any]) -> dict[str, Any]:
    """Interpreta regras de correlação Sigma com janelas e agrupamentos."""
    correlation = _require_dict(correlation, "correlation")
    corr_type = _require_text(correlation.get("type"), "correlation.type")
    if corr_type not in ("event_count", "value_count", "temporal", "temporal_ordered"):
        raise ValidationError(
            "correlation.type deve ser event_count, value_count, temporal ou temporal_ordered",
            field="correlation.type",
        )
    rules = _require_list(correlation.get("rules"), "correlation.rules")
    if not rules:
        raise ValidationError("correlation.rules não pode ser vazio", field="correlation")
    rule_names = [_require_text(r, "correlation.rules") for r in rules]
    timespan = correlation.get("timespan")
    window_seconds = _parse_timespan(timespan) if timespan is not None else None
    group_by = correlation.get("group-by") or correlation.get("group_by") or []
    if not isinstance(group_by, list):
        raise ValidationError("correlation.group-by deve ser uma lista", field="correlation")
    condition = correlation.get("condition") or {}
    if not isinstance(condition, dict):
        raise ValidationError("correlation.condition deve ser um dict", field="correlation")
    return {
        "type": corr_type,
        "rules": rule_names,
        "rule_count": len(rule_names),
        "timespan": timespan,
        "window_seconds": window_seconds,
        "group_by": [str(g) for g in group_by],
        "condition": dict(condition),
        "generate": bool(correlation.get("generate", True)),
    }


def sigma_correlation_validate(correlation: dict[str, Any], rules: list[dict[str, Any]]) -> dict[str, Any]:
    """Valida regras de correlação Sigma quanto a referências e janelas."""
    parsed = sigma_correlation_parse(correlation)
    rules = _require_list(rules, "rules")
    known: dict[str, dict[str, Any]] = {}
    for rule in rules:
        rule = _require_rule(rule, "rules")
        known[str(rule.get("id") or rule.get("title"))] = rule
    problems: list[str] = []
    for name in parsed["rules"]:
        if name not in known:
            problems.append(f"regra referenciada não encontrada: {name}")
    if parsed["window_seconds"] is None:
        problems.append("timespan ausente ou inválido")
    elif parsed["window_seconds"] <= 0:
        problems.append("timespan deve ser maior que zero")
    for field in parsed["group_by"]:
        found = False
        for name in parsed["rules"]:
            rule = known.get(name)
            if not rule:
                continue
            detection = rule.get("detection") or {}
            for selection in detection.values():
                if isinstance(selection, dict) and field in selection:
                    found = True
        if not found:
            problems.append(f"campo de agrupamento ausente nas regras: {field}")
    condition = parsed["condition"]
    if condition:
        for key in condition:
            if key not in ("gte", "lte", "gt", "lt", "eq"):
                problems.append(f"operador de condição desconhecido: {key}")
    return {
        "valid": not problems,
        "problems": problems,
        "type": parsed["type"],
        "rules_referenced": parsed["rules"],
        "window_seconds": parsed["window_seconds"],
    }


def sigma_aggregation_analyze(rule: dict[str, Any]) -> dict[str, Any]:
    """Analisa condições de agregação Sigma e estima o volume de eventos exigido."""
    rule = _require_rule(rule)
    detection = rule["detection"]
    condition = str(detection.get("condition") or "")
    match = _CONDITION_COUNT_RE.match(condition.strip())
    if not match:
        raise ValidationError(
            "condition não é uma agregação count() reconhecível (ex.: count() > 5)",
            field="detection.condition",
        )
    field = match.group(1) or None
    group_by = [g.strip() for g in (match.group(2) or "").split(",") if g.strip()]
    operator = match.group(3)
    threshold = int(match.group(4))
    if operator in (">", ">="):
        min_events = threshold + 1 if operator == ">" else threshold
    elif operator in ("<", "<="):
        min_events = 0
    else:
        min_events = threshold
    timespan = None
    if isinstance(detection.get("timespan"), str):
        timespan = _parse_timespan(detection["timespan"])
    return {
        "title": rule["title"],
        "aggregation_field": field,
        "group_by": group_by,
        "operator": operator,
        "threshold": threshold,
        "min_events_required": min_events,
        "timespan_seconds": timespan,
        "condition": condition,
    }


def sigma_rule_collection_build(rules: list[dict[str, Any]], *, tactic: str | None = None, product: str | None = None, status: str | None = None) -> dict[str, Any]:
    """Monta uma coleção de regras Sigma filtrada por tática, fonte ou status."""
    rules = _require_list(rules, "rules")
    selected: list[dict[str, Any]] = []
    for rule in rules:
        rule = _require_rule(rule, "rules")
        if status is not None and str(rule.get("status") or "") != status:
            continue
        if product is not None:
            logsource = rule.get("logsource") or {}
            if not isinstance(logsource, dict) or str(logsource.get("product") or "") != product:
                continue
        if tactic is not None:
            tags = [str(t) for t in (rule.get("tags") or [])]
            if not any(t.startswith("attack.") and tactic in t for t in tags):
                continue
        selected.append(rule)
    by_level: dict[str, int] = {}
    by_product: dict[str, int] = {}
    for rule in selected:
        by_level[str(rule.get("level") or "desconhecido")] = by_level.get(str(rule.get("level") or "desconhecido"), 0) + 1
        logsource = rule.get("logsource") or {}
        prod = str(logsource.get("product") or "desconhecido") if isinstance(logsource, dict) else "desconhecido"
        by_product[prod] = by_product.get(prod, 0) + 1
    return {
        "rules": selected,
        "rule_count": len(selected),
        "total_rules": len(rules),
        "filters": {"tactic": tactic, "product": product, "status": status},
        "by_level": dict(sorted(by_level.items())),
        "by_product": dict(sorted(by_product.items())),
    }
