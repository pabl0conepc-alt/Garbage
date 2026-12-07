"""Ferramentas de indicadores: enriquecimento de contexto e ligações (grupo F, lote F05).

Enriquece um indicador com contexto local (campanha, ator, técnica) e liga
indicadores relacionados por infraestrutura ou campanha compartilhada.

Tudo aqui é offline e só biblioteca padrão: indicadores e contexto entram
como dicts já fornecidos pelo operador; nenhuma função faz requisição de
rede nem executa conteúdo. A entrada nunca é mutada.

Limitação LGPD: este módulo só trabalha com indicadores de CTI de fontes
públicas já fornecidos pelo operador. Não resolve pessoas, não busca dados
pessoais e não faz doxxing.
"""

from __future__ import annotations

import copy
import re
from typing import Any

from ..errors import ValidationError

__all__ = [
    "ioc_context_enrich",
    "ioc_relationship_link",
]

_MAX_INDICATORS = 50_000
_MAX_CONTEXT_RECORDS = 10_000

_DOMAIN_SUFFIX_RE = re.compile(
    r"^(?:[A-Za-z0-9-]+\.)*([A-Za-z0-9-]+\.[A-Za-z]{2,63})$")


def _require_indicator(indicator: Any) -> dict[str, Any]:
    """Valida um indicador (dict com ``value``) e devolve uma cópia."""
    if not isinstance(indicator, dict):
        raise ValidationError("indicator must be a dict with 'type' and 'value'")
    value = str(indicator.get("value", "") or "").strip()
    if not value:
        raise ValidationError("indicator must have a non-empty 'value'")
    result = copy.deepcopy(indicator)
    result["value"] = value
    result["type"] = str(indicator.get("type", "") or "").strip().lower() or "unknown"
    return result


def _context_records(context: Any) -> list[dict[str, Any]]:
    """Normaliza o contexto para uma lista de registros."""
    if context is None:
        return []
    if isinstance(context, dict):
        records: list[dict[str, Any]] = []
        for key in ("campaigns", "actors", "techniques", "records"):
            raw = context.get(key, [])
            if raw is None:
                continue
            if not isinstance(raw, list):
                raise ValidationError(f"context {key!r} must be a list")
            for item in raw:
                if not isinstance(item, dict):
                    raise ValidationError("context records must be dicts")
                record = copy.deepcopy(item)
                record.setdefault("kind", key.rstrip("s") if key != "records" else
                                  str(item.get("kind", "record")))
                records.append(record)
        if not records and context:
            # Dict único tratado como um só registro de contexto.
            records = [copy.deepcopy(context)]
        return records
    if isinstance(context, list):
        if len(context) > _MAX_CONTEXT_RECORDS:
            raise ValidationError(
                f"too many context records: max {_MAX_CONTEXT_RECORDS}")
        for item in context:
            if not isinstance(item, dict):
                raise ValidationError("context records must be dicts")
        return copy.deepcopy(context)
    raise ValidationError("context must be a dict or a list of records")


def _record_values(record: dict[str, Any]) -> list[str]:
    """Valores de indicador declarados por um registro de contexto."""
    values: list[str] = []
    for key in ("indicators", "values", "iocs"):
        raw = record.get(key, [])
        if isinstance(raw, (list, tuple)):
            values.extend(str(v).strip() for v in raw if str(v).strip())
    direct = str(record.get("value", "") or "").strip()
    if direct:
        values.append(direct)
    return values


def _record_matches(record: dict[str, Any], indicator: dict[str, Any]) -> bool:
    """Diz se um registro de contexto se refere ao indicador."""
    value = indicator["value"]
    lowered = value.lower()
    if lowered in {v.lower() for v in _record_values(record)}:
        return True
    if str(record.get("name", "")).strip().lower() == lowered:
        return True
    record_type = str(record.get("type", "") or "").strip().lower()
    if record_type and record_type == indicator["type"]:
        # Mesmo tipo não basta: exige também campanha/infraestrutura igual.
        for key in ("campaign", "infrastructure"):
            if str(record.get(key, "") or "").strip() and \
                    str(record.get(key, "")).strip() == str(indicator.get(key, "") or "").strip():
                return True
    return False


def _record_label(record: dict[str, Any]) -> str:
    """Rótulo legível de um registro de contexto (nome, id ou tipo)."""
    for key in ("name", "id", "title"):
        label = str(record.get(key, "") or "").strip()
        if label:
            return label
    return str(record.get("kind", "record"))


def ioc_context_enrich(indicator: Any, context: Any = None) -> dict[str, Any]:
    """Enriquece um indicador com contexto local (campanha, ator, técnica).

    ``indicator`` é um dict ``{type, value}``; ``context`` é um dict com
    listas ``campaigns``/``actors``/``techniques`` (ou uma lista de
    registros), cada registro com ``name`` e ``indicators``/``value``. Um
    registro casa quando um dos seus indicadores é igual ao valor (sem
    diferenciar maiúsculas) ou quando o nome é igual ao valor. Devolve uma
    cópia do indicador com ``context``: ``campaigns``, ``actors``,
    ``techniques``, ``related_indicators`` e ``score`` (0..1, soma dos
    pesos dos casamentos, com teto em 1.0). Levanta
    :class:`ValidationError` se o indicador não tiver ``value``.
    """
    indicator = _require_indicator(indicator)
    records = _context_records(context)
    campaigns: list[str] = []
    actors: list[str] = []
    techniques: list[str] = []
    related: list[str] = []
    score = 0.0
    matched = 0
    weights = {"campaign": 0.3, "actor": 0.3, "technique": 0.2, "record": 0.1}
    for record in records:
        if not _record_matches(record, indicator):
            continue
        matched += 1
        kind = str(record.get("kind", "record")).strip().lower()
        label = _record_label(record)
        if kind in ("campaign", "campaigns"):
            if label not in campaigns:
                campaigns.append(label)
        elif kind in ("actor", "actors"):
            if label not in actors:
                actors.append(label)
        elif kind in ("technique", "techniques"):
            if label not in techniques:
                techniques.append(label)
        else:
            if label not in related:
                related.append(label)
        score += weights.get(kind, 0.1)
        for other in _record_values(record):
            if other.lower() != indicator["value"].lower() and other not in related:
                related.append(other)
    enriched = copy.deepcopy(indicator)
    enriched["context"] = {
        "campaigns": sorted(campaigns),
        "actors": sorted(actors),
        "techniques": sorted(techniques),
        "related_indicators": sorted(related),
        "score": round(min(score, 1.0), 3),
        "matched_records": matched,
    }
    return enriched


def _node_id(indicator: dict[str, Any], index: int) -> str:
    """Identificador de nó: ``id`` declarado ou ``tipo:valor``."""
    declared = str(indicator.get("id", "") or "").strip()
    if declared:
        return declared
    return f"{indicator['type']}:{indicator['value']}"


def _registrable_domain(value: str) -> str:
    """Domínio registrável de um valor (domínio, hostname ou URL)."""
    text = value.strip().lower()
    text = re.sub(r"^[a-z][a-z0-9+.-]*://", "", text)
    text = text.split("/")[0].split(":")[0].split("@")[-1]
    match = _DOMAIN_SUFFIX_RE.match(text)
    return match.group(1) if match else ""


def _shared_key(indicator: dict[str, Any], field: str) -> str:
    """Valor normalizado de um campo de ligação (campanha/infraestrutura)."""
    return str(indicator.get(field, "") or "").strip().lower()


def ioc_relationship_link(indicators: Any, links: Any = None) -> dict[str, Any]:
    """Liga indicadores relacionados por infraestrutura ou campanha compartilhada.

    ``indicators`` é uma lista de dicts ``{type, value}`` com campos
    opcionais ``id``, ``campaign`` e ``infrastructure``. Ligações são
    criadas por: mesma campanha (``shared-campaign``), mesma infraestrutura
    (``shared-infrastructure``), mesmo domínio registrável
    (``shared-domain``) e valor idêntico (``duplicate``). ``links`` permite
    declarar ligações explícitas ``{source, target, reason}``. Devolve
    ``nodes``, ``edges`` (``source``, ``target``, ``reason``, ``shared``),
    ``groups`` (componentes conexos) e as contagens. Levanta
    :class:`ValidationError` se a lista for inválida ou vazia.
    """
    if not isinstance(indicators, list) or not indicators:
        raise ValidationError("indicators must be a non-empty list")
    if len(indicators) > _MAX_INDICATORS:
        raise ValidationError(f"too many indicators: max {_MAX_INDICATORS}")
    nodes: list[dict[str, Any]] = []
    used_ids: set[str] = set()
    for index, raw in enumerate(indicators):
        indicator = _require_indicator(raw)
        node_id = _node_id(indicator, index)
        # Ids de nó precisam ser únicos: duplicados ganham sufixo "#2", "#3"...
        base_id, suffix = node_id, 2
        while node_id in used_ids:
            node_id = f"{base_id}#{suffix}"
            suffix += 1
        used_ids.add(node_id)
        indicator["id"] = node_id
        nodes.append(indicator)
    edges: list[dict[str, Any]] = []
    seen_edges: set[tuple[str, str, str]] = set()

    def add_edge(source: str, target: str, reason: str, shared: str) -> None:
        if source == target:
            return
        key = (min(source, target), max(source, target), reason)
        if key in seen_edges:
            return
        seen_edges.add(key)
        edges.append({"source": source, "target": target,
                      "reason": reason, "shared": shared})

    for left_pos in range(len(nodes)):
        for right_pos in range(left_pos + 1, len(nodes)):
            left, right = nodes[left_pos], nodes[right_pos]
            if left["value"].lower() == right["value"].lower():
                add_edge(left["id"], right["id"], "duplicate", left["value"])
                continue
            campaign_l, campaign_r = _shared_key(left, "campaign"), _shared_key(right, "campaign")
            if campaign_l and campaign_l == campaign_r:
                add_edge(left["id"], right["id"], "shared-campaign", campaign_l)
            infra_l, infra_r = _shared_key(left, "infrastructure"), _shared_key(right, "infrastructure")
            if infra_l and infra_l == infra_r:
                add_edge(left["id"], right["id"], "shared-infrastructure", infra_l)
            domain_l, domain_r = _registrable_domain(left["value"]), _registrable_domain(right["value"])
            if domain_l and domain_l == domain_r:
                add_edge(left["id"], right["id"], "shared-domain", domain_l)
    if links is not None:
        if not isinstance(links, list):
            raise ValidationError("links must be a list")
        ids = {node["id"] for node in nodes}
        for link in links:
            if not isinstance(link, dict):
                raise ValidationError("links must be dicts")
            source, target = str(link.get("source", "")), str(link.get("target", ""))
            if source not in ids or target not in ids:
                raise ValidationError(
                    f"link references unknown indicator: {source!r} -> {target!r}")
            add_edge(source, target,
                     str(link.get("reason", "explicit")) or "explicit",
                     str(link.get("shared", "") or ""))
    groups = _connected_groups(nodes, edges)
    return {"nodes": nodes, "edges": edges, "groups": groups,
            "node_count": len(nodes), "edge_count": len(edges),
            "group_count": len(groups)}


def _connected_groups(nodes: list[dict[str, Any]],
                      edges: list[dict[str, Any]]) -> list[list[str]]:
    """Componentes conexos do grafo (listas de ids, ordenadas)."""
    adjacency: dict[str, set[str]] = {node["id"]: set() for node in nodes}
    for edge in edges:
        adjacency.setdefault(edge["source"], set()).add(edge["target"])
        adjacency.setdefault(edge["target"], set()).add(edge["source"])
    seen: set[str] = set()
    groups: list[list[str]] = []
    for node in nodes:
        node_id = node["id"]
        if node_id in seen:
            continue
        component: list[str] = []
        stack = [node_id]
        seen.add(node_id)
        while stack:
            current = stack.pop()
            component.append(current)
            for neighbor in adjacency.get(current, set()):
                if neighbor not in seen:
                    seen.add(neighbor)
                    stack.append(neighbor)
        groups.append(sorted(component))
    return sorted(groups)
