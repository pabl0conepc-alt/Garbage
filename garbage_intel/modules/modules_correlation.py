"""Correlação de indicadores, campanhas e atores (grupo F, lote F04) — candidatas.

Correlação de conjuntos de indicadores entre fontes, agrupamento de
campanhas, encadeamento de TTPs, janelas temporais, grafo de entidades,
infraestrutura compartilhada, famílias de malware e sobreposição de TTPs
entre atores.

Tudo aqui é offline e só biblioteca padrão: indicadores e eventos entram
como dicts/listas já fornecidos pelo operador; nenhuma função faz requisição
de rede nem executa conteúdo. A entrada nunca é mutada.

Limitação LGPD: este módulo só correlaciona indicadores técnicos (hashes,
IPs, domínios, TTPs) de fontes públicas fornecidos pelo operador. Não
resolve pessoas, não busca dados pessoais e não faz doxxing.
"""

from __future__ import annotations

import copy
import json
import re
from collections import Counter, defaultdict, deque
from datetime import datetime, timezone
from typing import Any

from ..errors import ValidationError

__all__ = [
    "correlate_indicator_sets",
    "correlate_campaign_cluster",
    "correlate_ttp_chain",
    "correlate_temporal_window",
    "correlate_entity_graph",
    "correlate_shared_infrastructure",
    "correlate_malware_family",
    "correlate_actor_overlap",
]

_MAX_ITEMS = 10_000

# Ordem canônica das táticas ATT&CK (kill chain) para encadear TTPs.
_TACTIC_ORDER = [
    "reconnaissance", "resource-development", "initial-access", "execution",
    "persistence", "privilege-escalation", "defense-evasion",
    "credential-access", "discovery", "lateral-movement", "collection",
    "command-and-control", "exfiltration", "impact",
]

_TECHNIQUE_RE = re.compile(r"^T\d{4}(\.\d{3})?$", re.IGNORECASE)


def _require_mapping(value: Any, name: str = "item") -> dict[str, Any]:
    """Valida que ``value`` é um dict (ou JSON dele) e devolve uma cópia."""
    if isinstance(value, (str, bytes)):
        try:
            value = json.loads(value)
        except (ValueError, UnicodeDecodeError) as exc:
            raise ValidationError(f"{name} is not valid JSON: {exc}") from exc
    if not isinstance(value, dict):
        raise ValidationError(f"{name} must be a dict or JSON text")
    return copy.deepcopy(value)


def _require_list(value: Any, name: str = "items") -> list[Any]:
    """Valida que ``value`` é uma lista (ou JSON dela) e devolve uma cópia."""
    if isinstance(value, (str, bytes)):
        try:
            value = json.loads(value)
        except (ValueError, UnicodeDecodeError) as exc:
            raise ValidationError(f"{name} is not valid JSON: {exc}") from exc
    if not isinstance(value, list):
        raise ValidationError(f"{name} must be a list or JSON text")
    if len(value) > _MAX_ITEMS:
        raise ValidationError(f"too many {name}: max {_MAX_ITEMS}")
    return copy.deepcopy(value)


def _parse_time(value: Any) -> datetime | None:
    """Interpreta um timestamp ISO 8601 (com Z) ou devolve None."""
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def _normalize_indicator(value: Any) -> str:
    """Normaliza um indicador (minúsculas, sem espaços) para comparação."""
    if not isinstance(value, str):
        raise ValidationError("indicators must be strings")
    text = value.strip().lower()
    if not text:
        raise ValidationError("indicator must not be empty")
    return text


def _jaccard(left: set[str], right: set[str]) -> float:
    """Similaridade de Jaccard entre dois conjuntos (0-1)."""
    if not left and not right:
        return 1.0
    if not left or not right:
        return 0.0
    return len(left & right) / len(left | right)


class _UnionFind:
    """União-busca para agrupar itens que compartilham indicadores/TTPs."""

    def __init__(self, items: list[str]) -> None:
        self.parent = {item: item for item in items}

    def find(self, item: str) -> str:
        while self.parent[item] != item:
            self.parent[item] = self.parent[self.parent[item]]
            item = self.parent[item]
        return item

    def union(self, left: str, right: str) -> None:
        root_left, root_right = self.find(left), self.find(right)
        if root_left != root_right:
            self.parent[root_right] = root_left


def correlate_indicator_sets(sets: Any) -> dict[str, Any]:
    """Correlaciona indicadores por valores compartilhados entre fontes distintas.

    ``sets`` é um dict ``{fonte: [indicadores]}`` ou uma lista de
    ``{"source": ..., "indicators": [...]}``. Devolve os valores
    compartilhados (com as fontes), os pares de fontes com Jaccard e os
    valores exclusivos de cada fonte.
    """
    if isinstance(sets, dict):
        raw = {str(k): v for k, v in sets.items()}
    else:
        items = _require_list(sets, "sets")
        raw = {}
        for entry in items:
            if not isinstance(entry, dict):
                raise ValidationError("sets must be dicts with 'source' and 'indicators'")
            raw[str(entry.get("source", ""))] = entry.get("indicators", [])
    sources: dict[str, set[str]] = {}
    for source, indicators in raw.items():
        if not source:
            raise ValidationError("source name must not be empty")
        if not isinstance(indicators, (list, tuple)):
            raise ValidationError(f"indicators for {source} must be a list")
        sources[source] = {_normalize_indicator(i) for i in indicators}
    owners: dict[str, list[str]] = defaultdict(list)
    for source, values in sources.items():
        for value in values:
            owners[value].append(source)
    shared = {value: sorted(srcs) for value, srcs in sorted(owners.items()) if len(srcs) > 1}
    pairs: list[dict[str, Any]] = []
    names = sorted(sources)
    for i, left in enumerate(names):
        for right in names[i + 1:]:
            common = sorted(sources[left] & sources[right])
            pairs.append({"source_a": left, "source_b": right,
                          "shared": common, "shared_count": len(common),
                          "jaccard": round(_jaccard(sources[left], sources[right]), 4)})
    pairs.sort(key=lambda p: (-p["jaccard"], p["source_a"], p["source_b"]))
    exclusive = {source: sorted(values - set().union(*[sources[s] for s in names if s != source]))
                 for source, values in sources.items()}
    return {"shared": shared, "shared_count": len(shared), "pairs": pairs,
            "exclusive": exclusive, "sources": names}


def correlate_campaign_cluster(items: Any, *, threshold: float = 0.2) -> dict[str, Any]:
    """Agrupa indicadores e TTPs em clusters prováveis de campanha.

    Itens com indicadores ou TTPs compartilhados (Jaccard >= ``threshold``
    sobre a união de indicadores+TTPs) caem no mesmo cluster. Devolve os
    clusters com membros, indicadores e TTPs comuns.
    """
    item_list = _require_list(items, "items")
    if not isinstance(threshold, (int, float)) or not 0 < threshold <= 1:
        raise ValidationError("threshold must be between 0 (exclusive) and 1")
    parsed: dict[str, set[str]] = {}
    for entry in item_list:
        if not isinstance(entry, dict):
            raise ValidationError("items must be dicts")
        item_id = str(entry.get("id") or entry.get("name") or "").strip()
        if not item_id:
            raise ValidationError("item must have an 'id' or 'name'")
        if item_id in parsed:
            raise ValidationError(f"duplicate item id: {item_id}")
        features: set[str] = set()
        for indicator in entry.get("indicators", []) or []:
            features.add("i:" + _normalize_indicator(indicator))
        for ttp in entry.get("ttps", []) or entry.get("techniques", []) or []:
            features.add("t:" + str(ttp).strip().upper())
        parsed[item_id] = features
    union_find = _UnionFind(list(parsed))
    ids = list(parsed)
    for i, left in enumerate(ids):
        for right in ids[i + 1:]:
            if _jaccard(parsed[left], parsed[right]) >= threshold:
                union_find.union(left, right)
    groups: dict[str, list[str]] = defaultdict(list)
    for item_id in ids:
        groups[union_find.find(item_id)].append(item_id)
    clusters: list[dict[str, Any]] = []
    for members in groups.values():
        common_indicators = set.intersection(*[parsed[m] for m in members]) if members else set()
        clusters.append({
            "members": sorted(members), "size": len(members),
            "shared_indicators": sorted(v[2:] for v in common_indicators if v.startswith("i:")),
            "shared_ttps": sorted(v[2:] for v in common_indicators if v.startswith("t:")),
        })
    clusters.sort(key=lambda c: (-c["size"], c["members"]))
    return {"clusters": clusters, "cluster_count": len(clusters),
            "item_count": len(ids)}


def correlate_ttp_chain(ttps: Any) -> dict[str, Any]:
    """Encadeia TTPs observadas numa sequência coerente de ataque.

    Ordena as TTPs pela tática na kill chain ATT&CK e aponta as táticas
    intermediárias sem observação (lacunas). Cada TTP traz
    ``technique_id`` e ``tactic`` (ou só o id, com tática desconhecida).
    """
    ttp_list = _require_list(ttps, "ttps")
    parsed: list[dict[str, Any]] = []
    for entry in ttp_list:
        if isinstance(entry, str):
            tid = entry.strip().upper()
            if not _TECHNIQUE_RE.match(tid):
                raise ValidationError(f"invalid technique id: {entry!r}")
            parsed.append({"technique_id": tid, "tactic": None, "name": ""})
            continue
        if not isinstance(entry, dict):
            raise ValidationError("ttps must be dicts or technique ids")
        tid = str(entry.get("technique_id") or entry.get("id") or "").strip().upper()
        if not _TECHNIQUE_RE.match(tid):
            raise ValidationError(f"invalid technique id: {tid!r}")
        tactic = str(entry.get("tactic", "")).strip().lower().replace(" ", "-") or None
        if tactic and tactic not in _TACTIC_ORDER:
            raise ValidationError(f"unknown tactic: {tactic}")
        parsed.append({"technique_id": tid, "tactic": tactic,
                       "name": str(entry.get("name", ""))})
    order = {tactic: i for i, tactic in enumerate(_TACTIC_ORDER)}
    parsed.sort(key=lambda t: (order.get(t["tactic"], len(_TACTIC_ORDER)), t["technique_id"]))
    seen_tactics = [t["tactic"] for t in parsed if t["tactic"]]
    gaps: list[str] = []
    if seen_tactics:
        first = min(order[t] for t in seen_tactics)
        last = max(order[t] for t in seen_tactics)
        present = set(seen_tactics)
        gaps = [t for t in _TACTIC_ORDER[first:last + 1] if t not in present]
    return {"chain": parsed, "length": len(parsed),
            "tactics_covered": sorted(set(seen_tactics), key=lambda t: order[t]),
            "gaps": gaps, "coherent": not gaps}


def correlate_temporal_window(events: Any, *, window_seconds: int = 3600) -> dict[str, Any]:
    """Correlaciona eventos dentro de uma janela temporal configurável.

    Eventos com ``timestamp`` ISO 8601 são agrupados quando a distância
    entre eventos consecutivos (ordenados) não passa de ``window_seconds``.
    Devolve as janelas com eventos, início, fim e duração.
    """
    event_list = _require_list(events, "events")
    if isinstance(window_seconds, bool) or not isinstance(window_seconds, int) or window_seconds < 1:
        raise ValidationError("window_seconds must be a positive integer")
    parsed: list[tuple[datetime, dict[str, Any]]] = []
    for entry in event_list:
        if not isinstance(entry, dict):
            raise ValidationError("events must be dicts")
        when = _parse_time(entry.get("timestamp") or entry.get("time"))
        if when is None:
            raise ValidationError("event must have an ISO 8601 'timestamp'")
        parsed.append((when, entry))
    parsed.sort(key=lambda item: item[0])
    windows: list[dict[str, Any]] = []
    current: list[dict[str, Any]] = []
    current_start: datetime | None = None
    previous: datetime | None = None
    for when, entry in parsed:
        if previous is not None and (when - previous).total_seconds() > window_seconds:
            windows.append({"events": current,
                            "start": current_start.isoformat() if current_start else None,
                            "end": previous.isoformat() if previous else None,
                            "event_count": len(current)})
            current = []
            current_start = None
        if current_start is None:
            current_start = when
        current.append(entry)
        previous = when
    if current:
        windows.append({"events": current,
                        "start": current_start.isoformat() if current_start else None,
                        "end": previous.isoformat() if previous else None,
                        "event_count": len(current)})
    return {"windows": windows, "window_count": len(windows),
            "event_count": len(parsed), "window_seconds": window_seconds}


def correlate_entity_graph(entities: Any, relationships: Any = None) -> dict[str, Any]:
    """Constrói o grafo de entidades correlacionadas com pesos de ligação.

    ``entities`` traz ``id`` e ``type``; ``relationships`` traz
    ``source``, ``target`` e ``weight`` (padrão 1). Relacionamentos
    repetidos somam peso. Devolve nós, arestas, graus e componentes.
    """
    entity_list = _require_list(entities, "entities")
    nodes: dict[str, dict[str, Any]] = {}
    for entry in entity_list:
        if not isinstance(entry, dict):
            raise ValidationError("entities must be dicts")
        entity_id = str(entry.get("id") or entry.get("name") or "").strip()
        if not entity_id:
            raise ValidationError("entity must have an 'id' or 'name'")
        nodes[entity_id] = {"id": entity_id, "type": str(entry.get("type", "unknown")),
                            "label": str(entry.get("label", entry.get("name", entity_id)))}
    edges: dict[tuple[str, str], float] = {}
    if relationships is not None:
        rel_list = _require_list(relationships, "relationships")
        for rel in rel_list:
            if not isinstance(rel, dict):
                raise ValidationError("relationships must be dicts")
            source, target = str(rel.get("source", "")).strip(), str(rel.get("target", "")).strip()
            if not source or not target:
                raise ValidationError("relationship must have 'source' and 'target'")
            if source not in nodes or target not in nodes:
                raise ValidationError(f"relationship references unknown entity: {source} -> {target}")
            weight = rel.get("weight", 1)
            if isinstance(weight, bool) or not isinstance(weight, (int, float)) or weight <= 0:
                raise ValidationError("relationship weight must be a positive number")
            key = tuple(sorted((source, target)))
            edges[key] = edges.get(key, 0.0) + float(weight)
    adjacency: dict[str, set[str]] = {node: set() for node in nodes}
    for source, target in edges:
        adjacency[source].add(target)
        adjacency[target].add(source)
    degrees = {node: len(neighbors) for node, neighbors in adjacency.items()}
    union_find = _UnionFind(list(nodes))
    for source, target in edges:
        union_find.union(source, target)
    components: dict[str, list[str]] = defaultdict(list)
    for node in nodes:
        components[union_find.find(node)].append(node)
    return {
        "nodes": [nodes[n] for n in sorted(nodes)],
        "edges": [{"source": s, "target": t, "weight": w}
                  for (s, t), w in sorted(edges.items())],
        "node_count": len(nodes), "edge_count": len(edges),
        "degrees": degrees,
        "components": [sorted(members) for members in components.values()],
        "component_count": len(components),
    }


def correlate_shared_infrastructure(campaigns: Any) -> dict[str, Any]:
    """Detecta infraestrutura compartilhada entre campanhas distintas.

    ``campaigns`` traz ``id`` e ``infrastructure`` (IPs, domínios, URLs).
    Devolve cada valor de infraestrutura presente em 2+ campanhas, com as
    campanhas que o compartilham.
    """
    campaign_list = _require_list(campaigns, "campaigns")
    owners: dict[str, list[str]] = defaultdict(list)
    for entry in campaign_list:
        if not isinstance(entry, dict):
            raise ValidationError("campaigns must be dicts")
        campaign_id = str(entry.get("id") or entry.get("name") or "").strip()
        if not campaign_id:
            raise ValidationError("campaign must have an 'id' or 'name'")
        infra = entry.get("infrastructure", []) or entry.get("indicators", []) or []
        if not isinstance(infra, (list, tuple)):
            raise ValidationError("infrastructure must be a list")
        for value in sorted({_normalize_indicator(v) for v in infra}):
            if campaign_id not in owners[value]:
                owners[value].append(campaign_id)
    shared = {value: sorted(ids) for value, ids in sorted(owners.items()) if len(ids) > 1}
    return {"shared_infrastructure": shared, "shared_count": len(shared),
            "campaign_count": len(campaign_list)}


def correlate_malware_family(samples: Any, known_families: Any) -> dict[str, Any]:
    """Correlaciona amostras e regras com famílias de malware conhecidas.

    ``samples`` traz ``id`` e ``indicators`` (hashes, nomes de regra, strings).
    ``known_families`` traz ``family`` e ``indicators`` conhecidos. A
    família com maior Jaccard vence; abaixo de 0.1 a amostra fica sem
    família. Devolve a atribuição por amostra com confiança.
    """
    sample_list = _require_list(samples, "samples")
    family_list = _require_list(known_families, "known_families")
    families: dict[str, set[str]] = {}
    for entry in family_list:
        if not isinstance(entry, dict):
            raise ValidationError("known_families must be dicts")
        family = str(entry.get("family") or entry.get("name") or "").strip()
        if not family:
            raise ValidationError("family must have a 'family' or 'name'")
        indicators = entry.get("indicators", []) or []
        if not isinstance(indicators, (list, tuple)):
            raise ValidationError("family indicators must be a list")
        families[family] = {_normalize_indicator(i) for i in indicators}
    results: dict[str, dict[str, Any]] = {}
    for sample in sample_list:
        if not isinstance(sample, dict):
            raise ValidationError("samples must be dicts")
        sample_id = str(sample.get("id") or sample.get("name") or "").strip()
        if not sample_id:
            raise ValidationError("sample must have an 'id' or 'name'")
        indicators = sample.get("indicators", []) or []
        if not isinstance(indicators, (list, tuple)):
            raise ValidationError("sample indicators must be a list")
        sample_set = {_normalize_indicator(i) for i in indicators}
        best_family, best_score, best_shared = None, 0.0, []
        for family, known in families.items():
            score = _jaccard(sample_set, known)
            if score > best_score:
                best_family, best_score = family, score
                best_shared = sorted(sample_set & known)
        if best_family is not None and best_score >= 0.1:
            results[sample_id] = {"family": best_family,
                                  "confidence": round(best_score, 4),
                                  "shared_indicators": best_shared}
        else:
            results[sample_id] = {"family": None, "confidence": 0.0,
                                  "shared_indicators": []}
    assigned = sum(1 for r in results.values() if r["family"])
    return {"samples": results, "assigned": assigned,
            "unassigned": len(results) - assigned}


def correlate_actor_overlap(actor_a: Any, actor_b: Any) -> dict[str, Any]:
    """Mede a sobreposição de TTPs entre dois atores de ameaça.

    Cada ator traz ``name`` e ``ttps`` (ids de técnica). Devolve as TTPs
    compartilhadas, as exclusivas de cada um e o Jaccard.
    """
    def _actor(actor: Any, label: str) -> tuple[str, set[str]]:
        data = _require_mapping(actor, label)
        name = str(data.get("name") or data.get("id") or "").strip()
        if not name:
            raise ValidationError(f"{label} must have a 'name' or 'id'")
        ttps = data.get("ttps", []) or data.get("techniques", []) or []
        if not isinstance(ttps, (list, tuple)):
            raise ValidationError(f"{label} ttps must be a list")
        parsed = set()
        for ttp in ttps:
            tid = str(ttp).strip().upper()
            if not _TECHNIQUE_RE.match(tid):
                raise ValidationError(f"invalid technique id: {ttp!r}")
            parsed.add(tid)
        return name, parsed

    name_a, ttps_a = _actor(actor_a, "actor_a")
    name_b, ttps_b = _actor(actor_b, "actor_b")
    shared = sorted(ttps_a & ttps_b)
    return {
        "actor_a": name_a, "actor_b": name_b,
        "shared_ttps": shared, "shared_count": len(shared),
        "only_a": sorted(ttps_a - ttps_b), "only_b": sorted(ttps_b - ttps_a),
        "jaccard": round(_jaccard(ttps_a, ttps_b), 4),
        "ttp_count_a": len(ttps_a), "ttp_count_b": len(ttps_b),
    }
