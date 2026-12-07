"""Grafo de investigação para OSINT (grupo C, lote C07) — candidatas.

Análise de grafos de investigação sobre estruturas já coletadas pelo
operador: resolução e fusão/divisão de entidades, classificação e força de
relações, perfil temporal, risco de caminhos, centralidades (intermediação,
proximidade, autovetor e PageRank aproximados), agrupamento, pontes e
pontos de articulação, componentes, ciclos, bipartição, vizinhanças e
subgrafos, cadeias de evidências, propagação de confiança, contradições e
checagem de fatos entre fontes, lacunas e clusters na linha do tempo,
clusters de aliases, sobreposição de infraestrutura, indícios de campanha,
score de atribuição e exportação DOT.

Tudo aqui é offline: nenhuma função faz requisição de rede. Grafos entram
como ``nodes`` (lista de ids em string ou de dicts com ``"id"``) e ``edges``
(lista de tuplas/listas de dois nós ou de dicts com ``"from"``/``"to"``,
``"a"``/``"b"`` ou ``"source"``/``"target"``, com atributos opcionais como
``"weight"``, ``"type"``, ``"timestamp"``, ``"evidence"`` e ``"sources"``).
Só biblioteca padrão.

Limitação LGPD: este módulo só correlaciona dados pessoais obtidos de
fontes públicas e já fornecidos pelo operador. Uma ligação, um cluster ou
um score de atribuição é apenas uma hipótese sobre registros públicos —
não prova que duas entidades são a mesma pessoa nem que um indicador
pertence a alguém — e deve ser confirmada por outras fontes antes de
qualquer conclusão ou ação. Nada aqui coleta dado restrito, faz doxxing
ou burla autenticação.
"""

from __future__ import annotations

import difflib
import math
import re
from collections import Counter, deque
from datetime import datetime, timezone
from typing import Any

from ..errors import ValidationError

__all__ = [
    "graph_entity_resolve_candidates",
    "graph_entity_merge_suggest",
    "graph_entity_split_suggest",
    "graph_relationship_type_classify",
    "graph_relationship_strength_score",
    "graph_temporal_edge_profile",
    "graph_path_risk_score",
    "graph_betweenness_centrality",
    "graph_closeness_centrality",
    "graph_eigenvector_centrality_hint",
    "graph_pagerank_hint",
    "graph_clustering_coefficient",
    "graph_bridge_edge_detect",
    "graph_articulation_point_detect",
    "graph_connected_components",
    "graph_cycle_detect",
    "graph_bipartite_check",
    "graph_node_neighborhood_extract",
    "graph_subgraph_extract_seed",
    "graph_evidence_chain_build",
    "graph_confidence_propagate",
    "graph_contradiction_detect",
    "graph_fact_check_cross_source",
    "graph_timeline_gap_detect",
    "graph_timeline_event_cluster",
    "graph_alias_cluster_build",
    "graph_infrastructure_overlap",
    "graph_campaign_cluster_hint",
    "graph_attribution_signal_score",
    "graph_export_dot_build",
]

_MAX_NODES = 10_000
_MAX_EDGES = 100_000
_MAX_ITEMS = 10_000

_QUALITY_RELIABILITY = {
    "alta": 0.9, "high": 0.9, "media": 0.6, "média": 0.6,
    "medium": 0.6, "baixa": 0.3, "low": 0.3,
}

_RELATIONSHIP_KEYWORDS: dict[str, tuple[str, ...]] = {
    "infraestrutura": (
        "ip", "asn", "domain", "domínio", "dns", "registrant", "registrante",
        "hosting", "hospedagem", "server", "servidor", "certificado", "ssl",
        "tls", "nameserver", "mx", "infra",
    ),
    "social": (
        "follow", "seguidor", "mention", "menção", "friend", "amigo",
        "contact", "contato", "message", "mensagem", "like", "share",
        "compartilha", "comment", "comentário", "social",
    ),
    "organizacional": (
        "works_at", "trabalha", "employee", "funcionário", "member", "membro",
        "owner", "dono", "subsidiary", "subsidiária", "partner", "parceiro",
        "empresa", "org", "fundador", "founder", "ceo", "diretor",
    ),
    "financeira": (
        "payment", "pagamento", "transaction", "transação", "invoice",
        "fatura", "bank", "banco", "crypto", "wallet", "carteira",
        "financeira", "pix", "boleto",
    ),
    "temporal": (
        "same_time", "co_occur", "coocorr", "evento", "event", "encontro",
        "meeting", "temporal", "simultâneo",
    ),
}


def _is_number(value: Any) -> bool:
    """Diz se o valor é um número real (bool não conta)."""
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)


def _norm_text(value: Any) -> str:
    """Normaliza um valor para comparação: texto sem espaços extras, minúsculo."""
    return re.sub(r"\s+", " ", str(value).strip().lower())


def _require_list(value: Any, name: str) -> list:
    """Valida que o valor é uma lista, ou levanta ``ValidationError``."""
    if not isinstance(value, list):
        raise ValidationError(f"{name} deve ser uma lista", field=name)
    return value


def _require_non_empty_str(value: Any, name: str) -> str:
    """Valida que o valor é uma string não vazia, ou levanta ``ValidationError``."""
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"{name} deve ser uma string não vazia", field=name)
    return value


def _clamp01(value: float) -> float:
    """Limita um número ao intervalo [0, 1]."""
    return max(0.0, min(1.0, float(value)))


def _parse_timestamp(value: Any, name: str = "timestamp") -> datetime:
    """Converte ISO 8601, data simples ou época (segundos) em ``datetime`` UTC."""
    if isinstance(value, datetime):
        parsed = value
    elif _is_number(value):
        try:
            parsed = datetime.fromtimestamp(float(value), tz=timezone.utc)
        except (OverflowError, OSError, ValueError) as exc:
            raise ValidationError(f"{name} fora do intervalo válido", field=name) from exc
    elif isinstance(value, str) and value.strip():
        text = value.strip()
        try:
            parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
        except ValueError as exc:
            raise ValidationError(f"{name} inválido: {text!r} não é ISO 8601", field=name) from exc
    else:
        raise ValidationError(f"{name} deve ser ISO 8601, datetime ou época em segundos", field=name)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _node_ids(nodes: Any) -> tuple[list[str], dict[str, dict[str, Any]]]:
    """Valida os nós e devolve os ids e os atributos por id.

    Aceita strings ou dicts com ``"id"``; os demais campos do dict viram
    atributos do nó.
    """
    _require_list(nodes, "nodes")
    if len(nodes) > _MAX_NODES:
        raise ValidationError(f"nodes excede o limite de {_MAX_NODES}", field="nodes")
    ids: list[str] = []
    attrs: dict[str, dict[str, Any]] = {}
    for node in nodes:
        if isinstance(node, str):
            node_id = _require_non_empty_str(node, "nodes")
            node_attrs: dict[str, Any] = {}
        elif isinstance(node, dict):
            node_id = _require_non_empty_str(node.get("id"), "id do nó")
            node_attrs = {key: value for key, value in node.items() if key != "id"}
        else:
            raise ValidationError("cada nó deve ser uma string ou um dicionário com 'id'", field="nodes")
        if node_id in attrs:
            raise ValidationError(f"nó duplicado: {node_id!r}", field="nodes")
        ids.append(node_id)
        attrs[node_id] = node_attrs
    return ids, attrs


def _normalize_edge(edge: Any) -> dict[str, Any]:
    """Normaliza uma aresta para ``{"a", "b", "attrs"}``.

    Aceita tupla/lista de 2 nós ou dict com ``"from"``/``"to"``,
    ``"a"``/``"b"`` ou ``"source"``/``"target"``; os demais campos viram
    atributos da aresta.
    """
    if isinstance(edge, dict):
        found = None
        for first, second in (("from", "to"), ("a", "b"), ("source", "target")):
            if first in edge and second in edge:
                found = (first, second)
                break
        if found is None:
            raise ValidationError(
                "aresta em dict precisa de 'from'/'to', 'a'/'b' ou 'source'/'target'", field="edges"
            )
        first, second = found
        return {
            "a": _require_non_empty_str(edge[first], "aresta"),
            "b": _require_non_empty_str(edge[second], "aresta"),
            "attrs": {key: value for key, value in edge.items() if key not in (first, second)},
        }
    if isinstance(edge, (list, tuple)) and len(edge) == 2:
        return {
            "a": _require_non_empty_str(edge[0], "aresta"),
            "b": _require_non_empty_str(edge[1], "aresta"),
            "attrs": {},
        }
    raise ValidationError("cada aresta deve ter exatamente dois nós", field="edges")


def _validate_graph(
    nodes: Any, edges: Any
) -> tuple[list[str], dict[str, dict[str, Any]], dict[str, set[str]], list[dict[str, Any]]]:
    """Valida nós e arestas e devolve ids, atributos, adjacência e arestas.

    A adjacência é não direcionada; auto-laços são ignorados e arestas
    duplicadas contam uma só vez na adjacência (mas são mantidas na lista
    de arestas normalizadas).
    """
    ids, attrs = _node_ids(nodes)
    _require_list(edges, "edges")
    if len(edges) > _MAX_EDGES:
        raise ValidationError(f"edges excede o limite de {_MAX_EDGES}", field="edges")
    known = set(ids)
    adjacency: dict[str, set[str]] = {node: set() for node in ids}
    normalized: list[dict[str, Any]] = []
    for edge in edges:
        item = _normalize_edge(edge)
        if item["a"] not in known or item["b"] not in known:
            raise ValidationError(
                f"aresta com nó desconhecido: {item['a']!r} - {item['b']!r}", field="edges"
            )
        normalized.append(item)
        if item["a"] == item["b"]:
            continue
        adjacency[item["a"]].add(item["b"])
        adjacency[item["b"]].add(item["a"])
    return ids, attrs, adjacency, normalized


def _bfs_distances(start: str, adjacency: dict[str, set[str]]) -> dict[str, int]:
    """Distâncias (em saltos) de ``start`` a todos os nós alcançáveis."""
    distances = {start: 0}
    queue = deque([start])
    while queue:
        current = queue.popleft()
        for neighbour in sorted(adjacency[current]):
            if neighbour not in distances:
                distances[neighbour] = distances[current] + 1
                queue.append(neighbour)
    return distances


def _shortest_path(start: str, goal: str, adjacency: dict[str, set[str]]) -> list[str] | None:
    """Menor caminho entre dois nós (BFS), ou ``None`` se não houver."""
    if start == goal:
        return [start]
    previous: dict[str, str | None] = {start: None}
    queue = deque([start])
    while queue:
        current = queue.popleft()
        for neighbour in sorted(adjacency[current]):
            if neighbour not in previous:
                previous[neighbour] = current
                if neighbour == goal:
                    path = [goal]
                    while previous[path[-1]] is not None:
                        path.append(previous[path[-1]])  # type: ignore[arg-type]
                    return list(reversed(path))
                queue.append(neighbour)
    return None


def _entity_name(entity: dict) -> str:
    """Nome principal de uma entidade (``name`` ou primeiro alias)."""
    name = entity.get("name")
    if isinstance(name, str) and name.strip():
        return name.strip()
    aliases = entity.get("aliases")
    if isinstance(aliases, list):
        for alias in aliases:
            if isinstance(alias, str) and alias.strip():
                return alias.strip()
    return ""


def _entity_names(entity: dict) -> set[str]:
    """Todos os nomes normalizados de uma entidade (nome + aliases)."""
    names: set[str] = set()
    name = _entity_name(entity)
    if name:
        names.add(_norm_text(name))
    aliases = entity.get("aliases")
    if isinstance(aliases, list):
        for alias in aliases:
            if isinstance(alias, str) and alias.strip():
                names.add(_norm_text(alias))
    return names


def _entity_attributes(entity: dict) -> set[tuple[str, str]]:
    """Atributos comparáveis de uma entidade, sem ``id``, ``name`` e ``aliases``."""
    attrs: set[tuple[str, str]] = set()
    for key, value in entity.items():
        if key in ("id", "name", "aliases") or value is None:
            continue
        if isinstance(value, list):
            for item in value:
                if item is not None:
                    attrs.add((_norm_text(key), _norm_text(item)))
        elif isinstance(value, dict):
            for sub_key, sub_value in value.items():
                if sub_value is not None:
                    attrs.add((_norm_text(key) + "." + _norm_text(sub_key), _norm_text(sub_value)))
        else:
            attrs.add((_norm_text(key), _norm_text(value)))
    return attrs


def _name_similarity(first: str, second: str) -> float:
    """Similaridade entre dois nomes: razão de sequência + Jaccard de tokens."""
    a, b = _norm_text(first), _norm_text(second)
    if not a or not b:
        return 0.0
    if a == b:
        return 1.0
    sequence = difflib.SequenceMatcher(None, a, b).ratio()
    tokens_a = set(a.split())
    tokens_b = set(b.split())
    union = tokens_a | tokens_b
    jaccard = len(tokens_a & tokens_b) / len(union) if union else 0.0
    return round(0.6 * sequence + 0.4 * jaccard, 4)


def _entity_pair_similarity(first: dict, second: dict) -> dict[str, Any]:
    """Similaridade entre duas entidades: nome (60%) + atributos (40%).

    Devolve ``{"score", "name_similarity", "attribute_score", "shared"}``.
    """
    name_sim = max(
        (_name_similarity(a, b) for a in _entity_names(first) for b in _entity_names(second)),
        default=0.0,
    )
    attrs_a = _entity_attributes(first)
    attrs_b = _entity_attributes(second)
    shared = sorted(f"{key}={value}" for key, value in attrs_a & attrs_b)
    union = attrs_a | attrs_b
    attr_score = len(attrs_a & attrs_b) / len(union) if union else 0.0
    if not union:
        score = name_sim
    else:
        score = 0.6 * name_sim + 0.4 * attr_score
    return {
        "score": round(score, 4),
        "name_similarity": round(name_sim, 4),
        "attribute_score": round(attr_score, 4),
        "shared": shared,
    }


def _require_entities(entities: Any, name: str = "entities") -> list[dict]:
    """Valida uma lista de entidades (dicts com ``id`` único)."""
    _require_list(entities, name)
    if len(entities) > _MAX_ITEMS:
        raise ValidationError(f"{name} excede o limite de {_MAX_ITEMS}", field=name)
    seen: set[str] = set()
    for entity in entities:
        if not isinstance(entity, dict):
            raise ValidationError("cada entidade deve ser um dicionário", field=name)
        entity_id = _require_non_empty_str(entity.get("id"), "id da entidade")
        if entity_id in seen:
            raise ValidationError(f"id de entidade duplicado: {entity_id!r}", field=name)
        seen.add(entity_id)
    return entities


def _finding_claim(finding: dict) -> str:
    """Chave normalizada do fato de um achado (``claim``/``fact``/assunto+atributo)."""
    for key in ("claim", "fact", "finding"):
        value = finding.get(key)
        if isinstance(value, str) and value.strip():
            return _norm_text(value)
    subject = finding.get("subject")
    attribute = finding.get("attribute")
    if isinstance(subject, str) and isinstance(attribute, str):
        return _norm_text(subject) + " :: " + _norm_text(attribute)
    raise ValidationError("cada achado precisa de 'claim'/'fact' ou 'subject'+'attribute'", field="findings")


def _finding_value(finding: dict) -> Any:
    """Valor declarado de um achado (``value`` ou ``claim``)."""
    for key in ("value", "claim", "finding"):
        if finding.get(key) not in (None, ""):
            return finding[key]
    raise ValidationError("cada achado precisa de 'value' ou 'claim'", field="findings")


def _finding_source(finding: dict) -> str:
    """Fonte de um achado (``source`` ou ``fonte``); ``"desconhecida"`` se ausente."""
    source = finding.get("source", finding.get("fonte"))
    return source.strip() if isinstance(source, str) and source.strip() else "desconhecida"


def _source_reliability(source: dict) -> float:
    """Confiabilidade de uma fonte: número 0..1 ou qualidade textual."""
    if not isinstance(source, dict):
        raise ValidationError("cada fonte deve ser um dicionário", field="sources")
    for key in ("reliability", "confidence", "trust"):
        if key in source and source[key] is not None:
            if not _is_number(source[key]) or not 0.0 <= float(source[key]) <= 1.0:
                raise ValidationError(
                    f"confiabilidade da fonte deve estar entre 0 e 1 ({key})", field="sources"
                )
            return float(source[key])
    quality = source.get("quality")
    if quality is not None:
        mapped = _QUALITY_RELIABILITY.get(_norm_text(quality))
        if mapped is None:
            raise ValidationError("qualidade da fonte deve ser 'alta', 'media' ou 'baixa'", field="sources")
        return mapped
    return 0.5


# ---------------------------------------------------------------------------
# Resolução de entidades


def graph_entity_resolve_candidates(entities: list[dict], min_score: float = 0.0) -> list[dict]:
    """Candidatos a resolução de entidade com nomes variados do mesmo alvo.

    Cada entidade é um dict com ``"id"`` e, idealmente, ``"name"`` e/ou
    ``"aliases"`` e demais atributos. O ``score`` combina similaridade de
    nomes (60%) e índice de Jaccard dos atributos (40%); sem atributos,
    vale só o nome. Devolve pares ordenados por score decrescente com
    ``{"a", "b", "score", "name_similarity", "attribute_score", "shared"}``.
    """
    entities = _require_entities(entities)
    if not _is_number(min_score) or not 0.0 <= float(min_score) <= 1.0:
        raise ValidationError("min_score deve estar entre 0 e 1", field="min_score")
    candidates: list[dict] = []
    for index, first in enumerate(entities):
        for second in entities[index + 1 :]:
            similarity = _entity_pair_similarity(first, second)
            if similarity["score"] >= float(min_score):
                candidates.append(
                    {"a": first["id"], "b": second["id"], **similarity}
                )
    candidates.sort(key=lambda item: (-item["score"], item["a"], item["b"]))
    return candidates


def graph_entity_merge_suggest(entities: list[dict], threshold: float = 0.8) -> list[dict]:
    """Sugere fusão de nós duplicados no grafo de investigação.

    Reaproveita a similaridade de ``graph_entity_resolve_candidates`` e
    devolve os pares com ``score`` maior ou igual a ``threshold`` (padrão
    0.8), com ``{"a", "b", "score", "suggestion": "merge", "reasons"}``. As
    razões citam nomes iguais/próximos e atributos compartilhados. É só
    uma sugestão: a fusão deve ser confirmada pelo operador.
    """
    if not _is_number(threshold) or not 0.0 <= float(threshold) <= 1.0:
        raise ValidationError("threshold deve estar entre 0 e 1", field="threshold")
    suggestions: list[dict] = []
    for candidate in graph_entity_resolve_candidates(entities, min_score=float(threshold)):
        reasons: list[str] = []
        if candidate["name_similarity"] >= 0.95:
            reasons.append("nomes praticamente idênticos")
        elif candidate["name_similarity"] >= 0.8:
            reasons.append("nomes muito parecidos")
        if candidate["shared"]:
            reasons.append(f"{len(candidate['shared'])} atributo(s) compartilhado(s): " + ", ".join(candidate["shared"][:3]))
        suggestions.append(
            {
                "a": candidate["a"],
                "b": candidate["b"],
                "score": candidate["score"],
                "suggestion": "merge",
                "reasons": reasons,
            }
        )
    return suggestions


def graph_entity_split_suggest(entity: dict, findings: list[dict]) -> dict[str, Any]:
    """Sugere divisão de nó ambíguo no grafo de investigação.

    ``entity`` é o nó suspeito (dict com ``"id"``) e ``findings`` são
    achados com ``"attribute"``, ``"value"`` e ``"source"``. Quando o
    mesmo atributo aparece com dois ou mais valores distintos (ex.: duas
    datas de nascimento diferentes), o nó pode estar a misturar duas
    pessoas/entidades. Devolve ``{"entity", "split_suggested", "conflicts"}``,
    cada conflito com ``{"attribute", "values", "sources"}``.
    """
    if not isinstance(entity, dict):
        raise ValidationError("entity deve ser um dicionário", field="entity")
    entity_id = _require_non_empty_str(entity.get("id"), "id da entidade")
    _require_list(findings, "findings")
    grouped: dict[str, dict[str, set[str]]] = {}
    for finding in findings:
        if not isinstance(finding, dict):
            raise ValidationError("cada achado deve ser um dicionário", field="findings")
        attribute = finding.get("attribute")
        if not isinstance(attribute, str) or not attribute.strip():
            raise ValidationError("cada achado precisa de 'attribute'", field="findings")
        if "value" not in finding or finding["value"] is None:
            raise ValidationError("cada achado precisa de 'value'", field="findings")
        key = _norm_text(attribute)
        grouped.setdefault(key, {}).setdefault(_norm_text(finding["value"]), set()).add(
            _finding_source(finding)
        )
    conflicts: list[dict[str, Any]] = []
    for attribute in sorted(grouped):
        values = grouped[attribute]
        if len(values) > 1:
            conflicts.append(
                {
                    "attribute": attribute,
                    "values": sorted(values),
                    "sources": {value: sorted(sources) for value, sources in sorted(values.items())},
                }
            )
    return {"entity": entity_id, "split_suggested": bool(conflicts), "conflicts": conflicts}


# ---------------------------------------------------------------------------
# Relações


def graph_relationship_type_classify(edge: dict) -> dict[str, Any]:
    """Classifica o tipo de relação entre dois nós do grafo.

    ``edge`` é um dict de aresta (com ``"type"`` e/ou outros atributos).
    O tipo explícito é procurado por palavras-chave; na falta dele, as
    chaves e os valores da aresta são varridos. Categorias:
    ``infraestrutura``, ``social``, ``organizacional``, ``financeira``,
    ``temporal`` ou ``desconhecida``. Devolve
    ``{"type", "raw_type", "confidence"}``.
    """
    if not isinstance(edge, dict):
        raise ValidationError("edge deve ser um dicionário", field="edge")
    raw_type = edge.get("type", "")
    raw_text = _norm_text(raw_type) if isinstance(raw_type, str) else ""
    haystack = " ".join(
        [_norm_text(key) + " " + _norm_text(value) for key, value in edge.items()]
    )
    for category, keywords in _RELATIONSHIP_KEYWORDS.items():
        for keyword in keywords:
            if keyword in raw_text:
                return {"type": category, "raw_type": raw_type, "confidence": 0.9}
    for category, keywords in _RELATIONSHIP_KEYWORDS.items():
        for keyword in keywords:
            if keyword in haystack:
                return {"type": category, "raw_type": raw_type, "confidence": 0.6}
    return {"type": "desconhecida", "raw_type": raw_type, "confidence": 0.3}


def graph_relationship_strength_score(edge: dict) -> dict[str, Any]:
    """Score de força de uma relação no grafo (0..1).

    Combina quatro componentes com o mesmo peso: evidências (lista
    ``"evidence"``, até 5 contam), fontes (lista ``"sources"``, até 3
    contam), ``"weight"`` (0..1, padrão 0.5) e confiabilidade
    (``"reliability"`` 0..1 ou ``"quality"`` textual, padrão 0.5).
    Devolve ``{"score", "components"}``.
    """
    if not isinstance(edge, dict):
        raise ValidationError("edge deve ser um dicionário", field="edge")
    evidence = edge.get("evidence")
    if evidence is not None and not isinstance(evidence, list):
        raise ValidationError("evidence deve ser uma lista", field="edge")
    sources = edge.get("sources")
    if sources is not None and not isinstance(sources, list):
        raise ValidationError("sources deve ser uma lista", field="edge")
    evidence_factor = min(len(evidence or []), 5) / 5.0
    source_factor = min(len(sources or []), 3) / 3.0
    weight = edge.get("weight", 0.5)
    if not _is_number(weight) or not 0.0 <= float(weight) <= 1.0:
        raise ValidationError("weight deve estar entre 0 e 1", field="edge")
    reliability = edge.get("reliability", edge.get("confidence"))
    if reliability is None:
        quality = edge.get("quality")
        reliability = _QUALITY_RELIABILITY.get(_norm_text(quality), 0.5) if quality is not None else 0.5
    if not _is_number(reliability) or not 0.0 <= float(reliability) <= 1.0:
        raise ValidationError("reliability deve estar entre 0 e 1", field="edge")
    components = {
        "evidence": round(evidence_factor, 4),
        "sources": round(source_factor, 4),
        "weight": round(float(weight), 4),
        "reliability": round(float(reliability), 4),
    }
    score = sum(components.values()) / 4.0
    return {"score": round(score, 4), "components": components}


def graph_temporal_edge_profile(node: str, edges: list) -> dict[str, Any]:
    """Perfil temporal das relações de um nó.

    ``edges`` são arestas (tuplas ou dicts) com ``"timestamp"`` opcional
    (ISO 8601, época ou datetime). Devolve ``{"node", "count",
    "edges_without_timestamp", "first_seen", "last_seen", "span_days",
    "timestamps", "gaps_days", "max_gap_days"}``; sem timestamps, as datas
    saem ``None`` e os intervalos vazios.
    """
    node_id = _require_non_empty_str(node, "node")
    _require_list(edges, "edges")
    stamps: list[datetime] = []
    without = 0
    count = 0
    for edge in edges:
        item = _normalize_edge(edge)
        if node_id not in (item["a"], item["b"]):
            continue
        count += 1
        raw = item["attrs"].get("timestamp", item["attrs"].get("first_seen"))
        if raw is None:
            without += 1
            continue
        stamps.append(_parse_timestamp(raw))
    stamps.sort()
    iso = [stamp.isoformat().replace("+00:00", "Z") for stamp in stamps]
    gaps = [
        round((stamps[i + 1] - stamps[i]).total_seconds() / 86400.0, 4)
        for i in range(len(stamps) - 1)
    ]
    span = round((stamps[-1] - stamps[0]).total_seconds() / 86400.0, 4) if len(stamps) >= 2 else 0.0
    return {
        "node": node_id,
        "count": count,
        "edges_without_timestamp": without,
        "first_seen": iso[0] if iso else None,
        "last_seen": iso[-1] if iso else None,
        "span_days": span,
        "timestamps": iso,
        "gaps_days": gaps,
        "max_gap_days": max(gaps) if gaps else 0.0,
    }


def graph_path_risk_score(
    nodes: list, edges: list, path: list[str], risk_by_node: dict | None = None
) -> dict[str, Any]:
    """Score de risco de um caminho entre dois nós (0..1).

    O risco de cada nó vem do atributo ``"risk"`` do nó (0..1), de
    ``risk_by_node`` (dict id -> risco) ou é 0.5 por omissão. O score é
    70% risco médio dos nós do caminho + 30% fator de comprimento
    (``min(1, (saltos)/5)``): caminhos longos através de nós arriscados
    pontuam mais. O caminho tem de existir no grafo (nós conhecidos e
    arestas consecutivas ligadas).
    """
    ids, attrs, adjacency, _ = _validate_graph(nodes, edges)
    _require_list(path, "path")
    if len(path) < 2:
        raise ValidationError("path precisa de ao menos dois nós", field="path")
    known = set(ids)
    for node in path:
        _require_non_empty_str(node, "path")
        if node not in known:
            raise ValidationError(f"nó do caminho desconhecido: {node!r}", field="path")
    for first, second in zip(path, path[1:]):
        if second not in adjacency[first]:
            raise ValidationError(f"caminho quebrado: {first!r} não liga a {second!r}", field="path")
    risks: dict[str, float] = {}
    for node in path:
        if risk_by_node is not None and node in risk_by_node:
            risk = risk_by_node[node]
        else:
            risk = attrs[node].get("risk", 0.5)
        if not _is_number(risk) or not 0.0 <= float(risk) <= 1.0:
            raise ValidationError(f"risco do nó {node!r} deve estar entre 0 e 1", field="risk")
        risks[node] = round(float(risk), 4)
    avg_risk = sum(risks.values()) / len(risks)
    length_factor = min(1.0, (len(path) - 1) / 5.0)
    score = 0.7 * avg_risk + 0.3 * length_factor
    return {
        "path": list(path),
        "score": round(score, 4),
        "node_risks": risks,
        "avg_risk": round(avg_risk, 4),
        "length": len(path) - 1,
        "length_factor": round(length_factor, 4),
    }


# ---------------------------------------------------------------------------
# Centralidades


def graph_betweenness_centrality(nodes: list, edges: list) -> dict[str, float]:
    """Centralidade de intermediação dos nós (algoritmo de Brandes).

    Fração dos menores caminhos entre todos os pares que passam pelo nó,
    normalizada por ``(n-1)(n-2)/2`` (grafo não direcionado). Nós isolados
    têm 0. Devolve ``{nó: score}`` com valores 0..1.
    """
    ids, _attrs, adjacency, _ = _validate_graph(nodes, edges)
    betweenness = {node: 0.0 for node in ids}
    for source in ids:
        stack: list[str] = []
        predecessors: dict[str, list[str]] = {node: [] for node in ids}
        sigma = {node: 0 for node in ids}
        sigma[source] = 1
        distances = {node: -1 for node in ids}
        distances[source] = 0
        queue = deque([source])
        while queue:
            current = queue.popleft()
            stack.append(current)
            for neighbour in sorted(adjacency[current]):
                if distances[neighbour] < 0:
                    distances[neighbour] = distances[current] + 1
                    queue.append(neighbour)
                if distances[neighbour] == distances[current] + 1:
                    sigma[neighbour] += sigma[current]
                    predecessors[neighbour].append(current)
        dependency = {node: 0.0 for node in ids}
        while stack:
            current = stack.pop()
            for predecessor in predecessors[current]:
                share = (sigma[predecessor] / sigma[current]) * (1.0 + dependency[current])
                dependency[predecessor] += share
            if current != source:
                betweenness[current] += dependency[current]
    count = len(ids)
    if count > 2:
        scale = 2.0 / ((count - 1) * (count - 2))
        betweenness = {node: round(value * scale / 2.0, 6) for node, value in betweenness.items()}
    return betweenness


def graph_closeness_centrality(nodes: list, edges: list) -> dict[str, float]:
    """Centralidade de proximidade dos nós.

    Para cada nó, ``alcançáveis / soma(distâncias)`` corrigido pela fração
    de nós alcançáveis (Wasserman-Faust), para grafos desconexos não
    inflarem o valor. Nós isolados têm 0. Devolve ``{nó: score}`` 0..1.
    """
    ids, _attrs, adjacency, _ = _validate_graph(nodes, edges)
    count = len(ids)
    result: dict[str, float] = {}
    for node in ids:
        distances = _bfs_distances(node, adjacency)
        reachable = len(distances) - 1
        if reachable == 0 or count <= 1:
            result[node] = 0.0
            continue
        total = sum(distances.values())
        closeness = reachable / total
        result[node] = round(closeness * (reachable / (count - 1)), 6)
    return result


def graph_eigenvector_centrality_hint(
    nodes: list, edges: list, iterations: int = 100, tolerance: float = 1e-6
) -> dict[str, float]:
    """Centralidade de autovetor aproximada dos nós (iteração de potência).

    Começa com todos os nós em 1.0 e repete ``novo[v] = velho[v] +
    soma(velho[u] for u vizinho de v)``, normalizando pelo máximo a cada
    passo, até ``iterations`` ou convergência dentro de ``tolerance``. O
    termo ``velho[v]`` (matriz ``A + I``) evita a oscilação da iteração
    pura em grafos bipartidos; o autovetor dominante é o mesmo de ``A``.
    O maior valor sai 1.0; nós isolados ficam 0. É uma aproximação — o
    sufixo ``_hint`` marca isso.
    """
    ids, _attrs, adjacency, _ = _validate_graph(nodes, edges)
    if not isinstance(iterations, int) or isinstance(iterations, bool) or iterations < 1:
        raise ValidationError("iterations deve ser um inteiro maior ou igual a 1", field="iterations")
    if not _is_number(tolerance) or float(tolerance) <= 0:
        raise ValidationError("tolerance deve ser um número positivo", field="tolerance")
    scores = {node: 1.0 for node in ids}
    for _ in range(iterations):
        new_scores = {
            node: scores[node] + sum(scores[neighbour] for neighbour in adjacency[node])
            for node in ids
        }
        top = max(new_scores.values()) if new_scores else 0.0
        if top == 0.0:
            return {node: 0.0 for node in ids}
        new_scores = {node: value / top for node, value in new_scores.items()}
        delta = max(abs(new_scores[node] - scores[node]) for node in ids)
        scores = new_scores
        if delta < float(tolerance):
            break
    return {
        node: (0.0 if not adjacency[node] else round(scores[node], 6)) for node in ids
    }


def graph_pagerank_hint(
    nodes: list, edges: list, damping: float = 0.85, iterations: int = 100, tolerance: float = 1e-6
) -> dict[str, float]:
    """PageRank aproximado dos nós do grafo (iteração de potência).

    Grafo tratado como não direcionado: cada nó distribui o seu valor
    pelos vizinhos; nós sem vizinhos (``dangling``) distribuem por todos.
    ``damping`` padrão 0.85. Os valores somam ~1.0. É uma aproximação —
    o sufixo ``_hint`` marca isso.
    """
    ids, _attrs, adjacency, _ = _validate_graph(nodes, edges)
    if not _is_number(damping) or not 0.0 < float(damping) < 1.0:
        raise ValidationError("damping deve estar entre 0 e 1 (exclusive)", field="damping")
    if not isinstance(iterations, int) or isinstance(iterations, bool) or iterations < 1:
        raise ValidationError("iterations deve ser um inteiro maior ou igual a 1", field="iterations")
    if not _is_number(tolerance) or float(tolerance) <= 0:
        raise ValidationError("tolerance deve ser um número positivo", field="tolerance")
    count = len(ids)
    if count == 0:
        return {}
    scores = {node: 1.0 / count for node in ids}
    base = (1.0 - float(damping)) / count
    for _ in range(iterations):
        dangling = sum(scores[node] for node in ids if not adjacency[node])
        new_scores: dict[str, float] = {}
        for node in ids:
            incoming = sum(
                scores[neighbour] / len(adjacency[neighbour])
                for neighbour in adjacency[node]
                if adjacency[neighbour]
            )
            new_scores[node] = base + float(damping) * (incoming + dangling / count)
        delta = max(abs(new_scores[node] - scores[node]) for node in ids)
        scores = new_scores
        if delta < float(tolerance):
            break
    return {node: round(scores[node], 6) for node in ids}


def graph_clustering_coefficient(nodes: list, edges: list) -> dict[str, float]:
    """Coeficiente de agrupamento dos nós do grafo.

    Para cada nó, fração dos pares de vizinhos que também são vizinhos
    entre si (triângulos fechados sobre triângulos possíveis). Nós com
    menos de 2 vizinhos têm 0. Devolve ``{nó: coeficiente}`` 0..1.
    """
    ids, _attrs, adjacency, _ = _validate_graph(nodes, edges)
    result: dict[str, float] = {}
    for node in ids:
        neighbours = sorted(adjacency[node])
        degree = len(neighbours)
        if degree < 2:
            result[node] = 0.0
            continue
        closed = 0
        for i, first in enumerate(neighbours):
            for second in neighbours[i + 1 :]:
                if second in adjacency[first]:
                    closed += 1
        possible = degree * (degree - 1) / 2
        result[node] = round(closed / possible, 6)
    return result


# ---------------------------------------------------------------------------
# Estrutura do grafo


def _tarjan_lowlink(
    ids: list[str], adjacency: dict[str, set[str]]
) -> tuple[dict[str, int], dict[str, int], dict[str, str | None]]:
    """Tempos de descoberta e ``lowlink`` de Tarjan (DFS iterativa)."""
    discovery: dict[str, int] = {}
    lowlink: dict[str, int] = {}
    parent: dict[str, str | None] = {}
    timer = 0
    for root in ids:
        if root in discovery:
            continue
        # Pilha de (nó, iterador de vizinhos ordenados).
        stack: list[tuple[str, Any]] = [(root, iter(sorted(adjacency[root])))]
        discovery[root] = lowlink[root] = timer
        timer += 1
        parent[root] = None
        while stack:
            node, neighbours = stack[-1]
            advanced = False
            for neighbour in neighbours:
                if neighbour == parent[node]:
                    continue
                if neighbour not in discovery:
                    discovery[neighbour] = lowlink[neighbour] = timer
                    timer += 1
                    parent[neighbour] = node
                    stack.append((neighbour, iter(sorted(adjacency[neighbour]))))
                    advanced = True
                    break
                lowlink[node] = min(lowlink[node], discovery[neighbour])
            if not advanced:
                stack.pop()
                if parent[node] is not None:
                    lowlink[parent[node]] = min(lowlink[parent[node]], lowlink[node])
    return discovery, lowlink, parent


def graph_bridge_edge_detect(nodes: list, edges: list) -> list[dict[str, str]]:
    """Detecta arestas-ponte cuja remoção desconecta o grafo.

    Usa os valores ``lowlink`` de Tarjan: uma aresta árvore ``u-v`` é
    ponte quando ``lowlink[v] > discovery[u]``. Devolve uma lista de
    ``{"a", "b"}`` ordenada; grafo sem pontes devolve lista vazia.
    """
    ids, _attrs, adjacency, _ = _validate_graph(nodes, edges)
    discovery, lowlink, parent = _tarjan_lowlink(ids, adjacency)
    bridges: list[dict[str, str]] = []
    for node in ids:
        node_parent = parent[node]
        if node_parent is not None and lowlink[node] > discovery[node_parent]:
            bridges.append({"a": node_parent, "b": node})
    bridges.sort(key=lambda item: (item["a"], item["b"]))
    return bridges


def graph_articulation_point_detect(nodes: list, edges: list) -> list[str]:
    """Detecta pontos de articulação do grafo.

    Um nó é articulação quando a sua remoção aumenta o número de
    componentes conexos. Raiz da DFS: articulação se tiver 2+ filhos na
    árvore; os demais: se algum filho ``v`` tem ``lowlink[v] >=
    discovery[u]``. Devolve a lista ordenada de ids.
    """
    ids, _attrs, adjacency, _ = _validate_graph(nodes, edges)
    discovery, lowlink, parent = _tarjan_lowlink(ids, adjacency)
    children: dict[str, list[str]] = {node: [] for node in ids}
    for node in ids:
        if parent[node] is not None:
            children[parent[node]].append(node)
    points: set[str] = set()
    for node in ids:
        if parent[node] is None:
            if len(children[node]) >= 2:
                points.add(node)
        else:
            if any(lowlink[child] >= discovery[node] for child in children[node]):
                points.add(node)
    return sorted(points)


def graph_connected_components(nodes: list, edges: list) -> list[list[str]]:
    """Lista componentes conexos do grafo de investigação.

    Cada componente é uma lista ordenada de ids; a lista de componentes
    vem ordenada pelo primeiro id. Nós isolados formam componentes de um
    só nó.
    """
    ids, _attrs, adjacency, _ = _validate_graph(nodes, edges)
    seen: set[str] = set()
    components: list[list[str]] = []
    for start in ids:
        if start in seen:
            continue
        component = sorted(_bfs_distances(start, adjacency))
        seen.update(component)
        components.append(component)
    components.sort(key=lambda component: component[0] if component else "")
    return components


def graph_cycle_detect(nodes: list, edges: list) -> dict[str, Any]:
    """Detecta ciclos no grafo de investigação.

    DFS que registra cada aresta de retorno (vizinho já visitado que não
    é o pai) e extrai o ciclo a partir da pilha de busca. Devolve
    ``{"has_cycle", "cycles"}`` com cada ciclo como lista de nós fechada
    (o primeiro nó repete-se no fim). No máximo 100 ciclos.
    """
    ids, _attrs, adjacency, _ = _validate_graph(nodes, edges)
    cycles: list[list[str]] = []
    seen_cycles: set[tuple[str, ...]] = set()
    visited: set[str] = set()
    for root in ids:
        if root in visited:
            continue
        # Pilha de (nó, pai, iterador de vizinhos).
        stack: list[tuple[str, str | None, Any]] = [
            (root, None, iter(sorted(adjacency[root])))
        ]
        path: list[str] = [root]
        visited.add(root)
        while stack and len(cycles) < 100:
            node, node_parent, neighbours = stack[-1]
            advanced = False
            for neighbour in neighbours:
                if neighbour == node_parent:
                    continue
                if neighbour in path:
                    cycle = path[path.index(neighbour) :] + [neighbour]
                    key = tuple(sorted(set(cycle)))
                    if key not in seen_cycles:
                        seen_cycles.add(key)
                        cycles.append(cycle)
                    continue
                if neighbour not in visited:
                    visited.add(neighbour)
                    path.append(neighbour)
                    stack.append((neighbour, node, iter(sorted(adjacency[neighbour]))))
                    advanced = True
                    break
            if not advanced:
                stack.pop()
                path.pop()
    return {"has_cycle": bool(cycles), "cycles": cycles}


def graph_bipartite_check(nodes: list, edges: list) -> dict[str, Any]:
    """Verifica se o grafo é bipartido por tipo de nó.

    Se os nós têm atributo ``"type"``, o grafo é bipartido quando nenhuma
    aresta liga dois nós do mesmo tipo; as violações listam essas arestas.
    Sem tipos, faz-se a coloração em 2 cores (BFS) e devolve-se a partição
    quando bipartido. Devolve ``{"bipartite", "violations"}`` e, quando
    aplicável, ``{"partition"}``.
    """
    ids, attrs, adjacency, normalized = _validate_graph(nodes, edges)
    typed = all("type" in attrs[node] for node in ids)
    if typed:
        violations: list[dict[str, str]] = []
        for edge in normalized:
            if attrs[edge["a"]].get("type") == attrs[edge["b"]].get("type"):
                violations.append(
                    {"a": edge["a"], "b": edge["b"], "type": str(attrs[edge["a"]].get("type"))}
                )
        return {"bipartite": not violations, "violations": violations}
    colour: dict[str, int] = {}
    violations = []
    for start in ids:
        if start in colour:
            continue
        colour[start] = 0
        queue = deque([start])
        while queue:
            current = queue.popleft()
            for neighbour in sorted(adjacency[current]):
                if neighbour not in colour:
                    colour[neighbour] = 1 - colour[current]
                    queue.append(neighbour)
                elif colour[neighbour] == colour[current]:
                    violations.append({"a": current, "b": neighbour})
    if violations:
        return {"bipartite": False, "violations": violations}
    partition = {
        "part_a": sorted(node for node, value in colour.items() if value == 0),
        "part_b": sorted(node for node, value in colour.items() if value == 1),
    }
    return {"bipartite": True, "violations": [], "partition": partition}


def graph_node_neighborhood_extract(nodes: list, edges: list, seed: str, hops: int = 1) -> dict[str, Any]:
    """Extrai a vizinhança de um nó a N saltos.

    BFS a partir de ``seed`` até ``hops`` saltos (``hops`` 0 devolve só o
    nó). Devolve ``{"seed", "hops", "nodes", "edges"}`` com os nós
    ordenados e as arestas internas à vizinhança como ``[a, b]``.
    """
    ids, _attrs, adjacency, normalized = _validate_graph(nodes, edges)
    seed_id = _require_non_empty_str(seed, "seed")
    if seed_id not in set(ids):
        raise ValidationError(f"nó semente desconhecido: {seed_id!r}", field="seed")
    if not isinstance(hops, int) or isinstance(hops, bool) or hops < 0:
        raise ValidationError("hops deve ser um inteiro maior ou igual a 0", field="hops")
    distances = _bfs_distances(seed_id, adjacency)
    kept = {node for node, distance in distances.items() if distance <= hops}
    inner = sorted(
        [edge["a"], edge["b"]]
        for edge in normalized
        if edge["a"] in kept and edge["b"] in kept and edge["a"] != edge["b"]
    )
    return {"seed": seed_id, "hops": hops, "nodes": sorted(kept), "edges": inner}


def graph_subgraph_extract_seed(
    nodes: list, edges: list, seed: str, max_nodes: int = 50
) -> dict[str, Any]:
    """Extrai um subgrafo a partir de um nó semente.

    BFS a partir de ``seed`` até ``max_nodes`` nós (ordem de descoberta).
    Devolve ``{"seed", "nodes", "edges", "truncated"}``; ``truncated`` é
    verdadeiro quando o componente tem mais nós que ``max_nodes``.
    """
    ids, _attrs, adjacency, normalized = _validate_graph(nodes, edges)
    seed_id = _require_non_empty_str(seed, "seed")
    if seed_id not in set(ids):
        raise ValidationError(f"nó semente desconhecido: {seed_id!r}", field="seed")
    if not isinstance(max_nodes, int) or isinstance(max_nodes, bool) or max_nodes < 1:
        raise ValidationError("max_nodes deve ser um inteiro maior ou igual a 1", field="max_nodes")
    kept: list[str] = [seed_id]
    kept_set = {seed_id}
    queue = deque([seed_id])
    while queue and len(kept) < max_nodes:
        current = queue.popleft()
        for neighbour in sorted(adjacency[current]):
            if neighbour not in kept_set:
                kept_set.add(neighbour)
                kept.append(neighbour)
                queue.append(neighbour)
                if len(kept) >= max_nodes:
                    break
    inner = sorted(
        [edge["a"], edge["b"]]
        for edge in normalized
        if edge["a"] in kept_set and edge["b"] in kept_set and edge["a"] != edge["b"]
    )
    total = len(_bfs_distances(seed_id, adjacency))
    return {
        "seed": seed_id,
        "nodes": kept,
        "edges": inner,
        "truncated": total > len(kept),
    }


def graph_evidence_chain_build(nodes: list, edges: list, a: str, b: str) -> dict[str, Any]:
    """Monta a cadeia de evidências com fontes entre dois nós.

    Usa o menor caminho entre ``a`` e ``b``; cada passo traz as
    evidências (``"evidence"``) e fontes (``"sources"``) da aresta. Sem
    caminho, ``path`` sai ``None`` e a cadeia vazia. Devolve
    ``{"from", "to", "path", "chain", "total_evidence", "hops"}``.
    """
    ids, _attrs, adjacency, normalized = _validate_graph(nodes, edges)
    start = _require_non_empty_str(a, "a")
    goal = _require_non_empty_str(b, "b")
    known = set(ids)
    if start not in known or goal not in known:
        raise ValidationError("nós de origem e destino têm de existir no grafo", field="nodes")
    edge_by_pair: dict[tuple[str, str], dict[str, Any]] = {}
    for edge in normalized:
        key = (edge["a"], edge["b"])
        edge_by_pair.setdefault(key, edge)
        edge_by_pair.setdefault((edge["b"], edge["a"]), edge)
    path = _shortest_path(start, goal, adjacency)
    if path is None:
        return {"from": start, "to": goal, "path": None, "chain": [], "total_evidence": 0, "hops": None}
    chain: list[dict[str, Any]] = []
    total = 0
    for first, second in zip(path, path[1:]):
        edge = edge_by_pair.get((first, second), {})
        evidence = edge.get("attrs", {}).get("evidence", [])
        sources = edge.get("attrs", {}).get("sources", [])
        if not isinstance(evidence, list):
            evidence = [evidence]
        if not isinstance(sources, list):
            sources = [sources]
        total += len(evidence)
        chain.append(
            {
                "from": first,
                "to": second,
                "evidence": list(evidence),
                "sources": list(sources),
                "type": edge.get("attrs", {}).get("type"),
            }
        )
    return {
        "from": start,
        "to": goal,
        "path": path,
        "chain": chain,
        "total_evidence": total,
        "hops": len(path) - 1,
    }


def graph_confidence_propagate(
    nodes: list,
    edges: list,
    confidence: dict,
    iterations: int = 10,
    alpha: float = 0.5,
) -> dict[str, float]:
    """Propaga confiança entre nós vizinhos do grafo.

    ``confidence`` é um dict nó -> 0..1; nós ausentes começam em 0.5. A
    cada iteração, ``novo[v] = (1-alpha) * velho[v] + alpha *
    média(vizinhos)``. Nós isolados mantêm o valor. Devolve o dict final
    de confianças, arredondado a 6 casas.
    """
    ids, _attrs, adjacency, _ = _validate_graph(nodes, edges)
    if not isinstance(confidence, dict):
        raise ValidationError("confidence deve ser um dicionário", field="confidence")
    if not isinstance(iterations, int) or isinstance(iterations, bool) or iterations < 0:
        raise ValidationError("iterations deve ser um inteiro maior ou igual a 0", field="iterations")
    if not _is_number(alpha) or not 0.0 <= float(alpha) <= 1.0:
        raise ValidationError("alpha deve estar entre 0 e 1", field="alpha")
    scores: dict[str, float] = {}
    for node in ids:
        value = confidence.get(node, 0.5)
        if not _is_number(value) or not 0.0 <= float(value) <= 1.0:
            raise ValidationError(f"confiança do nó {node!r} deve estar entre 0 e 1", field="confidence")
        scores[node] = float(value)
    for _ in range(iterations):
        new_scores: dict[str, float] = {}
        for node in ids:
            neighbours = adjacency[node]
            if not neighbours:
                new_scores[node] = scores[node]
                continue
            mean = sum(scores[neighbour] for neighbour in neighbours) / len(neighbours)
            new_scores[node] = (1.0 - float(alpha)) * scores[node] + float(alpha) * mean
        scores = new_scores
    return {node: round(scores[node], 6) for node in ids}


# ---------------------------------------------------------------------------
# Achados, fontes e linha do tempo


def graph_contradiction_detect(findings: list[dict]) -> dict[str, Any]:
    """Detecta fontes que discordam sobre o mesmo fato.

    ``findings`` são achados com ``"claim"`` (ou ``"fact"``) e ``"value"``
    e ``"source"``. Achados do mesmo fato com valores normalizados
    diferentes formam uma contradição. Devolve ``{"contradictions",
    "checked"}``; cada contradição traz ``{"claim", "values", "sources"}``,
    com os valores e as fontes que defendem cada um.
    """
    _require_list(findings, "findings")
    if len(findings) > _MAX_ITEMS:
        raise ValidationError(f"findings excede o limite de {_MAX_ITEMS}", field="findings")
    grouped: dict[str, dict[str, set[str]]] = {}
    for finding in findings:
        if not isinstance(finding, dict):
            raise ValidationError("cada achado deve ser um dicionário", field="findings")
        claim = _finding_claim(finding)
        value = _norm_text(_finding_value(finding))
        grouped.setdefault(claim, {}).setdefault(value, set()).add(_finding_source(finding))
    contradictions: list[dict[str, Any]] = []
    for claim in sorted(grouped):
        values = grouped[claim]
        if len(values) > 1:
            contradictions.append(
                {
                    "claim": claim,
                    "values": sorted(values),
                    "sources": {value: sorted(sources) for value, sources in sorted(values.items())},
                }
            )
    return {"contradictions": contradictions, "checked": len(findings)}


def graph_fact_check_cross_source(findings: list[dict]) -> dict[str, Any]:
    """Checa um fato em várias fontes e registra o acordo.

    Agrupa os achados por fato e, para cada um, conta as fontes, os
    valores distintos e o acordo (fração de fontes com o valor mais
    comum). O veredito é ``"corroborado"`` (todas as fontes concordam,
    2+ fontes), ``"parcialmente corroborado"`` (acordo >= 0.5),
    ``"contestado"`` (acordo < 0.5) ou ``"fonte única"``. Devolve
    ``{"facts", "checked"}``.
    """
    _require_list(findings, "findings")
    if len(findings) > _MAX_ITEMS:
        raise ValidationError(f"findings excede o limite de {_MAX_ITEMS}", field="findings")
    grouped: dict[str, list[dict]] = {}
    for finding in findings:
        if not isinstance(finding, dict):
            raise ValidationError("cada achado deve ser um dicionário", field="findings")
        grouped.setdefault(_finding_claim(finding), []).append(finding)
    facts: list[dict[str, Any]] = []
    for claim in sorted(grouped):
        items = grouped[claim]
        counts: Counter = Counter()
        sources: dict[str, set[str]] = {}
        for item in items:
            value = _norm_text(_finding_value(item))
            counts[value] += 1
            sources.setdefault(value, set()).add(_finding_source(item))
        total = sum(counts.values())
        top_value, top_count = counts.most_common(1)[0]
        agreement = round(top_count / total, 4) if total else 0.0
        distinct_sources = {source for group in sources.values() for source in group}
        if len(distinct_sources) < 2:
            verdict = "fonte única"
        elif agreement == 1.0:
            verdict = "corroborado"
        elif agreement >= 0.5:
            verdict = "parcialmente corroborado"
        else:
            verdict = "contestado"
        facts.append(
            {
                "claim": claim,
                "sources": len(distinct_sources),
                "findings": total,
                "values": {value: count for value, count in sorted(counts.items())},
                "consensus": top_value,
                "agreement": agreement,
                "verdict": verdict,
            }
        )
    return {"facts": facts, "checked": len(findings)}


def graph_timeline_gap_detect(events: list[dict], min_gap_days: float = 30.0) -> dict[str, Any]:
    """Detecta lacunas na linha do tempo de um alvo.

    ``events`` são dicts com ``"timestamp"`` (ISO 8601, época ou datetime)
    e rótulo opcional em ``"label"``. Gaps entre eventos consecutivos
    maiores que ``min_gap_days`` viram lacunas com ``{"start", "end",
    "gap_days", "after", "before"}``. Devolve ``{"gaps", "events",
    "span_days"}``.
    """
    _require_list(events, "events")
    if len(events) > _MAX_ITEMS:
        raise ValidationError(f"events excede o limite de {_MAX_ITEMS}", field="events")
    if not _is_number(min_gap_days) or float(min_gap_days) < 0:
        raise ValidationError("min_gap_days deve ser maior ou igual a 0", field="min_gap_days")
    parsed: list[tuple[datetime, dict]] = []
    for event in events:
        if not isinstance(event, dict):
            raise ValidationError("cada evento deve ser um dicionário", field="events")
        if "timestamp" not in event:
            raise ValidationError("cada evento precisa de 'timestamp'", field="events")
        parsed.append((_parse_timestamp(event["timestamp"]), event))
    parsed.sort(key=lambda item: item[0])
    gaps: list[dict[str, Any]] = []
    for (first_time, first_event), (second_time, second_event) in zip(parsed, parsed[1:]):
        gap = (second_time - first_time).total_seconds() / 86400.0
        if gap > float(min_gap_days):
            gaps.append(
                {
                    "start": first_time.isoformat().replace("+00:00", "Z"),
                    "end": second_time.isoformat().replace("+00:00", "Z"),
                    "gap_days": round(gap, 4),
                    "after": first_event.get("label", first_event.get("id")),
                    "before": second_event.get("label", second_event.get("id")),
                }
            )
    span = (
        round((parsed[-1][0] - parsed[0][0]).total_seconds() / 86400.0, 4)
        if len(parsed) >= 2
        else 0.0
    )
    return {"gaps": gaps, "events": len(parsed), "span_days": span}


def graph_timeline_event_cluster(events: list[dict], window_days: float = 7.0) -> dict[str, Any]:
    """Agrupa eventos próximos no tempo na linha do tempo.

    Ordena os eventos por ``"timestamp"`` e junta os consecutivos cuja
    distância ao evento anterior do cluster não passa de ``window_days``.
    Devolve ``{"clusters", "events"}``; cada cluster tem ``{"start",
    "end", "count", "events"}`` com os eventos originais.
    """
    _require_list(events, "events")
    if len(events) > _MAX_ITEMS:
        raise ValidationError(f"events excede o limite de {_MAX_ITEMS}", field="events")
    if not _is_number(window_days) or float(window_days) < 0:
        raise ValidationError("window_days deve ser maior ou igual a 0", field="window_days")
    parsed: list[tuple[datetime, dict]] = []
    for event in events:
        if not isinstance(event, dict):
            raise ValidationError("cada evento deve ser um dicionário", field="events")
        if "timestamp" not in event:
            raise ValidationError("cada evento precisa de 'timestamp'", field="events")
        parsed.append((_parse_timestamp(event["timestamp"]), event))
    parsed.sort(key=lambda item: item[0])
    clusters: list[dict[str, Any]] = []
    current: list[tuple[datetime, dict]] = []
    for item in parsed:
        if current and (item[0] - current[-1][0]).total_seconds() / 86400.0 > float(window_days):
            clusters.append(_timeline_cluster(current))
            current = []
        current.append(item)
    if current:
        clusters.append(_timeline_cluster(current))
    return {"clusters": clusters, "events": len(parsed)}


def _timeline_cluster(items: list[tuple[datetime, dict]]) -> dict[str, Any]:
    """Monta o dict de um cluster de eventos já ordenados no tempo."""
    return {
        "start": items[0][0].isoformat().replace("+00:00", "Z"),
        "end": items[-1][0].isoformat().replace("+00:00", "Z"),
        "count": len(items),
        "events": [event for _, event in items],
    }


# ---------------------------------------------------------------------------
# Clusters, infraestrutura e atribuição


def graph_alias_cluster_build(entities: list[dict]) -> dict[str, Any]:
    """Monta clusters de aliases do mesmo alvo.

    Une entidades que compartilham um nome/alias normalizado, têm nomes
    com similaridade >= 0.85 ou compartilham ao menos um atributo
    (``chave=valor``). Devolve ``{"clusters", "singletons"}``; cada cluster
    tem ``{"members", "names"}``. Entidades sem ligação formam clusters de
    um só membro e também são contadas em ``singletons``.
    """
    entities = _require_entities(entities)
    parent: dict[str, str] = {entity["id"]: entity["id"] for entity in entities}

    def find(node: str) -> str:
        while parent[node] != node:
            parent[node] = parent[parent[node]]
            node = parent[node]
        return node

    def union(first: str, second: str) -> None:
        root_a, root_b = find(first), find(second)
        if root_a != root_b:
            parent[root_b] = root_a

    names_by_id = {entity["id"]: _entity_names(entity) for entity in entities}
    attrs_by_id = {entity["id"]: _entity_attributes(entity) for entity in entities}
    for index, first in enumerate(entities):
        for second in entities[index + 1 :]:
            first_id, second_id = first["id"], second["id"]
            if names_by_id[first_id] & names_by_id[second_id]:
                union(first_id, second_id)
                continue
            if attrs_by_id[first_id] & attrs_by_id[second_id]:
                union(first_id, second_id)
                continue
            best = max(
                (_name_similarity(a, b) for a in names_by_id[first_id] for b in names_by_id[second_id]),
                default=0.0,
            )
            if best >= 0.85:
                union(first_id, second_id)
    grouped: dict[str, list[str]] = {}
    for entity in entities:
        grouped.setdefault(find(entity["id"]), []).append(entity["id"])
    clusters: list[dict[str, Any]] = []
    for root in sorted(grouped, key=lambda key: sorted(grouped[key])[0]):
        members = sorted(grouped[root])
        names = sorted({name for member in members for name in names_by_id[member]})
        clusters.append({"members": members, "names": names})
    singletons = sum(1 for cluster in clusters if len(cluster["members"]) == 1)
    return {"clusters": clusters, "singletons": singletons}


_INFRA_WEIGHTS = {"ips": 3, "asns": 2, "registrants": 3, "domains": 2}
_INFRA_KEYS = ("ips", "asns", "registrants", "domains")


def graph_infrastructure_overlap(targets: list[dict]) -> list[dict]:
    """Detecta infraestrutura compartilhada entre alvos.

    Cada alvo é um dict com ``"id"`` e listas ``"ips"``, ``"asns"``,
    ``"registrants"`` e/ou ``"domains"``. Para cada par, lista os itens
    compartilhados por categoria e um ``score`` ponderado (IP e
    registrante valem 3; ASN e domínio valem 2). Devolve os pares com ao
    menos um item em comum, ordenados por score decrescente.
    """
    _require_list(targets, "targets")
    if len(targets) > _MAX_ITEMS:
        raise ValidationError(f"targets excede o limite de {_MAX_ITEMS}", field="targets")
    parsed: list[tuple[str, dict[str, set[str]]]] = []
    seen: set[str] = set()
    for target in targets:
        if not isinstance(target, dict):
            raise ValidationError("cada alvo deve ser um dicionário", field="targets")
        target_id = _require_non_empty_str(target.get("id"), "id do alvo")
        if target_id in seen:
            raise ValidationError(f"id de alvo duplicado: {target_id!r}", field="targets")
        seen.add(target_id)
        infra: dict[str, set[str]] = {}
        for key in _INFRA_KEYS:
            raw = target.get(key, [])
            if raw is None:
                raw = []
            if not isinstance(raw, list):
                raise ValidationError(f"{key} deve ser uma lista", field="targets")
            infra[key] = {_norm_text(item) for item in raw if item is not None}
        parsed.append((target_id, infra))
    results: list[dict] = []
    for index, (first_id, first_infra) in enumerate(parsed):
        for second_id, second_infra in parsed[index + 1 :]:
            shared = {
                key: sorted(first_infra[key] & second_infra[key]) for key in _INFRA_KEYS
            }
            if not any(shared.values()):
                continue
            score = sum(_INFRA_WEIGHTS[key] * len(shared[key]) for key in _INFRA_KEYS)
            results.append({"a": first_id, "b": second_id, "shared": shared, "score": score})
    results.sort(key=lambda item: (-item["score"], item["a"], item["b"]))
    return results


def graph_campaign_cluster_hint(indicators: list[dict]) -> dict[str, Any]:
    """Agrupa indicadores que sugerem a mesma campanha.

    Cada indicador é um dict com ``"id"`` e atributos (``"hash"``,
    ``"domain"``, ``"ip"``, ``"ttp"``, ``"campaign"``...). Dois
    indicadores unem-se quando compartilham ao menos um par
    ``chave=valor`` (fora ``"id"``) — por exemplo o mesmo hash, domínio
    ou TTP. Devolve ``{"clusters", "singletons"}`` com
    ``{"members", "shared"}`` por cluster. É um indício, não uma prova de
    campanha comum.
    """
    _require_list(indicators, "indicators")
    if len(indicators) > _MAX_ITEMS:
        raise ValidationError(f"indicators excede o limite de {_MAX_ITEMS}", field="indicators")
    parent: dict[str, str] = {}
    attrs_by_id: dict[str, set[tuple[str, str]]] = {}
    for indicator in indicators:
        if not isinstance(indicator, dict):
            raise ValidationError("cada indicador deve ser um dicionário", field="indicators")
        indicator_id = _require_non_empty_str(indicator.get("id"), "id do indicador")
        if indicator_id in parent:
            raise ValidationError(f"id de indicador duplicado: {indicator_id!r}", field="indicators")
        parent[indicator_id] = indicator_id
        attrs_by_id[indicator_id] = _entity_attributes(indicator)

    def find(node: str) -> str:
        while parent[node] != node:
            parent[node] = parent[parent[node]]
            node = parent[node]
        return node

    def union(first: str, second: str) -> None:
        root_a, root_b = find(first), find(second)
        if root_a != root_b:
            parent[root_b] = root_a

    ids = list(parent)
    for index, first_id in enumerate(ids):
        for second_id in ids[index + 1 :]:
            if attrs_by_id[first_id] & attrs_by_id[second_id]:
                union(first_id, second_id)
    grouped: dict[str, list[str]] = {}
    for indicator_id in ids:
        grouped.setdefault(find(indicator_id), []).append(indicator_id)
    clusters: list[dict[str, Any]] = []
    for root in sorted(grouped, key=lambda key: sorted(grouped[key])[0]):
        members = sorted(grouped[root])
        shared: set[tuple[str, str]] = set()
        for first, second in zip(members, members[1:]):
            shared |= attrs_by_id[first] & attrs_by_id[second]
        clusters.append(
            {"members": members, "shared": sorted(f"{key}={value}" for key, value in shared)}
        )
    singletons = sum(1 for cluster in clusters if len(cluster["members"]) == 1)
    return {"clusters": clusters, "singletons": singletons}


def graph_attribution_signal_score(signals: list[dict]) -> dict[str, Any]:
    """Score de atribuição de um alvo a partir de sinais do grafo.

    Cada sinal é um dict com ``"target"``, ``"signal"`` e ``"weight"``
    (0..1) e confiança opcional em ``"confidence"`` (0..1, padrão 1.0).
    O score de um alvo é a soma de ``weight * confidence`` dos seus
    sinais, normalizada pelo maior total (0..1). Devolve ``{"scores",
    "ranking", "top"}``; sem sinais, os três saem vazios/``None``.
    """
    _require_list(signals, "signals")
    if len(signals) > _MAX_ITEMS:
        raise ValidationError(f"signals excede o limite de {_MAX_ITEMS}", field="signals")
    totals: dict[str, float] = {}
    counts: dict[str, int] = {}
    for signal in signals:
        if not isinstance(signal, dict):
            raise ValidationError("cada sinal deve ser um dicionário", field="signals")
        target = _require_non_empty_str(signal.get("target"), "target do sinal")
        weight = signal.get("weight")
        if not _is_number(weight) or not 0.0 <= float(weight) <= 1.0:
            raise ValidationError("weight do sinal deve estar entre 0 e 1", field="signals")
        confidence = signal.get("confidence", 1.0)
        if not _is_number(confidence) or not 0.0 <= float(confidence) <= 1.0:
            raise ValidationError("confidence do sinal deve estar entre 0 e 1", field="signals")
        totals[target] = totals.get(target, 0.0) + float(weight) * float(confidence)
        counts[target] = counts.get(target, 0) + 1
    if not totals:
        return {"scores": {}, "ranking": [], "top": None}
    top_total = max(totals.values())
    scores = {
        target: round(total / top_total, 4) if top_total > 0 else 0.0
        for target, total in totals.items()
    }
    ranking = [
        {"target": target, "score": scores[target], "signals": counts[target]}
        for target in sorted(scores, key=lambda key: (-scores[key], key))
    ]
    return {"scores": scores, "ranking": ranking, "top": ranking[0]["target"]}


# ---------------------------------------------------------------------------
# Exportação


def _dot_escape(value: str) -> str:
    """Escapa um valor para uso dentro de string DOT entre aspas."""
    return value.replace("\\", "\\\\").replace('"', '\\"')


def graph_export_dot_build(nodes: list, edges: list) -> str:
    """Exporta o grafo em formato DOT com a stdlib.

    Nós saem como ``"id" [label="id"];`` e arestas como
    ``"a" -- "b";`` (com ``[label="tipo"]`` quando a aresta tem
    ``"type"``). Ids e rótulos são escapados para aspas e barras. O
    resultado é texto DOT válido para Graphviz, sem dependências.
    """
    ids, attrs, _adjacency, normalized = _validate_graph(nodes, edges)
    lines = ["graph G {"]
    for node in ids:
        label = attrs[node].get("label", node)
        lines.append(f'    "{_dot_escape(node)}" [label="{_dot_escape(str(label))}"];')
    for edge in normalized:
        if edge["a"] == edge["b"]:
            continue
        label = edge["attrs"].get("type")
        if label is not None:
            lines.append(
                f'    "{_dot_escape(edge["a"])}" -- "{_dot_escape(edge["b"])}"'
                f' [label="{_dot_escape(str(label))}"];'
            )
        else:
            lines.append(f'    "{_dot_escape(edge["a"])}" -- "{_dot_escape(edge["b"])}";')
    lines.append("}")
    return "\n".join(lines) + "\n"
