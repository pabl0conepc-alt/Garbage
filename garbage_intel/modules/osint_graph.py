"""Grafos e correlação para OSINT (grupo G15).

Funções puramente offline sobre estruturas fornecidas pelo operador: candidatos
a ligação entre entidades, corroboração entre fontes, matriz de concordância,
mesclagem de linhas do tempo, cadeias de pivô, duplicados aproximados,
confiança de indicadores e análise de grafos (centralidade, menor caminho e
comunidades). Nenhuma função deste módulo faz requisição de rede, não há
busca remota nem registro de conector aqui: tudo opera sobre dados já coletados
de fontes públicas.

Limitação LGPD: só se correlacionam dados pessoais obtidos de fontes
públicas e já fornecidos pelo operador; nada aqui coleta dado restrito, nada
faz doxxing e nada burla autenticação. Uma correlação é apenas uma hipótese
de ligação entre registros públicos — ela não prova que duas entidades são
a mesma pessoa nem que um indicador pertence a alguém — e deve ser
confirmada por outras fontes antes de qualquer conclusão ou ação.
"""

from __future__ import annotations

import difflib
import math
from collections import Counter, deque
from datetime import datetime, timezone
from typing import Any

from ..errors import ValidationError

__all__ = [
    "entity_link_candidates",
    "corroboration_score",
    "agreement_matrix",
    "timeline_merge",
    "pivot_chain",
    "fuzzy_duplicate_detect",
    "indicator_confidence",
    "graph_degree_centrality",
    "graph_shortest_path",
    "graph_communities_hint",
]

# Qualidade declarada de uma fonte, quando não há confiabilidade numérica.
_QUALITY_RELIABILITY = {"alta": 0.9, "high": 0.9, "media": 0.6, "média": 0.6, "medium": 0.6, "baixa": 0.3, "low": 0.3}


def _norm_text(value: Any) -> str:
    """Normaliza um valor para comparação: texto sem espaços extras, minúsculo."""
    return str(value).strip().lower()


def _is_number(value: Any) -> bool:
    """Diz se o valor é um número real (bool não conta)."""
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)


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


def _entity_attributes(entity: dict) -> set[tuple[str, str]]:
    """Atributos comparáveis de uma entidade, sem ``id`` e sem ``type``.

    Cada atributo vira pares ``(chave, valor normalizado)``; listas viram um
    par por item e dicionários viram um par por chave interna. Valores
    ``None`` são ignorados.
    """
    attrs: set[tuple[str, str]] = set()
    for key, value in entity.items():
        if key in ("id", "type") or value is None:
            continue
        if isinstance(value, (list, tuple, set)):
            for item in value:
                if item is not None:
                    attrs.add((str(key), _norm_text(item)))
        elif isinstance(value, dict):
            for sub_key, sub_value in sorted(value.items(), key=lambda item: str(item[0])):
                if sub_value is not None:
                    attrs.add((f"{key}.{sub_key}", _norm_text(sub_value)))
        else:
            attrs.add((str(key), _norm_text(value)))
    return attrs


def _finding_value(finding: dict) -> str:
    """Valor afirmado por um achado (``value`` ou ``claim``), normalizado."""
    for key in ("value", "claim", "finding"):
        if finding.get(key) not in (None, ""):
            return _norm_text(finding[key])
    raise ValidationError("cada achado precisa de 'value' ou 'claim'", field="findings")


def _finding_original_value(finding: dict) -> Any:
    """Valor original de um achado, para exibir o consenso."""
    for key in ("value", "claim", "finding"):
        if finding.get(key) not in (None, ""):
            return finding[key]
    raise ValidationError("cada achado precisa de 'value' ou 'claim'", field="findings")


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


def _source_reliability(source: dict) -> float:
    """Confiabilidade de uma fonte: número 0..1 ou qualidade textual."""
    if not isinstance(source, dict):
        raise ValidationError("cada fonte deve ser um dicionário", field="sources")
    for key in ("reliability", "confidence", "trust"):
        if key in source and source[key] is not None:
            if not _is_number(source[key]) or not 0.0 <= float(source[key]) <= 1.0:
                raise ValidationError(f"confiabilidade da fonte deve estar entre 0 e 1 ({key})", field="sources")
            return float(source[key])
    quality = source.get("quality")
    if quality is not None:
        mapped = _QUALITY_RELIABILITY.get(_norm_text(quality))
        if mapped is None:
            raise ValidationError("qualidade da fonte deve ser 'alta', 'media' ou 'baixa'", field="sources")
        return mapped
    return 0.5


def _normalize_edge(edge: Any) -> tuple[str, str]:
    """Normaliza uma aresta: tupla/lista de 2 nós ou dict com from/to, a/b ou source/target."""
    if isinstance(edge, dict):
        for first, second in (("from", "to"), ("a", "b"), ("source", "target")):
            if first in edge and second in edge:
                return (_require_non_empty_str(edge[first], "aresta"), _require_non_empty_str(edge[second], "aresta"))
        raise ValidationError("aresta em dict precisa de 'from'/'to', 'a'/'b' ou 'source'/'target'", field="edges")
    if isinstance(edge, (list, tuple)) and len(edge) == 2:
        return (_require_non_empty_str(edge[0], "aresta"), _require_non_empty_str(edge[1], "aresta"))
    raise ValidationError("cada aresta deve ter exatamente dois nós", field="edges")


def _validate_nodes_edges(nodes: Any, edges: Any) -> tuple[list[str], dict[str, set[str]]]:
    """Valida nós e arestas e devolve a lista de nós e a adjacência não direcionada.

    Auto-laços são ignorados e arestas duplicadas contam uma só vez.
    """
    _require_list(nodes, "nodes")
    _require_list(edges, "edges")
    seen: set[str] = set()
    for node in nodes:
        _require_non_empty_str(node, "nodes")
        if node in seen:
            raise ValidationError(f"nó duplicado: {node!r}", field="nodes")
        seen.add(node)
    adjacency: dict[str, set[str]] = {node: set() for node in nodes}
    for edge in edges:
        first, second = _normalize_edge(edge)
        if first not in seen or second not in seen:
            raise ValidationError(f"aresta com nó desconhecido: {first!r} - {second!r}", field="edges")
        if first == second:
            continue
        adjacency[first].add(second)
        adjacency[second].add(first)
    return list(nodes), adjacency


# ---------------------------------------------------------------------------
# Correlação entre entidades e achados


def entity_link_candidates(entities: list[dict], min_score: float = 0.0) -> list[dict]:
    """Candidatos a ligação entre entidades por atributos compartilhados.

    Cada entidade é um dict com ``id`` e atributos quaisquer (``type`` não
    conta como atributo). Dois registros são candidatos quando compartilham
    ao menos um par ``chave=valor`` normalizado (sem diferenciar maiúsculas
    e espaços). O ``score`` é o índice de Jaccard entre os conjuntos de
    atributos dos dois registros (0..1). O resultado vem ordenado por score
    decrescente e, em empate, por ``a`` e ``b``.

    Entrada: ``[{"id": "e1", "email": "a@x.com", ...}, ...]``.
    Saída: ``[{"a": "e1", "b": "e2", "shared": ["email=a@x.com"], "score": 0.5}]``.
    """
    _require_list(entities, "entities")
    if not _is_number(min_score) or not 0.0 <= float(min_score) <= 1.0:
        raise ValidationError("min_score deve estar entre 0 e 1", field="min_score")
    parsed: list[tuple[str, set[tuple[str, str]]]] = []
    seen_ids: set[str] = set()
    for entity in entities:
        if not isinstance(entity, dict):
            raise ValidationError("cada entidade deve ser um dicionário", field="entities")
        entity_id = _require_non_empty_str(entity.get("id"), "id da entidade")
        if entity_id in seen_ids:
            raise ValidationError(f"id de entidade duplicado: {entity_id!r}", field="entities")
        seen_ids.add(entity_id)
        parsed.append((entity_id, _entity_attributes(entity)))
    candidates: list[dict] = []
    for index, (first_id, first_attrs) in enumerate(parsed):
        for second_id, second_attrs in parsed[index + 1:]:
            shared = first_attrs & second_attrs
            if not shared:
                continue
            union = first_attrs | second_attrs
            score = round(len(shared) / len(union), 4) if union else 0.0
            if score < float(min_score):
                continue
            candidates.append(
                {
                    "a": first_id,
                    "b": second_id,
                    "shared": sorted(f"{key}={value}" for key, value in shared),
                    "score": score,
                }
            )
    candidates.sort(key=lambda item: (-item["score"], item["a"], item["b"]))
    return candidates


def corroboration_score(findings: list[dict]) -> dict:
    """Score de corroboração de um fato entre fontes independentes.

    Cada achado é um dict com ``source`` e ``value`` (ou ``claim``). O
    ``score`` é a fração de fontes distintas que concordam com o valor mais
    comum (0..1): 1.0 quando todas as fontes dizem o mesmo, 0.0 sem achados.
    ``agreeing`` é o número de fontes distintas nesse grupo majoritário e
    ``consensus`` é o valor original mais comum.

    Saída: ``{"score": 0.67, "sources": [...], "agreeing": 2, "total_findings": 3, "consensus": ...}``.
    """
    _require_list(findings, "findings")
    if not findings:
        return {"score": 0.0, "sources": [], "agreeing": 0, "total_findings": 0, "consensus": None}
    sources: set[str] = set()
    groups: dict[str, set[str]] = {}
    originals: dict[str, Any] = {}
    for finding in findings:
        if not isinstance(finding, dict):
            raise ValidationError("cada achado deve ser um dicionário", field="findings")
        source = _require_non_empty_str(finding.get("source"), "source do achado")
        value = _finding_value(finding)
        sources.add(source)
        groups.setdefault(value, set()).add(source)
        originals.setdefault(value, _finding_original_value(finding))
    best_value = max(groups, key=lambda key: (len(groups[key]), key))
    agreeing = len(groups[best_value])
    score = round(agreeing / len(sources), 4) if sources else 0.0
    return {
        "score": score,
        "sources": sorted(sources),
        "agreeing": agreeing,
        "total_findings": len(findings),
        "consensus": originals[best_value],
    }


def agreement_matrix(findings: list[dict]) -> dict:
    """Matriz de concordância entre as fontes de um conjunto de achados.

    Cada achado é um dict com ``source`` e ``value`` (ou ``claim``). Para
    cada par de fontes, o valor é o índice de Jaccard entre os conjuntos de
    valores que cada fonte afirmou (1.0 na diagonal e quando as fontes
    afirmam exatamente os mesmos valores, 0.0 quando não há valor em comum).

    Saída: ``{"sources": ["a", "b"], "matrix": {"a": {"a": 1.0, "b": 0.5}, ...}}``.
    """
    _require_list(findings, "findings")
    per_source: dict[str, set[str]] = {}
    for finding in findings:
        if not isinstance(finding, dict):
            raise ValidationError("cada achado deve ser um dicionário", field="findings")
        source = _require_non_empty_str(finding.get("source"), "source do achado")
        per_source.setdefault(source, set()).add(_finding_value(finding))
    sources = sorted(per_source)
    matrix: dict[str, dict[str, float]] = {}
    for first in sources:
        matrix[first] = {}
        for second in sources:
            union = per_source[first] | per_source[second]
            shared = per_source[first] & per_source[second]
            matrix[first][second] = round(len(shared) / len(union), 4) if union else 1.0
    return {"sources": sources, "matrix": matrix}


def timeline_merge(events: list[dict]) -> list[dict]:
    """Mescla eventos de várias fontes numa só linha do tempo ordenada.

    Cada evento é um dict com ``timestamp`` (ISO 8601, ``datetime`` ou época
    em segundos) e os demais campos livres (``source``, ``description``...).
    O resultado é ordenado por tempo (desempate por fonte e descrição),
    sem eventos exatamente duplicados, com o ``timestamp`` normalizado para
    ISO 8601 em UTC. A entrada não é modificada.
    """
    _require_list(events, "events")
    merged: list[dict] = []
    seen: set[str] = set()
    for event in events:
        if not isinstance(event, dict):
            raise ValidationError("cada evento deve ser um dicionário", field="events")
        if "timestamp" not in event:
            raise ValidationError("cada evento precisa de 'timestamp'", field="events")
        parsed = _parse_timestamp(event["timestamp"])
        copy = dict(event)
        copy["timestamp"] = parsed.isoformat().replace("+00:00", "Z")
        key = repr(sorted(copy.items(), key=lambda item: str(item[0])))
        if key in seen:
            continue
        seen.add(key)
        merged.append((parsed, str(copy.get("source", "")), str(copy.get("description", copy.get("value", ""))), copy))
    merged.sort(key=lambda item: (item[0], item[1], item[2]))
    return [item[3] for item in merged]


def pivot_chain(seed: dict, findings: list[dict], max_steps: int = 20) -> list[dict]:
    """Cadeia de pivôs a partir de um indicador-semente.

    O ``seed`` é ``{"type": "domain", "value": "exemplo.com"}`` e cada achado
    descreve uma ligação: ou uma aresta ``{"from": ..., "to": ...}`` (com
    ``type`` do destino), ou um valor com ``related``/``related_to`` (lista
    ou string). A busca em largura segue as ligações a partir da semente,
    sem revisitar valores, até ``max_steps`` passos. O passo 0 é a semente;
    cada passo seguinte traz ``step``, ``type``, ``value``, ``via`` (valor
    de onde partiu o pivô) e ``relation`` quando informada.

    Exemplo: domínio → IP → certificado → e-mail, conforme as ligações
    presentes nos achados fornecidos.
    """
    if not isinstance(seed, dict):
        raise ValidationError("seed deve ser um dicionário", field="seed")
    seed_type = _require_non_empty_str(seed.get("type"), "type do seed")
    seed_value = _require_non_empty_str(seed.get("value"), "value do seed")
    _require_list(findings, "findings")
    if not isinstance(max_steps, int) or isinstance(max_steps, bool) or max_steps < 1:
        raise ValidationError("max_steps deve ser um inteiro maior que 0", field="max_steps")
    for finding in findings:
        if not isinstance(finding, dict):
            raise ValidationError("cada achado deve ser um dicionário", field="findings")

    def _related_values(finding: dict) -> list[str]:
        related = finding.get("related", finding.get("related_to"))
        if related is None:
            return []
        if isinstance(related, str):
            return [related]
        if isinstance(related, (list, tuple)):
            return [str(item) for item in related]
        return [str(related)]

    # Ligações normalizadas: valor de origem -> [(valor destino, tipo, relação)].
    links: dict[str, list[tuple[str, str, str | None]]] = {}
    display: dict[str, str] = {_norm_text(seed_value): seed_value}

    def _remember(raw: Any) -> str:
        text = str(raw)
        display.setdefault(_norm_text(text), text)
        return text

    for finding in findings:
        relation = finding.get("relation")
        relation = str(relation) if relation not in (None, "") else None
        dest_type = finding.get("type") or finding.get("to_type") or "unknown"
        if "from" in finding or "to" in finding:
            origin = finding.get("from")
            dest = finding.get("to")
            if origin not in (None, "") and dest not in (None, ""):
                _remember(origin)
                _remember(dest)
                links.setdefault(_norm_text(origin), []).append((_norm_text(dest), str(dest_type), relation))
                links.setdefault(_norm_text(dest), []).append((_norm_text(origin), str(finding.get("from_type") or "unknown"), relation))
        elif "value" in finding:
            origin = _remember(finding["value"])
            for dest in _related_values(finding):
                _remember(dest)
                links.setdefault(_norm_text(origin), []).append((_norm_text(dest), str(dest_type), relation))
                links.setdefault(_norm_text(dest), []).append((_norm_text(origin), str(finding.get("type") or "unknown"), relation))
        else:
            raise ValidationError("cada achado precisa de 'value' ou de 'from'/'to'", field="findings")

    steps: list[dict] = [{"step": 0, "type": seed_type, "value": seed_value, "via": None, "relation": None}]
    visited = {_norm_text(seed_value)}
    queue: deque[str] = deque([_norm_text(seed_value)])
    while queue and len(steps) <= max_steps:
        current = queue.popleft()
        for dest_norm, dest_type, relation in links.get(current, []):
            if dest_norm in visited or len(steps) > max_steps:
                continue
            visited.add(dest_norm)
            queue.append(dest_norm)
            steps.append(
                {
                    "step": len(steps),
                    "type": dest_type,
                    "value": display.get(dest_norm, dest_norm),
                    "via": display.get(current, current),
                    "relation": relation,
                }
            )
    return steps[: max_steps + 1]


def fuzzy_duplicate_detect(values: list[str], threshold: float = 0.85) -> list[dict]:
    """Duplicados aproximados entre strings, com ``difflib``.

    Compara cada par (comparação sem diferenciar maiúsculas e espaços nas
    pontas) e devolve os pares com razão de similaridade maior ou igual ao
    ``threshold`` (padrão 0.85), ordenados pela razão decrescente. Os valores
    originais são devolvidos em ``a`` e ``b``.

    Saída: ``[{"a": "exemplo.com", "b": "exempl0.com", "ratio": 0.91}]``.
    """
    _require_list(values, "values")
    if not _is_number(threshold) or not 0.0 < float(threshold) <= 1.0:
        raise ValidationError("threshold deve estar entre 0 (exclusive) e 1", field="threshold")
    for value in values:
        _require_non_empty_str(value, "values")
    duplicates: list[dict] = []
    for index, first in enumerate(values):
        for second in values[index + 1:]:
            ratio = difflib.SequenceMatcher(None, _norm_text(first), _norm_text(second)).ratio()
            if ratio >= float(threshold):
                duplicates.append({"a": first, "b": second, "ratio": round(ratio, 4)})
    duplicates.sort(key=lambda item: (-item["ratio"], item["a"], item["b"]))
    return duplicates


def indicator_confidence(value: str, sources: list[dict]) -> dict:
    """Confiança de um indicador pelo número e pela qualidade das fontes.

    Cada fonte é um dict com ``reliability`` (0..1) ou ``quality``
    (``alta``/``media``/``baixa``); sem confiabilidade declarada, assume-se
    0.5. O ``score`` combina a confiabilidade média com a quantidade de
    fontes (o fator de quantidade satura em 3 fontes): ``média × (0.4 + 0.6
    × min(1, n/3))``. O ``level`` é ``alta`` (≥0.8), ``média`` (≥0.5),
    ``baixa`` (≥0.25) ou ``muito baixa``.

    Saída: ``{"value": ..., "score": 0.72, "level": "média", "sources": 2, "average_reliability": 0.9}``.
    """
    _require_non_empty_str(value, "value")
    _require_list(sources, "sources")
    reliabilities = [_source_reliability(source) for source in sources]
    if not reliabilities:
        return {"value": value, "score": 0.0, "level": "muito baixa", "sources": 0, "average_reliability": 0.0}
    average = sum(reliabilities) / len(reliabilities)
    count_factor = min(1.0, len(reliabilities) / 3)
    score = round(average * (0.4 + 0.6 * count_factor), 4)
    if score >= 0.8:
        level = "alta"
    elif score >= 0.5:
        level = "média"
    elif score >= 0.25:
        level = "baixa"
    else:
        level = "muito baixa"
    return {"value": value, "score": score, "level": level, "sources": len(sources), "average_reliability": round(average, 4)}


# ---------------------------------------------------------------------------
# Análise de grafos


def graph_degree_centrality(nodes: list, edges: list) -> dict[str, float]:
    """Centralidade de grau de cada nó: grau dividido por (n − 1).

    O grafo é tratado como não direcionado; arestas duplicadas contam uma
    só vez e auto-laços são ignorados. Com 0 ou 1 nó, a centralidade é 0.0
    para todos.
    """
    nodes, adjacency = _validate_nodes_edges(nodes, edges)
    total = len(nodes)
    if total <= 1:
        return {node: 0.0 for node in nodes}
    return {node: round(len(adjacency[node]) / (total - 1), 4) for node in nodes}


def graph_shortest_path(nodes: list, edges: list, a: str, b: str) -> list[str] | None:
    """Menor caminho (BFS) entre dois nós de um grafo não direcionado.

    Devolve a lista de nós do caminho, inclusive as pontas, ou ``None``
    quando não há caminho. Com ``a == b``, devolve ``[a]``.
    """
    nodes, adjacency = _validate_nodes_edges(nodes, edges)
    _require_non_empty_str(a, "a")
    _require_non_empty_str(b, "b")
    if a not in adjacency or b not in adjacency:
        raise ValidationError("os nós 'a' e 'b' devem estar em nodes", field="nodes")
    if a == b:
        return [a]
    parents: dict[str, str | None] = {a: None}
    queue: deque[str] = deque([a])
    while queue:
        current = queue.popleft()
        for neighbor in sorted(adjacency[current]):
            if neighbor in parents:
                continue
            parents[neighbor] = current
            if neighbor == b:
                path = [b]
                while parents[path[-1]] is not None:
                    path.append(parents[path[-1]])  # type: ignore[arg-type]
                return list(reversed(path))
            queue.append(neighbor)
    return None


def graph_communities_hint(nodes: list, edges: list) -> dict[str, int]:
    """Comunidades prováveis por propagação de rótulos (label propagation).

    Cada nó começa com o próprio nome como rótulo; em cada iteração, os nós
    (em ordem alfabética) adotam o rótulo mais frequente entre os vizinhos,
    desempatando pelo menor rótulo. O processo para quando nada muda (no
    máximo 100 iterações). Os rótulos finais são renumerados para
    ``0..k-1`` em ordem do menor membro de cada comunidade. Nós isolados
    formam a própria comunidade. É uma heurística, não uma partição exata.
    """
    nodes, adjacency = _validate_nodes_edges(nodes, edges)
    labels: dict[str, str] = {node: node for node in nodes}
    for _ in range(100):
        changed = False
        for node in sorted(nodes):
            neighbors = adjacency[node]
            if not neighbors:
                continue
            counts = Counter(labels[neighbor] for neighbor in neighbors)
            best_count = max(counts.values())
            best_label = min(label for label, count in counts.items() if count == best_count)
            if labels[node] != best_label:
                labels[node] = best_label
                changed = True
        if not changed:
            break
    groups: dict[str, list[str]] = {}
    for node in nodes:
        groups.setdefault(labels[node], []).append(node)
    ordered = sorted(groups.values(), key=lambda members: min(members))
    communities: dict[str, int] = {}
    for community_id, members in enumerate(ordered):
        for member in members:
            communities[member] = community_id
    return communities
