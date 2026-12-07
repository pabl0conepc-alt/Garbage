"""Correlação de eventos para threat hunting (grupo G, lote G02).

Liga eventos, hosts, usuários, sessões e indicadores em grafos e grupos
para revelar campanhas, linhagens de processo e cadeias causais — tudo
offline, sobre registros já coletados pelo operador.

Só biblioteca padrão. Nenhuma função faz requisição de rede. Os eventos
podem mencionar usuários e hosts do próprio ambiente monitorado; nada aqui
busca pessoas, perfis ou dados de terceiros.
"""

from __future__ import annotations

import math
from collections import defaultdict
from collections.abc import Iterable, Mapping, Sequence
from datetime import datetime, timezone
from typing import Any

from ..errors import ValidationError

__all__ = [
    "build_attack_graph",
    "link_events_by_session_id",
    "correlate_logon_to_process",
    "correlate_dns_to_connection",
    "correlate_file_write_to_execution",
    "find_common_ancestor_process",
    "trace_process_lineage",
    "cluster_events_by_host_day",
    "cluster_alerts_by_entity",
    "find_shared_infrastructure",
    "correlate_incidents_by_indicator",
    "build_entity_relationship_graph",
    "score_event_correlation_strength",
    "find_causal_predecessors",
    "find_downstream_effects",
    "detect_multi_host_campaign",
    "group_events_by_campaign",
    "link_alert_to_hunt_session",
    "merge_overlapping_alerts",
    "deduplicate_correlated_findings",
]

_MAX_ITEMS = 10_000


# ---------------------------------------------------------------------------
# Validação e utilitários
# ---------------------------------------------------------------------------

def _events(value: Any, name: str = "events") -> list[dict[str, Any]]:
    """Valida uma coleção de eventos (mapeamentos) e devolve cópias rasas."""
    if isinstance(value, (str, bytes, Mapping)) or not isinstance(value, Iterable):
        raise ValidationError(f"{name} must be a sequence of mappings")
    out = [dict(item) for item in value]
    for item in out:
        if not isinstance(item, Mapping):
            raise ValidationError(f"each entry of {name} must be a mapping")
    if len(out) > _MAX_ITEMS:
        raise ValidationError(f"{name} exceeds the {_MAX_ITEMS} item limit")
    return out


def _timestamp(value: Any, field: str = "timestamp") -> float:
    """Converte um carimbo ISO 8601 ou época em segundos para época (float)."""
    if isinstance(value, bool):
        raise ValidationError(f"{field} must be an ISO 8601 string or epoch seconds")
    if isinstance(value, (int, float)):
        if isinstance(value, float) and (math.isnan(value) or math.isinf(value)):
            raise ValidationError(f"{field} must be a finite number")
        return float(value)
    if isinstance(value, str):
        try:
            moment = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError as exc:
            raise ValidationError(f"{field} must be ISO 8601") from exc
        if moment.tzinfo is None:
            moment = moment.replace(tzinfo=timezone.utc)
        return moment.timestamp()
    raise ValidationError(f"{field} must be an ISO 8601 string or epoch seconds")


def _event_time(event: Mapping[str, Any]) -> float:
    for field in ("timestamp", "ts", "time", "observed_at"):
        if field in event:
            return _timestamp(event[field], field)
    raise ValidationError("event needs a timestamp field")


def _text(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value:
        raise ValidationError(f"{field} must be a non-empty string")
    return value


def _event_id(event: Mapping[str, Any], index: int) -> str:
    value = event.get("id", event.get("event_id"))
    return str(value) if value is not None else f"event-{index}"


def _positive_number(value: Any, field: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValidationError(f"{field} must be a number")
    if value <= 0:
        raise ValidationError(f"{field} must be positive")
    return float(value)


# ---------------------------------------------------------------------------
# Grafo e agrupamento
# ---------------------------------------------------------------------------

def build_attack_graph(events: Any) -> dict[str, Any]:
    """Monta grafo de ataque ligando eventos, hosts, usuários e indicadores.

    Cada evento vira um nó ligado ao seu host, ao seu usuário e a cada
    indicador que carrega (campos ``indicators`` ou ``indicator``).
    """
    items = _events(events)
    nodes: dict[str, dict[str, Any]] = {}
    edges: list[dict[str, Any]] = []

    def add_node(node_id: str, kind: str, label: str) -> None:
        nodes.setdefault(node_id, {"id": node_id, "kind": kind, "label": label})

    def add_edge(source: str, target: str, relation: str) -> None:
        edge = {"source": source, "target": target, "relation": relation}
        if edge not in edges:
            edges.append(edge)

    for index, event in enumerate(items):
        event_id = f"event:{_event_id(event, index)}"
        add_node(event_id, "event", str(event.get("type", event.get("event_type", "event"))))
        host = event.get("host")
        if isinstance(host, str) and host:
            add_node(f"host:{host}", "host", host)
            add_edge(event_id, f"host:{host}", "on_host")
        user = event.get("user")
        if isinstance(user, str) and user:
            add_node(f"user:{user}", "user", user)
            add_edge(event_id, f"user:{user}", "by_user")
        indicators: list[Any] = []
        raw = event.get("indicators", event.get("indicator"))
        if isinstance(raw, (list, tuple)):
            indicators = list(raw)
        elif isinstance(raw, str) and raw:
            indicators = [raw]
        for indicator in indicators:
            text = str(indicator)
            if not text:
                continue
            add_node(f"indicator:{text}", "indicator", text)
            add_edge(event_id, f"indicator:{text}", "involves")
    return {
        "nodes": [nodes[key] for key in sorted(nodes)],
        "edges": edges,
        "node_count": len(nodes),
        "edge_count": len(edges),
    }


def link_events_by_session_id(events: Any) -> list[dict[str, Any]]:
    """Agrupa eventos que compartilham o mesmo identificador de sessão."""
    items = _events(events)
    groups: dict[str, list[str]] = defaultdict(list)
    hosts: dict[str, set[str]] = defaultdict(set)
    for index, event in enumerate(items):
        session = event.get("session_id")
        if not isinstance(session, str) or not session:
            continue
        groups[session].append(_event_id(event, index))
        host = event.get("host")
        if isinstance(host, str) and host:
            hosts[session].add(host)
    return [
        {
            "session_id": session,
            "event_ids": ids,
            "count": len(ids),
            "hosts": sorted(hosts[session]),
        }
        for session, ids in sorted(groups.items())
    ]


def correlate_logon_to_process(
    logons: Any,
    processes: Any,
    *,
    window_seconds: float = 300,
) -> list[dict[str, Any]]:
    """Liga logons aos processos iniciados na mesma sessão.

    A ligação preferida é pelo ``session_id``; sem sessão em comum, aceita
    mesmo host e mesmo usuário com o processo iniciado até
    ``window_seconds`` depois do logon.
    """
    window = _positive_number(window_seconds, "window_seconds")
    logon_list = _events(logons, "logons")
    process_list = _events(processes, "processes")
    links: list[dict[str, Any]] = []
    for logon_index, logon in enumerate(logon_list):
        logon_time = _event_time(logon)
        logon_id = _event_id(logon, logon_index)
        for proc_index, proc in enumerate(process_list):
            proc_time = _event_time(proc)
            delta = proc_time - logon_time
            if delta < 0 or delta > window:
                continue
            match: str | None = None
            session_logon = logon.get("session_id")
            session_proc = proc.get("session_id")
            if (
                isinstance(session_logon, str) and session_logon
                and session_logon == session_proc
            ):
                match = "session"
            elif (
                logon.get("host") and logon.get("host") == proc.get("host")
                and logon.get("user") and logon.get("user") == proc.get("user")
            ):
                match = "host_time"
            if match:
                links.append({
                    "logon_id": logon_id,
                    "process_id": _event_id(proc, proc_index),
                    "match": match,
                    "delta_seconds": delta,
                })
    return links


def correlate_dns_to_connection(
    queries: Any,
    connections: Any,
    *,
    window_seconds: float = 60,
) -> list[dict[str, Any]]:
    """Liga consultas DNS às conexões de rede subsequentes.

    Uma conexão casa com uma consulta quando o destino da conexão é o
    domínio consultado e a conexão começa até ``window_seconds`` depois
    da consulta.
    """
    window = _positive_number(window_seconds, "window_seconds")
    query_list = _events(queries, "queries")
    conn_list = _events(connections, "connections")
    links: list[dict[str, Any]] = []
    for query_index, query in enumerate(query_list):
        domain = query.get("domain")
        if not isinstance(domain, str) or not domain:
            raise ValidationError("each query needs a non-empty domain")
        query_time = _event_time(query)
        for conn_index, conn in enumerate(conn_list):
            destination = conn.get("domain", conn.get("dst_domain", conn.get("dst_ip")))
            if destination != domain:
                continue
            conn_time = _event_time(conn)
            delta = conn_time - query_time
            if 0 <= delta <= window:
                links.append({
                    "query_id": _event_id(query, query_index),
                    "connection_id": _event_id(conn, conn_index),
                    "domain": domain,
                    "delta_seconds": delta,
                })
    return links


def correlate_file_write_to_execution(
    writes: Any,
    executions: Any,
    *,
    window_seconds: float = 3600,
) -> list[dict[str, Any]]:
    """Liga escrita de arquivo à sua execução posterior no mesmo host.

    Casa pelo caminho do arquivo (``path``) e exige a execução depois da
    escrita, dentro de ``window_seconds``.
    """
    window = _positive_number(window_seconds, "window_seconds")
    write_list = _events(writes, "writes")
    exec_list = _events(executions, "executions")
    links: list[dict[str, Any]] = []
    for write_index, write in enumerate(write_list):
        path = write.get("path")
        if not isinstance(path, str) or not path:
            raise ValidationError("each write needs a non-empty path")
        write_time = _event_time(write)
        for exec_index, execution in enumerate(exec_list):
            if execution.get("path") != path:
                continue
            if write.get("host") and write.get("host") != execution.get("host"):
                continue
            delta = _event_time(execution) - write_time
            if 0 <= delta <= window:
                links.append({
                    "write_id": _event_id(write, write_index),
                    "execution_id": _event_id(execution, exec_index),
                    "path": path,
                    "delta_seconds": delta,
                })
    return links


# ---------------------------------------------------------------------------
# Árvore de processos
# ---------------------------------------------------------------------------

def _process_parents(processes: Any) -> dict[Any, Any]:
    """Normaliza processos (lista de mapeamentos ou mapeamento pid->ppid) para {pid: ppid}."""
    if isinstance(processes, Mapping):
        parents = dict(processes)
    elif isinstance(processes, Iterable) and not isinstance(processes, (str, bytes)):
        parents = {}
        for proc in processes:
            if not isinstance(proc, Mapping):
                raise ValidationError("each process must be a mapping")
            pid = proc.get("pid")
            if pid is None:
                raise ValidationError("each process needs a pid")
            parents[pid] = proc.get("ppid")
    else:
        raise ValidationError("processes must be a mapping or a sequence of mappings")
    if len(parents) > _MAX_ITEMS:
        raise ValidationError(f"processes exceeds the {_MAX_ITEMS} item limit")
    return parents


def _ancestors(pid: Any, parents: dict[Any, Any]) -> list[Any]:
    """Cadeia de ancestrais de ``pid`` (do pai até a raiz), sem ciclos."""
    chain: list[Any] = []
    seen: set[Any] = {pid}
    current = parents.get(pid)
    while current is not None and current not in seen:
        seen.add(current)
        chain.append(current)
        current = parents.get(current)
    return chain


def find_common_ancestor_process(pid_a: Any, pid_b: Any, processes: Any) -> Any:
    """Encontra o ancestral comum de dois processos suspeitos.

    Devolve o pid do ancestral comum mais próximo, ou ``None`` quando as
    linhagens não se cruzam.
    """
    parents = _process_parents(processes)
    if pid_a not in parents:
        raise ValidationError("pid_a is not in processes")
    if pid_b not in parents:
        raise ValidationError("pid_b is not in processes")
    ancestors_b = set(_ancestors(pid_b, parents))
    for ancestor in _ancestors(pid_a, parents):
        if ancestor in ancestors_b:
            return ancestor
    return None


def trace_process_lineage(pid: Any, processes: Any) -> list[Any]:
    """Traça a linhagem completa de um processo até o processo inicial.

    Devolve a lista de pids do processo dado até a raiz, na ordem.
    """
    parents = _process_parents(processes)
    if pid not in parents:
        raise ValidationError("pid is not in processes")
    lineage = [pid]
    seen = {pid}
    current = parents.get(pid)
    while current is not None and current not in seen:
        seen.add(current)
        lineage.append(current)
        current = parents.get(current)
    return lineage


# ---------------------------------------------------------------------------
# Agrupamento e infraestrutura compartilhada
# ---------------------------------------------------------------------------

def cluster_events_by_host_day(events: Any) -> list[dict[str, Any]]:
    """Agrupa eventos por host e dia para revelar campanhas concentradas."""
    items = _events(events)
    groups: dict[tuple[str, str], list[str]] = defaultdict(list)
    for index, event in enumerate(items):
        host = event.get("host")
        if not isinstance(host, str) or not host:
            raise ValidationError("each event needs a non-empty host")
        moment = datetime.fromtimestamp(_event_time(event), tz=timezone.utc)
        groups[(host, moment.date().isoformat())].append(_event_id(event, index))
    return [
        {"host": host, "day": day, "count": len(ids), "event_ids": ids}
        for (host, day), ids in sorted(groups.items())
    ]


def cluster_alerts_by_entity(
    alerts: Any,
    *,
    entity_field: str = "entity",
) -> list[dict[str, Any]]:
    """Agrupa alertas pela entidade comum (usuário, host ou indicador)."""
    items = _events(alerts, "alerts")
    if not isinstance(entity_field, str) or not entity_field:
        raise ValidationError("entity_field must be a non-empty string")
    groups: dict[str, dict[str, Any]] = {}
    for index, alert in enumerate(items):
        entity = alert.get(entity_field)
        if entity is None:
            continue
        key = str(entity)
        group = groups.setdefault(key, {"entity": key, "alert_ids": [], "severities": []})
        group["alert_ids"].append(_event_id(alert, index))
        severity = alert.get("severity")
        if isinstance(severity, str) and severity:
            group["severities"].append(severity)
    return [
        {"entity": group["entity"], "count": len(group["alert_ids"]),
         "alert_ids": group["alert_ids"], "severities": group["severities"]}
        for group in sorted(groups.values(), key=lambda g: g["entity"])
    ]


def find_shared_infrastructure(
    events: Any,
    *,
    fields: Sequence[str] = ("dst_ip", "domain"),
) -> list[dict[str, Any]]:
    """Encontra infraestrutura (IP, domínio) compartilhada por eventos distintos."""
    items = _events(events)
    if isinstance(fields, (str, bytes)) or not isinstance(fields, Iterable):
        raise ValidationError("fields must be a sequence of field names")
    field_list = list(fields)
    if not field_list or any(not isinstance(f, str) or not f for f in field_list):
        raise ValidationError("fields must contain non-empty strings")
    shared: list[dict[str, Any]] = []
    for field in field_list:
        by_value: dict[str, dict[str, Any]] = defaultdict(
            lambda: {"event_ids": [], "hosts": set()}
        )
        for index, event in enumerate(items):
            value = event.get(field)
            if not isinstance(value, str) or not value:
                continue
            bucket = by_value[value]
            bucket["event_ids"].append(_event_id(event, index))
            host = event.get("host")
            if isinstance(host, str) and host:
                bucket["hosts"].add(host)
        for value in sorted(by_value):
            bucket = by_value[value]
            if len(bucket["event_ids"]) >= 2:
                shared.append({
                    "field": field,
                    "value": value,
                    "count": len(bucket["event_ids"]),
                    "event_ids": bucket["event_ids"],
                    "hosts": sorted(bucket["hosts"]),
                })
    return shared


def correlate_incidents_by_indicator(incidents: Any) -> list[dict[str, Any]]:
    """Liga incidentes diferentes que compartilham indicadores."""
    items = _events(incidents, "incidents")
    parsed: list[tuple[str, set[str]]] = []
    for index, incident in enumerate(items):
        raw = incident.get("indicators", incident.get("indicator"))
        if isinstance(raw, (list, tuple, set)):
            indicators = {str(v) for v in raw if str(v)}
        elif isinstance(raw, str) and raw:
            indicators = {raw}
        else:
            indicators = set()
        parsed.append((_event_id(incident, index), indicators))
    links: list[dict[str, Any]] = []
    for i in range(len(parsed)):
        for j in range(i + 1, len(parsed)):
            shared = parsed[i][1] & parsed[j][1]
            if shared:
                links.append({
                    "incident_a": parsed[i][0],
                    "incident_b": parsed[j][0],
                    "shared_indicators": sorted(shared),
                    "shared_count": len(shared),
                })
    return links


def build_entity_relationship_graph(
    entities: Any,
    relationships: Any,
) -> dict[str, Any]:
    """Monta grafo de relacionamentos entre entidades do caso.

    ``entities`` traz ``id`` e ``kind``; ``relationships`` traz ``source``,
    ``target`` e ``relation``. Pontas desconhecidas são rejeitadas.
    """
    entity_list = _events(entities, "entities")
    rel_list = _events(relationships, "relationships")
    nodes: dict[str, dict[str, Any]] = {}
    for entity in entity_list:
        entity_id = _text(entity.get("id"), "entity id")
        nodes[entity_id] = {
            "id": entity_id,
            "kind": str(entity.get("kind", "entity")),
            "label": str(entity.get("label", entity_id)),
        }
    edges: list[dict[str, Any]] = []
    for rel in rel_list:
        source = _text(rel.get("source"), "relationship source")
        target = _text(rel.get("target"), "relationship target")
        relation = _text(rel.get("relation"), "relationship relation")
        if source not in nodes:
            raise ValidationError(f"unknown relationship source: {source}")
        if target not in nodes:
            raise ValidationError(f"unknown relationship target: {target}")
        edges.append({"source": source, "target": target, "relation": relation})
    return {
        "nodes": [nodes[key] for key in sorted(nodes)],
        "edges": edges,
        "node_count": len(nodes),
        "edge_count": len(edges),
    }


# ---------------------------------------------------------------------------
# Força de correlação e causalidade
# ---------------------------------------------------------------------------

def score_event_correlation_strength(
    event_a: Any,
    event_b: Any,
    *,
    time_window_seconds: float = 300,
) -> dict[str, Any]:
    """Pontua a força da correlação entre dois eventos (tempo, entidade, fonte).

    O escore vai de 0 a 1 e soma: mesmo host (0.3), mesmo usuário (0.25),
    mesma sessão (0.3), proximidade no tempo (até 0.15) e indicador
    compartilhado (0.2), limitado a 1.
    """
    window = _positive_number(time_window_seconds, "time_window_seconds")
    if not isinstance(event_a, Mapping) or not isinstance(event_b, Mapping):
        raise ValidationError("both events must be mappings")
    score = 0.0
    factors: list[str] = []
    if event_a.get("host") and event_a.get("host") == event_b.get("host"):
        score += 0.3
        factors.append("same_host")
    if event_a.get("user") and event_a.get("user") == event_b.get("user"):
        score += 0.25
        factors.append("same_user")
    if event_a.get("session_id") and event_a.get("session_id") == event_b.get("session_id"):
        score += 0.3
        factors.append("same_session")
    time_a = _event_time(event_a)
    time_b = _event_time(event_b)
    delta = abs(time_a - time_b)
    if delta <= window:
        score += 0.15 * (1 - delta / window)
        factors.append("close_in_time")
    indicators_a = set(event_a.get("indicators", []) or [])
    indicators_b = set(event_b.get("indicators", []) or [])
    shared = {str(v) for v in indicators_a} & {str(v) for v in indicators_b}
    if shared:
        score += 0.2
        factors.append("shared_indicator")
    return {
        "score": round(min(1.0, score), 4),
        "factors": factors,
        "shared_indicators": sorted(shared),
        "delta_seconds": delta,
    }


def _related_events(
    target: Mapping[str, Any],
    events: list[dict[str, Any]],
    *,
    window_seconds: float,
    before: bool,
) -> list[dict[str, Any]]:
    target_time = _event_time(target)
    target_host = target.get("host")
    target_user = target.get("user")
    target_session = target.get("session_id")
    target_indicators = {str(v) for v in (target.get("indicators") or [])}
    found: list[dict[str, Any]] = []
    for index, event in enumerate(events):
        moment = _event_time(event)
        delta = target_time - moment if before else moment - target_time
        if delta < 0 or delta > window_seconds:
            continue
        reasons: list[str] = []
        if target_host and event.get("host") == target_host:
            reasons.append("same_host")
        if target_user and event.get("user") == target_user:
            reasons.append("same_user")
        if target_session and event.get("session_id") == target_session:
            reasons.append("same_session")
        shared = target_indicators & {str(v) for v in (event.get("indicators") or [])}
        if shared:
            reasons.append("shared_indicator")
        if reasons:
            found.append({
                "event_id": _event_id(event, index),
                "delta_seconds": delta,
                "reasons": reasons,
                "shared_indicators": sorted(shared),
            })
    found.sort(key=lambda item: item["delta_seconds"])
    return found


def find_causal_predecessors(
    target: Any,
    events: Any,
    *,
    window_seconds: float = 3600,
) -> list[dict[str, Any]]:
    """Encontra eventos que precedem e podem explicar um evento-alvo.

    Considera eventos até ``window_seconds`` antes do alvo que compartilhem
    host, usuário, sessão ou indicador com ele.
    """
    window = _positive_number(window_seconds, "window_seconds")
    if not isinstance(target, Mapping):
        raise ValidationError("target must be a mapping")
    return _related_events(target, _events(events), window_seconds=window, before=True)


def find_downstream_effects(
    target: Any,
    events: Any,
    *,
    window_seconds: float = 3600,
) -> list[dict[str, Any]]:
    """Encontra eventos posteriores possivelmente causados por um evento-alvo."""
    window = _positive_number(window_seconds, "window_seconds")
    if not isinstance(target, Mapping):
        raise ValidationError("target must be a mapping")
    return _related_events(target, _events(events), window_seconds=window, before=False)


# ---------------------------------------------------------------------------
# Campanhas, alertas e deduplicação
# ---------------------------------------------------------------------------

def detect_multi_host_campaign(
    events: Any,
    *,
    min_hosts: int = 3,
    pattern_field: str = "type",
) -> list[dict[str, Any]]:
    """Sinaliza campanha que atinge vários hosts com o mesmo padrão.

    Agrupa eventos pelo valor de ``pattern_field`` e sinaliza os padrões
    vistos em ao menos ``min_hosts`` hosts distintos.
    """
    items = _events(events)
    if min_hosts < 2:
        raise ValidationError("min_hosts must be at least 2")
    if not isinstance(pattern_field, str) or not pattern_field:
        raise ValidationError("pattern_field must be a non-empty string")
    groups: dict[str, dict[str, Any]] = defaultdict(
        lambda: {"hosts": set(), "event_ids": []}
    )
    for index, event in enumerate(items):
        pattern = event.get(pattern_field)
        if pattern is None:
            continue
        key = str(pattern)
        groups[key]["event_ids"].append(_event_id(event, index))
        host = event.get("host")
        if isinstance(host, str) and host:
            groups[key]["hosts"].add(host)
    return [
        {
            "pattern": pattern,
            "hosts": sorted(group["hosts"]),
            "host_count": len(group["hosts"]),
            "count": len(group["event_ids"]),
            "event_ids": group["event_ids"],
        }
        for pattern, group in sorted(groups.items())
        if len(group["hosts"]) >= min_hosts
    ]


def group_events_by_campaign(
    events: Any,
    *,
    window_seconds: float = 3600,
    pattern_field: str = "type",
) -> list[dict[str, Any]]:
    """Agrupa eventos em campanhas prováveis por padrão e janela.

    Dentro de cada padrão, uma nova campanha começa quando o intervalo
    entre eventos consecutivos passa de ``window_seconds``.
    """
    window = _positive_number(window_seconds, "window_seconds")
    items = _events(events)
    if not isinstance(pattern_field, str) or not pattern_field:
        raise ValidationError("pattern_field must be a non-empty string")
    by_pattern: dict[str, list[tuple[float, str, str | None]]] = defaultdict(list)
    for index, event in enumerate(items):
        pattern = event.get(pattern_field)
        if pattern is None:
            continue
        host = event.get("host")
        by_pattern[str(pattern)].append((
            _event_time(event),
            _event_id(event, index),
            host if isinstance(host, str) else None,
        ))
    campaigns: list[dict[str, Any]] = []
    for pattern in sorted(by_pattern):
        ordered = sorted(by_pattern[pattern])
        groups: list[list[tuple[float, str, str | None]]] = [[ordered[0]]]
        for entry in ordered[1:]:
            if entry[0] - groups[-1][-1][0] > window:
                groups.append([entry])
            else:
                groups[-1].append(entry)
        for number, group in enumerate(groups, start=1):
            hosts = sorted({host for _, _, host in group if host})
            campaigns.append({
                "campaign_id": f"{pattern}-{number}",
                "pattern": pattern,
                "start": group[0][0],
                "end": group[-1][0],
                "hosts": hosts,
                "count": len(group),
                "event_ids": [event_id for _, event_id, _ in group],
            })
    return campaigns


def link_alert_to_hunt_session(alert: Any, session: Any) -> dict[str, Any]:
    """Liga um alerta à sessão de hunting que o investigou.

    Devolve o registro de ligação com os identificadores dos dois lados;
    nada é persistido aqui — a ligação é um dado para o registro do caso.
    """
    if not isinstance(alert, Mapping):
        raise ValidationError("alert must be a mapping")
    if not isinstance(session, Mapping):
        raise ValidationError("session must be a mapping")
    alert_id = _text(alert.get("id", alert.get("alert_id")), "alert id")
    session_id = _text(session.get("id", session.get("session_id")), "session id")
    return {
        "alert_id": alert_id,
        "session_id": session_id,
        "session_name": str(session.get("name", session_id)),
        "alert_title": str(alert.get("title", alert_id)),
        "linked": True,
    }


def merge_overlapping_alerts(
    alerts: Any,
    *,
    window_seconds: float = 3600,
) -> list[dict[str, Any]]:
    """Funde alertas sobrepostos no mesmo incidente provável.

    Alertas com a mesma entidade (campo ``entity`` ou ``host``) cujas
    janelas de tempo se sobrepõem (ou distam até ``window_seconds``)
    viram um único grupo.
    """
    window = _positive_number(window_seconds, "window_seconds")
    items = _events(alerts, "alerts")
    parsed: list[dict[str, Any]] = []
    for index, alert in enumerate(items):
        entity = alert.get("entity", alert.get("host"))
        if not isinstance(entity, str) or not entity:
            raise ValidationError("each alert needs an entity or host")
        parsed.append({
            "id": _event_id(alert, index),
            "entity": entity,
            "time": _event_time(alert),
            "severity": str(alert.get("severity", "")),
        })
    parsed.sort(key=lambda item: (item["entity"], item["time"]))
    groups: list[dict[str, Any]] = []
    for alert in parsed:
        if (
            groups
            and groups[-1]["entity"] == alert["entity"]
            and alert["time"] - groups[-1]["end"] <= window
        ):
            group = groups[-1]
            group["alert_ids"].append(alert["id"])
            group["end"] = max(group["end"], alert["time"])
            if alert["severity"]:
                group["severities"].append(alert["severity"])
        else:
            groups.append({
                "entity": alert["entity"],
                "alert_ids": [alert["id"]],
                "start": alert["time"],
                "end": alert["time"],
                "severities": [alert["severity"]] if alert["severity"] else [],
            })
    for group in groups:
        group["count"] = len(group["alert_ids"])
    return groups


def deduplicate_correlated_findings(findings: Any) -> list[dict[str, Any]]:
    """Remove achados duplicados gerados por correlações diferentes.

    A chave de duplicata é (``type``, ``value``) quando presente; sem esses
    campos, usa a representação ordenada de todo o achado. A primeira
    ocorrência é mantida, na ordem original.
    """
    items = _events(findings, "findings")
    seen: set[Any] = set()
    unique: list[dict[str, Any]] = []
    for finding in items:
        if "type" in finding or "value" in finding:
            key = (str(finding.get("type", "")), str(finding.get("value", "")))
        else:
            key = tuple(sorted((str(k), str(v)) for k, v in finding.items()))
        if key in seen:
            continue
        seen.add(key)
        unique.append(finding)
    return unique
