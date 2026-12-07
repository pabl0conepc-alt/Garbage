"""Linhas de base comportamentais e detecção de deriva — lote G01 (grupo G).

Construção de linhas de base por usuário, host, processo e rede,
comparação de logons com a base, desvio de local e de horário, análise
de grupo de pares, mudança de papel, pontuação de deriva, janela
deslizante, expiração e versionamento de bases, além de detecção de
deriva de configuração, software, contas, firewall e GPO, com resumo
priorizado dos achados.

Tudo é offline e só biblioteca padrão: as entradas são eventos e
inventários já fornecidos pelo operador, coletados em hosts sob sua
responsabilidade. Nenhuma função faz requisição de rede, executa
conteúdo ou escreve em disco, e as entradas nunca são mutadas.

Limitação LGPD: este módulo só processa telemetria já coletada pelo
próprio operador. Nada aqui busca dados pessoais de terceiros, nada
sai do host e nada serve para doxxing.
"""

from __future__ import annotations

import copy
import math
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any

from ..errors import ValidationError

__all__ = [
    "build_user_behavior_baseline",
    "build_host_behavior_baseline",
    "build_process_baseline",
    "build_network_baseline_profile",
    "compare_logon_baseline",
    "detect_new_logon_location",
    "detect_unusual_working_hours",
    "detect_peer_group_deviation",
    "build_peer_group_profile",
    "detect_role_change_anomaly",
    "track_baseline_drift_score",
    "refresh_baseline_window",
    "expire_old_baseline",
    "compare_baseline_versions",
    "detect_config_drift_events",
    "detect_software_inventory_drift",
    "detect_account_inventory_drift",
    "detect_firewall_rule_drift",
    "detect_gpo_drift",
    "summarize_drift_findings",
]

_MAX_ITEMS = 10000


def _require_str(value: Any, field: str) -> str:
    """Valida que o valor é uma string não vazia e devolve sem espaços nas bordas."""
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"{field} precisa ser uma string não vazia")
    return value.strip()


def _require_list(value: Any, field: str) -> list[Any]:
    """Valida que o valor é uma lista dentro do limite de tamanho."""
    if not isinstance(value, list):
        raise ValidationError(f"{field} precisa ser uma lista")
    if len(value) > _MAX_ITEMS:
        raise ValidationError(f"{field} excede o limite de {_MAX_ITEMS} itens")
    return value


def _require_dict(value: Any, field: str) -> dict[str, Any]:
    """Valida que o valor é um dict."""
    if not isinstance(value, dict):
        raise ValidationError(f"{field} precisa ser um dict")
    return value


def _parse_ts(value: Any, field: str) -> datetime:
    """Converte string ISO 8601 (com ou sem 'Z') ou datetime em datetime com tz."""
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, str) and value.strip():
        try:
            parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
        except ValueError:
            raise ValidationError(f"{field} não é um timestamp ISO 8601 válido: {value!r}") from None
    else:
        raise ValidationError(f"{field} precisa ser um timestamp ISO 8601")
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def _event_ts(event: dict[str, Any]) -> datetime | None:
    """Extrai o timestamp de um evento, ou None se ausente/inválido."""
    for field in ("timestamp", "time", "seen_at", "created_at", "started_at", "first_seen"):
        if event.get(field):
            try:
                return _parse_ts(event[field], field)
            except ValidationError:
                return None
    return None


def _iso(value: datetime) -> str:
    """Formata datetime como ISO 8601 com 'Z'."""
    return value.isoformat().replace("+00:00", "Z")


def _mean(values: list[float]) -> float:
    """Média de uma lista, ou 0.0 quando vazia."""
    return sum(values) / len(values) if values else 0.0


def _std(values: list[float]) -> float:
    """Desvio padrão populacional de uma lista, ou 0.0 quando vazia."""
    if not values:
        return 0.0
    mean = _mean(values)
    return math.sqrt(sum((v - mean) ** 2 for v in values) / len(values))


def _span_days(stamps: list[datetime]) -> float:
    """Número de dias cobertos pelos timestamps (mínimo 1)."""
    if not stamps:
        return 1.0
    span = (max(stamps) - min(stamps)).total_seconds() / 86400
    return max(span, 1.0)


def _sorted_unique(values: list[Any]) -> list[str]:
    """Devolve os valores únicos como strings ordenadas."""
    return sorted({str(v) for v in values if v is not None})


def _hour_of(event: dict[str, Any]) -> int | None:
    """Hora do dia de um evento, ou None sem timestamp válido."""
    stamp = _event_ts(event)
    return stamp.hour if stamp is not None else None


# ---------------------------------------------------------------------------
# Construção de linhas de base
# ---------------------------------------------------------------------------


def build_user_behavior_baseline(events: list[dict[str, Any]], user: str) -> dict[str, Any]:
    """Constrói linha de base de comportamento por usuário (logon, hosts, volume).

    Resume os eventos do usuário: horas habituais de logon, hosts e
    locais usados, papéis/grupos, contagem de logons e volume de dados
    (média e desvio por evento), além da janela observada.
    """
    target = _require_str(user, "user")
    mine = []
    for event in _require_list(events, "events"):
        _require_dict(event, "event")
        if target in [str(event.get(f)) for f in ("user", "username") if event.get(f) is not None]:
            mine.append(event)
    if not mine:
        raise ValidationError(f"nenhum evento encontrado para o usuário {target!r}")
    stamps = [s for s in (_event_ts(e) for e in mine) if s is not None]
    hours = sorted({_hour_of(e) for e in mine if _hour_of(e) is not None})
    volumes = [float(e["bytes"]) for e in mine
               if isinstance(e.get("bytes"), (int, float)) and not isinstance(e.get("bytes"), bool)]
    logon_count = sum(1 for e in mine if "logon" in str(e.get("type") or e.get("event_type") or "").lower())
    days = _span_days(stamps)
    return {
        "user": target,
        "event_count": len(mine),
        "logon_count": logon_count,
        "logons_per_day": round(logon_count / days, 2),
        "logon_hours": hours,
        "working_hours": {"start": min(hours), "end": max(hours) + 1} if hours else None,
        "hosts": _sorted_unique([e.get("host") or e.get("hostname") for e in mine]),
        "locations": _sorted_unique([e.get("location") or e.get("city") for e in mine]),
        "roles": _sorted_unique([r for e in mine for r in (e.get("roles") or e.get("groups") or [])]),
        "event_types": _sorted_unique([e.get("type") or e.get("event_type") for e in mine]),
        "total_bytes": sum(volumes),
        "avg_bytes_per_event": round(_mean(volumes), 2),
        "std_bytes_per_event": round(_std(volumes), 2),
        "first_seen": _iso(min(stamps)) if stamps else None,
        "last_seen": _iso(max(stamps)) if stamps else None,
        "window_days": round(days, 2),
    }


def build_host_behavior_baseline(events: list[dict[str, Any]], host: str) -> dict[str, Any]:
    """Constrói linha de base de comportamento por host (processos, rede).

    Resume os eventos do host: processos e usuários habituais, destinos
    de rede, portas, contagem de eventos por dia e janela observada.
    """
    target = _require_str(host, "host")
    mine = []
    for event in _require_list(events, "events"):
        _require_dict(event, "event")
        if target in [str(event.get(f)) for f in ("host", "hostname") if event.get(f) is not None]:
            mine.append(event)
    if not mine:
        raise ValidationError(f"nenhum evento encontrado para o host {target!r}")
    stamps = [s for s in (_event_ts(e) for e in mine) if s is not None]
    days = _span_days(stamps)
    return {
        "host": target,
        "event_count": len(mine),
        "events_per_day": round(len(mine) / days, 2),
        "processes": _sorted_unique([e.get("process_name") or e.get("name") for e in mine]),
        "users": _sorted_unique([e.get("user") or e.get("username") for e in mine]),
        "destinations": _sorted_unique([e.get("dst") or e.get("destination") or e.get("dst_ip") for e in mine]),
        "ports": sorted({int(e["port"]) for e in mine
                         if isinstance(e.get("port"), int) and not isinstance(e.get("port"), bool)}),
        "event_types": _sorted_unique([e.get("type") or e.get("event_type") for e in mine]),
        "first_seen": _iso(min(stamps)) if stamps else None,
        "last_seen": _iso(max(stamps)) if stamps else None,
        "window_days": round(days, 2),
    }


def build_process_baseline(executions: list[dict[str, Any]], host: str) -> dict[str, Any]:
    """Constrói linha de base de processos habitualmente executados por host.

    Conta execuções por nome de processo, com usuários, primeira e última
    ocorrência de cada um.
    """
    target = _require_str(host, "host")
    mine = []
    for execution in _require_list(executions, "executions"):
        _require_dict(execution, "execution")
        if target in [str(execution.get(f)) for f in ("host", "hostname") if execution.get(f) is not None]:
            mine.append(execution)
    if not mine:
        raise ValidationError(f"nenhuma execução encontrada para o host {target!r}")
    by_name: dict[str, dict[str, Any]] = {}
    for execution in mine:
        name = str(execution.get("process_name") or execution.get("name") or "desconhecido")
        bucket = by_name.setdefault(name, {"count": 0, "users": set(), "first_seen": None, "last_seen": None})
        bucket["count"] += 1
        user = execution.get("user") or execution.get("username")
        if user:
            bucket["users"].add(str(user))
        stamp = _event_ts(execution)
        if stamp is not None:
            iso = _iso(stamp)
            if bucket["first_seen"] is None or iso < bucket["first_seen"]:
                bucket["first_seen"] = iso
            if bucket["last_seen"] is None or iso > bucket["last_seen"]:
                bucket["last_seen"] = iso
    processes = {}
    for name in sorted(by_name):
        bucket = by_name[name]
        processes[name] = {"count": bucket["count"], "users": sorted(bucket["users"]),
                           "first_seen": bucket["first_seen"], "last_seen": bucket["last_seen"]}
    return {"host": target, "total_executions": len(mine),
            "distinct_processes": len(processes), "processes": processes}


def build_network_baseline_profile(flows: list[dict[str, Any]], host: str) -> dict[str, Any]:
    """Constrói perfil de linha de base de tráfego por host e destino.

    Agrupa fluxos por destino (IP/domínio), com contagem, bytes totais e
    portas observadas, além de totais e médias do host.
    """
    target = _require_str(host, "host")
    mine = []
    for flow in _require_list(flows, "flows"):
        _require_dict(flow, "flow")
        if target in [str(flow.get(f)) for f in ("host", "hostname", "src") if flow.get(f) is not None]:
            mine.append(flow)
    if not mine:
        raise ValidationError(f"nenhum fluxo encontrado para o host {target!r}")
    by_dest: dict[str, dict[str, Any]] = {}
    total_bytes = 0.0
    for flow in mine:
        dest = str(flow.get("dst") or flow.get("destination") or flow.get("dst_ip") or "desconhecido")
        bucket = by_dest.setdefault(dest, {"count": 0, "total_bytes": 0.0, "ports": set()})
        bucket["count"] += 1
        sent = flow.get("bytes_out", flow.get("bytes_sent", flow.get("bytes", 0)))
        if isinstance(sent, (int, float)) and not isinstance(sent, bool):
            bucket["total_bytes"] += float(sent)
            total_bytes += float(sent)
        port = flow.get("port") or flow.get("dst_port")
        if isinstance(port, int) and not isinstance(port, bool):
            bucket["ports"].add(port)
    destinations = {}
    for dest in sorted(by_dest):
        bucket = by_dest[dest]
        destinations[dest] = {"count": bucket["count"], "total_bytes": bucket["total_bytes"],
                              "ports": sorted(bucket["ports"])}
    return {"host": target, "flow_count": len(mine), "total_bytes": total_bytes,
            "avg_bytes_per_flow": round(total_bytes / len(mine), 2),
            "destinations": destinations}


# ---------------------------------------------------------------------------
# Comparação e desvio de comportamento
# ---------------------------------------------------------------------------


def compare_logon_baseline(baseline: dict[str, Any], logons: list[dict[str, Any]]) -> dict[str, Any]:
    """Compara logons recentes com a linha de base de logon do usuário.

    Verifica hora habitual, host conhecido e local conhecido para cada
    logon e devolve os conformes e os desvios com o motivo de cada um.
    """
    _require_dict(baseline, "baseline")
    hours = set(baseline.get("logon_hours") or [])
    hosts = set(baseline.get("hosts") or [])
    locations = set(baseline.get("locations") or [])
    deviations: list[dict[str, Any]] = []
    conforming = 0
    for logon in _require_list(logons, "logons"):
        _require_dict(logon, "logon")
        reasons = []
        hour = _hour_of(logon)
        if hour is not None and hours and hour not in hours:
            reasons.append(f"hora {hour:02d} fora das horas habituais {sorted(hours)}")
        host = logon.get("host") or logon.get("hostname")
        if host and hosts and str(host) not in hosts:
            reasons.append(f"host {host} não está na linha de base")
        location = logon.get("location") or logon.get("city")
        if location and locations and str(location) not in locations:
            reasons.append(f"local {location} não está na linha de base")
        if reasons:
            deviations.append({"logon": copy.deepcopy(logon), "deviations": reasons})
        else:
            conforming += 1
    return {"checked": len(logons), "conforming": conforming,
            "deviation_count": len(deviations), "deviations": deviations}


def detect_new_logon_location(baseline: dict[str, Any], logons: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Sinaliza logon a partir de local nunca visto para aquele usuário.

    Compara o local (``location``/``city``) de cada logon com os locais
    da linha de base e devolve os logons em locais novos.
    """
    _require_dict(baseline, "baseline")
    known = {str(loc) for loc in (baseline.get("locations") or [])}
    findings: list[dict[str, Any]] = []
    for logon in _require_list(logons, "logons"):
        _require_dict(logon, "logon")
        location = logon.get("location") or logon.get("city")
        if not location:
            continue
        if str(location) in known:
            continue
        item = copy.deepcopy(logon)
        item["reason"] = f"local {location} nunca visto para este usuário"
        findings.append(item)
    return findings


def detect_unusual_working_hours(baseline: dict[str, Any], events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Sinaliza atividade fora do horário habitual de trabalho do usuário.

    Usa ``logon_hours`` ou ``working_hours`` da linha de base; eventos
    em horas fora do conjunto/faixa são devolvidos com o motivo.
    """
    _require_dict(baseline, "baseline")
    hours = set(baseline.get("logon_hours") or [])
    working = baseline.get("working_hours") or {}
    findings: list[dict[str, Any]] = []
    for event in _require_list(events, "events"):
        _require_dict(event, "event")
        hour = _hour_of(event)
        if hour is None:
            continue
        if hours:
            outside = hour not in hours
            hint = f"hora {hour:02d} fora das horas habituais {sorted(hours)}"
        elif working:
            outside = not (working.get("start", 0) <= hour < working.get("end", 24))
            hint = f"hora {hour:02d} fora do expediente {working.get('start')}-{working.get('end')}"
        else:
            continue
        if not outside:
            continue
        item = copy.deepcopy(event)
        item["reason"] = hint
        findings.append(item)
    return findings


def build_peer_group_profile(baselines: list[dict[str, Any]]) -> dict[str, Any]:
    """Constrói perfil agregado do grupo de pares de um usuário.

    Agrega linhas de base de usuários do mesmo grupo: médias e desvios
    de logons por dia, hosts distintos e volume, além dos hosts comuns
    à maioria do grupo.
    """
    _require_list(baselines, "baselines")
    if not baselines:
        raise ValidationError("baselines não pode ser vazio")
    logons = []
    host_counts = []
    volumes = []
    host_votes: Counter[str] = Counter()
    for baseline in baselines:
        _require_dict(baseline, "baseline")
        logons.append(float(baseline.get("logons_per_day", 0) or 0))
        hosts = baseline.get("hosts") or []
        host_counts.append(float(len(hosts)))
        volumes.append(float(baseline.get("total_bytes", 0) or 0))
        for host in hosts:
            host_votes[str(host)] += 1
    members = len(baselines)
    common_hosts = sorted(host for host, votes in host_votes.items() if votes > members / 2)
    return {"member_count": members,
            "avg_logons_per_day": round(_mean(logons), 2),
            "std_logons_per_day": round(_std(logons), 2),
            "avg_host_count": round(_mean(host_counts), 2),
            "std_host_count": round(_std(host_counts), 2),
            "avg_total_bytes": round(_mean(volumes), 2),
            "std_total_bytes": round(_std(volumes), 2),
            "common_hosts": common_hosts}


def detect_peer_group_deviation(
    user_baseline: dict[str, Any],
    peer_profile: dict[str, Any],
    *,
    z_threshold: float = 2.0,
) -> dict[str, Any]:
    """Sinaliza usuário que diverge do comportamento do seu grupo de pares.

    Compara logons por dia, quantidade de hosts e volume total com a
    média e o desvio do grupo (z-score); métricas com |z| acima de
    ``z_threshold`` são desvios.
    """
    _require_dict(user_baseline, "user_baseline")
    _require_dict(peer_profile, "peer_profile")
    if isinstance(z_threshold, bool) or not isinstance(z_threshold, (int, float)) or z_threshold <= 0:
        raise ValidationError("z_threshold precisa ser maior que zero")
    metrics = [
        ("logons_per_day", float(user_baseline.get("logons_per_day", 0) or 0),
         float(peer_profile.get("avg_logons_per_day", 0) or 0),
         float(peer_profile.get("std_logons_per_day", 0) or 0)),
        ("host_count", float(len(user_baseline.get("hosts") or [])),
         float(peer_profile.get("avg_host_count", 0) or 0),
         float(peer_profile.get("std_host_count", 0) or 0)),
        ("total_bytes", float(user_baseline.get("total_bytes", 0) or 0),
         float(peer_profile.get("avg_total_bytes", 0) or 0),
         float(peer_profile.get("std_total_bytes", 0) or 0)),
    ]
    deviations = []
    for name, value, mean, std in metrics:
        if std <= 0:
            continue
        z = (value - mean) / std
        if abs(z) > z_threshold:
            deviations.append({"metric": name, "value": value, "peer_mean": mean,
                               "peer_std": std, "z_score": round(z, 2)})
    return {"user": user_baseline.get("user"), "deviations": deviations,
            "deviation_count": len(deviations), "anomalous": bool(deviations),
            "z_threshold": z_threshold}


def detect_role_change_anomaly(baseline: dict[str, Any], current_roles: list[str], *, current_groups: list[str] | None = None) -> dict[str, Any]:
    """Sinaliza mudança de papel ou grupo sem registro correspondente.

    Compara papéis/grupos atuais com os da linha de base e lista os
    adicionados e os removidos. Sem papéis na base, qualquer papel atual
    conta como novo.
    """
    _require_dict(baseline, "baseline")
    _require_list(current_roles, "current_roles")
    known_roles = {str(r) for r in (baseline.get("roles") or [])}
    current = {str(r) for r in current_roles}
    known_groups = {str(g) for g in (baseline.get("groups") or [])}
    current_group_set = {str(g) for g in (current_groups or [])}
    added_roles = sorted(current - known_roles)
    removed_roles = sorted(known_roles - current)
    added_groups = sorted(current_group_set - known_groups) if current_groups is not None else []
    removed_groups = sorted(known_groups - current_group_set) if current_groups is not None else []
    anomalous = bool(added_roles or removed_roles or added_groups or removed_groups)
    return {"user": baseline.get("user"), "added_roles": added_roles,
            "removed_roles": removed_roles, "added_groups": added_groups,
            "removed_groups": removed_groups, "anomalous": anomalous}


def track_baseline_drift_score(scores: list[dict[str, Any]]) -> dict[str, Any]:
    """Acompanha a pontuação de deriva da linha de base ao longo do tempo.

    Recebe medições ``{date/timestamp, score}`` ordenadas ou não e
    devolve a pontuação atual, a anterior, a variação, a tendência
    (subindo/descendo/estável) e a média móvel das 3 últimas.
    """
    _require_list(scores, "scores")
    if not scores:
        raise ValidationError("scores não pode ser vazio")
    points: list[tuple[datetime, float]] = []
    for entry in scores:
        _require_dict(entry, "score")
        stamp = _event_ts(entry)
        if stamp is None:
            stamp = _parse_ts(entry.get("date") or entry.get("timestamp"), "date/timestamp")
        value = entry.get("score")
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ValidationError("cada score precisa ser numérico")
        points.append((stamp, float(value)))
    points.sort(key=lambda p: p[0])
    values = [v for _, v in points]
    current = values[-1]
    previous = values[-2] if len(values) > 1 else None
    delta = (current - previous) if previous is not None else 0.0
    if previous is None or delta == 0:
        trend = "estavel"
    elif delta > 0:
        trend = "subindo"
    else:
        trend = "descendo"
    window = values[-3:]
    return {"current_score": current, "previous_score": previous,
            "delta": round(delta, 4), "trend": trend,
            "moving_average_3": round(_mean(window), 4),
            "min_score": min(values), "max_score": max(values),
            "measurements": len(values),
            "first_date": _iso(points[0][0]), "last_date": _iso(points[-1][0])}


def refresh_baseline_window(events: list[dict[str, Any]], window_days: int | float, *, now: str | datetime | None = None) -> dict[str, Any]:
    """Recalcula a linha de base com janela deslizante de dados recentes.

    Filtra os eventos com timestamp dentro dos últimos ``window_days``
    dias (a partir de ``now`` ou do instante atual) e devolve a janela e
    os eventos selecionados, prontos para reconstruir a base.
    """
    if isinstance(window_days, bool) or not isinstance(window_days, (int, float)) or window_days <= 0:
        raise ValidationError("window_days precisa ser maior que zero")
    now_dt = _parse_ts(now, "now") if now is not None else datetime.now(timezone.utc)
    start_dt = now_dt - timedelta(days=float(window_days))
    kept: list[dict[str, Any]] = []
    undated = 0
    for event in _require_list(events, "events"):
        _require_dict(event, "event")
        stamp = _event_ts(event)
        if stamp is None:
            undated += 1
            continue
        if start_dt <= stamp <= now_dt:
            kept.append(copy.deepcopy(event))
    return {"window_start": _iso(start_dt), "window_end": _iso(now_dt),
            "window_days": window_days, "event_count": len(kept),
            "total_count": len(events), "undated_count": undated, "events": kept}


def expire_old_baseline(baselines: list[dict[str, Any]], max_age_days: int | float, *, now: str | datetime | None = None) -> dict[str, Any]:
    """Expira linhas de base antigas que não refletem mais o ambiente.

    Separa as bases com ``last_updated``/``updated_at`` mais antigas que
    ``max_age_days`` dias (expiradas) das ainda válidas (ativas). Bases
    sem data de atualização contam como expiradas.
    """
    if isinstance(max_age_days, bool) or not isinstance(max_age_days, (int, float)) or max_age_days <= 0:
        raise ValidationError("max_age_days precisa ser maior que zero")
    now_dt = _parse_ts(now, "now") if now is not None else datetime.now(timezone.utc)
    active: list[dict[str, Any]] = []
    expired: list[dict[str, Any]] = []
    for baseline in _require_list(baselines, "baselines"):
        _require_dict(baseline, "baseline")
        stamp = None
        for field in ("last_updated", "updated_at", "last_seen"):
            if baseline.get(field):
                try:
                    stamp = _parse_ts(baseline[field], field)
                    break
                except ValidationError:
                    stamp = None
        if stamp is None or (now_dt - stamp).total_seconds() > max_age_days * 86400:
            expired.append(copy.deepcopy(baseline))
        else:
            active.append(copy.deepcopy(baseline))
    return {"active": active, "expired": expired,
            "active_count": len(active), "expired_count": len(expired)}


def compare_baseline_versions(old: dict[str, Any], new: dict[str, Any]) -> dict[str, Any]:
    """Compara duas versões da linha de base e lista o que mudou.

    Devolve campos adicionados, removidos e alterados (com valor antigo
    e novo); listas e conjuntos são comparados como conjuntos.
    """
    _require_dict(old, "old")
    _require_dict(new, "new")

    def _norm(value: Any) -> Any:
        if isinstance(value, (list, set, frozenset)):
            return sorted(str(v) for v in value)
        return value

    added = {k: copy.deepcopy(v) for k, v in new.items() if k not in old}
    removed = {k: copy.deepcopy(v) for k, v in old.items() if k not in new}
    changed = {}
    unchanged = []
    for key in sorted(set(old) & set(new)):
        if _norm(old[key]) != _norm(new[key]):
            changed[key] = {"old": copy.deepcopy(old[key]), "new": copy.deepcopy(new[key])}
        else:
            unchanged.append(key)
    return {"added": added, "removed": removed, "changed": changed,
            "unchanged_keys": unchanged,
            "added_count": len(added), "removed_count": len(removed),
            "changed_count": len(changed)}


# ---------------------------------------------------------------------------
# Deriva de configuração e inventário
# ---------------------------------------------------------------------------


def detect_config_drift_events(current_config: dict[str, Any], baseline_config: dict[str, Any]) -> list[dict[str, Any]]:
    """Detecta eventos de deriva de configuração contra a linha de base.

    Compara dois dicts de configuração chave/valor e devolve um achado
    por chave adicionada, removida ou com valor diferente.
    """
    _require_dict(current_config, "current_config")
    _require_dict(baseline_config, "baseline_config")
    findings: list[dict[str, Any]] = []
    for key in sorted(set(baseline_config) | set(current_config)):
        if key not in baseline_config:
            findings.append({"key": key, "kind": "added", "expected": None,
                             "actual": copy.deepcopy(current_config[key])})
        elif key not in current_config:
            findings.append({"key": key, "kind": "removed",
                             "expected": copy.deepcopy(baseline_config[key]), "actual": None})
        elif baseline_config[key] != current_config[key]:
            findings.append({"key": key, "kind": "changed",
                             "expected": copy.deepcopy(baseline_config[key]),
                             "actual": copy.deepcopy(current_config[key])})
    return findings


def _diff_keyed_lists(
    old_items: list[dict[str, Any]],
    new_items: list[dict[str, Any]],
    key_fields: tuple[str, ...],
    label: str,
) -> dict[str, Any]:
    """Diff genérico de inventários por chave composta."""
    def _index(items: list[dict[str, Any]]) -> dict[Any, dict[str, Any]]:
        indexed: dict[Any, dict[str, Any]] = {}
        for item in items:
            _require_dict(item, label)
            parts = []
            for field in key_fields:
                value = item.get(field)
                if value is None or (isinstance(value, str) and not value.strip()):
                    raise ValidationError(f"item de {label} sem campo obrigatório {field!r}: {item!r}")
                parts.append(value)
            indexed[parts[0] if len(parts) == 1 else tuple(parts)] = item
        return indexed

    old_index = _index(_require_list(old_items, "old"))
    new_index = _index(_require_list(new_items, "new"))
    added = [copy.deepcopy(new_index[k]) for k in new_index if k not in old_index]
    removed = [copy.deepcopy(old_index[k]) for k in old_index if k not in new_index]
    changed = []
    for key in sorted(old_index, key=str):
        if key not in new_index:
            continue
        diffs = {}
        for field in sorted(set(old_index[key]) | set(new_index[key])):
            if field in set(key_fields):
                continue
            if old_index[key].get(field) != new_index[key].get(field):
                diffs[field] = {"old": copy.deepcopy(old_index[key].get(field)),
                                "new": copy.deepcopy(new_index[key].get(field))}
        if diffs:
            changed.append({"key": key, "changes": diffs})
    return {"added": added, "removed": removed, "changed": changed,
            "added_count": len(added), "removed_count": len(removed), "changed_count": len(changed)}


def detect_software_inventory_drift(current: list[dict[str, Any]], baseline: list[dict[str, Any]]) -> dict[str, Any]:
    """Detecta mudanças no inventário de software contra a linha de base.

    Cada item tem ``host`` e ``name`` (a chave) e ``version``; mudança de
    versão aparece em ``changed``.
    """
    result = _diff_keyed_lists(baseline, current, ("host", "name"), "software")
    for entry in result["changed"]:
        entry["host"], entry["name"] = entry.pop("key")
    return result


def detect_account_inventory_drift(current: list[dict[str, Any]], baseline: list[dict[str, Any]]) -> dict[str, Any]:
    """Detecta criação ou remoção de contas contra a linha de base.

    Cada conta tem ``username`` (a chave) e demais campos (grupos,
    status, último logon); alterações de campos aparecem em ``changed``.
    """
    result = _diff_keyed_lists(baseline, current, ("username",), "accounts")
    for entry in result["changed"]:
        entry["username"] = entry.pop("key")
    return result


def detect_firewall_rule_drift(current: list[dict[str, Any]], baseline: list[dict[str, Any]]) -> dict[str, Any]:
    """Detecta alterações de regras de firewall contra a linha de base.

    Cada regra tem ``name`` ou ``id`` (a chave) e demais campos (ação,
    porta, protocolo, origem); alterações aparecem em ``changed``.
    """
    def _norm(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
        out = []
        for item in _require_list(items, "rules"):
            _require_dict(item, "rule")
            key = item.get("name") or item.get("id")
            if not key:
                raise ValidationError(f"regra sem identificador (name/id): {item!r}")
            out.append({**item, "_key": key})
        return out

    result = _diff_keyed_lists(_norm(baseline), _norm(current), ("_key",), "rules")
    for entry in result["added"] + result["removed"]:
        entry.pop("_key", None)
    for entry in result["changed"]:
        entry["name"] = entry.pop("key")
        entry["changes"].pop("_key", None)
    return result


def detect_gpo_drift(current: list[dict[str, Any]], baseline: list[dict[str, Any]]) -> dict[str, Any]:
    """Detecta alterações de políticas de grupo contra a linha de base.

    Cada GPO tem ``name`` ou ``guid`` (a chave) e ``settings`` (dict);
    mudanças de configuração aparecem detalhadas em ``changed``.
    """
    def _norm(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
        out = []
        for item in _require_list(items, "gpos"):
            _require_dict(item, "gpo")
            key = item.get("name") or item.get("guid")
            if not key:
                raise ValidationError(f"GPO sem identificador (name/guid): {item!r}")
            out.append({**item, "_key": key})
        return out

    result = _diff_keyed_lists(_norm(baseline), _norm(current), ("_key",), "gpos")
    for entry in result["added"] + result["removed"]:
        entry.pop("_key", None)
    for entry in result["changed"]:
        entry["name"] = entry.pop("key")
        entry["changes"].pop("_key", None)
    return result


def summarize_drift_findings(findings: list[dict[str, Any]]) -> dict[str, Any]:
    """Resume todos os achados de deriva num relatório priorizado.

    Agrupa por categoria e severidade, ordena os achados do mais severo
    ao menos severo e gera um resumo em Markdown no campo ``text``.
    """
    _require_list(findings, "findings")
    by_category: Counter[str] = Counter()
    by_severity: Counter[str] = Counter()
    rank = {"critica": 4, "alta": 3, "media": 2, "baixa": 1}
    scored: list[dict[str, Any]] = []
    for finding in findings:
        _require_dict(finding, "finding")
        category = str(finding.get("category") or finding.get("kind") or "geral")
        severity = str(finding.get("severity") or "media").lower()
        by_category[category] += 1
        by_severity[severity] += 1
        item = copy.deepcopy(finding)
        item["_rank"] = rank.get(severity, 0)
        scored.append(item)
    scored.sort(key=lambda f: (-f["_rank"], str(f.get("category") or ""), str(f.get("key") or f.get("name") or "")))
    top = []
    for item in scored:
        item = dict(item)
        item.pop("_rank", None)
        top.append(item)
    lines = ["# Resumo de deriva", "", f"Total: {len(findings)} achado(s).", "",
             "## Por categoria"]
    for category in sorted(by_category):
        lines.append(f"- {category}: {by_category[category]}")
    lines.append("")
    lines.append("## Por severidade")
    for severity in ("critica", "alta", "media", "baixa"):
        if by_severity.get(severity):
            lines.append(f"- {severity}: {by_severity[severity]}")
    lines.append("")
    lines.append("## Achados priorizados")
    for item in top[:10]:
        label = item.get("key") or item.get("name") or item.get("description") or "achado"
        lines.append(f"- [{item.get('severity', 'media')}] {item.get('category', 'geral')}: {label}")
    return {"total": len(findings), "by_category": dict(by_category),
            "by_severity": dict(by_severity), "top_findings": top,
            "text": "\n".join(lines)}
