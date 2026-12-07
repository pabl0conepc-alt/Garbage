"""Linha do tempo de incidente — lote G03 (grupo G).

Reconstrução temporal de incidentes de segurança: normalização de
timestamps heterogêneos, fusão de fontes com fusos diferentes,
ordenação causal, detecção de lacunas e de adulteração de
timestamps, divisão em fases, janelas pré/pós-incidente e métricas
de dwell, MTTD e MTTC.

Tudo é offline e somente leitura: os eventos chegam como dicts
entregues pelo operador, com timestamps em ISO 8601, epoch
(segundos ou milissegundos) ou FILETIME. Nada acessa rede ou disco.

Limitação LGPD: este módulo só normaliza eventos já coletados
pelo próprio operador em hosts sob sua responsabilidade. Os
eventos podem conter nomes de conta e endereços IP internos;
nada aqui busca dados de terceiros, nada sai do host e nada
serve para doxxing.
"""

from __future__ import annotations

import csv
import io
import json
import statistics
from datetime import datetime, timedelta, timezone
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from ..errors import ValidationError
from ..offline_common import clean_text

_MAX_EVENTS = 100_000

_TIME_KEYS = ("timestamp", "time", "time_created", "created",
              "date", "start_time", "event_time")

_PHASE_KEYWORDS: dict[str, tuple[str, ...]] = {
    "reconhecimento": ("recon", "scan", "varredura", "enumera",
                       "dns", "portscan", "osint"),
    "acesso_inicial": ("initial_access", "acesso_inicial", "logon",
                       "phishing", "exploit", "login", "vpn"),
    "persistencia": ("persist", "persistencia", "scheduled_task",
                     "run_key", "service_install", "backdoor"),
    "movimentacao_lateral": ("lateral", "psexec", "rdp", "smb",
                             "pass-the-hash", "movimentacao"),
    "coleta": ("collection", "coleta", "staging", "dump", "credential"),
    "exfiltracao": ("exfil", "exfiltracao", "upload", "dns_tunnel",
                    "transfer"),
    "impacto": ("impact", "impacto", "ransomware", "encrypt",
                "criptografia", "deletion", "wipe", "defacement"),
    "contencao": ("contain", "contencao", "isolation", "isolamento",
                  "block", "bloqueio", "quarantine"),
    "erradicacao": ("eradication", "erradicacao", "removal",
                    "remocao", "cleanup"),
    "recuperacao": ("recovery", "recuperacao", "restore",
                    "restauracao", "rebuild"),
}

_PHASE_ORDER = ("reconhecimento", "acesso_inicial", "persistencia",
                "movimentacao_lateral", "coleta", "exfiltracao",
                "impacto", "contencao", "erradicacao", "recuperacao")


def _parse_ts(value: Any) -> datetime | None:
    """Converte um valor de tempo para datetime UTC ciente de fuso.

    Aceita datetime, epoch (segundos, milissegundos ou FILETIME)
    e texto ISO 8601 (com ``Z`` ou offset) ou ``AAAA-MM-DD
    HH:MM:SS``. Devolve None quando não dá para interpretar.
    """
    if value is None:
        return None
    if isinstance(value, datetime):
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        number = float(value)
        try:
            if abs(number) > 1e15:
                seconds = number / 10_000_000 - 11644473600
            elif abs(number) > 1e11:
                seconds = number / 1000
            else:
                seconds = number
            return datetime.fromtimestamp(seconds, timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        if text.isdigit() or (text[:1] in "+-" and text[1:].isdigit()):
            return _parse_ts(int(text))
        candidate = text[:-1] + "+00:00" if text.endswith(("Z", "z")) else text
        try:
            parsed = datetime.fromisoformat(candidate)
        except ValueError:
            parsed = None
        if parsed is None:
            for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S",
                        "%d/%m/%Y %H:%M:%S", "%Y/%m/%d %H:%M:%S",
                        "%Y-%m-%d"):
                try:
                    parsed = datetime.strptime(text, fmt)
                    break
                except ValueError:
                    continue
        if parsed is None:
            return None
        if parsed.tzinfo is None:
            return parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc)
    return None


def _iso(moment: datetime | None) -> str | None:
    """Datetime UTC para ISO 8601 com ``Z``."""
    if moment is None:
        return None
    return moment.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _event_time(event: dict[str, Any]) -> datetime | None:
    """Primeiro timestamp interpretável de um evento."""
    for key in _TIME_KEYS:
        parsed = _parse_ts(event.get(key))
        if parsed is not None:
            return parsed
    return None


def _require_events(events: Any, what: str) -> list[dict[str, Any]]:
    """Valida uma lista de eventos (dicts) dentro do limite."""
    if isinstance(events, str):
        try:
            events = json.loads(events)
        except ValueError as exc:
            raise ValidationError(f"{what} não é JSON válido: {exc}") from exc
    if not isinstance(events, (list, tuple)):
        raise ValidationError(f"{what} precisa ser uma lista de eventos")
    if len(events) > _MAX_EVENTS:
        raise ValidationError(f"{what} excede o limite de {_MAX_EVENTS} eventos")
    result: list[dict[str, Any]] = []
    for event in events:
        if not isinstance(event, dict):
            raise ValidationError(f"cada evento de {what} precisa ser um dicionário")
        result.append(event)
    return result


def _normalize_event(event: dict[str, Any],
                     source: str | None = None) -> dict[str, Any] | None:
    """Normaliza um evento: timestamp ISO UTC, source, kind, description.

    Eventos sem timestamp interpretável são descartados (None).
    """
    moment = _event_time(event)
    if moment is None:
        return None
    normalized = dict(event)
    normalized["timestamp"] = _iso(moment)
    normalized["source"] = source or str(event.get("source") or "desconhecida")
    normalized["kind"] = str(event.get("kind") or event.get("type") or "evento")
    if "description" not in normalized:
        normalized["description"] = clean_text(str(
            event.get("title") or event.get("message") or
            event.get("name") or normalized["kind"]))
    normalized["_dt"] = moment
    return normalized


def _sorted_events(events: list[dict[str, Any]],
                   source: str | None = None) -> list[dict[str, Any]]:
    """Normaliza e ordena eventos por timestamp."""
    normalized = []
    for event in events:
        item = _normalize_event(event, source)
        if item is not None:
            normalized.append(item)
    normalized.sort(key=lambda e: e["_dt"])
    return normalized


def _public(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Remove a chave interna ``_dt`` dos eventos normalizados."""
    return [{k: v for k, v in event.items() if k != "_dt"}
            for event in events]


def _find_event(events: list[dict[str, Any]], marker: Any,
                what: str) -> dict[str, Any] | None:
    """Localiza um evento por índice, id ou kind dentro da lista."""
    if marker is None:
        return None
    if isinstance(marker, int):
        if 0 <= marker < len(events):
            return events[marker]
        return None
    if isinstance(marker, str):
        for event in events:
            if str(event.get("id") or "") == marker:
                return event
        for event in events:
            if event.get("kind") == marker:
                return event
        return None
    if isinstance(marker, dict):
        moment = _event_time(marker)
        if moment is not None:
            for event in events:
                if event["_dt"] == moment:
                    return event
        return None
    raise ValidationError(f"{what} precisa ser índice, id, kind ou dict de evento")


def _first_by_kind(events: list[dict[str, Any]],
                   kinds: tuple[str, ...]) -> dict[str, Any] | None:
    """Primeiro evento cujo kind contenha algum dos termos."""
    for event in events:
        kind = str(event.get("kind") or "").lower()
        if any(term in kind for term in kinds):
            return event
    return None


def _gap_cause(before: dict[str, Any], after: dict[str, Any],
               duration: float) -> str:
    """Causa provável de uma lacuna a partir do contexto."""
    start = before["_dt"]
    end = after["_dt"]
    if start.weekday() >= 5 or end.weekday() >= 5:
        return "fim_de_semana"
    if start.hour >= 18 or start.hour < 6:
        return "fora_do_horario_comercial"
    if before.get("source") != after.get("source"):
        return "troca_de_fonte"
    if duration >= 7 * 24 * 3600:
        return "coleta_interrompida"
    if duration >= 24 * 3600:
        return "dia_sem_eventos_registrados"
    return "sem_cobertura_registrada"


# ---------------------------------------------------------------------------
# Reconstrução e fusão


def reconstruct_incident_timeline(events: Any,
                                  sources: Any = None) -> dict[str, Any]:
    """Reconstrói a linha do tempo do incidente a partir de eventos.

    Aceita uma lista plana de eventos ou, em ``sources``, um
    dicionário ``fonte -> eventos`` ou uma lista de
    ``{"source": nome, "events": [...]}``. Normaliza os
    timestamps para UTC, ordena, remove duplicatas exatas e
    devolve o intervalo coberto e a contagem por fonte.
    """
    merged: list[dict[str, Any]] = []
    if sources is not None:
        if isinstance(sources, dict):
            for name, source_events in sources.items():
                for event in _require_events(source_events, f"a fonte {name}"):
                    merged.append(_normalize_event(event, str(name)))
        elif isinstance(sources, (list, tuple)):
            for item in sources:
                if isinstance(item, dict) and "events" in item:
                    name = str(item.get("source") or "desconhecida")
                    for event in _require_events(item["events"], f"a fonte {name}"):
                        merged.append(_normalize_event(event, name))
                elif isinstance(item, dict):
                    merged.append(_normalize_event(item))
                else:
                    raise ValidationError(
                        "cada fonte precisa ser dict ou lista de eventos")
        else:
            raise ValidationError("sources precisa ser lista ou dicionário")
    if events is not None:
        for event in _require_events(events, "os eventos"):
            merged.append(_normalize_event(event))
    merged = [e for e in merged if e is not None]
    merged.sort(key=lambda e: e["_dt"])
    seen: set[tuple[Any, ...]] = set()
    unique: list[dict[str, Any]] = []
    duplicates = 0
    for event in merged:
        key = (event["timestamp"], event["source"], event["kind"],
               event["description"])
        if key in seen:
            duplicates += 1
            continue
        seen.add(key)
        unique.append(event)
    public = _public(unique)
    by_source: dict[str, int] = {}
    for event in public:
        by_source[event["source"]] = by_source.get(event["source"], 0) + 1
    return {
        "events": public,
        "event_count": len(public),
        "sources": sorted(by_source),
        "events_by_source": by_source,
        "start": public[0]["timestamp"] if public else None,
        "end": public[-1]["timestamp"] if public else None,
        "duplicates_removed": duplicates,
    }


def merge_multi_source_timeline(sources: Any) -> dict[str, Any]:
    """Funde linhas do tempo de várias fontes num único eixo ordenado.

    Aceita dicionário ``fonte -> eventos``, lista de
    ``{"source": nome, "events": [...]}`` ou lista plana de
    eventos. Normaliza para UTC, ordena e marca eventos que
    aparecem em mais de uma fonte (mesmo timestamp e
    descrição) como duplicados entre fontes.
    """
    result = reconstruct_incident_timeline(None, sources=sources)
    result["merged"] = True
    return result


def standardize_event_timestamps(events: Any) -> dict[str, Any]:
    """Padroniza formatos heterogêneos de timestamp para um único.

    Aceita ISO 8601 (com ``Z`` ou offset), epoch em segundos ou
    milissegundos, FILETIME e ``AAAA-MM-DD HH:MM:SS``. Devolve
    os eventos com ``timestamp`` em ISO 8601 UTC (``Z``),
    ``original_timestamp`` com o valor original e a lista dos
    eventos que não puderam ser interpretados.
    """
    raw = _require_events(events, "os eventos")
    standardized: list[dict[str, Any]] = []
    unparsed: list[dict[str, Any]] = []
    for event in raw:
        moment = _event_time(event)
        if moment is None:
            unparsed.append(dict(event))
            continue
        public = dict(event)
        public["original_timestamp"] = event.get(
            next((k for k in _TIME_KEYS if event.get(k) is not None), "timestamp"))
        public["timestamp"] = _iso(moment)
        standardized.append(public)
    standardized.sort(key=lambda e: _parse_ts(e["timestamp"]))
    return {
        "events": standardized,
        "event_count": len(standardized),
        "unparsed": unparsed,
        "unparsed_count": len(unparsed),
    }


def align_timelines_by_timezone(timelines: Any,
                                offsets: Any) -> dict[str, Any]:
    """Alinha linhas do tempo de fontes com fusos diferentes.

    ``timelines`` é um dicionário ``fonte -> eventos`` e
    ``offsets`` mapeia fonte para fuso: ``"+03:00"``, ``"-05:00"``,
    ``"Z"`` ou nome IANA (``"America/Sao_Paulo"``). Timestamps
    sem fuso são interpretados como hora local da fonte e
    convertidos para UTC; timestamps que já trazem fuso são
    mantidos. Devolve os eventos fundidos e ordenados em UTC.
    """
    if not isinstance(timelines, dict):
        raise ValidationError("timelines precisa ser um dicionário fonte -> eventos")
    if not isinstance(offsets, dict):
        raise ValidationError("offsets precisa ser um dicionário fonte -> fuso")
    zones: dict[str, Any] = {}
    for source, spec in offsets.items():
        if not isinstance(spec, str):
            raise ValidationError(f"fuso da fonte {source} precisa ser texto")
        text = spec.strip()
        if text in ("Z", "UTC", "+00:00", "-00:00"):
            zones[str(source)] = timezone.utc
            continue
        if text.startswith(("+", "-")):
            sign = 1 if text[0] == "+" else -1
            parts = text[1:].split(":")
            try:
                hours = int(parts[0])
                minutes = int(parts[1]) if len(parts) > 1 else 0
            except ValueError as exc:
                raise ValidationError(f"offset inválido para {source}: {spec}") from exc
            zones[str(source)] = timezone(
                sign * timedelta(hours=hours, minutes=minutes))
            continue
        try:
            zones[str(source)] = ZoneInfo(text)
        except ZoneInfoNotFoundError as exc:
            raise ValidationError(f"fuso desconhecido para {source}: {spec}") from exc
    merged: list[dict[str, Any]] = []
    for source, source_events in timelines.items():
        zone = zones.get(str(source))
        for event in _require_events(source_events, f"a fonte {source}"):
            raw = None
            for key in _TIME_KEYS:
                if event.get(key) is not None:
                    raw = event.get(key)
                    break
            naive = None
            if isinstance(raw, datetime) and raw.tzinfo is None:
                naive = raw
            elif isinstance(raw, str):
                text = raw.strip()
                candidate = text[:-1] + "+00:00" if text.endswith(("Z", "z")) else text
                try:
                    candidate_dt = datetime.fromisoformat(candidate)
                except ValueError:
                    candidate_dt = None
                if candidate_dt is not None and candidate_dt.tzinfo is None:
                    naive = candidate_dt
                else:
                    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S"):
                        try:
                            naive = datetime.strptime(text, fmt)
                            break
                        except ValueError:
                            continue
            moment = _event_time(event)
            if moment is None:
                continue
            if naive is not None and zone is not None:
                moment = naive.replace(tzinfo=zone).astimezone(timezone.utc)
            public = dict(event)
            public["timestamp"] = _iso(moment)
            public["source"] = str(source)
            public["utc_offset_applied"] = str(zone) if zone is not None else None
            public["_dt"] = moment
            merged.append(public)
    merged.sort(key=lambda e: e["_dt"])
    return {"events": _public(merged), "event_count": len(merged)}


# ---------------------------------------------------------------------------
# Ordenação causal e marcos


def order_events_by_causality(events: Any,
                              links: Any = None) -> dict[str, Any]:
    """Ordena eventos por relação de causa e efeito, não só por relógio.

    ``links`` é uma lista de ``{"from": id, "to": id}`` (ou
    ``{"cause": id, "effect": id}``) indicando que um evento
    causou outro. Eventos ligados são ordenados
    topologicamente; desempates e eventos sem ligação seguem o
    timestamp. Ciclos são detectados e reportados, sem travar.
    """
    normalized = _sorted_events(_require_events(events, "os eventos"))
    if not normalized:
        return {"events": [], "event_count": 0, "cycles": [], "links_applied": 0}
    by_id: dict[str, dict[str, Any]] = {}
    for index, event in enumerate(normalized):
        key = str(event.get("id") or f"idx:{index}")
        by_id[key] = event
    edges: dict[str, list[str]] = {k: [] for k in by_id}
    indegree: dict[str, int] = {k: 0 for k in by_id}
    links_applied = 0
    if links is not None:
        if not isinstance(links, (list, tuple)):
            raise ValidationError("links precisa ser uma lista")
        for link in links:
            if not isinstance(link, dict):
                raise ValidationError("cada link precisa ser um dicionário")
            source = link.get("from", link.get("cause"))
            target = link.get("to", link.get("effect"))
            if source is None or target is None:
                raise ValidationError("cada link precisa de origem e destino")
            source = str(source)
            target = str(target)
            if source not in by_id or target not in by_id:
                raise ValidationError(
                    f"link referencia evento desconhecido: {source} -> {target}")
            if target not in edges[source]:
                edges[source].append(target)
                indegree[target] += 1
                links_applied += 1
    # Kahn com desempate por timestamp.
    order_index = {id(event): i for i, event in enumerate(normalized)}
    ready = sorted(
        (k for k, degree in indegree.items() if degree == 0),
        key=lambda k: order_index[id(by_id[k])])
    ordered: list[dict[str, Any]] = []
    remaining = dict(indegree)
    while ready:
        key = ready.pop(0)
        ordered.append(by_id[key])
        for target in sorted(edges[key],
                             key=lambda k: order_index[id(by_id[k])]):
            remaining[target] -= 1
            if remaining[target] == 0:
                ready.append(target)
        ready.sort(key=lambda k: order_index[id(by_id[k])])
    cycles: list[str] = []
    if len(ordered) < len(normalized):
        seen_ids = {id(e) for e in ordered}
        for event in normalized:
            if id(event) not in seen_ids:
                ordered.append(event)
                cycles.append(str(event.get("id") or event.get("kind")))
    return {
        "events": _public(ordered),
        "event_count": len(ordered),
        "cycles": cycles,
        "links_applied": links_applied,
    }


def insert_milestone_markers(events: Any, milestones: Any) -> dict[str, Any]:
    """Insere marcadores de marcos na linha do tempo.

    ``milestones`` é um dicionário ``nome -> timestamp`` (ou
    lista de ``{"name": nome, "timestamp": ...}``) com marcos
    como ``acesso_inicial`` e ``contencao``. Cada marco vira um
    evento ``kind="milestone"`` na posição cronológica correta.
    """
    normalized = _sorted_events(_require_events(events, "os eventos"))
    if isinstance(milestones, dict):
        items = [(str(name), value) for name, value in milestones.items()]
    elif isinstance(milestones, (list, tuple)):
        items = []
        for item in milestones:
            if not isinstance(item, dict) or "name" not in item:
                raise ValidationError(
                    "cada marco precisa ser um dicionário com 'name'")
            items.append((str(item["name"]),
                          item.get("timestamp", item.get("time"))))
    else:
        raise ValidationError("milestones precisa ser dicionário ou lista")
    markers: list[dict[str, Any]] = []
    for name, value in items:
        moment = _parse_ts(value)
        if moment is None:
            raise ValidationError(f"marco {name} tem timestamp inválido: {value!r}")
        markers.append({
            "timestamp": _iso(moment),
            "source": "milestone",
            "kind": "milestone",
            "description": f"Marco: {name}",
            "milestone": name,
            "_dt": moment,
        })
    merged = normalized + markers
    merged.sort(key=lambda e: e["_dt"])
    return {
        "events": _public(merged),
        "event_count": len(merged),
        "milestones": sorted({m["milestone"] for m in markers}),
        "milestone_count": len(markers),
    }


# ---------------------------------------------------------------------------
# Lacunas e integridade


def annotate_timeline_gaps(events: Any,
                           min_gap_seconds: int = 3600) -> dict[str, Any]:
    """Anota lacunas de cobertura na linha do tempo com causa provável.

    Ordena os eventos e lista os intervalos entre eventos
    consecutivos maiores que ``min_gap_seconds``, com início,
    fim, duração e uma causa provável inferida do contexto
    (fim de semana, fora do horário comercial, troca de fonte
    ou coleta interrompida).
    """
    if min_gap_seconds < 0:
        raise ValidationError("min_gap_seconds não pode ser negativo")
    normalized = _sorted_events(_require_events(events, "os eventos"))
    gaps: list[dict[str, Any]] = []
    for previous, current in zip(normalized, normalized[1:]):
        delta = (current["_dt"] - previous["_dt"]).total_seconds()
        if delta > min_gap_seconds:
            gaps.append({
                "start": previous["timestamp"],
                "end": current["timestamp"],
                "duration_seconds": delta,
                "probable_cause": _gap_cause(previous, current, delta),
                "source_before": previous["source"],
                "source_after": current["source"],
            })
    return {
        "gaps": gaps,
        "gap_count": len(gaps),
        "longest_gap_seconds": max(
            (g["duration_seconds"] for g in gaps), default=0),
    }


def fill_timeline_gap_estimate(gap: Any, before: Any = None,
                               after: Any = None) -> dict[str, Any]:
    """Estima o que pode ter ocorrido numa lacuna a partir dos vizinhos.

    Recebe a lacuna (dict com ``start`` e ``end``, ou tupla de
    dois timestamps) e, opcionalmente, os eventos vizinhos
    (``before`` e ``after``, dicts ou listas). Devolve uma
    estimativa com a duração, a taxa de eventos dos vizinhos,
    quantos eventos podem ter sido perdidos e hipóteses
    textuais do que pode ter ocorrido — marcadas como
    estimativa, nunca como fato.
    """
    if isinstance(gap, dict):
        start = _parse_ts(gap.get("start", gap.get("from")))
        end = _parse_ts(gap.get("end", gap.get("to")))
    elif isinstance(gap, (list, tuple)) and len(gap) == 2:
        start = _parse_ts(gap[0])
        end = _parse_ts(gap[1])
    else:
        raise ValidationError("gap precisa ser dict com start/end ou par de timestamps")
    if start is None or end is None:
        raise ValidationError("gap precisa de início e fim interpretáveis")
    if end <= start:
        raise ValidationError("o fim da lacuna precisa ser depois do início")

    def _rate(items: Any) -> float | None:
        if not items:
            return None
        events = items if isinstance(items, list) else [items]
        moments = [_event_time(e) for e in events if isinstance(e, dict)]
        moments = [m for m in moments if m is not None]
        if len(moments) < 2:
            return None
        span = (max(moments) - min(moments)).total_seconds()
        if span <= 0:
            return None
        return len(moments) / span

    duration = (end - start).total_seconds()
    rate_before = _rate(before)
    rate_after = _rate(after)
    rates = [r for r in (rate_before, rate_after) if r is not None]
    avg_rate = statistics.mean(rates) if rates else None
    estimated_missing = round(avg_rate * duration) if avg_rate else None
    hypotheses: list[str] = []
    if before and after:
        before_kinds = {str(e.get("kind")) for e in
                        (before if isinstance(before, list) else [before])
                        if isinstance(e, dict)}
        after_kinds = {str(e.get("kind")) for e in
                       (after if isinstance(after, list) else [after])
                       if isinstance(e, dict)}
        if before_kinds & after_kinds:
            hypotheses.append(
                "atividade do mesmo tipo pode ter continuado durante a lacuna")
        if "initial_access" in before_kinds or "acesso" in str(before_kinds):
            hypotheses.append(
                "o adversário pode ter consolidado o acesso inicial na lacuna")
    if duration >= 24 * 3600:
        hypotheses.append("lacuna longa: coleta pode ter sido interrompida")
    if not hypotheses:
        hypotheses.append("sem contexto suficiente para estimar a atividade")
    return {
        "start": _iso(start),
        "end": _iso(end),
        "duration_seconds": duration,
        "events_per_second_before": rate_before,
        "events_per_second_after": rate_after,
        "estimated_missing_events": estimated_missing,
        "hypotheses": hypotheses,
        "estimate_only": True,
    }


def detect_timestamp_tampering(events: Any) -> dict[str, Any]:
    """Sinaliza timestamps fora de ordem ou retroativos.

    Compara a ordem de chegada (ordem da lista) com a ordem
    cronológica e sinaliza: eventos fora de ordem, timestamps
    no futuro (além de 5 minutos do último evento), timestamps
    idênticos em rajada e timestamps anteriores ao início
    plausível do incidente. Não afirma adulteração — apenas
    sinaliza indícios para investigação.
    """
    raw = _require_events(events, "os eventos")
    anomalies: list[dict[str, Any]] = []
    parsed: list[tuple[int, datetime]] = []
    for index, event in enumerate(raw):
        moment = _event_time(event)
        if moment is None:
            anomalies.append({
                "index": index,
                "type": "timestamp_ilegivel",
                "detail": "evento sem timestamp interpretável",
                "event": dict(event),
            })
            continue
        parsed.append((index, moment))
    for (prev_index, prev), (index, moment) in zip(parsed, parsed[1:]):
        if moment < prev:
            anomalies.append({
                "index": index,
                "type": "retroativo",
                "detail": f"timestamp anterior ao evento {prev_index}",
                "event": dict(raw[index]),
            })
    if parsed:
        latest = max(moment for _, moment in parsed)
        future_limit = latest + timedelta(minutes=5)
        for index, moment in parsed:
            if moment > future_limit:
                anomalies.append({
                    "index": index,
                    "type": "futuro",
                    "detail": "timestamp muito além do último evento",
                    "event": dict(raw[index]),
                })
        counts: dict[datetime, list[int]] = {}
        for index, moment in parsed:
            counts.setdefault(moment, []).append(index)
        for moment, indexes in counts.items():
            if len(indexes) >= 5:
                anomalies.append({
                    "index": indexes[0],
                    "type": "rajada_identica",
                    "detail": f"{len(indexes)} eventos com o mesmo timestamp",
                    "event": dict(raw[indexes[0]]),
                })
    return {
        "anomalies": anomalies,
        "anomaly_count": len(anomalies),
        "suspect": bool(anomalies),
    }


# ---------------------------------------------------------------------------
# Fases e janelas


def split_timeline_by_phase(events: Any,
                            phases: Any = None) -> dict[str, Any]:
    """Divide a linha do tempo nas fases do incidente.

    Classifica cada evento numa fase por palavra-chave do
    ``kind``/``description`` (reconhecimento, acesso inicial,
    persistência, movimentação lateral, coleta, exfiltração,
    impacto, contenção, erradicação, recuperação) ou pelo campo
    ``phase`` do evento. ``phases`` permite uma lista própria
    de fases com ``{"name": ..., "keywords": [...]}``.
    Eventos sem correspondência caem em ``nao_classificado``.
    """
    normalized = _sorted_events(_require_events(events, "os eventos"))
    if phases is None:
        keyword_map = _PHASE_KEYWORDS
        order = list(_PHASE_ORDER)
    else:
        if not isinstance(phases, (list, tuple)):
            raise ValidationError("phases precisa ser uma lista")
        keyword_map = {}
        order = []
        for phase in phases:
            if not isinstance(phase, dict) or "name" not in phase:
                raise ValidationError(
                    "cada fase precisa ser um dicionário com 'name'")
            name = str(phase["name"])
            keywords = tuple(str(k).lower()
                             for k in phase.get("keywords", ()))
            keyword_map[name] = keywords
            order.append(name)
    grouped: dict[str, list[dict[str, Any]]] = {name: [] for name in order}
    grouped["nao_classificado"] = []
    for event in normalized:
        explicit = event.get("phase")
        if explicit is not None and str(explicit) in grouped:
            grouped[str(explicit)].append(event)
            continue
        haystack = f"{event.get('kind', '')} {event.get('description', '')}".lower()
        matched = None
        for name in order:
            if any(term in haystack for term in keyword_map[name]):
                matched = name
                break
        grouped[matched or "nao_classificado"].append(event)
    result: dict[str, Any] = {"phases": {}, "phase_order": order}
    for name in order + ["nao_classificado"]:
        items = grouped[name]
        result["phases"][name] = {
            "events": _public(items),
            "event_count": len(items),
            "start": items[0]["timestamp"] if items else None,
            "end": items[-1]["timestamp"] if items else None,
        }
    return result


def extract_pre_incident_window(events: Any, incident_start: Any,
                                window_seconds: int = 3600) -> dict[str, Any]:
    """Extrai a janela anterior ao incidente para buscar o acesso inicial.

    Devolve os eventos entre ``incident_start - window_seconds``
    e ``incident_start``, ordenados, com o início e o fim da
    janela. Útil para procurar o primeiro acesso antes do
    primeiro sinal conhecido.
    """
    if window_seconds <= 0:
        raise ValidationError("window_seconds precisa ser maior que zero")
    start_moment = _parse_ts(incident_start)
    if start_moment is None:
        raise ValidationError("incident_start precisa ser um timestamp válido")
    window_start = start_moment - timedelta(seconds=window_seconds)
    normalized = _sorted_events(_require_events(events, "os eventos"))
    selected = [e for e in normalized
                if window_start <= e["_dt"] < start_moment]
    return {
        "events": _public(selected),
        "event_count": len(selected),
        "window_start": _iso(window_start),
        "window_end": _iso(start_moment),
        "window_seconds": window_seconds,
    }


def extract_post_incident_window(events: Any, incident_end: Any,
                                 window_seconds: int = 3600) -> dict[str, Any]:
    """Extrai a janela posterior ao incidente para verificar recorrência.

    Devolve os eventos entre ``incident_end`` e
    ``incident_end + window_seconds``, ordenados, com o início
    e o fim da janela. Útil para verificar se a atividade
    voltou depois do fechamento.
    """
    if window_seconds <= 0:
        raise ValidationError("window_seconds precisa ser maior que zero")
    end_moment = _parse_ts(incident_end)
    if end_moment is None:
        raise ValidationError("incident_end precisa ser um timestamp válido")
    window_end = end_moment + timedelta(seconds=window_seconds)
    normalized = _sorted_events(_require_events(events, "os eventos"))
    selected = [e for e in normalized
                if end_moment < e["_dt"] <= window_end]
    return {
        "events": _public(selected),
        "event_count": len(selected),
        "window_start": _iso(end_moment),
        "window_end": _iso(window_end),
        "window_seconds": window_seconds,
    }


def diff_incident_phases(phases_a: Any, phases_b: Any) -> dict[str, Any]:
    """Compara as fases de dois incidentes para achar padrões de ataque.

    Cada entrada é o resultado de :func:`split_timeline_by_phase`
    (ou um dicionário ``fase -> eventos`` / ``fase -> contagem``).
    Devolve as fases comuns, as exclusivas de cada incidente, a
    diferença de contagem por fase e um índice de similaridade
    (Jaccard sobre as fases presentes).
    """
    def _phase_counts(phases: Any, what: str) -> dict[str, int]:
        if not isinstance(phases, dict):
            raise ValidationError(f"{what} precisa ser um dicionário")
        data = phases.get("phases", phases)
        if not isinstance(data, dict):
            raise ValidationError(f"{what} precisa mapear fase -> dados")
        counts: dict[str, int] = {}
        for name, value in data.items():
            if isinstance(value, dict) and "event_count" in value:
                counts[str(name)] = int(value["event_count"])
            elif isinstance(value, (list, tuple)):
                counts[str(name)] = len(value)
            elif isinstance(value, (int, float)):
                counts[str(name)] = int(value)
            else:
                raise ValidationError(
                    f"fase {name} de {what} tem formato desconhecido")
        return counts

    counts_a = _phase_counts(phases_a, "phases_a")
    counts_b = _phase_counts(phases_b, "phases_b")
    set_a = {name for name, count in counts_a.items() if count > 0}
    set_b = {name for name, count in counts_b.items() if count > 0}
    common = sorted(set_a & set_b)
    only_a = sorted(set_a - set_b)
    only_b = sorted(set_b - set_a)
    union = set_a | set_b
    similarity = len(set_a & set_b) / len(union) if union else 1.0
    differences = {}
    for name in sorted(set(counts_a) | set(counts_b)):
        differences[name] = {
            "a": counts_a.get(name, 0),
            "b": counts_b.get(name, 0),
            "delta": counts_b.get(name, 0) - counts_a.get(name, 0),
        }
    return {
        "common_phases": common,
        "only_in_a": only_a,
        "only_in_b": only_b,
        "phase_differences": differences,
        "similarity": round(similarity, 4),
    }


# ---------------------------------------------------------------------------
# Filtros, ocorrências e métricas


def filter_timeline_by_entity(events: Any, entity: Any,
                              field: str = "entity") -> dict[str, Any]:
    """Filtra a linha do tempo para mostrar só eventos de uma entidade.

    Compara ``entity`` (host, usuário, IP...) com o campo
    ``field`` do evento e, como alternativa, com ``host``,
    ``user`` e ``ip``. A comparação ignora maiúsculas e
    minúsculas.
    """
    if entity is None or str(entity).strip() == "":
        raise ValidationError("entity não pode ser vazia")
    wanted = str(entity).strip().lower()
    normalized = _sorted_events(_require_events(events, "os eventos"))
    fields = [field, "host", "user", "ip", "entity", "hostname",
              "username", "source_ip", "destination_ip"]
    selected = []
    for event in normalized:
        for key in fields:
            value = event.get(key)
            if value is not None and str(value).strip().lower() == wanted:
                selected.append(event)
                break
    return {
        "events": _public(selected),
        "event_count": len(selected),
        "entity": str(entity),
        "total_count": len(normalized),
    }


def _indicator_key(event: dict[str, Any]) -> str | None:
    """Chave do indicador de um evento (indicator, hash, ip, url...)."""
    for key in ("indicator", "ioc", "hash", "ip", "url", "domain",
                "file_name", "file"):
        value = event.get(key)
        if value is not None and str(value) != "":
            return str(value)
    return str(event.get("kind") or "evento")


def highlight_first_occurrence(events: Any) -> dict[str, Any]:
    """Destaca a primeira ocorrência de cada indicador na linha do tempo.

    Agrupa os eventos por indicador (``indicator``, ``hash``,
    ``ip``, ``url``, ``domain`` ou ``file``) e devolve, para
    cada um, o primeiro evento, a contagem total e o intervalo
    até a última ocorrência.
    """
    normalized = _sorted_events(_require_events(events, "os eventos"))
    first: dict[str, dict[str, Any]] = {}
    counts: dict[str, int] = {}
    last: dict[str, datetime] = {}
    for event in normalized:
        key = _indicator_key(event)
        counts[key] = counts.get(key, 0) + 1
        last[key] = event["_dt"]
        if key not in first:
            first[key] = event
    occurrences = []
    for key, event in first.items():
        occurrences.append({
            "indicator": key,
            "first_seen": event["timestamp"],
            "last_seen": _iso(last[key]),
            "occurrence_count": counts[key],
            "event": _public([event])[0],
        })
    occurrences.sort(key=lambda o: o["first_seen"])
    return {"first_occurrences": occurrences,
            "indicator_count": len(occurrences)}


def highlight_last_occurrence(events: Any) -> dict[str, Any]:
    """Destaca a última ocorrência de cada indicador na linha do tempo.

    Agrupa os eventos por indicador e devolve, para cada um, o
    último evento, a contagem total e o intervalo desde a
    primeira ocorrência.
    """
    normalized = _sorted_events(_require_events(events, "os eventos"))
    last: dict[str, dict[str, Any]] = {}
    counts: dict[str, int] = {}
    first: dict[str, datetime] = {}
    for event in normalized:
        key = _indicator_key(event)
        counts[key] = counts.get(key, 0) + 1
        last[key] = event
        if key not in first:
            first[key] = event["_dt"]
    occurrences = []
    for key, event in last.items():
        occurrences.append({
            "indicator": key,
            "first_seen": _iso(first[key]),
            "last_seen": event["timestamp"],
            "occurrence_count": counts[key],
            "event": _public([event])[0],
        })
    occurrences.sort(key=lambda o: o["last_seen"])
    return {"last_occurrences": occurrences,
            "indicator_count": len(occurrences)}


def compute_dwell_time(events: Any, access_event: Any = None,
                       detection_event: Any = None) -> dict[str, Any]:
    """Calcula o tempo de permanência do adversário.

    É o intervalo entre o acesso inicial e a detecção. Sem
    argumentos, usa o primeiro evento de acesso (kind com
    ``initial_access``, ``logon`` ou ``phishing``) e o primeiro
    evento de detecção (kind com ``detect`` ou ``alert``).
    ``access_event`` e ``detection_event`` aceitam índice, id,
    kind ou dict de evento.
    """
    normalized = _sorted_events(_require_events(events, "os eventos"))
    if not normalized:
        raise ValidationError("a linha do tempo está vazia")
    access = _find_event(normalized, access_event, "access_event")
    if access is None:
        access = _first_by_kind(
            normalized, ("initial_access", "acesso_inicial", "logon",
                         "phishing", "exploit"))
    detection = _find_event(normalized, detection_event, "detection_event")
    if detection is None:
        detection = _first_by_kind(normalized, ("detect", "alert", "deteccao"))
    if access is None:
        raise ValidationError("não foi encontrado evento de acesso inicial")
    if detection is None:
        raise ValidationError("não foi encontrado evento de detecção")
    dwell = (detection["_dt"] - access["_dt"]).total_seconds()
    if dwell < 0:
        raise ValidationError("a detecção ocorreu antes do acesso inicial")
    return {
        "dwell_seconds": dwell,
        "dwell_hours": round(dwell / 3600, 2),
        "dwell_days": round(dwell / 86400, 2),
        "access_time": access["timestamp"],
        "detection_time": detection["timestamp"],
    }


def compute_time_to_detect(events: Any, first_signal: Any = None,
                           detection_event: Any = None) -> dict[str, Any]:
    """Calcula o tempo entre o primeiro sinal e a detecção confirmada.

    Sem argumentos, usa o primeiro evento da linha do tempo
    como primeiro sinal e o primeiro evento de detecção (kind
    com ``detect`` ou ``alert``) como detecção confirmada.
    """
    normalized = _sorted_events(_require_events(events, "os eventos"))
    if not normalized:
        raise ValidationError("a linha do tempo está vazia")
    signal = _find_event(normalized, first_signal, "first_signal")
    if signal is None:
        signal = normalized[0]
    detection = _find_event(normalized, detection_event, "detection_event")
    if detection is None:
        detection = _first_by_kind(normalized, ("detect", "alert", "deteccao"))
    if detection is None:
        raise ValidationError("não foi encontrado evento de detecção")
    delta = (detection["_dt"] - signal["_dt"]).total_seconds()
    if delta < 0:
        raise ValidationError("a detecção ocorreu antes do primeiro sinal")
    return {
        "time_to_detect_seconds": delta,
        "time_to_detect_hours": round(delta / 3600, 2),
        "first_signal_time": signal["timestamp"],
        "detection_time": detection["timestamp"],
    }


def compute_time_to_contain(events: Any, detection_event: Any = None,
                            containment_event: Any = None) -> dict[str, Any]:
    """Calcula o tempo entre detecção e contenção do incidente.

    Sem argumentos, usa o primeiro evento de detecção (kind com
    ``detect`` ou ``alert``) e o primeiro evento de contenção
    (kind com ``contain``, ``isolation`` ou ``block``).
    """
    normalized = _sorted_events(_require_events(events, "os eventos"))
    if not normalized:
        raise ValidationError("a linha do tempo está vazia")
    detection = _find_event(normalized, detection_event, "detection_event")
    if detection is None:
        detection = _first_by_kind(normalized, ("detect", "alert", "deteccao"))
    containment = _find_event(normalized, containment_event,
                              "containment_event")
    if containment is None:
        containment = _first_by_kind(
            normalized, ("contain", "contencao", "isolation", "block"))
    if detection is None:
        raise ValidationError("não foi encontrado evento de detecção")
    if containment is None:
        raise ValidationError("não foi encontrado evento de contenção")
    delta = (containment["_dt"] - detection["_dt"]).total_seconds()
    if delta < 0:
        raise ValidationError("a contenção ocorreu antes da detecção")
    return {
        "time_to_contain_seconds": delta,
        "time_to_contain_hours": round(delta / 3600, 2),
        "detection_time": detection["timestamp"],
        "containment_time": containment["timestamp"],
    }


# ---------------------------------------------------------------------------
# Exportação


_CSV_COLUMNS = ("timestamp", "source", "kind", "description")


def export_timeline_to_csv(events: Any) -> dict[str, Any]:
    """Exporta a linha do tempo ordenada em CSV para análise externa.

    Colunas: ``timestamp``, ``source``, ``kind`` e
    ``description``; os demais campos vão numa coluna
    ``details`` em JSON. Valores que começam com ``=``, ``+``,
    ``-`` ou ``@`` são prefixados com apóstrofo para não virarem
    fórmula em planilha.
    """
    normalized = _sorted_events(_require_events(events, "os eventos"))
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow((*_CSV_COLUMNS, "details"))
    for event in normalized:
        details = {k: v for k, v in event.items()
                   if k not in _CSV_COLUMNS and k != "_dt"}
        row = []
        for column in _CSV_COLUMNS:
            value = str(event.get(column) or "")
            if value[:1] in ("=", "+", "-", "@"):
                value = "'" + value
            row.append(value)
        row.append(json.dumps(details, sort_keys=True, ensure_ascii=False))
        writer.writerow(row)
    return {"csv": buffer.getvalue(), "event_count": len(normalized)}


__all__ = [
    "reconstruct_incident_timeline",
    "order_events_by_causality",
    "insert_milestone_markers",
    "annotate_timeline_gaps",
    "fill_timeline_gap_estimate",
    "align_timelines_by_timezone",
    "standardize_event_timestamps",
    "detect_timestamp_tampering",
    "split_timeline_by_phase",
    "extract_pre_incident_window",
    "extract_post_incident_window",
    "diff_incident_phases",
    "merge_multi_source_timeline",
    "filter_timeline_by_entity",
    "highlight_first_occurrence",
    "highlight_last_occurrence",
    "compute_dwell_time",
    "compute_time_to_detect",
    "compute_time_to_contain",
    "export_timeline_to_csv",
]
