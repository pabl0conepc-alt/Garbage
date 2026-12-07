"""Linha do tempo forense — lote D03 (grupo D).

Agregação e correlação de eventos de várias fontes (MFT, EVTX,
navegador, logs, USB, rede) numa super-linha do tempo única, com
detecção de lacunas, skew de relógio, normalização de fuso horário,
correlações (logon→execução, arquivo→log, rede→host, USB),
exportação em CSV/JSONL e detecção de rajadas e atividade fora de
horário.

Tudo é offline e somente leitura: os eventos chegam como dicts
(ou JSON) entregues pelo operador, com timestamps em ISO 8601,
epoch (segundos ou milissegundos) ou FILETIME. Nada acessa rede
ou disco.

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

_MAX_EVENTS = 100_000

_TIME_KEYS = ("timestamp", "time", "time_created", "created",
              "date", "start_time", "event_time")

_MFT_TIME_KINDS = (
    ("created", "mft_created", "criado"),
    ("modified", "mft_modified_content", "modificado"),
    ("accessed", "mft_accessed", "acessado"),
    ("mft_modified", "mft_modified_record", "registro MFT alterado"),
)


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
                        "%d/%m/%Y %H:%M:%S", "%Y/%m/%d %H:%M:%S"):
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


def _event_time(event: dict[str, Any]) -> datetime | None:
    """Primeiro timestamp interpretável de um evento."""
    for key in _TIME_KEYS:
        parsed = _parse_ts(event.get(key))
        if parsed is not None:
            return parsed
    return None


def _iso(moment: datetime | None) -> str | None:
    """Datetime UTC para ISO 8601 com ``Z``."""
    if moment is None:
        return None
    return moment.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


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
        normalized["description"] = str(
            event.get("title") or event.get("message") or
            event.get("url") or event.get("name") or normalized["kind"])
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


def _merge_sources(sources: Any) -> list[dict[str, Any]]:
    """Achata fontes de eventos (lista, dict ou lista de dicts)."""
    merged: list[dict[str, Any]] = []
    if isinstance(sources, dict):
        for name, events in sources.items():
            for event in _require_events(events, f"a fonte {name}"):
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
                raise ValidationError("cada fonte precisa ser dict ou lista de eventos")
    else:
        raise ValidationError("sources precisa ser lista ou dicionário")
    merged = [e for e in merged if e is not None]
    merged.sort(key=lambda e: e["_dt"])
    return merged


def build_super_timeline(sources: Any) -> dict[str, Any]:
    """Agrega artefatos em super-linha do tempo única.

    Aceita um dicionário ``fonte -> eventos``, uma lista de
    ``{"source": nome, "events": [...]}`` ou uma lista plana de
    eventos. Normaliza todos os timestamps para UTC, ordena,
    remove duplicatas exatas (mesmo timestamp, fonte, tipo e
    descrição) e devolve o intervalo coberto.
    """
    merged = _merge_sources(sources)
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
    return {
        "events": public,
        "event_count": len(public),
        "sources": sorted({e["source"] for e in public}),
        "start": public[0]["timestamp"] if public else None,
        "end": public[-1]["timestamp"] if public else None,
        "duplicates_removed": duplicates,
    }


def merge_mft_evtx_timeline(mft_events: Any, evtx_events: Any) -> dict[str, Any]:
    """Funde MFT e EVTX em linha do tempo comum.

    Cada registro MFT vira até quatro eventos (criado,
    modificado, acessado e registro alterado), com os tempos em
    ISO, epoch ou FILETIME. Cada evento EVTX vira um evento com
    ``kind`` igual a ``evtx_<EventID>``. O resultado é ordenado
    por timestamp.
    """
    mft = _require_events(mft_events, "os eventos MFT")
    evtx = _require_events(evtx_events, "os eventos EVTX")
    expanded: list[dict[str, Any]] = []
    for record in mft:
        name = record.get("file_name", record.get("name", ""))
        record_number = record.get("record_number")
        stamps: dict[str, Any] = {}
        if isinstance(record.get("timestamps"), dict):
            stamps.update(record["timestamps"])
        for key, _kind, _label in _MFT_TIME_KINDS:
            if key in record:
                stamps[key] = record[key]
        for key, kind, label in _MFT_TIME_KINDS:
            if key not in stamps:
                continue
            moment = _parse_ts(stamps[key])
            if moment is None:
                continue
            expanded.append({
                "timestamp": _iso(moment),
                "source": "mft",
                "kind": kind,
                "description": f"{name} {label}" if name else label,
                "record_number": record_number,
                "file_name": name or None,
            })
    for event in evtx:
        moment = _event_time(event)
        if moment is None:
            continue
        event_id = event.get("event_id", event.get("EventID"))
        expanded.append({
            "timestamp": _iso(moment),
            "source": "evtx",
            "kind": f"evtx_{event_id}" if event_id is not None else "evtx",
            "description": str(event.get("description") or
                               f"EVTX {event_id}"),
            "event_id": event_id,
            "channel": event.get("channel"),
            "computer": event.get("computer"),
        })
    expanded.sort(key=lambda e: _parse_ts(e["timestamp"]))
    return {
        "events": expanded,
        "event_count": len(expanded),
        "mft_event_count": sum(1 for e in expanded if e["source"] == "mft"),
        "evtx_event_count": sum(1 for e in expanded if e["source"] == "evtx"),
        "start": expanded[0]["timestamp"] if expanded else None,
        "end": expanded[-1]["timestamp"] if expanded else None,
    }


def merge_browser_log_timeline(browser_events: Any,
                               log_events: Any) -> dict[str, Any]:
    """Funde histórico de navegador e logs em linha do tempo.

    Visitas do navegador viram eventos ``browser_visit`` com URL
    e título; entradas de log mantêm seu tipo. O resultado é
    ordenado por timestamp.
    """
    browser = _require_events(browser_events, "o histórico do navegador")
    logs = _require_events(log_events, "os logs")
    merged: list[dict[str, Any]] = []
    for visit in browser:
        moment = _event_time(visit)
        if moment is None:
            continue
        merged.append({
            "timestamp": _iso(moment),
            "source": "browser",
            "kind": "browser_visit",
            "description": str(visit.get("title") or visit.get("url") or "visita"),
            "url": visit.get("url"),
            "title": visit.get("title"),
        })
    for entry in logs:
        moment = _event_time(entry)
        if moment is None:
            continue
        merged.append({
            "timestamp": _iso(moment),
            "source": "log",
            "kind": str(entry.get("kind") or entry.get("type") or "log"),
            "description": str(entry.get("description") or
                               entry.get("message") or "entrada de log"),
            "message": entry.get("message"),
        })
    merged.sort(key=lambda e: _parse_ts(e["timestamp"]))
    return {
        "events": merged,
        "event_count": len(merged),
        "browser_event_count": sum(1 for e in merged if e["source"] == "browser"),
        "log_event_count": sum(1 for e in merged if e["source"] == "log"),
        "start": merged[0]["timestamp"] if merged else None,
        "end": merged[-1]["timestamp"] if merged else None,
    }


def detect_timestamp_gaps(events: Any,
                          min_gap_seconds: int = 3600) -> dict[str, Any]:
    """Detecta lacunas de timestamp na linha do tempo.

    Ordena os eventos e lista os intervalos entre eventos
    consecutivos maiores que ``min_gap_seconds``. Devolve cada
    lacuna com início, fim e duração em segundos.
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
            })
    return {
        "gaps": gaps,
        "gap_count": len(gaps),
        "longest_gap_seconds": max(
            (g["duration_seconds"] for g in gaps), default=0),
    }


def detect_clock_skew_timeline(events: Any,
                               threshold_seconds: int = 300) -> dict[str, Any]:
    """Detecta skew de relógio entre fontes da linha do tempo.

    Calcula a mediana dos timestamps de cada fonte e compara com
    a mediana global. Fontes cujo desvio passa de
    ``threshold_seconds`` são marcadas como suspeitas — um sinal
    de relógio adiantado/atrasado ou de timestamps manipulados.
    """
    if threshold_seconds < 0:
        raise ValidationError("threshold_seconds não pode ser negativo")
    normalized = _sorted_events(_require_events(events, "os eventos"))
    if not normalized:
        return {"sources": [], "suspect_sources": []}
    global_median = statistics.median(
        [e["_dt"].timestamp() for e in normalized])
    by_source: dict[str, list[float]] = {}
    for event in normalized:
        by_source.setdefault(event["source"], []).append(
            event["_dt"].timestamp())
    sources: list[dict[str, Any]] = []
    suspects: list[str] = []
    for name in sorted(by_source):
        stamps = by_source[name]
        median = statistics.median(stamps)
        offset = median - global_median
        suspect = abs(offset) > threshold_seconds
        if suspect:
            suspects.append(name)
        sources.append({
            "source": name,
            "event_count": len(stamps),
            "median": _iso(datetime.fromtimestamp(median, timezone.utc)),
            "offset_seconds": offset,
            "suspect": suspect,
        })
    return {"sources": sources, "suspect_sources": suspects}


def parse_timezone_offsets(events: Any, offsets: Any) -> dict[str, Any]:
    """Resolve offsets de fuso para normalização UTC.

    ``offsets`` mapeia fonte para fuso: ``"+03:00"``, ``"-05:00"``,
    ``"Z"`` ou nome IANA (``"America/Sao_Paulo"``). Timestamps
    sem fuso são interpretados como hora local da fonte e
    convertidos para UTC; timestamps que já trazem fuso são
    mantidos. Devolve os eventos com ``timestamp_utc`` e o offset
    aplicado.
    """
    normalized = _require_events(events, "os eventos")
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
            zones[str(source)] = timezone(sign * timedelta(hours=hours, minutes=minutes))
            continue
        try:
            zones[str(source)] = ZoneInfo(text)
        except ZoneInfoNotFoundError as exc:
            raise ValidationError(f"fuso desconhecido para {source}: {spec}") from exc
    result: list[dict[str, Any]] = []
    for event in normalized:
        moment = _event_time(event)
        if moment is None:
            continue
        source = str(event.get("source") or "desconhecida")
        zone = zones.get(source)
        raw = None
        for key in _TIME_KEYS:
            if event.get(key) is not None:
                raw = event.get(key)
                break
        converted = moment
        if zone is not None and raw is not None:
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
            if naive is not None:
                converted = naive.replace(tzinfo=zone).astimezone(timezone.utc)
        public = dict(event)
        public["timestamp"] = _iso(converted)
        public["source"] = source
        public["timestamp_utc"] = _iso(converted)
        public["utc_offset"] = str(zone) if zone is not None else None
        public["original_timestamp"] = _iso(moment)
        public["_dt"] = converted
        result.append(public)
    result.sort(key=lambda e: e["_dt"])
    public_result = [{k: v for k, v in e.items() if k != "_dt"} for e in result]
    return {"events": public_result, "event_count": len(public_result)}


def _match_key(event: dict[str, Any], *keys: str) -> str | None:
    """Primeiro valor não vazio entre as chaves, normalizado."""
    for key in keys:
        value = event.get(key)
        if value is not None and str(value) != "":
            return str(value).strip().lower()
    return None


def correlate_usb_timeline(usb_events: Any, registry_events: Any,
                           evtx_events: Any,
                           window_seconds: int = 60) -> dict[str, Any]:
    """Correlaciona eventos USB em linha do tempo.

    Casa conexões USB (PnP/EVTX 20001) com entradas de registro
    e eventos EVTX pelo identificador do dispositivo (serial ou
    ID de instância) dentro de ``window_seconds``. Quando não há
    identificador, casa por proximidade temporal. Devolve as
    correlações e quantos eventos USB ficaram sem par.
    """
    if window_seconds < 0:
        raise ValidationError("window_seconds não pode ser negativo")
    usb = _sorted_events(_require_events(usb_events, "os eventos USB"))
    registry = _sorted_events(_require_events(registry_events, "os eventos de registro"))
    evtx = _sorted_events(_require_events(evtx_events, "os eventos EVTX"))
    correlations: list[dict[str, Any]] = []
    matched_usb: set[int] = set()
    for i, plug in enumerate(usb):
        device = _match_key(plug, "device_id", "serial", "device",
                            "device_instance_id")
        best_reg: dict[str, Any] | None = None
        best_reg_delta: float | None = None
        for reg in registry:
            reg_device = _match_key(reg, "device_id", "serial", "device",
                                    "device_instance_id")
            if device and reg_device and device != reg_device:
                continue
            delta = abs((reg["_dt"] - plug["_dt"]).total_seconds())
            if delta <= window_seconds and (
                    best_reg_delta is None or delta < best_reg_delta):
                best_reg = reg
                best_reg_delta = delta
        best_evtx: dict[str, Any] | None = None
        best_evtx_delta: float | None = None
        for evt in evtx:
            evt_device = _match_key(evt, "device_id", "serial", "device",
                                    "device_instance_id")
            if device and evt_device and device != evt_device:
                continue
            delta = abs((evt["_dt"] - plug["_dt"]).total_seconds())
            if delta <= window_seconds and (
                    best_evtx_delta is None or delta < best_evtx_delta):
                best_evtx = evt
                best_evtx_delta = delta
        if best_reg is not None or best_evtx is not None:
            matched_usb.add(i)
            correlations.append({
                "usb_event": _public([plug])[0],
                "registry_event": _public([best_reg])[0] if best_reg else None,
                "evtx_event": _public([best_evtx])[0] if best_evtx else None,
                "device": device,
            })
    return {
        "correlations": correlations,
        "correlation_count": len(correlations),
        "usb_event_count": len(usb),
        "unmatched_usb_count": len(usb) - len(matched_usb),
    }


def correlate_logon_execution(logon_events: Any, execution_events: Any,
                              window_seconds: int = 3600) -> dict[str, Any]:
    """Correlaciona logons com execuções subsequentes.

    Para cada logon (4624) com conta, lista as execuções (4688)
    da mesma conta dentro de ``window_seconds`` após o logon.
    Devolve os pares com o atraso em segundos entre logon e
    execução.
    """
    if window_seconds < 0:
        raise ValidationError("window_seconds não pode ser negativo")
    logons = _sorted_events(_require_events(logon_events, "os logons"))
    executions = _sorted_events(
        _require_events(execution_events, "as execuções"))
    pairs: list[dict[str, Any]] = []
    for logon in logons:
        account = _match_key(logon, "account", "target_user_name", "user")
        for execution in executions:
            exec_account = _match_key(
                execution, "account", "subject_user_name", "user")
            if account and exec_account and account != exec_account:
                continue
            delta = (execution["_dt"] - logon["_dt"]).total_seconds()
            if 0 <= delta <= window_seconds:
                pairs.append({
                    "logon": _public([logon])[0],
                    "execution": _public([execution])[0],
                    "account": account,
                    "delay_seconds": delta,
                })
    return {"pairs": pairs, "pair_count": len(pairs),
            "logon_count": len(logons),
            "execution_count": len(executions)}


def correlate_file_access_timeline(file_events: Any, log_events: Any,
                                   window_seconds: int = 60) -> dict[str, Any]:
    """Correlaciona acessos a arquivos com eventos.

    Casa eventos de acesso a arquivo (MFT/USN) com entradas de
    log pelo caminho do arquivo (normalizado, sem diferenciar
    maiúsculas/minúsculas nem ``/`` de ``\\``) dentro de
    ``window_seconds``.
    """
    if window_seconds < 0:
        raise ValidationError("window_seconds não pode ser negativo")
    files = _sorted_events(_require_events(file_events, "os acessos a arquivo"))
    logs = _sorted_events(_require_events(log_events, "os logs"))
    pairs: list[dict[str, Any]] = []

    def norm(path: str | None) -> str | None:
        if not path:
            return None
        return str(path).replace("\\", "/").strip().lower()

    for access in files:
        path = norm(_match_key(access, "path", "file_name", "file"))
        if path is None:
            continue
        for entry in logs:
            entry_path = norm(_match_key(entry, "path", "file_name", "file"))
            if entry_path is not None and entry_path != path:
                continue
            delta = abs((entry["_dt"] - access["_dt"]).total_seconds())
            if delta <= window_seconds:
                pairs.append({
                    "file_event": _public([access])[0],
                    "log_event": _public([entry])[0],
                    "path": path,
                    "delta_seconds": delta,
                })
    return {"pairs": pairs, "pair_count": len(pairs),
            "file_event_count": len(files),
            "log_event_count": len(logs)}


def correlate_network_timeline(network_events: Any, host_events: Any,
                               window_seconds: int = 60) -> dict[str, Any]:
    """Correlaciona eventos de rede com atividade do host.

    Casa conexões de rede com eventos do host pelo endereço IP
    (origem ou destino) dentro de ``window_seconds``.
    """
    if window_seconds < 0:
        raise ValidationError("window_seconds não pode ser negativo")
    network = _sorted_events(
        _require_events(network_events, "os eventos de rede"))
    host = _sorted_events(_require_events(host_events, "os eventos do host"))
    pairs: list[dict[str, Any]] = []
    for conn in network:
        ips = {v for v in (
            _match_key(conn, "source_ip", "ip"),
            _match_key(conn, "remote_ip", "destination_ip", "dest_ip"),
        ) if v}
        if not ips:
            continue
        for event in host:
            event_ips = {v for v in (
                _match_key(event, "source_ip", "ip"),
                _match_key(event, "remote_ip", "destination_ip", "dest_ip"),
            ) if v}
            if not ips & event_ips:
                continue
            delta = abs((event["_dt"] - conn["_dt"]).total_seconds())
            if delta <= window_seconds:
                pairs.append({
                    "network_event": _public([conn])[0],
                    "host_event": _public([event])[0],
                    "ip": sorted(ips & event_ips)[0],
                    "delta_seconds": delta,
                })
    return {"pairs": pairs, "pair_count": len(pairs),
            "network_event_count": len(network),
            "host_event_count": len(host)}


# ---------------------------------------------------------------------------
# Exportação e resumo


_CSV_COLUMNS = ("timestamp", "source", "kind", "description")


def export_timeline_csv(events: Any) -> dict[str, Any]:
    """Exporta linha do tempo em CSV.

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


def export_timeline_jsonl(events: Any) -> dict[str, Any]:
    """Exporta linha do tempo em JSONL.

    Um objeto JSON por linha, com chaves ordenadas e timestamps
    em UTC. Eventos sem timestamp interpretável são descartados.
    """
    normalized = _sorted_events(_require_events(events, "os eventos"))
    lines = []
    for event in _public(normalized):
        lines.append(json.dumps(event, sort_keys=True, ensure_ascii=False))
    text = "\n".join(lines)
    if text:
        text += "\n"
    return {"jsonl": text, "event_count": len(normalized)}


def summarize_timeline_gaps(events: Any,
                            min_gap_seconds: int = 3600) -> dict[str, Any]:
    """Resume lacunas e cobertura da linha do tempo.

    Devolve início, fim, duração total, contagem de eventos,
    lacunas acima de ``min_gap_seconds``, a maior lacuna, o tempo
    total em lacuna e a cobertura (fração do período com
    eventos, em porcentagem).
    """
    if min_gap_seconds < 0:
        raise ValidationError("min_gap_seconds não pode ser negativo")
    normalized = _sorted_events(_require_events(events, "os eventos"))
    gaps_info = detect_timestamp_gaps(
        _public(normalized), min_gap_seconds=min_gap_seconds)
    gaps = gaps_info["gaps"]
    total_gap = sum(g["duration_seconds"] for g in gaps)
    if len(normalized) >= 2:
        span = (normalized[-1]["_dt"] - normalized[0]["_dt"]).total_seconds()
        start = normalized[0]["timestamp"]
        end = normalized[-1]["timestamp"]
    else:
        span = 0
        start = normalized[0]["timestamp"] if normalized else None
        end = start
    coverage = 100.0 * (span - total_gap) / span if span > 0 else 100.0
    return {
        "start": start,
        "end": end,
        "span_seconds": span,
        "event_count": len(normalized),
        "gap_count": len(gaps),
        "longest_gap_seconds": gaps_info["longest_gap_seconds"],
        "total_gap_seconds": total_gap,
        "coverage_percent": round(coverage, 2),
        "gaps": gaps,
    }


def detect_burst_activity(events: Any, window_seconds: int = 60,
                          min_events: int = 10) -> dict[str, Any]:
    """Detecta rajadas de atividade em janelas curtas.

    Janela deslizante de ``window_seconds``: qualquer janela com
    ao menos ``min_events`` eventos vira uma rajada; janelas
    sobrepostas são fundidas. Devolve início, fim, contagem e
    eventos por minuto de cada rajada.
    """
    if window_seconds < 1:
        raise ValidationError("window_seconds precisa ser maior que zero")
    if min_events < 2:
        raise ValidationError("min_events precisa ser ao menos 2")
    normalized = _sorted_events(_require_events(events, "os eventos"))
    ranges: list[list[int]] = []
    left = 0
    for right, event in enumerate(normalized):
        while (event["_dt"] - normalized[left]["_dt"]).total_seconds() > window_seconds:
            left += 1
        if right - left + 1 >= min_events:
            if ranges and left <= ranges[-1][1]:
                ranges[-1][1] = max(ranges[-1][1], right)
            else:
                ranges.append([left, right])
    bursts: list[dict[str, Any]] = []
    for start_idx, end_idx in ranges:
        start = normalized[start_idx]["_dt"]
        end = normalized[end_idx]["_dt"]
        count = end_idx - start_idx + 1
        span = max((end - start).total_seconds(), 1)
        bursts.append({
            "start": _iso(start),
            "end": _iso(end),
            "event_count": count,
            "events_per_minute": round(count / span * 60, 2),
        })
    return {"bursts": bursts, "burst_count": len(bursts)}


def detect_off_hours_activity(events: Any, work_start_hour: int = 8,
                              work_end_hour: int = 18,
                              weekend_off: bool = True) -> dict[str, Any]:
    """Detecta atividade fora do horário habitual.

    Eventos com hora UTC fora de ``[work_start_hour,
    work_end_hour)`` — e, com ``weekend_off``, aos sábados e
    domingos — são marcados como fora de horário. Devolve os
    eventos, a contagem, a porcentagem e a distribuição por hora.
    """
    if not 0 <= work_start_hour <= 23 or not 0 <= work_end_hour <= 24:
        raise ValidationError("horas de trabalho precisam estar entre 0 e 24")
    if work_start_hour >= work_end_hour:
        raise ValidationError("work_start_hour precisa ser menor que work_end_hour")
    normalized = _sorted_events(_require_events(events, "os eventos"))
    by_hour: dict[int, int] = {}
    off_hours: list[dict[str, Any]] = []
    for event in normalized:
        moment = event["_dt"]
        by_hour[moment.hour] = by_hour.get(moment.hour, 0) + 1
        off = not work_start_hour <= moment.hour < work_end_hour
        if weekend_off and moment.weekday() >= 5:
            off = True
        if off:
            off_hours.append(event)
    public_off = _public(off_hours)
    total = len(normalized)
    return {
        "off_hours_events": public_off,
        "off_hours_count": len(public_off),
        "total_count": total,
        "off_hours_percent": round(100.0 * len(public_off) / total, 2) if total else 0.0,
        "by_hour": {str(h): by_hour.get(h, 0) for h in range(24)},
    }


__all__ = [
    "build_super_timeline",
    "merge_mft_evtx_timeline",
    "merge_browser_log_timeline",
    "detect_timestamp_gaps",
    "detect_clock_skew_timeline",
    "parse_timezone_offsets",
    "correlate_usb_timeline",
    "correlate_logon_execution",
    "correlate_file_access_timeline",
    "correlate_network_timeline",
    "export_timeline_csv",
    "export_timeline_jsonl",
    "summarize_timeline_gaps",
    "detect_burst_activity",
    "detect_off_hours_activity",
]
