"""Inventário de apps do macOS — lote D04 (grupo D).

Parsers offline e somente leitura de artefatos de apps do macOS
fornecidos pelo operador: History.db e Downloads.plist do Safari,
caixas do Apple Mail e mensagens .emlx, chat.db (iMessage),
CallHistory, AddressBook, Calendar Cache, Reminders, Notes,
Photos.sqlite, consolidated.db (localização), knowledgeC.db
(uso de apps), powerlog e histórico da Siri.

Os bancos SQLite chegam já exportados como JSON (lista de
objetos) ou como lista de dicts — nada aqui abre o arquivo
``.db`` nem o disco. Os plists chegam como texto XML (ou dict
já decodificado). Datas Apple (segundos desde 2001-01-01) são
convertidas para ISO.

Limitação LGPD: mensagens, chamadas, contatos, calendário,
lembretes, notas, fotos e localizações são dados pessoais do
dono do dispositivo. Este módulo só normaliza artefatos de um
dispositivo que o próprio operador possui e forneceu; nada aqui
sai do host, nada é correlacionado com terceiros e nada serve
para doxxing. O conteúdo de mensagens é devolvido apenas como
trecho curto para triagem local, quando o operador já o forneceu.
"""

from __future__ import annotations

import plistlib
import re
from datetime import datetime, timezone
from typing import Any

from ..errors import ValidationError
from ..offline_common import load_json

_MAX_TEXT = 50_000_000
_MAX_ROWS = 100_000
_APPLE_EPOCH_OFFSET = 978307200  # 2001-01-01 em época Unix
_SNIPPET_LEN = 200


def _require_text(text: Any, what: str) -> str:
    """Valida que a entrada é texto não vazio e dentro do limite."""
    if not isinstance(text, str):
        raise ValidationError(f"{what} precisa ser texto")
    if not text.strip():
        raise ValidationError(f"{what} está vazio")
    if len(text) > _MAX_TEXT:
        raise ValidationError(f"{what} excede o limite de {_MAX_TEXT} caracteres")
    return text


def _lines(text: str) -> list[str]:
    """Devolve as linhas não vazias do texto."""
    return [line.strip() for line in text.splitlines() if line.strip()]


def _load_rows(source: Any, what: str) -> list[dict[str, Any]]:
    """Normaliza linhas de banco exportado: JSON, lista ou dict único."""
    if isinstance(source, str):
        try:
            data = load_json(source, _MAX_TEXT, error=ValidationError)
        except ValidationError:
            raise
        except Exception as exc:
            raise ValidationError(f"{what} não é JSON válido: {exc}") from exc
    elif isinstance(source, (list, dict)):
        data = source
    else:
        raise ValidationError(f"{what} precisa ser JSON, lista ou dicionário")
    if isinstance(data, dict):
        rows = data.get("rows") or data.get("entries") or [data]
    elif isinstance(data, list):
        rows = data
    else:
        raise ValidationError(f"{what} precisa ser uma lista de linhas")
    if len(rows) > _MAX_ROWS:
        raise ValidationError(f"{what} excede o limite de {_MAX_ROWS} linhas")
    return [row for row in rows if isinstance(row, dict)]


def _load_plist(source: Any, what: str) -> dict[str, Any]:
    """Decodifica um plist XML (texto/bytes) ou aceita dict pronto."""
    if isinstance(source, dict):
        return source
    if isinstance(source, (bytes, bytearray)):
        raw = bytes(source)
    elif isinstance(source, str):
        raw = _require_text(source, what).encode("utf-8")
    else:
        raise ValidationError(f"{what} precisa ser texto plist, bytes ou dicionário")
    if len(raw) > _MAX_TEXT:
        raise ValidationError(f"{what} excede o limite de {_MAX_TEXT} caracteres")
    try:
        data = plistlib.loads(raw)
    except Exception as exc:
        raise ValidationError(f"{what} não é um plist válido: {exc}") from exc
    if not isinstance(data, dict):
        raise ValidationError(f"{what} precisa ser um plist de nível superior (dict)")
    return data


def _apple_date(value: Any) -> str | None:
    """Converte data Apple (segundos ou nanos desde 2001-01-01) para ISO."""
    if value is None:
        return None
    if isinstance(value, str):
        return value
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    if number > 1e15:  # nanossegundos
        number = number / 1e9
    try:
        moment = datetime.fromtimestamp(
            number + _APPLE_EPOCH_OFFSET, tz=timezone.utc
        )
    except (OverflowError, OSError, ValueError):
        return None
    return moment.isoformat().replace("+00:00", "Z")


def _to_iso(value: Any) -> str | None:
    """Converte data Apple, época Unix ou ISO para ISO."""
    if value is None:
        return None
    if isinstance(value, str):
        return value
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    if number > 1e15:
        return _apple_date(number)
    if number > 1e9:  # época Unix
        try:
            return datetime.fromtimestamp(number, tz=timezone.utc).isoformat().replace(
                "+00:00", "Z"
            )
        except (OverflowError, OSError, ValueError):
            return None
    return _apple_date(number)


def _get(row: dict[str, Any], *keys: str) -> Any:
    """Devolve o primeiro valor presente entre as chaves dadas."""
    for key in keys:
        if key in row and row[key] is not None:
            return row[key]
    return None


def _snippet(text: Any) -> str | None:
    """Corta um texto para o tamanho de triagem."""
    if text is None:
        return None
    text = str(text)
    return text[:_SNIPPET_LEN] if len(text) > _SNIPPET_LEN else text


# ---------------------------------------------------------------------------
# Safari / Mail
# ---------------------------------------------------------------------------


def parse_safari_history(source: Any) -> dict[str, Any]:
    """Extrai o histórico do Safari (History.db).

    Aceita linhas exportadas com url, título, data da visita
    (Apple epoch, Unix ou ISO) e contagem de visitas. Devolve as
    visitas ordenadas por data e o resumo por domínio.
    """
    rows = _load_rows(source, "o histórico do Safari")
    visits: list[dict[str, Any]] = []
    by_domain: dict[str, int] = {}
    for row in rows:
        url = _get(row, "url", "URL", "origin_url")
        if not url:
            continue
        domain_match = re.match(r"(?:https?://)?([^/]+)", str(url))
        domain = domain_match.group(1) if domain_match else None
        visits.append(
            {
                "url": str(url),
                "title": _get(row, "title", "page_title"),
                "visit_time": _to_iso(_get(row, "visit_time", "last_visit_time", "date")),
                "visit_count": _get(row, "visit_count", "count") or 1,
                "domain": domain,
            }
        )
        if domain:
            by_domain[domain] = by_domain.get(domain, 0) + 1
    if not visits:
        raise ValidationError("nenhuma visita encontrada no histórico do Safari")
    visits.sort(key=lambda v: v["visit_time"] or "", reverse=True)
    return {"visits": visits, "total": len(visits), "by_domain": by_domain}


def parse_safari_downloads(source: Any) -> dict[str, Any]:
    """Lista downloads do Safari.

    Aceita o Downloads.plist (texto/bytes/dict) ou linhas
    exportadas com url, caminho, tamanho e estado. Devolve os
    downloads e o resumo por estado.
    """
    if isinstance(source, (dict, bytes, bytearray)) or (
        isinstance(source, str) and source.strip().startswith("<?xml")
    ):
        data = _load_plist(source, "o Downloads.plist")
        raw_list = data.get("DownloadHistory") or data.get("downloads") or []
        rows = raw_list if isinstance(raw_list, list) else [data]
    else:
        rows = _load_rows(source, "os downloads do Safari")
    downloads: list[dict[str, Any]] = []
    by_state: dict[str, int] = {}
    for row in rows:
        if not isinstance(row, dict):
            continue
        url = _get(row, "DownloadURL", "url", "download_url")
        if not url:
            continue
        state = str(_get(row, "state", "DownloadState") or "unknown")
        downloads.append(
            {
                "url": str(url),
                "path": _get(row, "DownloadPath", "path", "destination"),
                "bytes": _get(row, "DownloadBytes", "bytes", "size"),
                "state": state,
                "date": _to_iso(_get(row, "date", "DownloadDate")),
            }
        )
        by_state[state] = by_state.get(state, 0) + 1
    if not downloads:
        raise ValidationError("nenhum download encontrado")
    return {"downloads": downloads, "total": len(downloads), "by_state": by_state}


def parse_mail_app_mailboxes(source: Any) -> dict[str, Any]:
    """Lista caixas de correio do Apple Mail.

    Aceita linhas exportadas (ou texto com um nome de caixa por
    linha) com nome, caminho e contagem de mensagens. Devolve as
    caixas e o total de mensagens.
    """
    if isinstance(source, str) and not source.strip().startswith(("[", "{")):
        text = _require_text(source, "a lista de caixas do Mail")
        rows = [{"name": line.strip()} for line in text.splitlines() if line.strip()]
    else:
        rows = _load_rows(source, "as caixas do Apple Mail")
    mailboxes: list[dict[str, Any]] = []
    total_messages = 0
    for row in rows:
        name = _get(row, "name", "mailbox", "mailbox_name")
        if not name:
            continue
        count = _get(row, "message_count", "count", "messages") or 0
        try:
            count = int(count)
        except (TypeError, ValueError):
            count = 0
        total_messages += count
        mailboxes.append(
            {
                "name": str(name),
                "path": _get(row, "path", "url"),
                "message_count": count,
                "account": _get(row, "account", "account_name"),
            }
        )
    if not mailboxes:
        raise ValidationError("nenhuma caixa de correio encontrada")
    return {
        "mailboxes": mailboxes,
        "total": len(mailboxes),
        "total_messages": total_messages,
    }


def parse_apple_mail_emlx(text: str) -> dict[str, Any]:
    """Extrai mensagens .emlx com remetente e data.

    O formato .emlx começa com o tamanho em bytes numa linha,
    seguido dos cabeçalhos RFC 822 (From, To, Subject, Date) e do
    corpo. Devolve os cabeçalhos, a data e um trecho do corpo.
    """
    text = _require_text(text, "o arquivo .emlx")
    lines = text.splitlines()
    if not lines:
        raise ValidationError("arquivo .emlx vazio")
    declared_bytes = None
    first = lines[0].strip()
    if first.isdigit():
        declared_bytes = int(first)
        lines = lines[1:]
    headers: dict[str, str] = {}
    current_key: str | None = None
    body_lines: list[str] = []
    in_body = False
    for line in lines:
        if not in_body:
            if line.strip() == "":
                in_body = True
                continue
            header_match = re.match(r"^([A-Za-z][A-Za-z0-9\-]*):\s*(.*)$", line)
            if header_match:
                current_key = header_match.group(1).lower()
                headers[current_key] = header_match.group(2).strip()
            elif current_key and line.startswith((" ", "\t")):
                headers[current_key] += " " + line.strip()
            else:
                in_body = True
                body_lines.append(line)
        else:
            body_lines.append(line)
    if not headers:
        raise ValidationError("nenhum cabeçalho encontrado no .emlx")
    body = "\n".join(body_lines).strip()
    return {
        "declared_bytes": declared_bytes,
        "from": headers.get("from"),
        "to": headers.get("to"),
        "subject": headers.get("subject"),
        "date": headers.get("date"),
        "message_id": headers.get("message-id"),
        "body_snippet": _snippet(body),
        "headers": headers,
    }


# ---------------------------------------------------------------------------
# Mensagens / chamadas / contatos
# ---------------------------------------------------------------------------


def parse_messages_db(source: Any) -> dict[str, Any]:
    """Extrai mensagens iMessage (chat.db).

    Aceita linhas exportadas com texto, identificador do contato,
    data (Apple epoch) e direção (is_from_me). Devolve as mensagens
    com trecho do texto e o resumo por contato e por serviço.
    """
    rows = _load_rows(source, "o chat.db")
    messages: list[dict[str, Any]] = []
    by_handle: dict[str, int] = {}
    by_service: dict[str, int] = {}
    for row in rows:
        text_value = _get(row, "text", "message", "body")
        handle = _get(row, "handle_id", "handle", "contact", "phone")
        service = str(_get(row, "service", "service_name") or "iMessage")
        messages.append(
            {
                "text_snippet": _snippet(text_value),
                "handle": str(handle) if handle is not None else None,
                "date": _to_iso(_get(row, "date", "date_read", "timestamp")),
                "is_from_me": bool(_get(row, "is_from_me", "from_me") or False),
                "service": service,
                "message_id": _get(row, "id", "guid", "ROWID"),
            }
        )
        if handle is not None:
            key = str(handle)
            by_handle[key] = by_handle.get(key, 0) + 1
        by_service[service] = by_service.get(service, 0) + 1
    if not messages:
        raise ValidationError("nenhuma mensagem encontrada no chat.db")
    return {
        "messages": messages,
        "total": len(messages),
        "by_handle": by_handle,
        "by_service": by_service,
    }


def parse_call_history_db(source: Any) -> dict[str, Any]:
    """Lista o histórico de chamadas (CallHistory).

    Aceita linhas exportadas com número/contato, duração, data e
    tipo (incoming/outgoing/missed). Devolve as chamadas e o resumo
    por tipo e a duração total.
    """
    rows = _load_rows(source, "o CallHistory")
    calls: list[dict[str, Any]] = []
    by_type: dict[str, int] = {}
    total_duration = 0
    for row in rows:
        duration = _get(row, "duration", "call_duration") or 0
        try:
            duration = int(duration)
        except (TypeError, ValueError):
            duration = 0
        total_duration += duration
        call_type = str(_get(row, "type", "call_type", "answered") or "unknown")
        calls.append(
            {
                "address": _get(row, "address", "number", "contact"),
                "date": _to_iso(_get(row, "date", "timestamp")),
                "duration_seconds": duration,
                "type": call_type,
                "disconnected_cause": _get(row, "disconnected_cause"),
            }
        )
        by_type[call_type] = by_type.get(call_type, 0) + 1
    if not calls:
        raise ValidationError("nenhuma chamada encontrada no CallHistory")
    return {
        "calls": calls,
        "total": len(calls),
        "by_type": by_type,
        "total_duration_seconds": total_duration,
    }


def parse_contacts_db(source: Any) -> dict[str, Any]:
    """Lista contatos do AddressBook.

    Aceita linhas exportadas com nome, sobrenome, organização,
    telefones e e-mails. Devolve os contatos (nomes e contagens de
    telefones/e-mails, sem expor valores além do necessário para
    triagem local do próprio operador).
    """
    rows = _load_rows(source, "o AddressBook")
    contacts: list[dict[str, Any]] = []
    for row in rows:
        first = _get(row, "first_name", "First", "first")
        last = _get(row, "last_name", "Last", "last")
        org = _get(row, "organization", "Organization", "company")
        if not first and not last and not org:
            continue
        phones = _get(row, "phones", "phone_numbers") or []
        emails = _get(row, "emails", "email_addresses") or []
        contacts.append(
            {
                "first_name": first,
                "last_name": last,
                "organization": org,
                "phone_count": len(phones) if isinstance(phones, list) else 1,
                "email_count": len(emails) if isinstance(emails, list) else 1,
                "phones": phones if isinstance(phones, list) else None,
                "emails": emails if isinstance(emails, list) else None,
            }
        )
    if not contacts:
        raise ValidationError("nenhum contato encontrado no AddressBook")
    return {"contacts": contacts, "total": len(contacts)}


def parse_calendar_db(source: Any) -> dict[str, Any]:
    """Lista eventos de calendário (Calendar Cache).

    Aceita linhas exportadas com título, início, fim e calendário.
    Devolve os eventos ordenados por início e o resumo por
    calendário.
    """
    rows = _load_rows(source, "o Calendar Cache")
    events: list[dict[str, Any]] = []
    by_calendar: dict[str, int] = {}
    for row in rows:
        title = _get(row, "title", "summary", "event_title")
        if not title:
            continue
        calendar = str(_get(row, "calendar", "calendar_name") or "unknown")
        events.append(
            {
                "title": str(title),
                "start": _to_iso(_get(row, "start", "start_date", "start_time")),
                "end": _to_iso(_get(row, "end", "end_date", "end_time")),
                "calendar": calendar,
                "location": _get(row, "location"),
                "all_day": bool(_get(row, "all_day") or False),
            }
        )
        by_calendar[calendar] = by_calendar.get(calendar, 0) + 1
    if not events:
        raise ValidationError("nenhum evento encontrado no Calendar Cache")
    events.sort(key=lambda e: e["start"] or "")
    return {"events": events, "total": len(events), "by_calendar": by_calendar}


def parse_reminders_db(source: Any) -> dict[str, Any]:
    """Lista lembretes com datas e listas.

    Aceita linhas exportadas com título, lista, data de vencimento
    e estado de conclusão. Devolve os lembretes e o resumo por
    lista e por estado.
    """
    rows = _load_rows(source, "o banco de lembretes")
    reminders: list[dict[str, Any]] = []
    by_list: dict[str, int] = {}
    completed = 0
    for row in rows:
        title = _get(row, "title", "name", "reminder")
        if not title:
            continue
        done = bool(_get(row, "completed", "is_completed", "done") or False)
        if done:
            completed += 1
        list_name = str(_get(row, "list", "list_name") or "unknown")
        reminders.append(
            {
                "title": str(title),
                "list": list_name,
                "due_date": _to_iso(_get(row, "due_date", "due", "reminder_date")),
                "completed": done,
                "priority": _get(row, "priority"),
            }
        )
        by_list[list_name] = by_list.get(list_name, 0) + 1
    if not reminders:
        raise ValidationError("nenhum lembrete encontrado")
    return {
        "reminders": reminders,
        "total": len(reminders),
        "completed": completed,
        "pending": len(reminders) - completed,
        "by_list": by_list,
    }


def parse_notes_db(source: Any) -> dict[str, Any]:
    """Extrai notas do aplicativo Notas.

    Aceita linhas exportadas com título, corpo, criação e
    modificação. Devolve as notas com trecho do corpo e o resumo
    por pasta.
    """
    rows = _load_rows(source, "o banco de notas")
    notes: list[dict[str, Any]] = []
    by_folder: dict[str, int] = {}
    for row in rows:
        title = _get(row, "title", "name")
        body = _get(row, "body", "content", "text", "snippet")
        if not title and not body:
            continue
        folder = str(_get(row, "folder", "folder_name") or "unknown")
        notes.append(
            {
                "title": title,
                "body_snippet": _snippet(body),
                "created": _to_iso(_get(row, "created", "creation_date")),
                "modified": _to_iso(_get(row, "modified", "modification_date")),
                "folder": folder,
            }
        )
        by_folder[folder] = by_folder.get(folder, 0) + 1
    if not notes:
        raise ValidationError("nenhuma nota encontrada")
    return {"notes": notes, "total": len(notes), "by_folder": by_folder}


def parse_photos_sqlite(source: Any) -> dict[str, Any]:
    """Extrai metadados do Photos.sqlite.

    Aceita linhas exportadas com nome do arquivo, datas, favorito
    e localização (latitude/longitude). Devolve os itens e o resumo
    por ano e por favorito.
    """
    rows = _load_rows(source, "o Photos.sqlite")
    photos: list[dict[str, Any]] = []
    by_year: dict[str, int] = {}
    favorites = 0
    for row in rows:
        filename = _get(row, "filename", "file_name", "name")
        if not filename:
            continue
        created = _to_iso(_get(row, "created", "creation_date", "date"))
        favorite = bool(_get(row, "favorite", "is_favorite") or False)
        if favorite:
            favorites += 1
        if created:
            year = created[:4]
            by_year[year] = by_year.get(year, 0) + 1
        photos.append(
            {
                "filename": str(filename),
                "created": created,
                "favorite": favorite,
                "latitude": _get(row, "latitude", "lat"),
                "longitude": _get(row, "longitude", "lon"),
                "width": _get(row, "width"),
                "height": _get(row, "height"),
            }
        )
    if not photos:
        raise ValidationError("nenhuma foto encontrada no Photos.sqlite")
    return {
        "photos": photos,
        "total": len(photos),
        "favorites": favorites,
        "by_year": by_year,
    }


def parse_location_consolidated(source: Any) -> dict[str, Any]:
    """Extrai localizações do consolidated.db.

    Aceita linhas exportadas com latitude, longitude, data,
    precisão e fonte. Devolve os pontos e a caixa delimitadora
    (bounding box) coberta.
    """
    rows = _load_rows(source, "o consolidated.db")
    points: list[dict[str, Any]] = []
    for row in rows:
        lat = _get(row, "latitude", "lat")
        lon = _get(row, "longitude", "lon")
        if lat is None or lon is None:
            continue
        try:
            lat_f, lon_f = float(lat), float(lon)
        except (TypeError, ValueError):
            continue
        points.append(
            {
                "latitude": lat_f,
                "longitude": lon_f,
                "timestamp": _to_iso(_get(row, "timestamp", "date", "time")),
                "accuracy": _get(row, "accuracy", "horizontal_accuracy"),
                "source": _get(row, "source", "provider"),
            }
        )
    if not points:
        raise ValidationError("nenhuma localização encontrada no consolidated.db")
    lats = [p["latitude"] for p in points]
    lons = [p["longitude"] for p in points]
    return {
        "points": points,
        "total": len(points),
        "bounding_box": {
            "min_latitude": min(lats),
            "max_latitude": max(lats),
            "min_longitude": min(lons),
            "max_longitude": max(lons),
        },
    }


def parse_knowledge_db(source: Any) -> dict[str, Any]:
    """Extrai eventos do knowledgeC.db (uso de apps).

    Aceita linhas exportadas com identificador do app, início,
    fim e tipo de fluxo (stream). Devolve os eventos e o tempo
    total por aplicativo.
    """
    rows = _load_rows(source, "o knowledgeC.db")
    events: list[dict[str, Any]] = []
    time_by_app: dict[str, float] = {}
    for row in rows:
        app = _get(row, "app", "bundle_id", "value", "identifier")
        if not app:
            continue
        start = _get(row, "start", "start_date", "start_time")
        end = _get(row, "end", "end_date", "end_time")
        start_iso = _to_iso(start)
        end_iso = _to_iso(end)
        duration = None
        if isinstance(start, (int, float)) and isinstance(end, (int, float)):
            duration = float(end) - float(start)
            if duration >= 0:
                time_by_app[str(app)] = time_by_app.get(str(app), 0.0) + duration
        events.append(
            {
                "app": str(app),
                "start": start_iso,
                "end": end_iso,
                "duration_seconds": duration,
                "stream": _get(row, "stream", "stream_type"),
            }
        )
    if not events:
        raise ValidationError("nenhum evento encontrado no knowledgeC.db")
    return {
        "events": events,
        "total": len(events),
        "time_by_app_seconds": time_by_app,
    }


def parse_powerlog(source: Any) -> dict[str, Any]:
    """Analisa o powerlog com consumo por processo.

    Aceita linhas exportadas (ou texto) com processo, energia
    consumida e tempo de CPU. Devolve os registros e o consumo
    total por processo.
    """
    if isinstance(source, str) and not source.strip().startswith(("[", "{")):
        text = _require_text(source, "o powerlog")
        rows: list[dict[str, Any]] = []
        for line in _lines(text):
            match = re.search(
                r"(?i)(?:process|proc|app)\s*[:=]\s*(\S+).*?(?:energy|power)\s*[:=]\s*([\d.]+)",
                line,
            )
            if match:
                rows.append({"process": match.group(1), "energy": float(match.group(2))})
        if not rows:
            raise ValidationError("nenhum registro encontrado no powerlog")
    else:
        rows = _load_rows(source, "o powerlog")
    entries: list[dict[str, Any]] = []
    energy_by_process: dict[str, float] = {}
    for row in rows:
        process = _get(row, "process", "process_name", "app", "name")
        if not process:
            continue
        energy = _get(row, "energy", "energy_mwh", "power") or 0
        try:
            energy = float(energy)
        except (TypeError, ValueError):
            energy = 0.0
        entries.append(
            {
                "process": str(process),
                "energy": energy,
                "cpu_seconds": _get(row, "cpu_seconds", "cpu_time"),
                "timestamp": _to_iso(_get(row, "timestamp", "date")),
            }
        )
        energy_by_process[str(process)] = (
            energy_by_process.get(str(process), 0.0) + energy
        )
    if not entries:
        raise ValidationError("nenhum registro encontrado no powerlog")
    return {
        "entries": entries,
        "total": len(entries),
        "energy_by_process": energy_by_process,
    }


def parse_siri_history(source: Any) -> dict[str, Any]:
    """Lista o histórico de interações da Siri.

    Aceita linhas exportadas (ou texto) com a consulta, a data e
    o tipo de resposta. Devolve as interações e o resumo por tipo
    de resposta.
    """
    if isinstance(source, str) and not source.strip().startswith(("[", "{")):
        text = _require_text(source, "o histórico da Siri")
        rows = [
            {"query": line.strip()}
            for line in text.splitlines()
            if line.strip()
        ]
    else:
        rows = _load_rows(source, "o histórico da Siri")
    interactions: list[dict[str, Any]] = []
    by_response: dict[str, int] = {}
    for row in rows:
        query = _get(row, "query", "request", "utterance", "text")
        if not query:
            continue
        response = str(_get(row, "response_type", "response", "result") or "unknown")
        interactions.append(
            {
                "query": str(query),
                "date": _to_iso(_get(row, "date", "timestamp")),
                "response_type": response,
                "app": _get(row, "app", "domain"),
            }
        )
        by_response[response] = by_response.get(response, 0) + 1
    if not interactions:
        raise ValidationError("nenhuma interação da Siri encontrada")
    return {
        "interactions": interactions,
        "total": len(interactions),
        "by_response_type": by_response,
    }
