"""Artefatos de aplicativos locais — lote D03 (grupo D).

Parsers offline e somente leitura de exports entregues pelo
operador: logs do OneDrive, cache do Teams, perfis do Outlook,
arquivos recentes do Office, notas adesivas (plum.sqlite),
índice de pesquisa do Windows (Windows.edb), Timeline do
Windows (ActivitiesCache.db), notificações (wpndatabase.db),
histórico da Cortana, metadados do Fotos, histórico do Mapas,
contas do Mail, histórico da Calculadora, histórico da área de
transferência e regras do Assistente de Foco.

Os bancos SQLite chegam como bytes e são abertos somente
leitura via arquivo temporário apagado ao fim de cada chamada.
Nada acessa rede ou disco do operador além disso.

Limitação LGPD: este módulo só normaliza artefatos já coletados
pelo próprio operador em hosts sob sua responsabilidade. Os
artefatos podem conter nomes, e-mails e conteúdo do próprio
usuário do host; nada aqui busca dados de terceiros, nada sai
do host e nada serve para doxxing.
"""

from __future__ import annotations

import csv
import io
import json
import os
import re
import sqlite3
import tempfile
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any, Iterator

from ..errors import ValidationError
from ..offline_common import OfflineError, load_json

_MAX_TEXT = 50_000_000
_MAX_BYTES = 64 * 1024 * 1024
_MAX_ITEMS = 100_000

_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_PATH_RE = re.compile(
    r"(?:[A-Za-z]:\\[^\s\"'<>|]+|/[^\s\"'<>|]+|[A-Za-z]:/[^\s\"'<>|]+)")

_TIMESTAMP_RE = re.compile(
    r"(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)")

_SQLITE_SIG = b"SQLite format 3\x00"


def _require_text(text: Any, what: str) -> str:
    """Valida que a entrada é texto não vazio dentro do limite."""
    if isinstance(text, (bytes, bytearray)):
        text = text.decode("utf-8", "replace")
    if not isinstance(text, str):
        raise ValidationError(f"{what} precisa ser texto")
    if not text.strip():
        raise ValidationError(f"{what} está vazio")
    if len(text) > _MAX_TEXT:
        raise ValidationError(f"{what} excede o limite de {_MAX_TEXT} caracteres")
    return text


def _load_json_input(data: Any, what: str) -> Any:
    """Decodifica JSON (texto, bytes, lista ou dict)."""
    try:
        return load_json(data, _MAX_TEXT)
    except OfflineError as exc:
        raise ValidationError(f"{what} não é JSON válido: {exc}") from exc


def _load_json_lines(data: Any, what: str) -> list[dict[str, Any]]:
    """Decodifica JSON (lista, objeto único ou JSON Lines)."""
    if isinstance(data, (list, tuple)):
        items = list(data)
    elif isinstance(data, dict):
        items = [data]
    else:
        text = _require_text(data, what)
        try:
            parsed = load_json(text, _MAX_TEXT)
        except OfflineError:
            parsed = None
        if parsed is None:
            items = []
            for line in text.splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    item = json.loads(line)
                except ValueError as exc:
                    raise ValidationError(
                        f"{what} não é JSON válido: {exc}") from exc
                if isinstance(item, dict):
                    items.append(item)
        elif isinstance(parsed, list):
            items = [i for i in parsed if isinstance(i, dict)]
        elif isinstance(parsed, dict):
            items = [parsed]
        else:
            raise ValidationError(f"{what} precisa ser objeto ou lista")
    if len(items) > _MAX_ITEMS:
        raise ValidationError(f"{what} excede o limite de {_MAX_ITEMS} itens")
    return items


@contextmanager
def _sqlite_bytes(data: bytes, what: str) -> Iterator[sqlite3.Connection]:
    """Abre bytes SQLite somente leitura via arquivo temporário."""
    if isinstance(data, (bytearray, memoryview)):
        data = bytes(data)
    if not isinstance(data, bytes):
        raise ValidationError(f"{what} precisa ser bytes")
    if len(data) > _MAX_BYTES:
        raise ValidationError(f"{what} excede o limite de {_MAX_BYTES} bytes")
    if len(data) < 100 or data[:16] != _SQLITE_SIG:
        raise ValidationError(f"{what} não é um banco SQLite válido")
    descriptor, path = tempfile.mkstemp(prefix="garbeige-app-",
                                        suffix=".sqlite")
    connection: sqlite3.Connection | None = None
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(data)
        connection = sqlite3.connect(path)
        connection.execute("PRAGMA query_only = ON")
        yield connection
    except sqlite3.Error as exc:
        raise ValidationError(f"{what} não pôde ser lido: {exc}") from exc
    finally:
        if connection is not None:
            connection.close()
        try:
            os.unlink(path)
        except OSError:
            pass


def _sqlite_tables(connection: sqlite3.Connection) -> dict[str, set[str]]:
    """Tabelas do banco com suas colunas."""
    tables: dict[str, set[str]] = {}
    for row in connection.execute(
            "SELECT name FROM sqlite_master WHERE type='table'"):
        name = row[0]
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name or ""):
            continue
        columns = {col[1] for col in
                   connection.execute(f"PRAGMA table_info({name})")}
        tables[name] = columns
    return tables


def _parse_timestamp(value: Any) -> str | None:
    """Converte ISO, epoch (s/ms) ou FILETIME para ISO 8601 UTC."""
    if value is None:
        return None
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        number = float(value)
        try:
            if abs(number) > 1e15:
                seconds = number / 10_000_000 - 11644473600
            elif abs(number) > 1e11:
                seconds = number / 1000
            else:
                seconds = number
            return datetime.fromtimestamp(seconds, timezone.utc).isoformat().replace("+00:00", "Z")
        except (OverflowError, OSError, ValueError):
            return None
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        candidate = text[:-1] + "+00:00" if text.endswith(("Z", "z")) else text
        try:
            parsed = datetime.fromisoformat(candidate)
        except ValueError:
            parsed = None
        if parsed is None:
            for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M:%S.%f",
                        "%d/%m/%Y %H:%M:%S"):
                try:
                    parsed = datetime.strptime(text, fmt)
                    break
                except ValueError:
                    continue
        if parsed is None:
            return None
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
    return None


def _parse_reg(text: str) -> list[dict[str, Any]]:
    """Interpreta um export .reg: seções e valores.

    Devolve ``[{"key": caminho, "values": {nome: valor}}]``.
    Valores ``dword:`` viram int, strings entre aspas viram str
    e o resto fica como texto.
    """
    sections: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith(";"):
            continue
        if stripped.startswith("[") and stripped.endswith("]"):
            current = {"key": stripped[1:-1], "values": {}}
            sections.append(current)
            continue
        if current is None:
            continue
        match = re.match(r'^"([^"]*)"\s*=\s*(.+)$', stripped)
        if not match:
            match = re.match(r"^([^=]+)\s*=\s*(.+)$", stripped)
            if not match:
                continue
            name, raw = match.group(1).strip(), match.group(2).strip()
        else:
            name, raw = match.group(1), match.group(2).strip()
        dword = re.match(r"^dword:([0-9a-fA-F]+)$", raw)
        if dword:
            value: Any = int(dword.group(1), 16)
        elif raw.startswith('"') and raw.endswith('"'):
            value = raw[1:-1]
        else:
            value = raw
        current["values"][name] = value
    return sections


def _kind_from_extension(path: str | None) -> str | None:
    """Tipo de artefato pela extensão do caminho."""
    if not path:
        return None
    ext = path.rsplit(".", 1)[-1].lower() if "." in path else ""
    return {
        "png": "imagem", "jpg": "imagem", "jpeg": "imagem", "gif": "imagem",
        "webp": "imagem", "bmp": "imagem", "pdf": "documento",
        "doc": "documento", "docx": "documento", "xls": "planilha",
        "xlsx": "planilha", "ppt": "apresentação", "pptx": "apresentação",
        "txt": "texto", "zip": "arquivo", "mp4": "vídeo", "mp3": "áudio",
    }.get(ext, "outro")


# ---------------------------------------------------------------------------
# Logs e cache de aplicativos


_ONEDRIVE_KINDS = (
    ("upload", "upload"), ("uploaded", "upload"),
    ("download", "download"), ("downloaded", "download"),
    ("sync", "sincronização"), ("synced", "sincronização"),
    ("delete", "exclusão"), ("deleted", "exclusão"),
    ("error", "erro"), ("failed", "erro"), ("conflict", "conflito"),
    ("rename", "renomeação"), ("share", "compartilhamento"),
)


def parse_onedrive_logs(text: Any) -> dict[str, Any]:
    """Extrai eventos de sincronização dos logs do OneDrive.

    Cada linha com timestamp vira um evento com nível (INFO,
    WARN, ERROR...), tipo inferido por palavra-chave (upload,
    download, sincronização, exclusão, erro, conflito) e o
    caminho de arquivo mencionado, quando há.
    """
    text = _require_text(text, "os logs do OneDrive")
    events: list[dict[str, Any]] = []
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        timestamp: str | None = None
        match = _TIMESTAMP_RE.search(stripped)
        if match:
            timestamp = _parse_timestamp(match.group(1))
        level = None
        level_match = re.search(r"\b(INFO|WARN|WARNING|ERROR|DEBUG|TRACE)\b",
                                stripped)
        if level_match:
            level = level_match.group(1)
        lowered = stripped.lower()
        kind = "outro"
        for keyword, label in _ONEDRIVE_KINDS:
            if keyword in lowered:
                kind = label
                break
        path_match = _PATH_RE.search(stripped)
        events.append({
            "timestamp": timestamp,
            "level": level,
            "kind": kind,
            "path": path_match.group(0) if path_match else None,
            "message": stripped,
        })
        if len(events) >= _MAX_ITEMS:
            break
    by_kind: dict[str, int] = {}
    for event in events:
        by_kind[event["kind"]] = by_kind.get(event["kind"], 0) + 1
    return {"events": events, "event_count": len(events), "by_kind": by_kind}


def parse_teams_cache(data: Any) -> dict[str, Any]:
    """Lista artefatos do cache local do Teams.

    Aceita JSON (lista de entradas com ``path``/``name``/
    ``size``) ou texto (um caminho por linha, opcionalmente
    seguido do tamanho em bytes). Devolve nome, caminho, tamanho
    e tipo inferido pela extensão.
    """
    if isinstance(data, (list, tuple, dict)):
        items = _load_json_lines(data, "o cache do Teams")
        entries: list[dict[str, Any]] = []
        for item in items:
            path = item.get("path") or item.get("name") or item.get("file")
            size = item.get("size_bytes", item.get("size"))
            entries.append({
                "name": str(path).rsplit("\\", 1)[-1].rsplit("/", 1)[-1] if path else None,
                "path": str(path) if path else None,
                "size_bytes": int(size) if isinstance(size, (int, float)) else None,
                "kind": _kind_from_extension(str(path) if path else None),
                "type": item.get("type"),
            })
        return {"entries": entries, "entry_count": len(entries)}
    text = _require_text(data, "o cache do Teams")
    entries = []
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        parts = stripped.rsplit(None, 1)
        size = None
        path = stripped
        if len(parts) == 2 and parts[1].isdigit():
            path, size = parts[0], int(parts[1])
        entries.append({
            "name": path.rsplit("\\", 1)[-1].rsplit("/", 1)[-1],
            "path": path,
            "size_bytes": size,
            "kind": _kind_from_extension(path),
            "type": None,
        })
        if len(entries) >= _MAX_ITEMS:
            break
    return {"entries": entries, "entry_count": len(entries)}


def parse_outlook_profiles(text: Any) -> dict[str, Any]:
    """Lista perfis e contas do Outlook.

    Interpreta um export .reg da chave de perfis do Outlook:
    cada seção ``...\\Profiles\\<nome>`` é um perfil e os
    e-mails encontrados nos valores são as contas. Só lista
    perfis e endereços já presentes no export do operador.
    """
    text = _require_text(text, "os perfis do Outlook")
    sections = _parse_reg(text)
    profiles: list[dict[str, Any]] = []
    for section in sections:
        key = section["key"]
        if "\\Profiles\\" not in key and not key.rstrip("\\").endswith("Profiles"):
            continue
        name = key.rsplit("\\", 1)[-1]
        accounts: list[str] = []
        for value in section["values"].values():
            if isinstance(value, str):
                for found in _EMAIL_RE.findall(value):
                    if found not in accounts:
                        accounts.append(found)
        profiles.append({
            "profile": name,
            "key": key,
            "accounts": accounts,
            "values": section["values"],
        })
    return {"profiles": profiles, "profile_count": len(profiles)}


def parse_office_recent_files(text: Any) -> dict[str, Any]:
    """Lista arquivos recentes dos aplicativos Office.

    Interpreta um export .reg das chaves de MRU do Office
    (``...\\<App>\\Recent`` ou ``File MRU``): cada valor
    ``Item N`` é um caminho recente, com o aplicativo deduzido
    da chave (Word, Excel, PowerPoint, Access).
    """
    text = _require_text(text, "os arquivos recentes do Office")
    sections = _parse_reg(text)
    files: list[dict[str, Any]] = []
    for section in sections:
        key = section["key"]
        if "Recent" not in key and "File MRU" not in key:
            continue
        app = None
        for candidate in ("Word", "Excel", "PowerPoint", "Access",
                          "Outlook", "OneNote"):
            if candidate.lower() in key.lower():
                app = candidate
                break
        for name, value in section["values"].items():
            if not isinstance(value, str):
                continue
            order_match = re.search(r"(\d+)", name)
            order = int(order_match.group(1)) if order_match else None
            files.append({
                "app": app,
                "path": value,
                "name": value.rsplit("\\", 1)[-1].rsplit("/", 1)[-1],
                "order": order,
                "key": key,
            })
    files.sort(key=lambda f: (f["order"] is None, f["order"] or 0))
    return {"files": files, "file_count": len(files)}


# ---------------------------------------------------------------------------
# Bancos SQLite de aplicativos


def parse_sticky_notes(data: Any) -> dict[str, Any]:
    """Extrai notas adesivas com datas.

    Lê o ``plum.sqlite`` do Sticky Notes (tabela ``Note`` com
    ``Id``, ``Text``, ``CreatedAt`` e ``UpdatedAt``). As datas
    podem vir como texto ISO, epoch ou FILETIME e são
    normalizadas para ISO 8601 UTC.
    """
    data_bytes = data if isinstance(data, (bytes, bytearray, memoryview)) else None
    if data_bytes is None:
        raise ValidationError("as notas adesivas precisam ser bytes do plum.sqlite")
    with _sqlite_bytes(bytes(data_bytes), "o plum.sqlite") as connection:
        tables = _sqlite_tables(connection)
        if "Note" not in tables:
            raise ValidationError("plum.sqlite sem tabela Note")
        columns = tables["Note"]
        selected = [c for c in ("Id", "Text", "CreatedAt", "UpdatedAt",
                                "ParentId", "Type")
                    if c in columns]
        rows = connection.execute(
            f"SELECT {', '.join(selected)} FROM Note LIMIT 10000").fetchall()
    notes: list[dict[str, Any]] = []
    for row in rows:
        record = dict(zip(selected, row))
        notes.append({
            "id": record.get("Id"),
            "text": record.get("Text"),
            "created_at": _parse_timestamp(record.get("CreatedAt")),
            "updated_at": _parse_timestamp(record.get("UpdatedAt")),
            "parent_id": record.get("ParentId"),
            "type": record.get("Type"),
        })
    return {"notes": notes, "note_count": len(notes)}


def parse_windows_search_index(data: Any) -> dict[str, Any]:
    """Consulta índice de pesquisa do Windows (Windows.edb).

    Aceita um export CSV (colunas ``System.ItemPathDisplay``,
    ``System.DateModified``...) ou blocos ``chave: valor``. Cada
    entrada traz caminho, data de modificação, tipo e, quando
    presente, o título.
    """
    if isinstance(data, (bytes, bytearray)):
        data = data.decode("utf-8", "replace")
    text = _require_text(data, "o índice de pesquisa do Windows")
    lines = [line for line in text.splitlines() if line.strip()]
    entries: list[dict[str, Any]] = []
    if lines and "," in lines[0]:
        try:
            reader = csv.DictReader(io.StringIO(text))
            if reader.fieldnames and any(
                    "ItemPath" in (name or "") or "Path" in (name or "")
                    for name in reader.fieldnames):
                for row in reader:
                    path = (row.get("System.ItemPathDisplay")
                            or row.get("Path") or row.get("path"))
                    modified = (row.get("System.DateModified")
                                or row.get("Modified"))
                    entries.append({
                        "path": path,
                        "modified": _parse_timestamp(modified),
                        "title": row.get("System.Title") or row.get("Title"),
                        "kind": row.get("System.ItemType") or row.get("Type"),
                    })
                    if len(entries) >= _MAX_ITEMS:
                        break
                return {"entries": entries, "entry_count": len(entries)}
        except csv.Error:
            pass
    current: dict[str, Any] = {}
    for line in lines:
        stripped = line.strip()
        if not stripped:
            if current:
                entries.append(current)
                current = {}
            continue
        match = re.match(r"^([^:]+):\s*(.*)$", stripped)
        if not match:
            continue
        key, value = match.group(1).strip(), match.group(2).strip()
        lowered = key.lower()
        if "path" in lowered:
            if current:
                entries.append(current)
            current = {"path": value, "modified": None,
                       "title": None, "kind": None}
        elif current:
            if "modified" in lowered or "date" in lowered:
                current["modified"] = _parse_timestamp(value)
            elif "title" in lowered:
                current["title"] = value
            elif "type" in lowered or "kind" in lowered:
                current["kind"] = value
    if current:
        entries.append(current)
    return {"entries": entries, "entry_count": len(entries)}


def parse_activities_cache(data: Any) -> dict[str, Any]:
    """Reconstrói a Timeline do Windows com atividades por app.

    Lê o ``ActivitiesCache.db`` (tabela ``Activity`` com
    ``AppId``, ``ActivityType``, ``StartTime``, ``EndTime`` e
    ``Payload`` em JSON). Os tempos podem vir como FILETIME,
    epoch em ms ou segundos e são normalizados para ISO 8601
    UTC. O payload JSON é resumido com ``displayText`` e
    ``activationUri``, quando presentes.
    """
    data_bytes = data if isinstance(data, (bytes, bytearray, memoryview)) else None
    if data_bytes is None:
        raise ValidationError("o ActivitiesCache.db precisa ser bytes")
    with _sqlite_bytes(bytes(data_bytes), "o ActivitiesCache.db") as connection:
        tables = _sqlite_tables(connection)
        if "Activity" not in tables:
            raise ValidationError("ActivitiesCache.db sem tabela Activity")
        columns = tables["Activity"]
        selected = [c for c in ("Id", "AppId", "ActivityType",
                                "StartTime", "EndTime", "LastModifiedTime",
                                "Payload")
                    if c in columns]
        rows = connection.execute(
            f"SELECT {', '.join(selected)} FROM Activity "
            "ORDER BY StartTime LIMIT 10000").fetchall()
    activities: list[dict[str, Any]] = []
    for row in rows:
        record = dict(zip(selected, row))
        payload_summary: dict[str, Any] = {}
        payload = record.get("Payload")
        if isinstance(payload, (bytes, bytearray)):
            try:
                parsed = json.loads(bytes(payload).decode("utf-8", "replace"))
                if isinstance(parsed, dict):
                    payload_summary = {
                        "display_text": parsed.get("displayText"),
                        "activation_uri": parsed.get("activationUri"),
                        "app_display_name": parsed.get("appDisplayName"),
                    }
            except ValueError:
                payload_summary = {"raw_preview": bytes(payload)[:200].decode(
                    "utf-8", "replace")}
        elif isinstance(payload, str):
            try:
                parsed = json.loads(payload)
                if isinstance(parsed, dict):
                    payload_summary = {
                        "display_text": parsed.get("displayText"),
                        "activation_uri": parsed.get("activationUri"),
                        "app_display_name": parsed.get("appDisplayName"),
                    }
            except ValueError:
                payload_summary = {"raw_preview": payload[:200]}
        activities.append({
            "id": record.get("Id"),
            "app_id": record.get("AppId"),
            "activity_type": record.get("ActivityType"),
            "start_time": _parse_timestamp(record.get("StartTime")),
            "end_time": _parse_timestamp(record.get("EndTime")),
            "last_modified": _parse_timestamp(record.get("LastModifiedTime")),
            "payload": payload_summary,
        })
    by_app: dict[str, int] = {}
    for activity in activities:
        app = activity["app_id"] or "desconhecido"
        by_app[app] = by_app.get(app, 0) + 1
    return {"activities": activities, "activity_count": len(activities),
            "by_app": by_app}


def parse_notification_db(data: Any) -> dict[str, Any]:
    """Lista notificações do banco wpndatabase.db.

    Lê as tabelas ``Notification`` (``Payload`` em XML,
    ``ArrivalTime`` e ``ExpiryTime`` em FILETIME) e
    ``NotificationHandler``. O texto da notificação é extraído
    dos elementos ``<text>`` do XML; quando não há, as tags são
    removidas e o texto restante é usado.
    """
    data_bytes = data if isinstance(data, (bytes, bytearray, memoryview)) else None
    if data_bytes is None:
        raise ValidationError("o wpndatabase.db precisa ser bytes")
    with _sqlite_bytes(bytes(data_bytes), "o wpndatabase.db") as connection:
        tables = _sqlite_tables(connection)
        if "Notification" not in tables:
            raise ValidationError("wpndatabase.db sem tabela Notification")
        columns = tables["Notification"]
        selected = [c for c in ("Id", "Payload", "ArrivalTime",
                                "ExpiryTime", "HandlerId", "Type")
                    if c in columns]
        rows = connection.execute(
            f"SELECT {', '.join(selected)} FROM Notification LIMIT 10000"
        ).fetchall()
        handlers: dict[Any, str] = {}
        if "NotificationHandler" in tables:
            handler_columns = tables["NotificationHandler"]
            handler_selected = [c for c in ("Id", "HandlerId", "Name",
                                            "DisplayName")
                                if c in handler_columns]
            if handler_selected:
                for handler_row in connection.execute(
                        f"SELECT {', '.join(handler_selected)} "
                        "FROM NotificationHandler LIMIT 10000").fetchall():
                    record = dict(zip(handler_selected, handler_row))
                    key = record.get("Id", record.get("HandlerId"))
                    handlers[key] = (record.get("DisplayName")
                                     or record.get("Name"))
    notifications: list[dict[str, Any]] = []
    for row in rows:
        record = dict(zip(selected, row))
        payload = record.get("Payload")
        payload_text = ""
        if isinstance(payload, (bytes, bytearray)):
            payload_text = bytes(payload).decode("utf-8", "replace")
        elif isinstance(payload, str):
            payload_text = payload
        texts = re.findall(r"<text[^>]*>(.*?)</text>", payload_text,
                           re.DOTALL | re.IGNORECASE)
        if texts:
            text = " | ".join(t.strip() for t in texts if t.strip())
        else:
            text = re.sub(r"<[^>]+>", " ", payload_text)
            text = re.sub(r"\s+", " ", text).strip()
        notifications.append({
            "id": record.get("Id"),
            "arrival_time": _parse_timestamp(record.get("ArrivalTime")),
            "expiry_time": _parse_timestamp(record.get("ExpiryTime")),
            "handler": handlers.get(record.get("HandlerId")),
            "type": record.get("Type"),
            "text": text[:1000],
        })
    return {"notifications": notifications,
            "notification_count": len(notifications)}


# ---------------------------------------------------------------------------
# Histórico de aplicativos


def parse_cortana_history(data: Any) -> dict[str, Any]:
    """Lista histórico de interações da Cortana.

    Aceita JSON (lista de interações com ``query``/``text``,
    ``timestamp`` e ``app``) ou texto (linhas ``timestamp -
    consulta``). Devolve as interações com consulta, data e
    aplicativo, quando informados.
    """
    if isinstance(data, (list, tuple, dict)):
        items = _load_json_lines(data, "o histórico da Cortana")
        interactions: list[dict[str, Any]] = []
        for item in items:
            interactions.append({
                "query": item.get("query") or item.get("text") or item.get("utterance"),
                "timestamp": _parse_timestamp(item.get("timestamp") or item.get("date")),
                "app": item.get("app") or item.get("application"),
            })
        return {"interactions": interactions,
                "interaction_count": len(interactions)}
    text = _require_text(data, "o histórico da Cortana")
    interactions = []
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        match = re.match(
            r"^(.*?)\s+[-–—]\s+(.+)$", stripped)
        if match and _parse_timestamp(match.group(1)):
            interactions.append({
                "query": match.group(2).strip(),
                "timestamp": _parse_timestamp(match.group(1)),
                "app": None,
            })
        else:
            interactions.append({
                "query": stripped,
                "timestamp": None,
                "app": None,
            })
        if len(interactions) >= _MAX_ITEMS:
            break
    return {"interactions": interactions,
            "interaction_count": len(interactions)}


def parse_photos_metadata(data: Any) -> dict[str, Any]:
    """Extrai metadados do aplicativo Fotos.

    Aceita JSON (lista de fotos com ``path``, ``date_taken``,
    ``latitude``/``longitude`` e ``tags``). Devolve caminho,
    data da foto, coordenadas e etiquetas.
    """
    items = _load_json_lines(data, "os metadados do Fotos")
    photos: list[dict[str, Any]] = []
    for item in items:
        path = item.get("path") or item.get("file") or item.get("name")
        latitude = item.get("latitude", item.get("lat"))
        longitude = item.get("longitude", item.get("lon", item.get("lng")))
        tags = item.get("tags")
        if isinstance(tags, str):
            tags = [t.strip() for t in tags.split(",") if t.strip()]
        photos.append({
            "path": str(path) if path else None,
            "date_taken": _parse_timestamp(
                item.get("date_taken") or item.get("date")),
            "latitude": float(latitude) if isinstance(
                latitude, (int, float)) else None,
            "longitude": float(longitude) if isinstance(
                longitude, (int, float)) else None,
            "tags": tags if isinstance(tags, list) else [],
            "title": item.get("title"),
        })
    return {"photos": photos, "photo_count": len(photos)}


def parse_maps_history(data: Any) -> dict[str, Any]:
    """Lista histórico de buscas do aplicativo Mapas.

    Aceita JSON (lista de buscas com ``query``, ``latitude``/
    ``longitude`` e ``timestamp``). Devolve busca, coordenadas e
    data.
    """
    items = _load_json_lines(data, "o histórico do Mapas")
    searches: list[dict[str, Any]] = []
    for item in items:
        latitude = item.get("latitude", item.get("lat"))
        longitude = item.get("longitude", item.get("lon", item.get("lng")))
        searches.append({
            "query": item.get("query") or item.get("search") or item.get("text"),
            "timestamp": _parse_timestamp(
                item.get("timestamp") or item.get("date")),
            "latitude": float(latitude) if isinstance(
                latitude, (int, float)) else None,
            "longitude": float(longitude) if isinstance(
                longitude, (int, float)) else None,
            "place": item.get("place") or item.get("name"),
        })
    return {"searches": searches, "search_count": len(searches)}


def parse_mail_app_accounts(text: Any) -> dict[str, Any]:
    """Lista contas do aplicativo Mail.

    Interpreta um export .reg ou texto ``chave: valor`` com
    nomes de conta e endereços de e-mail. Devolve cada conta com
    nome, e-mail e tipo (deduzido do servidor, quando presente).
    """
    text = _require_text(text, "as contas do aplicativo Mail")
    accounts: list[dict[str, Any]] = []
    sections = _parse_reg(text)
    if sections:
        for section in sections:
            values = section["values"]
            name = section["key"].rsplit("\\", 1)[-1]
            emails: list[str] = []
            server = None
            account_type = None
            for key, value in values.items():
                if not isinstance(value, str):
                    continue
                for found in _EMAIL_RE.findall(value):
                    if found not in emails:
                        emails.append(found)
                if "server" in key.lower():
                    server = value
                if "type" in key.lower():
                    account_type = value
            display_name = values.get("DisplayName") or values.get("Name")
            if emails or display_name:
                accounts.append({
                    "name": str(display_name or name),
                    "email": emails[0] if emails else None,
                    "emails": emails,
                    "server": server,
                    "type": account_type,
                })
    if not accounts:
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped:
                continue
            emails = _EMAIL_RE.findall(stripped)
            if not emails:
                continue
            name = re.sub(_EMAIL_RE, "", stripped).strip(" :,-")
            accounts.append({
                "name": name or None,
                "email": emails[0],
                "emails": emails,
                "server": None,
                "type": None,
            })
    return {"accounts": accounts, "account_count": len(accounts)}


def parse_calculator_history(data: Any) -> dict[str, Any]:
    """Lista histórico da Calculadora.

    Aceita JSON (lista com ``expression``, ``result`` e
    ``timestamp``) ou texto (linhas ``expressão = resultado``).
    Devolve expressão, resultado e data, quando informados.
    """
    if isinstance(data, (list, tuple, dict)):
        items = _load_json_lines(data, "o histórico da Calculadora")
        entries: list[dict[str, Any]] = []
        for item in items:
            entries.append({
                "expression": item.get("expression") or item.get("input"),
                "result": item.get("result") or item.get("output"),
                "timestamp": _parse_timestamp(
                    item.get("timestamp") or item.get("date")),
            })
        return {"entries": entries, "entry_count": len(entries)}
    text = _require_text(data, "o histórico da Calculadora")
    entries = []
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        match = re.match(r"^(.*?)\s*=\s*(.+)$", stripped)
        if match:
            entries.append({
                "expression": match.group(1).strip(),
                "result": match.group(2).strip(),
                "timestamp": None,
            })
        else:
            entries.append({
                "expression": stripped,
                "result": None,
                "timestamp": None,
            })
        if len(entries) >= _MAX_ITEMS:
            break
    return {"entries": entries, "entry_count": len(entries)}


def parse_clipboard_history(data: Any) -> dict[str, Any]:
    """Lista histórico da área de transferência.

    Aceita JSON (lista com ``text``/``content``, ``timestamp`` e
    ``format``) ou texto (um item por linha). Devolve texto,
    formato e data de cada item.
    """
    if isinstance(data, (list, tuple, dict)):
        items = _load_json_lines(data, "o histórico da área de transferência")
        entries: list[dict[str, Any]] = []
        for item in items:
            entries.append({
                "text": item.get("text") or item.get("content") or item.get("data"),
                "format": item.get("format") or item.get("type"),
                "timestamp": _parse_timestamp(
                    item.get("timestamp") or item.get("date")),
            })
        return {"entries": entries, "entry_count": len(entries)}
    text = _require_text(data, "o histórico da área de transferência")
    entries = []
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        match = re.match(r"^(.*?)\s+[-–—]\s+(.+)$", stripped)
        if match and _parse_timestamp(match.group(1)):
            entries.append({
                "text": match.group(2).strip(),
                "format": None,
                "timestamp": _parse_timestamp(match.group(1)),
            })
        else:
            entries.append({
                "text": stripped,
                "format": None,
                "timestamp": None,
            })
        if len(entries) >= _MAX_ITEMS:
            break
    return {"entries": entries, "entry_count": len(entries)}


def parse_focus_assist_rules(text: Any) -> dict[str, Any]:
    """Lista regras do Assistente de Foco.

    Interpreta um export .reg das regras (seções com ``Name``,
    ``Type``, ``StartTime``, ``EndTime`` e ``Enabled``).
    ``StartTime``/``EndTime`` em minutos desde a meia-noite são
    convertidos para ``HH:MM``. Devolve nome, tipo, horário e se
    a regra está habilitada.
    """
    text = _require_text(text, "as regras do Assistente de Foco")
    sections = _parse_reg(text)
    rules: list[dict[str, Any]] = []
    for section in sections:
        values = section["values"]
        if "Name" not in values and "Type" not in values:
            continue
        name = values.get("Name") or section["key"].rsplit("\\", 1)[-1]

        def to_clock(value: Any) -> str | None:
            if isinstance(value, int):
                return f"{value // 60:02d}:{value % 60:02d}"
            if isinstance(value, str) and value.isdigit():
                minutes = int(value)
                return f"{minutes // 60:02d}:{minutes % 60:02d}"
            return str(value) if value is not None else None

        enabled = values.get("Enabled")
        if isinstance(enabled, int):
            enabled = bool(enabled)
        elif isinstance(enabled, str):
            enabled = enabled.strip().lower() in ("1", "true", "yes")
        rules.append({
            "name": str(name),
            "type": values.get("Type"),
            "start_time": to_clock(values.get("StartTime")),
            "end_time": to_clock(values.get("EndTime")),
            "enabled": enabled,
            "key": section["key"],
        })
    return {"rules": rules, "rule_count": len(rules)}


__all__ = [
    "parse_onedrive_logs",
    "parse_teams_cache",
    "parse_outlook_profiles",
    "parse_office_recent_files",
    "parse_sticky_notes",
    "parse_windows_search_index",
    "parse_activities_cache",
    "parse_notification_db",
    "parse_cortana_history",
    "parse_photos_metadata",
    "parse_maps_history",
    "parse_mail_app_accounts",
    "parse_calculator_history",
    "parse_clipboard_history",
    "parse_focus_assist_rules",
]
