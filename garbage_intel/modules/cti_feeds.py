"""Feeds de inteligência de ameaças (CTI): ingestão, normalização e saúde.

Funções passivas e offline sobre arquivos de feed fornecidos pelo
operador (MISP, RSS/Atom, JSON, CSV, STIX 2.1): parse, detecção de
formato, normalização para o modelo interno, deduplicação, frescor,
expiração, diff de snapshots, TLP, conversão para STIX/MISP,
proveniência, licença e relatórios de qualidade.

Só são tratados dados de fontes públicas ou fornecidos pelo operador;
nada aqui acessa dado restrito, burla autenticação ou identifica
pessoas. Limitação LGPD: itens de feed podem conter nomes ou
identificadores que já são públicos no feed de origem; eles nunca são
enriquecidos com dados restritos nem usados para doxxing.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import re
import uuid
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable
from urllib.parse import urlsplit

from ..errors import ValidationError
from ..offline_common import canonical, stable_id

MAX_ITEMS = 100_000
MAX_TEXT = 1_000_000
TLP_VALUES = ("TLP:CLEAR", "TLP:GREEN", "TLP:AMBER", "TLP:AMBER+STRICT", "TLP:RED")
TLP_ORDER = {name: index for index, name in enumerate(TLP_VALUES)}
FEED_FORMATS = ("rss", "atom", "json", "csv", "stix", "misp")
_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)
_SHA256_RE = re.compile(r"[a-f0-9]{64}\Z", re.IGNORECASE)
_SHA1_RE = re.compile(r"[a-f0-9]{40}\Z", re.IGNORECASE)
_MD5_RE = re.compile(r"[a-f0-9]{32}\Z", re.IGNORECASE)
_IP_RE = re.compile(r"\A(?:\d{1,3}\.){3}\d{1,3}\Z")
_DOMAIN_RE = re.compile(r"\A(?:[a-z0-9-]+\.)+[a-z]{2,}\Z", re.IGNORECASE)
_URL_RE = re.compile(r"\Ahttps?://\S+\Z", re.IGNORECASE)


def _text(value: Any, field: str, max_len: int = 10_000) -> str:
    """Valida uma string não vazia e devolve-a sem espaços nas bordas."""
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"{field} deve ser uma string não vazia", field=field)
    if len(value) > max_len:
        raise ValidationError(f"{field} excede o tamanho máximo", field=field)
    return value.strip()


def _opt_text(value: Any, field: str, max_len: int = 10_000) -> str:
    """Texto opcional: ``""`` quando ausente, validado quando presente."""
    if value is None:
        return ""
    if not isinstance(value, str):
        raise ValidationError(f"{field} deve ser uma string", field=field)
    if len(value) > max_len:
        raise ValidationError(f"{field} excede o tamanho máximo", field=field)
    return value.strip()


def _require_dict(value: Any, field: str) -> dict[str, Any]:
    """Exige um dict e devolve-o; levanta ``ValidationError`` caso contrário."""
    if not isinstance(value, dict):
        raise ValidationError(f"{field} deve ser um dict", field=field)
    return value


def _require_list(value: Any, field: str, max_len: int = MAX_ITEMS) -> list[Any]:
    """Exige uma lista (limitada) e devolve-a."""
    if not isinstance(value, list):
        raise ValidationError(f"{field} deve ser uma lista", field=field)
    if len(value) > max_len:
        raise ValidationError(f"{field} excede {max_len} itens", field=field)
    return value


def _load_json(value: Any, field: str) -> Any:
    """Aceita dict/list já carregados ou texto/bytes JSON."""
    if isinstance(value, (dict, list)):
        return value
    if isinstance(value, (bytes, bytearray)):
        try:
            value = bytes(value).decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValidationError(f"{field} não é UTF-8 válido", field=field) from exc
    if isinstance(value, str):
        if len(value) > MAX_TEXT:
            raise ValidationError(f"{field} excede o tamanho máximo", field=field)
        try:
            return json.loads(value)
        except json.JSONDecodeError as exc:
            raise ValidationError(f"{field} não é JSON válido: {exc}", field=field) from exc
    raise ValidationError(f"{field} deve ser dict, lista, texto ou bytes JSON", field=field)


def _parse_time(value: Any) -> datetime | None:
    """Faz o parse de um timestamp ISO 8601; ``None`` quando inválido."""
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        try:
            return datetime.fromtimestamp(value, tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip().replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _now(now: datetime | None) -> datetime:
    """Momento de referência (agora em UTC quando não informado)."""
    moment = now or datetime.now(timezone.utc)
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc)


def _item_key(item: dict[str, Any]) -> str:
    """Chave de deduplicação: valor normalizado + fonte."""
    value = str(item.get("value") or "").strip().lower()
    source = str(item.get("source") or "").strip().lower()
    return f"{value}|{source}"


def _guess_type(value: str) -> str:
    """Infere o tipo de um indicador pelo formato do valor."""
    text = value.strip()
    if _CVE_RE.fullmatch(text):
        return "cve"
    if _IP_RE.match(text):
        return "ip"
    if _URL_RE.match(text):
        return "url"
    if _SHA256_RE.match(text):
        return "sha256"
    if _SHA1_RE.match(text):
        return "sha1"
    if _MD5_RE.match(text):
        return "md5"
    if _DOMAIN_RE.match(text):
        return "domain"
    if text.lower().endswith((".exe", ".dll", ".elf", ".sh", ".bat", ".ps1")):
        return "filename"
    return "text"


def _normalize_tlp(value: Any) -> str:
    """Normaliza um TLP; ``TLP:CLEAR`` quando ausente, erro se inválido."""
    if value is None or value == "":
        return "TLP:CLEAR"
    text = str(value).strip().upper().replace(" ", "")
    if text in TLP_VALUES:
        return text
    raise ValidationError(f"TLP inválido: {value!r} (esperado um de {', '.join(TLP_VALUES)})", field="tlp")


# ---------------------------------------------------------------------------
# MISP


def misp_feed_parse(feed: Any) -> dict[str, Any]:
    """Interpreta o manifesto e os eventos de um feed MISP exportado offline.

    Aceita o dict do manifesto (``{"manifest": [...], "events": [...]}``),
    uma lista de eventos ou texto/bytes JSON. Devolve o resumo do feed,
    os eventos normalizados (id, uuid, info, data, atributos, tags) e a
    contagem de atributos por tipo.
    """
    data = _load_json(feed, "feed")
    events_raw: list[Any] = []
    manifest: list[Any] = []
    feed_name = ""
    if isinstance(data, dict):
        manifest = data.get("manifest") or data.get("Manifest") or []
        events_raw = data.get("events") or data.get("Event") or []
        if isinstance(events_raw, dict):
            events_raw = [events_raw]
        feed_name = str(data.get("name") or data.get("feed_name") or "")
    elif isinstance(data, list):
        events_raw = data
    else:
        raise ValidationError("feed MISP deve ser um dict ou uma lista", field="feed")
    if not isinstance(manifest, list):
        raise ValidationError("manifest do feed MISP deve ser uma lista", field="feed")
    events = _require_list(events_raw, "events")
    parsed_events: list[dict[str, Any]] = []
    by_type: dict[str, int] = {}
    total_attributes = 0
    for raw in events:
        event = _require_dict(raw, "event")
        event = event.get("Event", event) if isinstance(event.get("Event"), dict) else event
        attributes: list[dict[str, Any]] = []
        for attr in event.get("Attribute") or []:
            if not isinstance(attr, dict):
                continue
            attr_type = str(attr.get("type") or "unknown")
            attributes.append({
                "type": attr_type,
                "category": str(attr.get("category") or ""),
                "value": str(attr.get("value") or ""),
                "comment": str(attr.get("comment") or ""),
                "to_ids": bool(attr.get("to_ids")),
            })
            by_type[attr_type] = by_type.get(attr_type, 0) + 1
        total_attributes += len(attributes)
        tags = [str(tag.get("name", "")) for tag in event.get("Tag") or []
                if isinstance(tag, dict) and tag.get("name")]
        parsed_events.append({
            "id": str(event.get("id") or ""),
            "uuid": str(event.get("uuid") or ""),
            "info": str(event.get("info") or ""),
            "date": str(event.get("date") or ""),
            "threat_level_id": str(event.get("threat_level_id") or ""),
            "published": bool(event.get("published")),
            "attributes": attributes,
            "attribute_count": len(attributes),
            "tags": tags,
        })
    return {
        "feed": feed_name,
        "manifest_entries": len(manifest),
        "event_count": len(parsed_events),
        "events": parsed_events,
        "attribute_count": total_attributes,
        "attributes_by_type": dict(sorted(by_type.items())),
    }


def misp_feed_manifest_check(manifest: Any) -> dict[str, Any]:
    """Valida a integridade do manifesto de um feed MISP antes da ingestão.

    Cada entrada precisa de ``uuid`` e de um hash SHA-256 válido; entradas
    sem ``date`` ou com ``timestamp`` inválido são sinalizadas. Devolve
    ``valid``, a lista de erros (com o índice da entrada) e o resumo.
    """
    data = _load_json(manifest, "manifest")
    if isinstance(data, dict):
        entries = data.get("manifest") or data.get("Manifest") or []
    elif isinstance(data, list):
        entries = data
    else:
        raise ValidationError("manifesto MISP deve ser dict ou lista", field="manifest")
    entries = _require_list(entries, "manifest")
    errors: list[str] = []
    seen_uuids: set[str] = set()
    valid_count = 0
    for index, entry in enumerate(entries):
        if not isinstance(entry, dict):
            errors.append(f"entrada {index}: não é um objeto")
            continue
        problems: list[str] = []
        entry_uuid = str(entry.get("uuid") or "")
        if not entry_uuid:
            problems.append("uuid ausente")
        elif entry_uuid in seen_uuids:
            problems.append(f"uuid duplicado: {entry_uuid}")
        else:
            seen_uuids.add(entry_uuid)
        digest = str(entry.get("sha256") or entry.get("hash") or "")
        if digest and not _SHA256_RE.match(digest):
            problems.append("sha256 inválido")
        if entry.get("date") is not None and _parse_time(entry.get("date")) is None:
            problems.append("date inválida")
        if entry.get("timestamp") is not None and not isinstance(entry.get("timestamp"), (int, float)):
            problems.append("timestamp inválido")
        if problems:
            errors.append(f"entrada {index} ({entry_uuid or 'sem uuid'}): {'; '.join(problems)}")
        else:
            valid_count += 1
    return {
        "valid": not errors,
        "errors": errors,
        "error_count": len(errors),
        "entry_count": len(entries),
        "valid_count": valid_count,
        "duplicate_uuids": len(entries) - len(seen_uuids),
    }


# ---------------------------------------------------------------------------
# Cadastro, manifesto genérico e detecção de formato


def feed_register(feed: Any) -> dict[str, Any]:
    """Cadastra uma fonte de inteligência com formato, TLP e periodicidade.

    ``feed`` é um dict com ``name`` e ``url`` obrigatórios e, opcionalmente,
    ``format`` (rss/atom/json/csv/stix/misp), ``tlp``, ``interval_hours``
    e ``description``. Devolve o registro validado, com id estável e o
    estado inicial (nunca buscado, saudável até prova em contrário).
    """
    data = _require_dict(feed, "feed")
    name = _text(data.get("name"), "name", 200)
    url = _text(data.get("url"), "url", 2048)
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValidationError("url do feed deve ser http(s) com host", field="url")
    fmt = str(data.get("format") or "json").strip().lower()
    if fmt not in FEED_FORMATS:
        raise ValidationError(f"formato inválido: {fmt!r} (esperado um de {', '.join(FEED_FORMATS)})", field="format")
    tlp = _normalize_tlp(data.get("tlp"))
    interval = data.get("interval_hours", 24)
    if isinstance(interval, bool) or not isinstance(interval, (int, float)) or not 1 <= interval <= 24 * 30:
        raise ValidationError("interval_hours deve ser um número entre 1 e 720", field="interval_hours")
    return {
        "id": stable_id({"name": name, "url": url})[:16],
        "name": name,
        "url": url,
        "format": fmt,
        "tlp": tlp,
        "interval_hours": interval,
        "description": _opt_text(data.get("description"), "description", 2000),
        "enabled": bool(data.get("enabled", True)),
        "last_fetch": None,
        "next_fetch": None,
        "status": "registered",
        "error_count": 0,
    }


def feed_manifest_parse(manifest: Any) -> dict[str, Any]:
    """Interpreta o manifesto de um feed exportado com metadados e hashes.

    Aceita dict ou JSON com ``feed``/``name``, ``version``, ``generated``
    e ``files``/``entries`` (cada um com ``name`` e, opcionalmente,
    ``url``, ``sha256`` e ``size``). Valida os hashes e soma os tamanhos.
    """
    data = _require_dict(_load_json(manifest, "manifest"), "manifest")
    name = _opt_text(data.get("feed") or data.get("name"), "name", 500)
    entries_raw = data.get("files") or data.get("entries") or []
    entries = _require_list(entries_raw, "files")
    parsed: list[dict[str, Any]] = []
    total_size = 0
    invalid_hashes: list[str] = []
    for entry in entries:
        item = _require_dict(entry, "file")
        entry_name = _text(item.get("name"), "name", 500)
        digest = str(item.get("sha256") or "")
        if digest and not _SHA256_RE.match(digest):
            invalid_hashes.append(entry_name)
        size = item.get("size", 0)
        if isinstance(size, bool) or not isinstance(size, int) or size < 0:
            raise ValidationError(f"size inválido na entrada {entry_name!r}", field="files")
        total_size += size
        parsed.append({
            "name": entry_name,
            "url": _opt_text(item.get("url"), "url", 2048),
            "sha256": digest or None,
            "size": size,
            "hash_valid": bool(digest) and _SHA256_RE.match(digest) is not None,
        })
    generated = _parse_time(data.get("generated") or data.get("date"))
    return {
        "feed": name,
        "version": _opt_text(data.get("version"), "version", 100),
        "generated": generated.isoformat() if generated else None,
        "entry_count": len(parsed),
        "entries": parsed,
        "total_size": total_size,
        "invalid_hashes": invalid_hashes,
        "hashes_valid": not invalid_hashes,
    }


def feed_format_detect(content: Any) -> dict[str, Any]:
    """Detecta o formato de um arquivo de feed (RSS, JSON, CSV, STIX, MISP).

    Inspeciona o conteúdo (texto ou bytes) por marcadores: ``<rss>``,
    ``<feed>`` (Atom), JSON com ``type: bundle`` (STIX), JSON com
    ``manifest``/``Event`` (MISP), JSON genérico e CSV com cabeçalho.
    Devolve o formato, a confiança (0-1) e a evidência encontrada.
    """
    if isinstance(content, (bytes, bytearray)):
        try:
            text = bytes(content).decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValidationError("conteúdo não é UTF-8 válido") from exc
    elif isinstance(content, str):
        text = content
    else:
        raise ValidationError("conteúdo deve ser str ou bytes", field="content")
    stripped = text.strip()
    if not stripped:
        raise ValidationError("conteúdo vazio", field="content")
    lowered = stripped.lower()
    if lowered.startswith("<rss") or "<rss" in lowered[:500]:
        return {"format": "rss", "confidence": 0.95, "evidence": "tag <rss>"}
    if "<feed" in lowered[:500] and "atom" in lowered[:2000]:
        return {"format": "atom", "confidence": 0.9, "evidence": "tag <feed> Atom"}
    if lowered.startswith("<feed"):
        return {"format": "atom", "confidence": 0.8, "evidence": "tag <feed>"}
    if stripped.startswith(("{", "[")):
        try:
            data = json.loads(stripped)
        except json.JSONDecodeError:
            return {"format": "unknown", "confidence": 0.0, "evidence": "JSON inválido"}
        if isinstance(data, dict):
            if data.get("type") == "bundle" and "objects" in data:
                return {"format": "stix", "confidence": 0.95, "evidence": "bundle STIX com objects"}
            if "manifest" in data or "Event" in data:
                return {"format": "misp", "confidence": 0.9, "evidence": "chaves manifest/Event (MISP)"}
            if data.get("type") == "bundle":
                return {"format": "stix", "confidence": 0.8, "evidence": "type bundle"}
        return {"format": "json", "confidence": 0.85, "evidence": "JSON válido sem marcadores específicos"}
    first_line = stripped.splitlines()[0] if stripped.splitlines() else ""
    if "," in first_line and len(stripped.splitlines()) >= 2:
        return {"format": "csv", "confidence": 0.7, "evidence": "cabeçalho CSV com vírgulas"}
    return {"format": "unknown", "confidence": 0.0, "evidence": "nenhum marcador reconhecido"}


# ---------------------------------------------------------------------------
# Parsers por formato


def feed_parse_rss(content: Any) -> dict[str, Any]:
    """Interpreta um feed RSS/Atom de inteligência e extrai os itens.

    Aceita texto ou bytes XML. Devolve título e link do canal e os itens
    (título, link, descrição, data de publicação e guid). Itens sem
    título nem link são descartados.
    """
    if isinstance(content, (bytes, bytearray)):
        raw = bytes(content)
    elif isinstance(content, str):
        raw = content.encode("utf-8")
    else:
        raise ValidationError("conteúdo RSS deve ser str ou bytes", field="content")
    if len(raw) > MAX_TEXT:
        raise ValidationError("conteúdo RSS excede o tamanho máximo", field="content")
    try:
        root = ET.fromstring(raw)
    except ET.ParseError as exc:
        raise ValidationError(f"XML inválido: {exc}", field="content") from exc

    def local(tag: str) -> str:
        return tag.rsplit("}", 1)[-1]

    def child_text(element: Any, wanted: str) -> str:
        for child in element:
            if local(child.tag) == wanted:
                return (child.text or "").strip()
        return ""

    title = ""
    link = ""
    items: list[dict[str, Any]] = []
    if local(root.tag) == "rss":
        channel = next((child for child in root if local(child.tag) == "channel"), None)
        if channel is not None:
            title = child_text(channel, "title")
            link = child_text(channel, "link")
            for entry in channel:
                if local(entry.tag) != "item":
                    continue
                item_title = child_text(entry, "title")
                item_link = child_text(entry, "link")
                if not item_title and not item_link:
                    continue
                items.append({
                    "title": item_title,
                    "link": item_link,
                    "description": child_text(entry, "description"),
                    "published": child_text(entry, "pubDate"),
                    "guid": child_text(entry, "guid"),
                })
    elif local(root.tag) == "feed":
        title = child_text(root, "title")
        for entry in root:
            if local(entry.tag) != "entry":
                continue
            item_title = child_text(entry, "title")
            entry_link = ""
            for child in entry:
                if local(child.tag) == "link" and child.get("href"):
                    entry_link = child.get("href") or ""
                    break
            if not item_title and not entry_link:
                continue
            items.append({
                "title": item_title,
                "link": entry_link,
                "description": child_text(entry, "summary") or child_text(entry, "content"),
                "published": child_text(entry, "published") or child_text(entry, "updated"),
                "guid": child_text(entry, "id"),
            })
    else:
        raise ValidationError(f"raiz XML desconhecida: {local(root.tag)!r} (esperado rss ou feed)", field="content")
    return {"format": "rss" if local(root.tag) == "rss" else "atom",
            "title": title, "link": link, "item_count": len(items), "items": items}


def feed_parse_json(content: Any, *, items_key: str = "items",
                    mapping: dict[str, str] | None = None) -> dict[str, Any]:
    """Interpreta um feed JSON genérico de inteligência com esquema configurável.

    ``items_key`` indica onde está a lista (padrão ``"items"``; use ``""``
    quando o documento já é a lista). ``mapping`` renomeia chaves do
    item (ex.: ``{"value": "indicator", "type": "kind"}``).
    """
    data = _load_json(content, "feed")
    if items_key:
        if not isinstance(data, dict):
            raise ValidationError("feed JSON deve ser um objeto com a chave de itens", field="feed")
        raw_items = data.get(items_key)
    else:
        raw_items = data
    items = _require_list(raw_items, items_key or "items")
    if mapping is not None:
        if not isinstance(mapping, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in mapping.items()):
            raise ValidationError("mapping deve ser um dict str->str", field="mapping")
    parsed: list[dict[str, Any]] = []
    for raw in items:
        item = _require_dict(raw, "item")
        if mapping:
            renamed: dict[str, Any] = {}
            for key, value in item.items():
                renamed[mapping.get(key, key)] = value
            parsed.append(renamed)
        else:
            parsed.append(dict(item))
    return {"item_count": len(parsed), "items": parsed,
            "items_key": items_key, "mapping": dict(mapping) if mapping else {}}


def feed_parse_csv(content: Any, *, mapping: dict[str, str] | None = None) -> dict[str, Any]:
    """Interpreta um feed CSV de indicadores com mapeamento de colunas.

    Aceita texto ou bytes. A primeira linha é o cabeçalho; ``mapping``
    renomeia colunas (ex.: ``{"indicator": "value"}``). Linhas vazias
    são ignoradas e linhas com campo faltante geram erro.
    """
    if isinstance(content, (bytes, bytearray)):
        try:
            text = bytes(content).decode("utf-8-sig")
        except UnicodeDecodeError as exc:
            raise ValidationError("CSV não é UTF-8 válido") from exc
    elif isinstance(content, str):
        text = content
    else:
        raise ValidationError("conteúdo CSV deve ser str ou bytes", field="content")
    if len(text) > MAX_TEXT:
        raise ValidationError("conteúdo CSV excede o tamanho máximo", field="content")
    if mapping is not None and (not isinstance(mapping, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in mapping.items())):
        raise ValidationError("mapping deve ser um dict str->str", field="mapping")
    reader = csv.DictReader(io.StringIO(text))
    if reader.fieldnames is None:
        raise ValidationError("CSV sem cabeçalho", field="content")
    columns = [name.strip() for name in reader.fieldnames if name is not None]
    if not columns:
        raise ValidationError("CSV sem colunas", field="content")
    items: list[dict[str, Any]] = []
    for line_no, row in enumerate(reader, start=2):
        if row is None or all(value in (None, "") for value in row.values()):
            continue
        item: dict[str, Any] = {}
        for key, value in row.items():
            if key is None:
                raise ValidationError(f"linha {line_no}: colunas demais para o cabeçalho", field="content")
            clean_key = mapping.get(key.strip(), key.strip()) if mapping else key.strip()
            item[clean_key] = (value or "").strip()
        if None in row:
            raise ValidationError(f"linha {line_no}: colunas demais para o cabeçalho", field="content")
        items.append(item)
    return {"columns": [mapping.get(c, c) if mapping else c for c in columns],
            "item_count": len(items), "items": items}


def feed_parse_stix_feed(bundle: Any) -> dict[str, Any]:
    """Interpreta um feed no formato de bundle STIX com paginação por arquivo.

    Aceita dict ou JSON de um bundle STIX 2.x (``type: bundle`` com
    ``objects``). Devolve a versão da especificação, os objetos com
    tipo/id/data de criação e a contagem por tipo. Objetos sem ``id``
    ou sem ``type`` geram erro.
    """
    data = _require_dict(_load_json(bundle, "bundle"), "bundle")
    if data.get("type") != "bundle":
        raise ValidationError("bundle STIX precisa de type=bundle", field="bundle")
    objects = _require_list(data.get("objects"), "objects")
    parsed: list[dict[str, Any]] = []
    by_type: dict[str, int] = {}
    for obj in objects:
        item = _require_dict(obj, "object")
        obj_type = item.get("type")
        obj_id = item.get("id")
        if not isinstance(obj_type, str) or not obj_type:
            raise ValidationError("objeto STIX sem type", field="objects")
        if not isinstance(obj_id, str) or not obj_id:
            raise ValidationError("objeto STIX sem id", field="objects")
        by_type[obj_type] = by_type.get(obj_type, 0) + 1
        parsed.append({
            "type": obj_type,
            "id": obj_id,
            "spec_version": str(item.get("spec_version") or data.get("spec_version") or ""),
            "created": str(item.get("created") or ""),
            "modified": str(item.get("modified") or ""),
            "name": str(item.get("name") or item.get("value") or ""),
            "raw": item,
        })
    return {
        "spec_version": str(data.get("spec_version") or "2.1"),
        "id": str(data.get("id") or ""),
        "object_count": len(parsed),
        "objects": parsed,
        "objects_by_type": dict(sorted(by_type.items())),
    }


# ---------------------------------------------------------------------------
# Normalização, deduplicação e classificação


def feed_normalize_items(items: Any, *, source: str = "",
                         default_tlp: str = "TLP:CLEAR") -> list[dict[str, Any]]:
    """Normaliza itens de feeds heterogêneos para o modelo interno de inteligência.

    Cada item vira ``{value, type, source, tlp, first_seen, tags,
    confidence, title, description}``. O valor vem de ``value``,
    ``indicator``, ``title`` ou ``name``; o tipo é inferido do formato
    quando ausente. Itens sem valor são descartados e contados.
    """
    raw_items = _require_list(items, "items")
    tlp = _normalize_tlp(default_tlp)
    normalized: list[dict[str, Any]] = []
    for raw in raw_items:
        item = _require_dict(raw, "item")
        value = str(item.get("value") or item.get("indicator") or item.get("title") or item.get("name") or "").strip()
        if not value:
            continue
        item_source = str(item.get("source") or source or "").strip()
        tags = item.get("tags") or []
        if isinstance(tags, str):
            tags = [tags]
        if not isinstance(tags, list) or not all(isinstance(tag, str) for tag in tags):
            raise ValidationError("tags deve ser uma lista de strings", field="tags")
        confidence = item.get("confidence", 50)
        if isinstance(confidence, bool) or not isinstance(confidence, (int, float)) or not 0 <= confidence <= 100:
            raise ValidationError("confidence deve ser um número entre 0 e 100", field="confidence")
        normalized.append({
            "value": value,
            "type": str(item.get("type") or _guess_type(value)).lower(),
            "source": item_source,
            "tlp": _normalize_tlp(item.get("tlp") or tlp),
            "first_seen": str(item.get("first_seen") or item.get("published") or item.get("created") or ""),
            "tags": sorted({tag.strip() for tag in tags if tag.strip()}),
            "confidence": int(confidence),
            "title": str(item.get("title") or ""),
            "description": str(item.get("description") or ""),
        })
    return normalized


def feed_deduplicate_items(items: Any) -> dict[str, Any]:
    """Remove itens duplicados entre feeds usando valor e fonte como chave.

    A primeira ocorrência é mantida; as demais vão para ``duplicates``
    (com o índice original). A chave é valor minúsculo + fonte.
    """
    raw_items = _require_list(items, "items")
    seen: dict[str, int] = {}
    kept: list[dict[str, Any]] = []
    duplicates: list[dict[str, Any]] = []
    for index, raw in enumerate(raw_items):
        item = _require_dict(raw, "item")
        key = _item_key(item)
        if key in seen:
            duplicates.append({"index": index, "item": item, "first_index": seen[key]})
        else:
            seen[key] = index
            kept.append(item)
    return {"items": kept, "item_count": len(kept),
            "duplicates": duplicates, "removed_count": len(duplicates)}


def feed_item_classify(item: Any) -> dict[str, Any]:
    """Classifica itens de feed por tipo de inteligência (indicador, relatório, CVE).

    Usa o campo ``type`` quando presente; senão infere do valor (CVE,
    IP, URL, hash, domínio) ou do título/descrição (relatório quando há
    texto longo sem valor de indicador).
    """
    data = _require_dict(item, "item")
    value = str(data.get("value") or data.get("indicator") or "").strip()
    declared = str(data.get("type") or "").strip().lower()
    category = ""
    reason = ""
    if declared:
        if declared in ("cve",):
            category, reason = "cve", "type declarado cve"
        elif declared in ("report", "relatório", "relatorio", "article", "advisory"):
            category, reason = "report", "type declarado de relatório"
        else:
            category, reason = "indicator", f"type declarado {declared}"
    elif value:
        guessed = _guess_type(value)
        if guessed == "cve":
            category, reason = "cve", "valor no formato CVE"
        else:
            category, reason = "indicator", f"valor no formato {guessed}"
    elif data.get("title") or data.get("description"):
        category, reason = "report", "título/descrição sem valor de indicador"
    else:
        raise ValidationError("item sem value, title ou description para classificar", field="item")
    return {"category": category, "type": declared or _guess_type(value) if value else category,
            "value": value, "reason": reason}


# ---------------------------------------------------------------------------
# Saúde, frescor, expiração e diff


def feed_health_score(stats: Any) -> dict[str, Any]:
    """Avalia a saúde de um feed por frescor, volume e taxa de erro.

    ``stats`` aceita ``last_fetch_age_hours``, ``items_last_fetch``,
    ``error_rate`` (0-1) e ``consecutive_errors``. Escore 0-100 com
    status ``healthy`` (>=80), ``degraded`` (>=50) ou ``unhealthy``.
    """
    data = _require_dict(stats, "stats")
    age = data.get("last_fetch_age_hours", 0)
    items = data.get("items_last_fetch", 0)
    error_rate = data.get("error_rate", 0)
    consecutive = data.get("consecutive_errors", 0)
    for field, val in (("last_fetch_age_hours", age), ("items_last_fetch", items),
                       ("error_rate", error_rate), ("consecutive_errors", consecutive)):
        if isinstance(val, bool) or not isinstance(val, (int, float)) or val < 0:
            raise ValidationError(f"{field} deve ser um número >= 0", field=field)
    if error_rate > 1:
        raise ValidationError("error_rate deve estar entre 0 e 1", field="error_rate")
    freshness = 100 if age <= 1 else max(0, 100 - (age - 1) * 2)
    volume = 100 if items >= 10 else items * 10
    reliability = max(0, 100 - error_rate * 100 - consecutive * 10)
    score = round(0.4 * freshness + 0.3 * volume + 0.3 * reliability)
    status = "healthy" if score >= 80 else ("degraded" if score >= 50 else "unhealthy")
    return {"score": score, "status": status,
            "factors": {"freshness": round(freshness), "volume": round(volume),
                        "reliability": round(reliability)}}


def feed_freshness_check(feeds: Any, *, now: datetime | None = None,
                         stale_after_hours: float = 24) -> dict[str, Any]:
    """Verifica a idade do item mais recente de cada feed e sinaliza os parados.

    ``feeds`` é uma lista de dicts com ``name`` e ``last_item_at``
    (ISO 8601). Feeds sem data são considerados parados. Devolve o
    resumo por feed, a lista de parados e as contagens.
    """
    raw = _require_list(feeds, "feeds")
    if isinstance(stale_after_hours, bool) or not isinstance(stale_after_hours, (int, float)) or stale_after_hours <= 0:
        raise ValidationError("stale_after_hours deve ser um número > 0", field="stale_after_hours")
    moment = _now(now)
    checked: list[dict[str, Any]] = []
    stale: list[str] = []
    for feed in raw:
        data = _require_dict(feed, "feed")
        name = _text(data.get("name"), "name", 200)
        last = _parse_time(data.get("last_item_at"))
        age_hours = (moment - last).total_seconds() / 3600 if last else None
        is_stale = age_hours is None or age_hours > stale_after_hours
        if is_stale:
            stale.append(name)
        checked.append({"name": name, "last_item_at": last.isoformat() if last else None,
                        "age_hours": round(age_hours, 2) if age_hours is not None else None,
                        "stale": is_stale})
    return {"feeds": checked, "stale": stale, "stale_count": len(stale),
            "fresh_count": len(checked) - len(stale), "total": len(checked)}


def feed_item_expire(items: Any, *, retention_days: int = 90,
                     now: datetime | None = None) -> dict[str, Any]:
    """Expira itens de feed antigos conforme a política de retenção.

    Itens com ``first_seen``/``published``/``created`` mais antigo que
    ``retention_days`` vão para ``expired``; itens sem data são mantidos
    (não dá para provar que expiraram) e sinalizados em ``no_date``.
    """
    raw_items = _require_list(items, "items")
    if isinstance(retention_days, bool) or not isinstance(retention_days, int) or retention_days <= 0:
        raise ValidationError("retention_days deve ser um inteiro > 0", field="retention_days")
    moment = _now(now)
    cutoff = moment - timedelta(days=retention_days)
    kept: list[dict[str, Any]] = []
    expired: list[dict[str, Any]] = []
    no_date: list[dict[str, Any]] = []
    for raw in raw_items:
        item = _require_dict(raw, "item")
        seen = _parse_time(item.get("first_seen") or item.get("published") or item.get("created"))
        if seen is None:
            no_date.append(item)
            kept.append(item)
        elif seen < cutoff:
            expired.append(item)
        else:
            kept.append(item)
    return {"kept": kept, "expired": expired, "kept_count": len(kept),
            "expired_count": len(expired), "no_date_count": len(no_date),
            "cutoff": cutoff.date().isoformat()}


def feed_diff_snapshot(old: Any, new: Any) -> dict[str, Any]:
    """Compara snapshots de um feed e lista itens novos e removidos.

    A identidade do item é o par valor+fonte (mesma chave da
    deduplicação); itens com a mesma chave mas conteúdo diferente vão
    para ``changed``.
    """
    old_items = [_require_dict(item, "item") for item in _require_list(old, "old")]
    new_items = [_require_dict(item, "item") for item in _require_list(new, "new")]
    old_map = {_item_key(item): item for item in old_items}
    new_map = {_item_key(item): item for item in new_items}
    added = [item for key, item in new_map.items() if key not in old_map]
    removed = [item for key, item in old_map.items() if key not in new_map]
    changed = [new_map[key] for key in new_map
               if key in old_map and canonical(new_map[key]) != canonical(old_map[key])]
    unchanged = [item for key, item in new_map.items()
                 if key in old_map and canonical(item) == canonical(old_map[key])]
    return {"added": added, "removed": removed, "changed": changed, "unchanged": unchanged,
            "added_count": len(added), "removed_count": len(removed),
            "changed_count": len(changed), "unchanged_count": len(unchanged)}


def feed_overlap_analyze(feed_a: Any, feed_b: Any) -> dict[str, Any]:
    """Mede a sobreposição de itens entre dois feeds para avaliar redundância.

    Compara os conjuntos de valores (minúsculos). Devolve os comuns,
    os exclusivos de cada feed, a contagem e o índice de Jaccard.
    """
    def values(items: Any, field: str) -> set[str]:
        result = set()
        for raw in _require_list(items, field):
            item = _require_dict(raw, "item")
            value = str(item.get("value") or item.get("indicator") or "").strip().lower()
            if value:
                result.add(value)
        return result
    set_a, set_b = values(feed_a, "feed_a"), values(feed_b, "feed_b")
    common = sorted(set_a & set_b)
    union = set_a | set_b
    return {"common": common, "common_count": len(common),
            "only_a": sorted(set_a - set_b), "only_b": sorted(set_b - set_a),
            "only_a_count": len(set_a - set_b), "only_b_count": len(set_b - set_a),
            "jaccard": round(len(common) / len(union), 4) if union else 0.0,
            "overlap_a": round(len(common) / len(set_a), 4) if set_a else 0.0,
            "overlap_b": round(len(common) / len(set_b), 4) if set_b else 0.0}


# ---------------------------------------------------------------------------
# TLP, conversão e agendamento


def feed_tlp_enforce(items: Any, tlp: str) -> dict[str, Any]:
    """Aplica o TLP declarado do feed a todos os itens ingeridos dele.

    O TLP do feed substitui o TLP do item quando for mais restritivo
    (ordem CLEAR < GREEN < AMBER < AMBER+STRICT < RED); itens sem TLP
    recebem o do feed. Devolve os itens e o resumo da aplicação.
    """
    raw_items = _require_list(items, "items")
    feed_tlp = _normalize_tlp(tlp)
    enforced: list[dict[str, Any]] = []
    previous_tlps: list[str] = []
    applied = 0
    for raw in raw_items:
        item = dict(_require_dict(raw, "item"))
        previous = _normalize_tlp(item.get("tlp"))
        previous_tlps.append(previous)
        if TLP_ORDER[feed_tlp] > TLP_ORDER[previous]:
            item["tlp"] = feed_tlp
            applied += 1
        enforced.append(item)
    return {"items": enforced, "tlp": feed_tlp, "applied_count": applied,
            "total": len(enforced), "previous_tlps": sorted(set(previous_tlps))}


def feed_to_stix_convert(items: Any, *, identity_name: str = "Garbeige") -> dict[str, Any]:
    """Converte itens normalizados de feed para objetos STIX 2.1.

    Cada item vira um ``indicator`` STIX com padrão simples por tipo
    (``[ipv4-addr:value = '...']`` etc.) e um ``identity`` do produtor.
    Ids são determinísticos (UUID v5 do valor+tipo).
    """
    raw_items = _require_list(items, "items")
    identity_id = f"identity--{uuid.uuid5(uuid.NAMESPACE_URL, identity_name)}"
    objects: list[dict[str, Any]] = [{
        "type": "identity", "spec_version": "2.1", "id": identity_id,
        "created": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "modified": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "name": identity_name, "identity_class": "system",
    }]
    patterns = {
        "ip": "ipv4-addr", "ipv4": "ipv4-addr", "ipv6": "ipv6-addr",
        "domain": "domain-name", "url": "url", "sha256": "file",
        "sha1": "file", "md5": "file", "email": "email-addr",
        "filename": "file",
    }
    for raw in raw_items:
        item = _require_dict(raw, "item")
        value = str(item.get("value") or "").strip()
        if not value:
            continue
        item_type = str(item.get("type") or _guess_type(value)).lower()
        obj_id = f"indicator--{uuid.uuid5(uuid.NAMESPACE_URL, item_type + ':' + value.lower())}"
        sco = patterns.get(item_type, "artifact")
        if item_type in ("sha256", "sha1", "md5"):
            pattern = f"[file:hashes.'{item_type.upper()}' = '{value}']"
        elif item_type == "filename":
            pattern = f"[file:name = '{value}']"
        else:
            pattern = f"[{sco}:value = '{value}']"
        objects.append({
            "type": "indicator", "spec_version": "2.1", "id": obj_id,
            "created": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "modified": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "name": str(item.get("title") or value),
            "description": str(item.get("description") or ""),
            "pattern": pattern, "pattern_type": "stix",
            "valid_from": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "labels": sorted({item_type, "feed"}),
            "created_by_ref": identity_id,
        })
    return {"type": "bundle", "id": f"bundle--{uuid.uuid4()}",
            "spec_version": "2.1", "objects": objects,
            "object_count": len(objects)}


def feed_to_misp_convert(items: Any, *, event_info: str = "Feed importado",
                         distribution: int = 0) -> dict[str, Any]:
    """Converte itens normalizados de feed para evento MISP.

    Cada item vira um atributo MISP (``type`` mapeado: ip-src, domain,
    url, sha256, md5, sha1, text). O evento carrega a info, a
    distribuição e o TLP como tag.
    """
    raw_items = _require_list(items, "items")
    if isinstance(distribution, bool) or not isinstance(distribution, int) or not 0 <= distribution <= 3:
        raise ValidationError("distribution deve ser um inteiro entre 0 e 3", field="distribution")
    type_map = {"ip": "ip-src", "domain": "domain", "url": "url",
                "sha256": "sha256", "sha1": "sha1", "md5": "md5",
                "email": "email-src", "filename": "filename", "cve": "text"}
    attributes: list[dict[str, Any]] = []
    tlp = "TLP:CLEAR"
    for raw in raw_items:
        item = _require_dict(raw, "item")
        value = str(item.get("value") or "").strip()
        if not value:
            continue
        item_type = str(item.get("type") or _guess_type(value)).lower()
        tlp = _normalize_tlp(item.get("tlp") or tlp)
        attributes.append({
            "type": type_map.get(item_type, "text"),
            "category": "Network activity" if item_type in ("ip", "domain", "url") else "Payload delivery",
            "value": value,
            "comment": str(item.get("description") or ""),
            "to_ids": True,
            "distribution": distribution,
        })
    return {"Event": {
        "info": _text(event_info, "event_info", 500),
        "distribution": distribution,
        "threat_level_id": "2",
        "analysis": "0",
        "published": False,
        "Attribute": attributes,
        "Tag": [{"name": f"tlp:{tlp.split(':')[1].lower()}"}],
        "attribute_count": len(attributes),
    }}


def feed_schedule_plan(feeds: Any, *, now: datetime | None = None) -> list[dict[str, Any]]:
    """Planeja a ordem de ingestão dos feeds por prioridade e periodicidade.

    Feeds vencidos (``last_fetch`` mais antigo que ``interval_hours``)
    vêm primeiro, ordenados pelo atraso; depois os demais, pela próxima
    execução. Feeds desativados ficam por último com ``due`` falso.
    """
    raw = _require_list(feeds, "feeds")
    moment = _now(now)
    planned: list[dict[str, Any]] = []
    for feed in raw:
        data = _require_dict(feed, "feed")
        name = _text(data.get("name"), "name", 200)
        interval = data.get("interval_hours", 24)
        if isinstance(interval, bool) or not isinstance(interval, (int, float)) or interval <= 0:
            raise ValidationError("interval_hours deve ser um número > 0", field="interval_hours")
        last = _parse_time(data.get("last_fetch"))
        next_run = (last + timedelta(hours=interval)) if last else moment
        overdue_hours = max(0.0, (moment - next_run).total_seconds() / 3600)
        enabled = bool(data.get("enabled", True))
        planned.append({
            "name": name,
            "priority": int(data.get("priority", 3)),
            "due": enabled and overdue_hours > 0,
            "overdue_hours": round(overdue_hours, 2) if enabled else 0.0,
            "next_run": next_run.isoformat(),
            "enabled": enabled,
        })
    planned.sort(key=lambda entry: (not entry["due"], -entry["overdue_hours"], entry["priority"]))
    for index, entry in enumerate(planned, start=1):
        entry["order"] = index
    return planned


def feed_error_log(feed_name: str, error: Any, *, item: Any = None,
                   now: datetime | None = None) -> dict[str, Any]:
    """Registra erros de ingestão por feed com causa e item afetado.

    Devolve uma entrada de log pura (sem escrever em arquivo): feed,
    mensagem de erro, item afetado (quando informado) e timestamp.
    """
    name = _text(feed_name, "feed_name", 200)
    message = error if isinstance(error, str) else str(error)
    if not message.strip():
        raise ValidationError("error deve ser uma mensagem não vazia", field="error")
    entry: dict[str, Any] = {
        "feed": name,
        "error": message.strip()[:2000],
        "timestamp": _now(now).isoformat(),
        "level": "error",
    }
    if item is not None:
        entry["item"] = item if isinstance(item, (dict, list, str)) else str(item)
    return entry


# ---------------------------------------------------------------------------
# Proveniência, licença, combinação e alertas


def feed_item_provenance(item: Any, *, feed: str, source_file: str = "",
                         fetched_at: Any = None) -> dict[str, Any]:
    """Registra a proveniência completa de um item (feed, arquivo, data, hash).

    O hash é o SHA-256 da representação canônica do item, permitindo
    verificar depois se o item foi alterado desde a ingestão.
    """
    data = _require_dict(item, "item")
    feed_name = _text(feed, "feed", 200)
    fetched = _parse_time(fetched_at) if fetched_at is not None else datetime.now(timezone.utc)
    if fetched is None:
        raise ValidationError("fetched_at inválido", field="fetched_at")
    return {
        "value": str(data.get("value") or ""),
        "type": str(data.get("type") or ""),
        "feed": feed_name,
        "source_file": _opt_text(source_file, "source_file", 1000),
        "fetched_at": fetched.isoformat(),
        "sha256": stable_id(data),
        "item": dict(data),
    }


def feed_license_check(feed: Any, *, intended_use: str = "redistribution") -> dict[str, Any]:
    """Verifica a licença de uso de um feed antes de permitir redistribuição.

    ``feed`` traz ``license`` (ex.: ``CC-BY-4.0``, ``CC0``, ``proprietary``,
    ``unknown``). Licenças abertas permitem redistribuição com ou sem
    atribuição; proprietárias ou desconhecidas bloqueiam. Outros usos
    (``internal``) são sempre permitidos para leitura interna.
    """
    data = _require_dict(feed, "feed")
    license_name = str(data.get("license") or "unknown").strip()
    use = _text(intended_use, "intended_use", 100).lower()
    if use not in ("redistribution", "internal", "commercial"):
        raise ValidationError("intended_use deve ser redistribution, internal ou commercial", field="intended_use")
    open_licenses = {"cc0", "cc-by-4.0", "cc-by-sa-4.0", "apache-2.0", "mit", "bsd-3-clause", "public-domain"}
    key = license_name.lower()
    if use == "internal":
        allowed, reason = True, "uso interno não redistribui o conteúdo"
    elif key in open_licenses:
        allowed, reason = True, f"licença aberta {license_name} permite {use}"
        if key in ("cc-by-4.0", "cc-by-sa-4.0"):
            reason += " (com atribuição)"
    elif key in ("proprietary", "unknown", ""):
        allowed, reason = False, f"licença {license_name or 'desconhecida'} não autoriza {use}"
    else:
        allowed, reason = False, f"licença {license_name} não reconhecida como aberta"
    return {"license": license_name, "intended_use": use, "allowed": allowed,
            "reason": reason, "requires_attribution": key.startswith("cc-by")}


def feed_combine_sources(sources: Any) -> dict[str, Any]:
    """Combina itens de várias fontes num único conjunto deduplicado e ranqueado.

    ``sources`` é uma lista de listas de itens (ou dicts com ``items`` e
    ``source``). Deduplica por valor+fonte e ordena por confiança
    decrescente e frescor (``first_seen`` mais recente primeiro).
    """
    raw = _require_list(sources, "sources")
    all_items: list[dict[str, Any]] = []
    for source in raw:
        if isinstance(source, dict) and "items" in source:
            name = str(source.get("source") or "")
            for item in _require_list(source["items"], "items"):
                merged = dict(_require_dict(item, "item"))
                merged.setdefault("source", name)
                all_items.append(merged)
        else:
            all_items.extend(_require_dict(item, "item") for item in _require_list(source, "source"))
    deduped = feed_deduplicate_items(all_items)["items"]

    def sort_key(item: dict[str, Any]) -> tuple[Any, Any]:
        seen = _parse_time(item.get("first_seen") or item.get("published"))
        return (-int(item.get("confidence") or 0),
                -(seen.timestamp() if seen else 0))
    deduped.sort(key=sort_key)
    return {"items": deduped, "item_count": len(deduped),
            "sources_count": len(raw), "input_count": len(all_items),
            "removed_duplicates": len(all_items) - len(deduped)}


def feed_keyword_watch(items: Any, keywords: Any) -> dict[str, Any]:
    """Sinaliza itens de feed que contenham palavras-chave de interesse do analista.

    A busca é insensível a maiúsculas e cobre valor, título e descrição.
    Devolve os itens atingidos com as palavras encontradas.
    """
    raw_items = _require_list(items, "items")
    words = _require_list(keywords, "keywords")
    if not words:
        raise ValidationError("keywords não pode ser vazia", field="keywords")
    clean_words: list[str] = []
    for word in words:
        clean = _text(word, "keyword", 200).lower()
        if clean not in clean_words:
            clean_words.append(clean)
    matches: list[dict[str, Any]] = []
    for raw in raw_items:
        item = _require_dict(raw, "item")
        haystack = " ".join(str(item.get(field) or "") for field in ("value", "title", "description")).lower()
        found = [word for word in clean_words if word in haystack]
        if found:
            matches.append({"item": item, "keywords": found})
    return {"matches": matches, "matched_count": len(matches),
            "total": len(raw_items), "keywords": clean_words}


def feed_alert_digest(items: Any, *, date: str = "", top_n: int = 10) -> dict[str, Any]:
    """Gera um resumo diário dos itens de feed mais relevantes.

    Ordena por confiança decrescente e devolve os ``top_n`` itens, a
    contagem por tipo e por fonte e o total do dia.
    """
    raw_items = _require_list(items, "items")
    if isinstance(top_n, bool) or not isinstance(top_n, int) or not 1 <= top_n <= 100:
        raise ValidationError("top_n deve ser um inteiro entre 1 e 100", field="top_n")
    normalized = feed_normalize_items(raw_items)
    normalized.sort(key=lambda item: -item["confidence"])
    by_type: dict[str, int] = {}
    by_source: dict[str, int] = {}
    for item in normalized:
        by_type[item["type"]] = by_type.get(item["type"], 0) + 1
        by_source[item["source"]] = by_source.get(item["source"], 0) + 1
    digest_date = date.strip() or datetime.now(timezone.utc).date().isoformat()
    if _parse_time(digest_date) is None and not re.fullmatch(r"\d{4}-\d{2}-\d{2}", digest_date):
        raise ValidationError("date deve ser AAAA-MM-DD", field="date")
    return {"date": digest_date, "total": len(normalized),
            "top_items": normalized[:top_n], "top_count": min(top_n, len(normalized)),
            "by_type": dict(sorted(by_type.items())),
            "by_source": dict(sorted(by_source.items()))}


def feed_quality_report(feed_name: str, items: Any, *,
                        expected_types: Iterable[str] | None = None) -> dict[str, Any]:
    """Gera relatório de qualidade por feed com métricas de cobertura e ruído.

    Cobertura: fração de itens com valor e tipo reconhecido. Ruído:
    fração de itens com confiança abaixo de 30 ou sem fonte. Também
    aponta os tipos esperados ausentes (quando informados).
    """
    name = _text(feed_name, "feed_name", 200)
    raw_items = _require_list(items, "items")
    total = len(raw_items)
    with_value = 0
    recognized = 0
    noisy = 0
    seen_types: set[str] = set()
    for raw in raw_items:
        item = _require_dict(raw, "item")
        value = str(item.get("value") or "").strip()
        if value:
            with_value += 1
        item_type = str(item.get("type") or (_guess_type(value) if value else "")).lower()
        if item_type and item_type != "text":
            recognized += 1
        if item_type:
            seen_types.add(item_type)
        confidence = item.get("confidence", 50)
        if (isinstance(confidence, (int, float)) and confidence < 30) or not str(item.get("source") or ""):
            noisy += 1
    expected = {str(item).lower() for item in expected_types} if expected_types is not None else set()
    missing_types = sorted(expected - seen_types)
    coverage = round(with_value / total, 4) if total else 0.0
    noise_ratio = round(noisy / total, 4) if total else 0.0
    quality = round(max(0, min(100, 100 * coverage - 50 * noise_ratio)))
    return {"feed": name, "total": total, "coverage": coverage,
            "recognized_ratio": round(recognized / total, 4) if total else 0.0,
            "noise_ratio": noise_ratio, "noise_count": noisy,
            "quality_score": quality,
            "types_seen": sorted(seen_types), "missing_types": missing_types}


def feed_source_verify(content: Any, *, expected_sha256: str = "",
                       expected_size: int | None = None) -> dict[str, Any]:
    """Verifica a autenticidade de um arquivo de feed por hash e assinatura local.

    Calcula o SHA-256 do conteúdo (texto ou bytes) e compara com o hash
    esperado e com o tamanho esperado, quando informados. Não valida
    assinatura criptográfica externa: só o hash local declarado.
    """
    if isinstance(content, (bytes, bytearray)):
        raw = bytes(content)
    elif isinstance(content, str):
        raw = content.encode("utf-8")
    else:
        raise ValidationError("conteúdo deve ser str ou bytes", field="content")
    digest = hashlib.sha256(raw).hexdigest()
    expected = expected_sha256.strip().lower() if expected_sha256 else ""
    if expected and not _SHA256_RE.match(expected):
        raise ValidationError("expected_sha256 inválido", field="expected_sha256")
    if expected_size is not None and (isinstance(expected_size, bool) or not isinstance(expected_size, int) or expected_size < 0):
        raise ValidationError("expected_size deve ser um inteiro >= 0", field="expected_size")
    hash_ok = (digest == expected) if expected else None
    size_ok = (len(raw) == expected_size) if expected_size is not None else None
    checks = [value for value in (hash_ok, size_ok) if value is not None]
    return {"sha256": digest, "size": len(raw),
            "hash_matches": hash_ok, "size_matches": size_ok,
            "verified": all(checks) if checks else True,
            "expected_sha256": expected or None}
