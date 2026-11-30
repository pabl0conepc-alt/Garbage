"""Leitura offline de artefatos adicionais do Windows (G-0135 a G-0150).

Escopo
------
Funções puras e determinísticas sobre **exportações** de artefatos: registros
rotulados (dicionários), JSON, CSV, texto de ferramentas de administração,
``.reg``, XML e pacotes EVTX sintéticos. Nada é executado, gravado em disco ou
buscado na rede: não há subprocessos, soquetes, acesso a registros do sistema,
leitura de arquivos de memória nem interpretador BinXML.

Privacidade e limites
---------------------
- Somente campos técnicos explicitamente permitidos são copiados. Texto livre,
  contas de usuário, conteúdo de notificações, chaves de recuperação, senhas e
  material de chave são descartados e contados em ``dropped_*``.
- A ausência de um artefato na coleta nunca é tratada como ausência de
  atividade (G-0146).
- Nenhuma função infere identidade de pessoa, intenção ou autoria.
- Cada resultado carrega ``parser_id`` e ``parser_version`` (G-0149).

Somente biblioteca padrão.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import random
import re
import struct
import xml.etree.ElementTree as ET
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable, Mapping

from .windows_artifacts import (
    CHUNK_HEADER_SIZE,
    CHUNK_SIZE,
    EVTX_CHUNK_MAGIC,
    EVTX_FILE_MAGIC,
    EVTX_RECORD_SIGNATURE,
    FILE_HEADER_SIZE,
    RECORD_HEADER_SIZE,
)

# Versões dos parsers implementados neste módulo (G-0149).
PARSER_ID = "windows_artifacts_advanced"
PARSER_VERSIONS: dict[str, str] = {
    "service_changes": "1.0.0",
    "audit_policy": "1.0.0",
    "event_forwarding": "1.0.0",
    "bitlocker": "1.0.0",
    "paging_files": "1.0.0",
    "wer": "1.0.0",
    "reliability": "1.0.0",
    "secure_boot": "1.0.0",
    "appx": "1.0.0",
    "notifications": "1.0.0",
    "completeness": "1.0.0",
    "triage_queries": "1.0.0",
    "bookmarks": "1.0.0",
    "synthetic_evtx": "1.0.0",
}

MAX_INPUT_CHARS = 2_000_000
MAX_ITEMS = 5000
MAX_FIELD_CHARS = 400
MAX_XML_ELEMENTS = 20_000
MAX_SYNTHETIC_EVENTS = 100

_SECRET_NAME_RE = re.compile(
    r"password|recovery|secret|token|credential|passphrase|key.?material|pin\b", re.IGNORECASE
)
_PERSON_NAME_RE = re.compile(r"author|user|owner|principal|run.?as|creator", re.IGNORECASE)
_DIGITS_48_RE = re.compile(r"\b\d{40,60}\b")
_SECURE_BOOT_NAME_RE = re.compile(r"secure.?boot", re.IGNORECASE)
_EVENT_ID_RE = re.compile(r"EventID\s*=\s*(\d{1,6})")
_TIME_LIKE_RE = re.compile(r"^[\d\-:TZ.]+$")


def _is_person_key(key: Any) -> bool:
    """Identifica rótulos de autoria/conta que nunca devem ser copiados."""
    text = str(key).lower()
    return bool(_PERSON_NAME_RE.search(text) or "user" in text)


# ---------------------------------------------------------------------------
# Infraestrutura comum: versionamento, normalização de entrada, XML


def parser_versions() -> dict[str, str]:
    """Devolve uma cópia do registro de versões (G-0149)."""
    return dict(PARSER_VERSIONS)


def _stamp(parser: str, payload: dict[str, Any]) -> dict[str, Any]:
    result = dict(payload)
    result["parser_id"] = f"{PARSER_ID}:{parser}"
    result["parser_version"] = PARSER_VERSIONS[parser]
    return result


def stamp_parser_version(result: Mapping[str, Any], parser: str) -> dict[str, Any]:
    """Registra num resultado externo o parser e a versão que o produziu."""
    if parser not in PARSER_VERSIONS:
        raise ValueError(f"parser desconhecido: {parser}")
    return _stamp(parser, dict(result))


def _as_text(data: str | bytes, *, what: str = "entrada") -> str:
    if isinstance(data, bytes):
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError(f"{what} não é UTF-8 válido") from exc
    elif isinstance(data, str):
        text = data
    else:
        raise TypeError(f"{what} deve ser str ou bytes")
    if len(text) > MAX_INPUT_CHARS:
        raise ValueError(f"{what} excede o limite de {MAX_INPUT_CHARS} caracteres")
    return text


def _clean(value: Any, limit: int = MAX_FIELD_CHARS) -> str | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        value = str(value)
    if not isinstance(value, str):
        return None
    text = " ".join(value.split())
    return text[:limit] or None


def _int(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.strip().isdigit():
        return int(value.strip())
    return None


def _pick(record: Mapping[str, Any], *keys: str) -> Any:
    for key in keys:
        value = record.get(key)
        if value is not None:
            return value
    return None


def _basename(value: str | None) -> str | None:
    if not value:
        return None
    return value.replace("\\", "/").rsplit("/", 1)[-1] or None


def _digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:16]


def _filetime_iso(value: Any) -> str | None:
    number = _int(value)
    if number is None or number <= 0 or number >= 0x7FFFFFFFFFFFFFFF:
        return None
    try:
        moment = datetime(1601, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=number // 10)
    except (OverflowError, ValueError):
        return None
    if not 1980 <= moment.year <= 2200:
        return None
    return moment.isoformat(timespec="seconds").replace("+00:00", "Z")


def _csv_text(text: str) -> list[dict[str, str]]:
    first = next((line for line in text.splitlines() if line.strip()), "")
    delimiter = ","
    for candidate in (",", "\t", ";"):
        if first.count(candidate) > first.count(delimiter):
            delimiter = candidate
    reader = csv.DictReader(io.StringIO(text), delimiter=delimiter)
    rows: list[dict[str, str]] = []
    for index, row in enumerate(reader):
        if index >= MAX_ITEMS:
            break
        rows.append({str(key): value for key, value in row.items() if key is not None})
    return rows


def _mapping_records(value: Mapping[str, Any]) -> list[Any]:
    # Contêineres produção dos próprios parsers são reaceitos como entrada:
    # assim um resultado pode ser reimportado sem perder os registros.
    for key in (
        "records",
        "items",
        "data",
        "events",
        "volumes",
        "packages",
        "notifications",
        "tasks",
        "changes",
        "reports",
        "bookmarks",
        "queries",
    ):
        nested = value.get(key)
        if isinstance(nested, list):
            return list(nested)
    return [value]


def load_export(data: Any) -> dict[str, Any]:
    """Normaliza JSON/CSV/objetos em uma lista limitada de dicionários.

    Entradas não-mapeáveis são ignoradas e contadas; nenhum campo é inventado.
    """
    notes: list[str] = []
    raw: list[Any]
    if data is None:
        raw = []
    elif isinstance(data, Mapping):
        raw = _mapping_records(data)
    elif isinstance(data, (str, bytes)):
        text = _as_text(data)
        stripped = text.lstrip()
        if not stripped:
            raw = []
        elif stripped[0] in "{[":
            try:
                parsed = json.loads(stripped)
            except json.JSONDecodeError:
                notes.append("JSON inválido; interpretado como CSV")
                raw = _csv_text(text)
            else:
                raw = _mapping_records(parsed) if isinstance(parsed, Mapping) else list(parsed)
        else:
            raw = _csv_text(text)
    elif isinstance(data, Iterable):
        raw = list(data)
    else:
        raise TypeError("exportação deve ser str, bytes, mapeamento ou iterável")

    records: list[dict[str, Any]] = []
    ignored = 0
    for item in raw[:MAX_ITEMS]:
        if isinstance(item, Mapping):
            records.append(dict(item))
        else:
            ignored += 1
    if len(raw) > MAX_ITEMS:
        notes.append(f"limite de {MAX_ITEMS} registros atingido; demais registros ignorados")
    if ignored:
        notes.append(f"{ignored} item(ns) não-mapeável(is) ignorado(s)")
    return {"records": records, "notes": notes}


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag


def _xml_root(data: str | bytes) -> ET.Element:
    text = _as_text(data, what="XML")
    if "<!DOCTYPE" in text.upper():
        raise ValueError("DOCTYPE/DTD não é permitido")
    try:
        root = ET.fromstring(text)
    except ET.ParseError as exc:
        raise ValueError(f"XML inválido: {exc}") from exc
    if sum(1 for _ in root.iter()) > MAX_XML_ELEMENTS:
        raise ValueError(f"XML excede o limite de {MAX_XML_ELEMENTS} elementos")
    return root


def _child_text(element: ET.Element, name: str) -> str | None:
    for child in element:
        if _local(child.tag).lower() == name.lower() and child.text:
            return _clean(child.text)
    return None


# ---------------------------------------------------------------------------
# G-0135 — inventário de mudanças de serviços


_SERVICE_EVENTS: dict[int, str] = {
    7045: "installed",
    4697: "installed",
    7040: "start_type_changed",
}


def analyse_service_changes(records: Any) -> dict[str, Any]:
    """Levanta instalações/mudanças de serviço a partir de eventos rotulados.

    Eventos aceitos: 7045 e 4697 (instalação) e 7040 (mudança de tipo de
    inicialização). Contas de serviço e mensagens não são lidas; nenhuma
    intenção ou autoria é inferida.
    """
    loaded = load_export(records)
    changes: list[dict[str, Any]] = []
    ignored = 0
    for record in loaded["records"]:
        event_id = _int(_pick(record, "event_id", "EventID"))
        action = _SERVICE_EVENTS.get(event_id) if event_id is not None else None
        if action is None:
            ignored += 1
            continue
        image = _clean(_pick(record, "image_path", "ServiceFileName", "Path", "ImagePath"))
        changes.append(
            {
                "event_id": event_id,
                "action": action,
                "service_name": _clean(_pick(record, "service_name", "ServiceName", "Service")),
                "image_path": image,
                "image_basename": _basename(image),
                "start_type": _clean(_pick(record, "start_type", "StartType")),
                "timestamp": _clean(_pick(record, "timestamp", "time_created", "TimeCreated")),
                "event_record_id": _int(_pick(record, "event_record_id", "EventRecordID", "record_id")),
                "channel": _clean(_pick(record, "channel", "Channel")),
                "provider": _clean(_pick(record, "provider", "Provider")),
            }
        )
    changes.sort(key=lambda item: (item["event_record_id"] or 0, item["timestamp"] or ""))
    by_service: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for change in changes:
        by_service[(change["service_name"] or "").lower()].append(change)
    notes = list(loaded["notes"])
    if ignored:
        notes.append(f"{ignored} evento(s) sem ID de serviço conhecido foi ignorado")
    notes.append("contas de serviço, mensagens e autoria não são interpretadas")
    return _stamp(
        "service_changes",
        {
            "changes": changes,
            "by_service": dict(sorted(by_service.items())),
            "counts": {
                "total": len(changes),
                "installed": sum(1 for c in changes if c["action"] == "installed"),
                "start_type_changed": sum(1 for c in changes if c["action"] == "start_type_changed"),
                "ignored": ignored,
            },
            "notes": notes,
        },
    )


# ---------------------------------------------------------------------------
# G-0136 — diferenças de política de auditoria entre snapshots do Registro


def _registry_value(name: str, raw_value: str) -> dict[str, Any]:
    value = raw_value.strip()
    lowered = value.lower()
    type_name = "string"
    body = value
    if lowered.startswith("dword:") or lowered.startswith("qword:"):
        type_name, body = lowered.split(":", 1)[0], value.split(":", 1)[1].strip()
    elif lowered.startswith("hex"):
        type_name = "binary"
        body = value.split(":", 1)[1].strip() if ":" in value else ""
        hex_chars = re.sub(r"[^0-9a-fA-F]", "", body)
        digest = _digest(hex_chars)
        return {
            "type": type_name,
            "length_bytes": len(hex_chars) // 2,
            "digest": digest,
            "redacted": bool(_SECRET_NAME_RE.search(name)) or len(body) > MAX_FIELD_CHARS,
        }
    elif value.startswith('"') and value.endswith('"'):
        body = value[1:-1]
    if _SECRET_NAME_RE.search(name) or len(body) > MAX_FIELD_CHARS:
        return {"type": type_name, "redacted": True, "digest": _digest(body)}
    return {"type": type_name, "value": body[:MAX_FIELD_CHARS]}


def _registry_snapshot(text: str | bytes) -> dict[str, Any]:
    lines = _as_text(text, what="exportação do Registro").splitlines()
    keys: dict[str, dict[str, dict[str, Any]]] = {}
    notes: list[str] = []
    current: str | None = None
    pending: tuple[str, str, str] | None = None
    for raw_line in lines:
        line = raw_line.strip()
        if not line or line.startswith(";") or line.lower().startswith("windows registry editor"):
            continue
        if pending is not None:
            key, name, body = pending
            body += " " + line
            if line.rstrip().endswith("\\"):
                pending = (key, name, body)
                continue
            keys[key][name] = _registry_value(name, body)
            pending = None
            continue
        if line.startswith("[") and line.endswith("]"):
            current = line[1:-1].strip()
            keys.setdefault(current, {})
            continue
        if current is None or "=" not in line:
            continue
        raw_name, raw_value = line.split("=", 1)
        name = "@(default)" if raw_name.strip() == "@" else raw_name.strip().strip('"')
        if not name:
            continue
        if raw_value.rstrip().endswith("\\"):
            pending = (current, name, raw_value)
            continue
        keys[current][name] = _registry_value(name, raw_value)
    if pending is not None:
        notes.append("valor multilinha incompleto no final da exportação foi ignorado")
    return {"keys": keys, "notes": notes}


def _audit_keys(snapshot: dict[str, Any]) -> dict[str, dict[str, dict[str, Any]]]:
    return {
        key: values
        for key, values in snapshot["keys"].items()
        if "audit" in key.lower() or "poladtev" in key.lower()
    }


def parse_audit_policy_snapshot(text: str | bytes) -> dict[str, Any]:
    """Filtra uma exportação ``.reg`` para chaves relacionadas à auditoria."""
    snapshot = _registry_snapshot(text)
    keys = _audit_keys(snapshot)
    return _stamp(
        "audit_policy",
        {
            "keys": keys,
            "key_count": len(keys),
            "total_key_count": len(snapshot["keys"]),
            "notes": snapshot["notes"] + ["valores binários são resumidos por tamanho e digest"],
        },
    )


def diff_audit_policy(before: str | bytes, after: str | bytes) -> dict[str, Any]:
    """Compara duas exportações e devolve adições/remoções/alterações."""
    older = _audit_keys(_registry_snapshot(before))
    newer = _audit_keys(_registry_snapshot(after))
    changes: list[dict[str, Any]] = []
    for key in sorted(set(older) | set(newer)):
        old_values, new_values = older.get(key, {}), newer.get(key, {})
        for name in sorted(set(old_values) | set(new_values)):
            old_value, new_value = old_values.get(name), new_values.get(name)
            if old_value is None:
                kind = "added"
            elif new_value is None:
                kind = "removed"
            elif old_value != new_value:
                kind = "modified"
            else:
                continue
            changes.append(
                {"key": key, "value_name": name, "change": kind, "before": old_value, "after": new_value}
            )
    counts = Counter(change["change"] for change in changes)
    return _stamp(
        "audit_policy",
        {
            "changes": changes,
            "counts": {
                "added": counts["added"],
                "removed": counts["removed"],
                "modified": counts["modified"],
            },
            "notes": [
                "diff de configuração exportada; não indica quais eventos ocorreram",
                "ausência de valor no snapshot não prova que a auditoria estava desativada",
            ],
        },
    )


# ---------------------------------------------------------------------------
# G-0137 — Windows Event Forwarding (exportações de assinaturas e eventos)


def _wef_field(element: ET.Element, name: str) -> str | None:
    for child in element.iter():
        if _local(child.tag).lower() == name.lower() and child.text:
            return _clean(child.text)
    return None


def parse_wef_subscriptions(xml_text: str | bytes) -> dict[str, Any]:
    """Lê assinaturas WEF exportadas por administrador (somente metadados)."""
    root = _xml_root(xml_text)
    nodes = (
        [root]
        if _local(root.tag).lower() == "subscription"
        else [node for node in root.iter() if _local(node.tag).lower() == "subscription"]
    )
    subscriptions: list[dict[str, Any]] = []
    for node in nodes[:MAX_ITEMS]:
        channels: list[str] = []
        event_ids: set[int] = set()
        for child in node.iter():
            if _local(child.tag).lower() == "query":
                channel = _clean(child.attrib.get("Channel"), 200)
                if channel and channel not in channels:
                    channels.append(channel)
            for match in _EVENT_ID_RE.finditer(child.text or ""):
                event_ids.add(int(match.group(1)))
        sources: list[dict[str, Any]] = []
        for child in node.iter():
            if _local(child.tag).lower() not in ("eventsource", "computer"):
                continue
            name = _wef_field(child, "Name") or _clean(child.attrib.get("Name"), 200)
            address = _wef_field(child, "Address") or _clean(child.attrib.get("Address"), 200)
            if name or address:
                sources.append({"name": name, "address": address})
        subscriptions.append(
            {
                "subscription_id": _wef_field(node, "SubscriptionId"),
                "enabled": _wef_field(node, "Enabled"),
                "destination_log": _wef_field(node, "DestinationLog"),
                "channels": channels,
                "event_ids": sorted(event_ids),
                "event_sources": sources[:MAX_ITEMS],
            }
        )
    return _stamp(
        "event_forwarding",
        {
            "subscriptions": subscriptions,
            "count": len(subscriptions),
            "notes": [
                "configuração exportada; nenhuma coleta WEF ou conexão de rede é realizada",
                "nomes de hosts são identificadores técnicos, não identidades de pessoas",
            ],
        },
    )


def analyse_forwarded_events(events: Any) -> dict[str, Any]:
    """Agrupa eventos encaminhados por host de origem registrado."""
    loaded = load_export(events)
    sources: dict[str, dict[str, Any]] = {}
    without_source = 0
    for record in loaded["records"]:
        host = _clean(_pick(record, "computer", "source_computer", "SourceComputer"), 200)
        if not host:
            without_source += 1
            continue
        key = host.lower()
        source = sources.setdefault(
            key,
            {
                "source_computer": host,
                "event_count": 0,
                "channels": set(),
                "providers": set(),
                "event_ids": set(),
            },
        )
        source["event_count"] += 1
        for field, target in (
            ("channel", "channels"),
            ("provider", "providers"),
        ):
            value = _clean(_pick(record, field, field.capitalize()), 200)
            if value:
                source[target].add(value)
        event_id = _int(_pick(record, "event_id", "EventID"))
        if event_id is not None:
            source["event_ids"].add(event_id)
    result_sources = []
    for source in sorted(sources.values(), key=lambda item: item["source_computer"].lower()):
        result_sources.append(
            {
                "source_computer": source["source_computer"],
                "event_count": source["event_count"],
                "channels": sorted(source["channels"]),
                "providers": sorted(source["providers"]),
                "event_ids": sorted(source["event_ids"]),
            }
        )
    notes = list(loaded["notes"])
    if without_source:
        notes.append(f"{without_source} evento(s) sem host de origem registrado não foi agrupado")
    notes.append("host de origem é um identificador técnico; nenhuma identidade é inferida")
    return _stamp(
        "event_forwarding",
        {"sources": result_sources, "total_events": sum(s["event_count"] for s in result_sources), "notes": notes},
    )


# ---------------------------------------------------------------------------
# G-0138 — inventário BitLocker sem material de chave


_BITLOCKER_FIELDS = {
    "volume": "volume",
    "mount_point": "mount_point",
    "encryption method": "encryption_method",
    "protection status": "protection_status",
    "lock status": "lock_status",
    "conversion status": "conversion_status",
    "percentage encrypted": "percentage_encrypted",
}
_BITLOCKER_RECORD_FIELDS = {
    "volume": "volume",
    "Volume": "volume",
    "mount_point": "mount_point",
    "MountPoint": "mount_point",
    "encryption_method": "encryption_method",
    "EncryptionMethod": "encryption_method",
    "protection_status": "protection_status",
    "ProtectionStatus": "protection_status",
    "lock_status": "lock_status",
    "LockStatus": "lock_status",
    "conversion_status": "conversion_status",
    "ConversionStatus": "conversion_status",
    "percentage_encrypted": "percentage_encrypted",
    "PercentageEncrypted": "percentage_encrypted",
}


def _suspicious_secret_line(line: str) -> bool:
    return bool(
        _DIGITS_48_RE.search(line)
        or re.search(r"recovery\s*(key|password)\s*[:=]\s*\S", line, re.IGNORECASE)
        or re.search(r"\b(password|passphrase|key)\s*[:=]\s*\S", line, re.IGNORECASE)
    )


def _bitlocker_text(text: str) -> tuple[list[dict[str, Any]], int]:
    volumes: list[dict[str, Any]] = []
    dropped = 0
    current: dict[str, Any] | None = None
    in_protectors = False
    for raw_line in _as_text(text, what="saída BitLocker").splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if _suspicious_secret_line(line):
            dropped += 1
            continue
        match = re.match(r"^Volume\s*[:=]\s*(.+)$", line, re.IGNORECASE)
        if match:
            current = {
                "volume": _clean(match.group(1), 120),
                "encryption_method": None,
                "protection_status": None,
                "lock_status": None,
                "conversion_status": None,
                "percentage_encrypted": None,
                "key_protector_types": [],
            }
            volumes.append(current)
            in_protectors = False
            continue
        if current is None:
            continue
        key, separator, value = line.partition(":")
        if not separator:
            key, separator, value = line.partition("=")
        label = key.strip().lower()
        if label == "key protectors":
            in_protectors = True
            continue
        field = _BITLOCKER_FIELDS.get(label)
        if field:
            current[field] = _clean(value, 120)
            in_protectors = False
        elif in_protectors and not separator and len(line) < 80:
            protector = _clean(line, 80)
            if protector:
                current["key_protector_types"].append(protector)
    return volumes, dropped


def import_bitlocker_inventory(data: Any) -> dict[str, Any]:
    """Importa estado/proteção de volumes; nunca guarda chaves ou senhas."""
    dropped = 0
    if isinstance(data, (str, bytes)):
        text = _as_text(data)
        first_line = next((line for line in text.splitlines() if line.strip()), "")
        exported = text.lstrip().startswith(("{", "[")) or (
            not first_line.lower().startswith("volume:")
            and any(delimiter in first_line for delimiter in (",", "\t", ";"))
        )
        if exported:
            volumes = [_bitlocker_record(record) for record in load_export(text)["records"]]
        else:
            volumes, dropped = _bitlocker_text(text)
    else:
        volumes = []
        for record in load_export(data)["records"]:
            volumes.append(_bitlocker_record(record))

    for volume in volumes:
        status = (volume.get("protection_status") or "").lower()
        if re.search(r"\bon\b", status):
            volume["protection_on"] = True
        elif re.search(r"\boff\b", status):
            volume["protection_on"] = False
        else:
            volume["protection_on"] = None
        volume["secrets_stored"] = False
    notes = [
        "somente estado e metadados não secretos são registrados",
        "tipos de protetores são rótulos; nenhuma chave, senha ou recuperação é lida",
    ]
    if dropped:
        notes.append(f"{dropped} linha(s) com possível material secreto foi descartada")
    return _stamp(
        "bitlocker",
        {"volumes": volumes, "count": len(volumes), "dropped_secret_lines": dropped, "notes": notes},
    )


def _bitlocker_field(key: Any) -> str | None:
    """Aceita rótulos CSV/JSON legíveis, além das chaves canônicas."""
    text = str(key).strip()
    if text in _BITLOCKER_RECORD_FIELDS:
        return _BITLOCKER_RECORD_FIELDS[text]
    return _BITLOCKER_RECORD_FIELDS.get(text.lower().replace(" ", "_"))


def _bitlocker_record(record: Mapping[str, Any]) -> dict[str, Any]:
    volume: dict[str, Any] = {
        "volume": None,
        "mount_point": None,
        "encryption_method": None,
        "protection_status": None,
        "lock_status": None,
        "conversion_status": None,
        "percentage_encrypted": None,
        "key_protector_types": [],
    }
    for key, value in record.items():
        field = _bitlocker_field(key)
        if field:
            volume[field] = _clean(value, 120)
        elif "protector" in str(key).lower():
            if isinstance(value, (list, tuple, set, frozenset)):
                items = list(value)[:50]
            elif isinstance(value, str):
                items = value.split(",")[:50]
            else:
                items = []
            for item in items:
                for part in str(item).split(","):
                    label = _clean(part, 80)
                    if label and not _DIGITS_48_RE.search(label):
                        volume["key_protector_types"].append(label)
    return volume


# ---------------------------------------------------------------------------
# G-0139 — presença de hiberfil.sys / pagefile.sys sem leitura de conteúdo


_PAGING_FILES = {"hiberfil.sys": "hiberfil", "pagefile.sys": "pagefile"}
_CONTENT_KEYS = ("content", "data", "bytes", "raw", "payload")


def inspect_paging_files(entries: Any) -> dict[str, Any]:
    """Registra metadados de arquivos de paginação/hibernação, sem ler bytes."""
    loaded = load_export(entries)
    found: list[dict[str, Any]] = []
    dropped_content = 0
    for record in loaded["records"]:
        name = _clean(_pick(record, "name", "file_name", "FileName"))
        kind = _PAGING_FILES.get(_basename(name).lower() if name else "")
        if not kind:
            continue
        for key in record:
            if str(key).lower() in _CONTENT_KEYS:
                dropped_content += 1
        raw_attributes = _pick(record, "attributes", "Attributes") or []
        if isinstance(raw_attributes, str):
            raw_attributes = [part for part in re.split(r"[;,\s]+", raw_attributes) if part]
        attributes = [_clean(item, 60) for item in raw_attributes[:20]]
        attributes = [item for item in attributes if item]
        found.append(
            {
                "kind": kind,
                "name": name,
                "path": _clean(_pick(record, "path", "full_path", "FullPath"), 500),
                "size_bytes": _int(_pick(record, "size_bytes", "size", "Size", "length")),
                "created": _clean(_pick(record, "created", "creation_time", "CreationTime")),
                "modified": _clean(_pick(record, "modified", "last_write_time", "LastWriteTime")),
                "attributes": attributes,
                "content_read": False,
                "secrets_extracted": False,
            }
        )
    found.sort(key=lambda item: (item["kind"], item["path"] or ""))
    notes = list(loaded["notes"])
    notes.extend(
        [
            "somente metadados de entrada são usados; nenhum arquivo é aberto",
            "presença não implica captura de memória; ausência não implica ausência de uso de memória",
        ]
    )
    if dropped_content:
        notes.append(f"{dropped_content} campo(s) de conteúdo bruto foi ignorado")
    return _stamp(
        "paging_files",
        {
            "files": found,
            "hiberfil_present": any(item["kind"] == "hiberfil" for item in found),
            "pagefile_present": any(item["kind"] == "pagefile" for item in found),
            "dropped_content_fields": dropped_content,
            "notes": notes,
        },
    )


# ---------------------------------------------------------------------------
# G-0140 — Windows Error Reporting agrupado por módulo e versão


_WER_FIELDS = {
    "eventtype": "event_type",
    "eventtime": "event_time",
    "faultingmodule": "faulting_module",
    "faultingmoduleversion": "faulting_module_version",
    "applicationname": "application_name",
    "applicationversion": "application_version",
    "faultingapplication": "application_name",
    "faultingapplicationversion": "application_version",
    "appname": "application_name",
    "appversion": "application_version",
    "module": "faulting_module",
    "moduleversion": "faulting_module_version",
    "exceptioncode": "exception_code",
}
_WER_RECORD_ALIASES = {
    "faulting_module": ("faulting_module", "FaultingModule", "module"),
    "faulting_module_version": ("faulting_module_version", "FaultingModuleVersion", "module_version"),
    "application_name": ("application_name", "ApplicationName", "app_name"),
    "application_version": ("application_version", "ApplicationVersion", "app_version"),
    "exception_code": ("exception_code", "ExceptionCode"),
    "event_type": ("event_type", "EventType"),
    "event_time": ("event_time", "EventTime", "timestamp", "Timestamp"),
}


def _wer_text(text: str) -> tuple[dict[str, Any], int]:
    report: dict[str, Any] = {"sections": [], "fields": {}}
    dropped = 0
    for raw_line in _as_text(text, what="relatório WER").splitlines():
        line = raw_line.strip()
        if not line or line.startswith(";"):
            continue
        if line.startswith("[") and line.endswith("]"):
            section = _clean(line[1:-1], 80)
            if section:
                report["sections"].append(section)
            continue
        key, separator, value = line.partition("=")
        if not separator:
            key, separator, value = line.partition(":")
        if not separator:
            continue
        field = _WER_FIELDS.get(key.strip().lower().replace(" ", ""))
        if field is None:
            dropped += 1
            continue
        report["fields"].setdefault(field, _clean(value, 200))
    return report, dropped


def _normalise_wer(record: Mapping[str, Any]) -> dict[str, Any]:
    fields = record.get("fields") if isinstance(record.get("fields"), Mapping) else record
    report: dict[str, Any] = {}
    for field, aliases in _WER_RECORD_ALIASES.items():
        report[field] = _clean(_pick(fields, *aliases), 200)
    report["faulting_module"] = _basename(report["faulting_module"])
    # Aplicações também podem vir com caminho de perfil; reduzir ao basename
    # evita copiar contas de usuário para o agrupamento.
    report["application_name"] = _basename(report["application_name"])
    report["timestamp"] = _filetime_iso(report["event_time"]) or report["event_time"]
    return report


def parse_wer_reports(data: Any) -> dict[str, Any]:
    """Normaliza relatórios ``Report.wer`` ou registros exportados."""
    dropped = 0
    if isinstance(data, (str, bytes)):
        text = _as_text(data)
        if re.search(r"^\s*\[[^\]]+\]", text, re.MULTILINE):
            parsed, dropped = _wer_text(text)
            records = [_normalise_wer(parsed)]
        else:
            records = [_normalise_wer(item) for item in load_export(text)["records"]]
    else:
        records = [_normalise_wer(item) for item in load_export(data)["records"]]
    return _stamp(
        "wer",
        {
            "reports": records,
            "count": len(records),
            "dropped_fields": dropped,
            "notes": [
                "relatórios WER são estruturados; stacks, dumps e dados de usuário não são lidos",
                "nome do módulo é reduzido ao basename para evitar caminhos de perfil",
            ],
        },
    )


def group_wer_failures(reports: Any) -> dict[str, Any]:
    """Agrupa falhas por (módulo, versão), com contagens e períodos observados."""
    if isinstance(reports, Mapping) and "reports" in reports:
        items = reports["reports"]
    else:
        items = [item for item in load_export(reports)["records"]]
    groups: dict[tuple[str, str], dict[str, Any]] = {}
    ignored = 0
    for item in items:
        report = _normalise_wer(item)
        module = report["faulting_module"]
        if not module:
            ignored += 1
            continue
        key = (module.lower(), (report["faulting_module_version"] or "unknown").lower())
        group = groups.setdefault(
            key,
            {
                "faulting_module": module,
                "faulting_module_version": report["faulting_module_version"] or "unknown",
                "count": 0,
                "applications": set(),
                "exception_codes": set(),
                "first_timestamp": None,
                "last_timestamp": None,
            },
        )
        group["count"] += 1
        if report["application_name"]:
            group["applications"].add(report["application_name"])
        if report["exception_code"]:
            group["exception_codes"].add(report["exception_code"])
        timestamp = report["timestamp"]
        if timestamp:
            if group["first_timestamp"] is None or timestamp < group["first_timestamp"]:
                group["first_timestamp"] = timestamp
            if group["last_timestamp"] is None or timestamp > group["last_timestamp"]:
                group["last_timestamp"] = timestamp
    result = []
    for group in sorted(groups.values(), key=lambda item: (-item["count"], item["faulting_module"].lower())):
        result.append(
            {
                **{key: value for key, value in group.items() if key not in ("applications", "exception_codes")},
                "applications": sorted(group["applications"]),
                "exception_codes": sorted(group["exception_codes"]),
            }
        )
    return _stamp(
        "wer",
        {
            "groups": result,
            "group_count": len(result),
            "total_reports": sum(group["count"] for group in result),
            "ignored": ignored,
            "notes": ["agrupamento por rótulos exportados; nenhum código é executado"],
        },
    )


# ---------------------------------------------------------------------------
# G-0141 — relatórios de confiabilidade exportados em XML


_RELIABILITY_METRICS = {
    "reliabilityindex",
    "reliabilityscore",
    "index",
    "score",
    "updays",
    "daysincelastfailure",
}
_RELIABILITY_REPORTS = {
    "report",
    "werreport",
    "applicationfailure",
    "applicationhang",
    "systemchange",
    "windowsupdate",
    "osupgrade",
    "driverfailure",
    "crash",
    "shutdown",
    "boot",
}
_RELIABILITY_FIELDS = {
    "date",
    "time",
    "type",
    "name",
    "status",
    "resultcode",
    "eventtype",
    "applicationname",
    "faultingmodule",
    "version",
}


def parse_reliability_report(xml_text: str | bytes) -> dict[str, Any]:
    """Lê métricas e entradas técnicas de um XML de confiabilidade exportado."""
    root = _xml_root(xml_text)
    metrics: list[dict[str, Any]] = []
    reports: list[dict[str, Any]] = []
    unknown = 0
    for element in root.iter():
        tag = _local(element.tag).lower()
        if tag in _RELIABILITY_METRICS and element.text:
            text = _clean(element.text, 40)
            if text and (text.isdigit() or re.fullmatch(r"[+-]?\d+(\.\d+)?", text)):
                metrics.append({"metric": tag, "value": text})
        elif tag in _RELIABILITY_REPORTS:
            entry: dict[str, Any] = {"kind": tag}
            for key, value in element.attrib.items():
                local = _local(key).lower()
                if local in _RELIABILITY_FIELDS:
                    entry[local] = _clean(value, 200)
            for child in element:
                local = _local(child.tag).lower()
                if local in _RELIABILITY_FIELDS:
                    text = _clean(child.text, 200)
                    if text:
                        entry[local] = text
            reports.append(entry)
        else:
            unknown += 1
        if len(reports) >= MAX_ITEMS:
            break
    return _stamp(
        "reliability",
        {
            "metrics": metrics,
            "reports": reports,
            "unknown_element_count": unknown,
            "notes": [
                "descrições e textos livres em XML são ignorados",
                "índices e contagens vêm somente de campos numéricos exportados",
            ],
        },
    )


# ---------------------------------------------------------------------------
# G-0142 — Secure Boot a partir de estado exportado e eventos rotulados


_SECURE_BOOT_EVENTS = {
    1801: "enabled",
    1802: "disabled",
    1799: "failure",
}


def normalise_secure_boot_state(value: Any) -> str:
    """Normaliza um valor exportado para ``enabled``/``disabled``/``unknown``."""
    text = _clean(value, 40)
    if text is None:
        return "unknown"
    lowered = text.lower()
    if lowered in {"1", "true", "on", "enabled", "yes"}:
        return "enabled"
    if lowered in {"0", "false", "off", "disabled", "no"}:
        return "disabled"
    return "unknown"


def analyse_secure_boot(state_records: Any = None, events: Any = None) -> dict[str, Any]:
    """Combina estado coletado e eventos 1799/1801/1802, sem ler firmware."""
    observations: list[dict[str, Any]] = []
    for index, record in enumerate(load_export(state_records)["records"]):
        matched = False
        for key, value in record.items():
            if not _SECURE_BOOT_NAME_RE.search(str(key)):
                continue
            matched = True
            observations.append(
                {
                    "index": index,
                    "field": _clean(key, 120),
                    "state": normalise_secure_boot_state(value),
                    "source": "exported_state",
                }
            )
        if not matched and _clean(_pick(record, "Name", "name"), 120) in ("SecureBoot", "SetupMode"):
            name = _clean(_pick(record, "Name", "name"), 120)
            observations.append(
                {
                    "index": index,
                    "field": name,
                    "state": normalise_secure_boot_state(_pick(record, "Value", "value")),
                    "source": "exported_state",
                }
            )

    event_observations: list[dict[str, Any]] = []
    for record in load_export(events)["records"]:
        event_id = _int(_pick(record, "event_id", "EventID"))
        meaning = _SECURE_BOOT_EVENTS.get(event_id) if event_id is not None else None
        if meaning is None:
            continue
        event_observations.append(
            {
                "event_id": event_id,
                "meaning": meaning,
                "timestamp": _clean(_pick(record, "timestamp", "time_created", "TimeCreated")),
                "event_record_id": _int(_pick(record, "event_record_id", "EventRecordID")),
                "channel": _clean(_pick(record, "channel", "Channel")),
            }
        )
    event_observations.sort(key=lambda item: (item["event_record_id"] or 0, item["timestamp"] or ""))

    known_states = {item["state"] for item in observations if item["state"] != "unknown"}
    if len(known_states) == 1:
        state = next(iter(known_states))
        state_source = "exported_state"
    elif len(known_states) > 1:
        state = "conflicting"
        state_source = "exported_state"
    else:
        changes = [item for item in event_observations if item["meaning"] in ("enabled", "disabled")]
        if changes:
            state = changes[-1]["meaning"]
            state_source = "event"
        else:
            state = "unknown"
            state_source = "none"

    notes = [
        "estado vem somente de dados coletados/rotulados; firmware não é consultado",
        "ausência de dados não significa Secure Boot desativado",
    ]
    if len(known_states) > 1:
        notes.append("observações de estado conflitantes; nenhuma foi escolhida arbitrariamente")
    return _stamp(
        "secure_boot",
        {
            "state": state,
            "state_source": state_source,
            "observations": observations,
            "events": event_observations,
            "failure_events": sum(1 for item in event_observations if item["meaning"] == "failure"),
            "notes": notes,
        },
    )


# ---------------------------------------------------------------------------
# G-0143 — comparação de inventários AppX


_APPX_FIELDS = {
    "name": ("name", "Name", "PackageName"),
    "publisher": ("publisher", "Publisher"),
    "version": ("version", "Version"),
    "architecture": ("architecture", "Architecture", "ProcessorArchitecture"),
    "resource_id": ("resource_id", "ResourceId"),
    "package_full_name": ("package_full_name", "PackageFullName", "FullName"),
    "install_location": ("install_location", "InstallLocation"),
    "status": ("status", "Status", "PackageState"),
}


def _appx_packages(data: Any) -> tuple[list[dict[str, Any]], int]:
    packages: list[dict[str, Any]] = []
    dropped_people = 0
    for record in load_export(data)["records"]:
        person_keys = {str(key) for key in record if _is_person_key(key)}
        dropped_people += len(person_keys)
        package = {field: _clean(_pick(record, *aliases), 300) for field, aliases in _APPX_FIELDS.items()}
        identity = (package["name"] or package["package_full_name"] or "").lower()
        if not identity:
            continue
        package["identity"] = identity
        package["key"] = f"{identity}|{(package['publisher'] or '').lower()}"
        packages.append(package)
    packages.sort(key=lambda item: item["key"])
    return packages, dropped_people


def parse_appx_inventory(data: Any) -> dict[str, Any]:
    """Normaliza um inventário AppX, descartando campos de usuário."""
    packages, dropped_people = _appx_packages(data)
    return _stamp(
        "appx",
        {
            "packages": packages,
            "count": len(packages),
            "dropped_user_fields": dropped_people,
            "notes": [
                "identidade do pacote é técnica; informações de conta de usuário são descartadas",
                "inventário exportado não prova execução ou instalação neste host",
            ],
        },
    )


def diff_appx_inventories(before: Any, after: Any) -> dict[str, Any]:
    """Compara dois conjuntos de artefatos AppX por identidade e versão."""
    old_packages, dropped_old = _appx_packages(before)
    new_packages, dropped_new = _appx_packages(after)
    dropped_people = dropped_old + dropped_new
    old = {item["key"]: item for item in old_packages}
    new = {item["key"]: item for item in new_packages}
    added = [new[key] for key in sorted(set(new) - set(old))]
    removed = [old[key] for key in sorted(set(old) - set(new))]
    version_changes: list[dict[str, Any]] = []
    metadata_changes: list[dict[str, Any]] = []
    unchanged = 0
    comparable = ("version", "architecture", "resource_id", "install_location", "status")
    for key in sorted(set(old) & set(new)):
        previous, current = old[key], new[key]
        if previous["version"] != current["version"]:
            version_changes.append(
                {
                    "name": current["name"] or current["package_full_name"],
                    "publisher": current["publisher"],
                    "before": previous["version"],
                    "after": current["version"],
                }
            )
        elif any(previous[field] != current[field] for field in comparable):
            metadata_changes.append(
                {
                    "name": current["name"] or current["package_full_name"],
                    "publisher": current["publisher"],
                    "fields": [field for field in comparable if previous[field] != current[field]],
                }
            )
        else:
            unchanged += 1
    return _stamp(
        "appx",
        {
            "added": added,
            "removed": removed,
            "version_changes": version_changes,
            "metadata_changes": metadata_changes,
            "unchanged_count": unchanged,
            "dropped_user_fields": dropped_people,
            "notes": ["diff entre exportações; nenhuma ação de instalação é executada"],
        },
    )


# ---------------------------------------------------------------------------
# G-0144 — metadados de notificações e tarefas de manutenção


_NOTIFICATION_ATTRS = {
    "launch",
    "duration",
    "scenario",
    "tag",
    "group",
    "expiry",
    "creationtime",
    "timestamp",
    "displaytimestamp",
    "packagefamilyname",
    "package",
}
_NOTIFICATION_RECORD_ALIASES = {
    "package": ("package", "PackageFamilyName", "package_family_name", "app_id"),
    "notification_id": ("notification_id", "NotificationId", "id"),
    "created": ("created", "creation_time", "CreationTime", "timestamp"),
    "expiry": ("expiry", "Expiry", "expires"),
    "scenario": ("scenario", "Scenario"),
    "duration": ("duration", "Duration"),
    "tag": ("tag", "Tag"),
    "group": ("group", "Group"),
}
_MAINTENANCE_FIELDS = {
    "task_name": ("task_name", "TaskName", "Name"),
    "state": ("state", "State", "TaskState"),
    "last_run_time": ("last_run_time", "LastRunTime"),
    "next_run_time": ("next_run_time", "NextRunTime"),
    "last_result": ("last_result", "LastResult", "LastTaskResult"),
}


def _notification_xml(text: str | bytes) -> dict[str, Any]:
    root = _xml_root(text)
    metadata: dict[str, Any] = {}
    for element in root.iter():
        for key, value in element.attrib.items():
            local = _local(key).lower()
            if local in _NOTIFICATION_ATTRS and local not in metadata:
                metadata[local] = _clean(value, 200)
        for child in element:
            local = _local(child.tag).lower()
            if local in _NOTIFICATION_ATTRS and local not in metadata and child.text:
                text_value = _clean(child.text, 200)
                if text_value and _TIME_LIKE_RE.fullmatch(text_value):
                    metadata[local] = text_value
    return metadata


def analyse_notification_metadata(notifications: Any = None, maintenance: Any = None) -> dict[str, Any]:
    """Lê apenas metadados técnicos de notificações e tarefas de manutenção."""
    dropped_content = 0
    dropped_identity = 0
    notification_items: list[dict[str, Any]] = []
    if isinstance(notifications, (str, bytes)) and "<" in _as_text(notifications)[:200]:
        records = [_notification_xml(notifications)]
    else:
        records = list(load_export(notifications)["records"])
    for record in records:
        dropped_identity += sum(1 for key in record if _is_person_key(key))
        clean: dict[str, Any] = {}
        for field, aliases in _NOTIFICATION_RECORD_ALIASES.items():
            clean[field] = _clean(_pick(record, *aliases), 200)
        for key, value in record.items():
            lowered = str(key).lower()
            if lowered in _NOTIFICATION_ATTRS and lowered not in clean:
                clean[lowered] = _clean(value, 200)
            if lowered in {"text", "body", "message", "title", "content", "description"} and value:
                dropped_content += 1
        if any(clean.values()):
            notification_items.append(clean)

    maintenance_items: list[dict[str, Any]] = []
    for record in load_export(maintenance)["records"]:
        dropped_identity += sum(1 for key in record if _is_person_key(key))
        item = {field: _clean(_pick(record, *aliases), 200) for field, aliases in _MAINTENANCE_FIELDS.items()}
        if any(item.values()):
            maintenance_items.append(item)
    notes = [
        "conteúdo de notificações (título, texto, corpo) é descartado",
        "autor e conta de execução de tarefas são descartados",
        "metadados exportados não revelam destinatários nem comportamento de usuários",
    ]
    return _stamp(
        "notifications",
        {
            "notifications": notification_items,
            "maintenance_tasks": maintenance_items,
            "dropped_content_fields": dropped_content,
            "dropped_identity_fields": dropped_identity,
            "notes": notes,
        },
    )


# ---------------------------------------------------------------------------
# G-0145/G-0146 — completude e fontes não coletadas


ARTIFACT_FAMILIES: dict[str, tuple[str, ...]] = {
    "event_logs": (
        "evtx:system",
        "evtx:security",
        "evtx:application",
        "evtx:setup",
        "evtx:forwardedevents",
        "evtx:operational",
    ),
    "execution": (
        "prefetch",
        "amcache",
        "appcompatcache",
        "srum",
        "jump_lists",
        "lnk",
        "shellbags",
    ),
    "registry": (
        "registry:system",
        "registry:software",
        "registry:sam",
        "registry:security",
        "registry:ntuser",
    ),
    "services_tasks": (
        "services",
        "scheduled_tasks_xml",
        "tasks_cache",
        "wmi_repository",
    ),
    "scripting": ("powershell_operational", "psreadline", "powershell_transcript"),
    "servicing": ("msi_logs", "windows_update", "cbs", "setupapi_dev", "drivers"),
    "devices": ("usb_inventory", "usb_instances", "drive_letters", "bitlocker_status"),
    "security_posture": ("secure_boot", "audit_policy", "bitlocker", "defender_logs", "firewall_w3c"),
    "errors_reliability": ("wer_reports", "reliability_xml"),
    "session_shares": ("rdp_events", "smb_sessions"),
    "memory_files": ("hiberfil_sys", "pagefile_sys"),
    "forwarding_notifications": (
        "wef_subscriptions",
        "forwarded_events",
        "notification_metadata",
        "maintenance_metadata",
    ),
}


def _catalogue(catalogue: Mapping[str, Any] | None) -> dict[str, tuple[str, ...]]:
    source = ARTIFACT_FAMILIES if catalogue is None else catalogue
    if not isinstance(source, Mapping):
        raise TypeError("catálogo deve ser um mapeamento família -> fontes")
    result: dict[str, tuple[str, ...]] = {}
    for family, names in source.items():
        label = _clean(family, 120)
        if not label or not isinstance(names, (list, tuple, set, frozenset)):
            continue
        result[label] = tuple(_clean(name, 200) or "" for name in list(names)[:MAX_ITEMS] if _clean(name, 200))[:MAX_ITEMS]
    return result


def _collected_names(collected: Any) -> set[str]:
    names: set[str] = set()
    if isinstance(collected, (str, bytes)):
        items = [_clean(_as_text(collected, what="lista de fontes"), 200)]
    elif isinstance(collected, Mapping):
        loaded = load_export(collected)["records"]
        items = [
            _clean(_pick(record, "source", "name", "artifact", "artifact_id"), 200)
            for record in loaded
        ]
        if not any(items) and collected:
            # Mapeamento simples {fonte: metadados}: as chaves são as fontes.
            items = [_clean(key, 200) for key in collected]
    elif isinstance(collected, Iterable):
        items = []
        for record in collected:
            if isinstance(record, (str, bytes)):
                items.append(_clean(_as_text(record, what="fonte"), 200))
            elif isinstance(record, Mapping):
                items.append(_clean(_pick(record, "source", "name", "artifact", "artifact_id"), 200))
    else:
        raise TypeError("lista de fontes deve ser texto, mapeamento ou iterável")
    for value in items:
        if value:
            names.add(value.lower())
    return names


def _profile(collected: Any, catalogue: Mapping[str, Any] | None) -> dict[str, Any]:
    families = _catalogue(catalogue)
    found = _collected_names(collected)
    result = []
    for family in sorted(families):
        sources = [(name.lower(), name) for name in families[family]]
        present = [display for lowered, display in sources if lowered in found]
        missing = [display for lowered, display in sources if lowered not in found]
        result.append(
            {
                "family": family,
                "expected": len(sources),
                "collected": present,
                "missing": missing,
                "coverage": round(len(present) / len(sources), 3) if sources else None,
            }
        )
    return {"families": result, "collected_source_count": len(found)}


def build_completeness_profile(collected: Any, catalogue: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Perfil de cobertura de coleta por família de artefatos Windows."""
    profile = _profile(collected, catalogue)
    return _stamp(
        "completeness",
        {
            **profile,
            "notes": [
                "coverage mede cobertura de coleta, não atividade do sistema",
                "famílias e nomes de fontes são apenas um catálogo declarado",
            ],
        },
    )


def list_uncollected_sources(collected: Any, catalogue: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Lista fontes do catálogo que não aparecem na coleta informada."""
    profile = _profile(collected, catalogue)
    missing = [
        {"family": family["family"], "source": source}
        for family in profile["families"]
        for source in family["missing"]
    ]
    return _stamp(
        "completeness",
        {
            "missing": missing,
            "count": len(missing),
            "notes": [
                "fonte não coletada não implica ausência de atividade",
                "a lista descreve apenas lacunas de coleta declaradas no catálogo",
            ],
        },
    )


# ---------------------------------------------------------------------------
# G-0147 — consultas de triagem EVTX (inertes)


def _xpath_literal(value: Any, field: str) -> str:
    text = _clean(value, 200)
    if not text:
        raise ValueError(f"{field} vazio")
    if any(char in text for char in "'\"<>[]()&;") or any(ord(char) < 32 for char in text):
        raise ValueError(f"{field} contém caractere não permitido")
    return text


def render_xpath_query(
    *, provider: Any = None, channel: Any = None, event_ids: Any = None
) -> str:
    """Renderiza uma consulta XPath EVTX sem executá-la."""
    conditions: list[str] = []
    if channel is not None:
        conditions.append(f"Channel='{_xpath_literal(channel, 'channel')}'")
    if provider is not None:
        conditions.append(f"Provider[@Name='{_xpath_literal(provider, 'provider')}']")
    if isinstance(event_ids, (int, str)):
        candidates = [event_ids]
    elif isinstance(event_ids, (list, tuple, set, frozenset)):
        candidates = list(event_ids)
    else:
        candidates = []
    ids: list[int] = []
    for candidate in candidates:
        number = _int(candidate)
        if number is None or not 0 <= number <= 0xFFFFFFFF:
            raise ValueError("Event ID inválido")
        if number not in ids:
            ids.append(number)
    if ids:
        conditions.append("(" + " or ".join(f"EventID={number}" for number in ids) + ")")
    if not conditions:
        return "*"
    return "*[System[" + " and ".join(conditions) + "]]"


def build_evtx_triage_queries(specs: Any) -> dict[str, Any]:
    """Gera consultas de triagem por provedor, canal e Event ID."""
    loaded = load_export(specs)
    queries: list[dict[str, Any]] = []
    skipped: list[dict[str, Any]] = []
    for index, record in enumerate(loaded["records"]):
        label = _clean(_pick(record, "label", "name"), 120) or f"query_{index + 1}"
        provider = _pick(record, "provider", "Provider")
        channel = _pick(record, "channel", "Channel")
        raw_ids = _pick(record, "event_ids", "event_id", "EventID")
        try:
            xpath = render_xpath_query(provider=provider, channel=channel, event_ids=raw_ids)
        except (TypeError, ValueError) as exc:
            skipped.append({"index": index, "label": label, "reason": str(exc)})
            continue
        id_numbers: list[int] = []
        if isinstance(raw_ids, (int, str)):
            maybe = _int(raw_ids)
            if maybe is not None:
                id_numbers = [maybe]
        elif isinstance(raw_ids, (list, tuple, set, frozenset)):
            id_numbers = [number for number in (_int(item) for item in raw_ids) if number is not None]
        canonical = json.dumps(
            {"provider": _clean(provider, 200), "channel": _clean(channel, 200), "event_ids": id_numbers},
            sort_keys=True,
            ensure_ascii=True,
        )
        queries.append(
            {
                "id": _digest(canonical),
                "label": label,
                "provider": _clean(provider, 200),
                "channel": _clean(channel, 200),
                "event_ids": id_numbers,
                "xpath": xpath,
                "executed": False,
            }
        )
    return _stamp(
        "triage_queries",
        {
            "queries": queries,
            "skipped": skipped,
            "notes": [
                "consultas são cadeias inertes: nenhum EVTX é lido e nada é executado",
                "filtros inválidos são ignorados e relatados em skipped",
            ],
        },
    )


# ---------------------------------------------------------------------------
# G-0148 — bookmarks de eventos EVTX


_BOOKMARK_FIELDS = ("bookmark_id", "event_record_id", "channel", "source_file", "label", "note")


def import_evtx_bookmarks(data: Any) -> dict[str, Any]:
    """Importa marcadores de eventos de JSON/objetos, sem copiar EVTX."""
    if (
        isinstance(data, Mapping)
        and "bookmarks" not in data
        and isinstance(data.get("json"), (str, bytes))
    ):
        # Aceita o resultado de export_evtx_bookmarks() diretamente.
        data = data["json"]
    loaded = load_export(data)
    bookmarks: list[dict[str, Any]] = []
    seen: set[tuple[str, str, int]] = set()
    skipped = 0
    duplicates = 0
    for record in loaded["records"]:
        record_id = _int(_pick(record, "event_record_id", "EventRecordID", "record_id"))
        channel = _clean(_pick(record, "channel", "Channel"), 200)
        source = _clean(_pick(record, "source_file", "file", "path"), 500)
        if (
            record_id is None
            or not 1 <= record_id <= 0xFFFFFFFFFFFFFFFF
            or not channel
            or not source
        ):
            skipped += 1
            continue
        key = (source, channel, record_id)
        if key in seen:
            duplicates += 1
            continue
        seen.add(key)
        canonical = json.dumps(
            {"source_file": source, "channel": channel, "event_record_id": record_id},
            sort_keys=True,
            ensure_ascii=True,
        )
        bookmarks.append(
            {
                "bookmark_id": hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16],
                "event_record_id": record_id,
                "channel": channel,
                "source_file": source,
                "label": _clean(_pick(record, "label"), 200),
                "note": _clean(_pick(record, "note", "notes"), 500),
            }
        )
    bookmarks.sort(key=lambda item: (item["source_file"], item["channel"], item["event_record_id"]))
    return _stamp(
        "bookmarks",
        {
            "bookmarks": bookmarks,
            "count": len(bookmarks),
            "skipped": skipped,
            "duplicates": duplicates,
            "notes": [
                "marcadores são referências: nenhum registro EVTX é copiado ou lido",
                "identificador de marcador é derivado de caminho, canal e EventRecordID",
            ],
        },
    )


def export_evtx_bookmarks(bookmarks: Any) -> dict[str, Any]:
    """Serializa marcadores em JSON na memória (sem gravação em disco)."""
    if isinstance(bookmarks, Mapping) and "bookmarks" in bookmarks:
        items = bookmarks["bookmarks"]
    else:
        items = load_export(bookmarks)["records"]
    cleaned = [
        {key: item[key] for key in _BOOKMARK_FIELDS if key in item}
        for item in items
        if isinstance(item, Mapping)
    ]
    text = json.dumps(cleaned, ensure_ascii=True, indent=2, sort_keys=True)
    return _stamp(
        "bookmarks",
        {
            "json": text,
            "count": len(cleaned),
            "notes": ["serialização em memória; nenhum arquivo é escrito"],
        },
    )


# ---------------------------------------------------------------------------
# G-0150 — corpus EVTX sintético e determinístico


def _synthetic_filetime() -> int:
    moment = datetime(2026, 1, 1, tzinfo=timezone.utc)
    epoch = datetime(1601, 1, 1, tzinfo=timezone.utc)
    return int((moment - epoch).total_seconds()) * 10_000_000


def build_synthetic_evtx(
    *,
    seed: int = 1337,
    event_count: int = 8,
    channel: str = "Synthetic/Operational",
    start_record_id: int = 1000,
) -> dict[str, Any]:
    """Constrói um EVTX sintético compatível com o leitor de cabeçalhos.

    Os registros contêm apenas cabeçalhos válidos e bytes de preenchimento
    determinísticos: não há BinXML, dados pessoais nem conteúdo real.
    """
    if isinstance(seed, bool) or not isinstance(seed, int):
        raise ValueError("seed deve ser inteiro")
    if isinstance(event_count, bool) or not isinstance(event_count, int) or not 1 <= event_count <= MAX_SYNTHETIC_EVENTS:
        raise ValueError(f"event_count deve estar entre 1 e {MAX_SYNTHETIC_EVENTS}")
    if (
        isinstance(start_record_id, bool)
        or not isinstance(start_record_id, int)
        or not 1 <= start_record_id <= 0xFFFFFFFFFFFFFFFF
        or start_record_id + event_count - 1 > 0xFFFFFFFFFFFFFFFF
    ):
        raise ValueError("start_record_id inválido")
    channel_label = _clean(channel, 200) or "Synthetic/Operational"
    generator = random.Random(seed)
    base_time = _synthetic_filetime()

    chunk = bytearray(CHUNK_SIZE)
    chunk[:8] = EVTX_CHUNK_MAGIC
    position = CHUNK_HEADER_SIZE
    manifest_records: list[dict[str, Any]] = []
    maximum_id = start_record_id + event_count - 1
    struct.pack_into("<QQQQ", chunk, 8, start_record_id, maximum_id, start_record_id, maximum_id)
    struct.pack_into("<I", chunk, 40, 128)
    for index in range(event_count):
        record_id = start_record_id + index
        filetime = base_time + index * 10_000_000
        payload = bytes(generator.getrandbits(8) for _ in range(8))
        size = RECORD_HEADER_SIZE + len(payload)
        if position + size > CHUNK_SIZE:
            raise ValueError("event_count excede o espaço do chunk")
        struct.pack_into("<IIQQ", chunk, position, EVTX_RECORD_SIGNATURE, size, record_id, filetime)
        chunk[position + RECORD_HEADER_SIZE : position + size] = payload
        manifest_records.append(
            {
                "event_record_id": record_id,
                "timestamp": _filetime_iso(filetime),
                "payload_length": len(payload),
            }
        )
        position += size
    struct.pack_into("<I", chunk, 44, position)
    struct.pack_into("<I", chunk, 48, position)

    header = bytearray(FILE_HEADER_SIZE)
    header[:8] = EVTX_FILE_MAGIC
    struct.pack_into("<Q", header, 8, 0)
    struct.pack_into("<Q", header, 16, 0)
    struct.pack_into("<Q", header, 24, maximum_id + 1)
    struct.pack_into("<I", header, 32, 128)
    struct.pack_into("<H", header, 40, 1)
    struct.pack_into("<H", header, 42, 3)
    struct.pack_into("<H", header, 44, FILE_HEADER_SIZE)
    struct.pack_into("<I", header, 48, 1)

    manifest = {
        "seed": seed,
        "event_count": event_count,
        "channel_label": channel_label,
        "start_record_id": start_record_id,
        "records": manifest_records,
        "synthetic": True,
        "payload": "bytes determinísticos de preenchimento; sem BinXML",
    }
    return _stamp(
        "synthetic_evtx",
        {
            "data": bytes(header) + bytes(chunk),
            "manifest": manifest,
            "notes": [
                "corpus sintético: nenhum dado pessoal ou artefato real é incorporado",
                "apenas cabeçalhos fixos são gerados; não há Event ID nem provedor real",
            ],
        },
    )


def synthetic_evtx_corpus(specs: Mapping[str, Mapping[str, Any]]) -> dict[str, Any]:
    """Gera vários EVTX sintéticos nomeados a partir de especificações."""
    if not isinstance(specs, Mapping):
        raise TypeError("specs deve ser um mapeamento nome -> parâmetros")
    allowed = {"seed", "event_count", "channel", "start_record_id"}
    corpora: dict[str, Any] = {}
    for name, spec in specs.items():
        label = _clean(name, 120)
        if not label or label in corpora:
            continue
        options = spec if isinstance(spec, Mapping) else {}
        kwargs = {key: value for key, value in options.items() if key in allowed}
        corpora[label] = build_synthetic_evtx(**kwargs)
    return _stamp(
        "synthetic_evtx",
        {
            "corpora": corpora,
            "names": sorted(corpora),
            "notes": ["corpus reproduzível: mesma especificação gera os mesmos bytes"],
        },
    )
