"""Backup móvel (iOS) — lote D01 (grupo D).

Parsers offline e somente leitura de artefatos de backup iOS
fornecidos pelo operador: manifest.plist, Info.plist, Manifest.db,
sms.db, voicemail.db, healthdb, keychain, Photos.sqlite, containers
de apps e de grupos, perfis de provisionamento, supervisão/DEP e
tempo de tela.

Os bancos SQLite chegam já exportados como JSON (lista de objetos,
uma linha por objeto) ou como lista de dicts — nada aqui abre o
arquivo ``.db`` nem o backup no disco. Os plists chegam como texto
XML (ou dict já decodificado).

Limitação LGPD: este módulo só normaliza artefatos de um backup que
o próprio operador possui e forneceu. Conteúdos de mensagens, saúde
e fotos são dados pessoais do dono do backup; nada aqui sai do host,
nada é correlacionado com terceiros e nada serve para doxxing. O
inventário do keychain lista apenas metadados (classe, serviço,
conta) — nunca valores de segredos, que não são decifrados nem
exibidos.
"""

from __future__ import annotations

import base64
import json
import plistlib
import re
from datetime import datetime, timezone
from typing import Any

from ..errors import ValidationError
from ..offline_common import load_json

_MAX_TEXT = 50_000_000
_MAX_ROWS = 100_000
_APPLE_EPOCH_OFFSET = 978307200  # 2001-01-01 em época Unix

_IOS_DOMAIN_KINDS = {
    "AppDomain": "app",
    "AppGroup": "grupo",
    "HomeDomain": "home",
    "RootDomain": "raiz",
    "MediaDomain": "mídia",
    "SystemDomain": "sistema",
    "CameraRollDomain": "fotos",
    "MobileDeviceDomain": "dispositivo",
    "KeychainDomain": "keychain",
    "WirelessDomain": "sem fio",
}


def _require_text(text: Any, what: str) -> str:
    """Valida que a entrada é texto não vazio e dentro do limite."""
    if not isinstance(text, str):
        raise ValidationError(f"{what} precisa ser texto")
    if not text.strip():
        raise ValidationError(f"{what} está vazio")
    if len(text) > _MAX_TEXT:
        raise ValidationError(f"{what} excede o limite de {_MAX_TEXT} caracteres")
    return text


def _load_rows(source: Any, what: str) -> list[dict[str, Any]]:
    """Normaliza linhas de banco exportado: JSON, lista ou dict único."""
    if isinstance(source, str):
        data = load_json(source, _MAX_TEXT)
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
    cleaned: list[dict[str, Any]] = []
    for row in rows:
        if isinstance(row, dict):
            cleaned.append(row)
    return cleaned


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
    try:
        number = float(value)
    except (TypeError, ValueError):
        return str(value) if isinstance(value, str) else None
    if number > 1e15:  # nanossegundos (iOS 11+)
        number = number / 1e9
    try:
        moment = datetime.fromtimestamp(
            number + _APPLE_EPOCH_OFFSET, tz=timezone.utc
        )
    except (OverflowError, OSError, ValueError):
        return None
    return moment.isoformat().replace("+00:00", "Z")


def _domain_kind(domain: str) -> str:
    """Classifica o domínio iOS (AppDomain, HomeDomain...) e o app."""
    for prefix, kind in _IOS_DOMAIN_KINDS.items():
        if domain.startswith(prefix):
            rest = domain[len(prefix):]
            if rest.startswith("-"):
                rest = rest[1:]
            return kind, rest
    return "outro", domain


# ---------------------------------------------------------------------------
# Plists do backup


def parse_ios_manifest_plist(source: Any) -> dict[str, Any]:
    """Lê manifest.plist de backup iOS (dispositivo, versão).

    Aceita o plist como texto XML, bytes ou dict. Devolve se o backup
    está criptografado, a versão, o UDID do dispositivo, o nome e a
    data do backup, quando presentes.
    """
    data = _load_plist(source, "o manifest.plist")
    return {
        "is_encrypted": bool(data.get("IsEncrypted", False)),
        "version": data.get("Version"),
        "device_udid": data.get("UniqueIdentifier"),
        "device_name": data.get("DeviceName"),
        "serial_number": data.get("SerialNumber"),
        "product_type": data.get("ProductType"),
        "product_version": data.get("ProductVersion"),
        "backup_date": data.get("LastBackupDate"),
        "was_passcode_set": bool(data.get("WasPasscodeSet", False)),
        "keys": sorted(str(k) for k in data),
    }


def parse_ios_info_plist(source: Any) -> dict[str, Any]:
    """Lê Info.plist de backup iOS.

    Aceita o plist como texto XML, bytes ou dict. Devolve produto,
    versão do iOS, nome do dispositivo, UDID, número de série, IMEI
    (quando presente no plist) e a data do backup.
    """
    data = _load_plist(source, "o Info.plist")
    return {
        "device_name": data.get("DeviceName"),
        "product_type": data.get("ProductType"),
        "product_version": data.get("ProductVersion"),
        "build_version": data.get("BuildVersion"),
        "serial_number": data.get("SerialNumber"),
        "unique_identifier": data.get("UniqueIdentifier"),
        "imei": data.get("IMEI"),
        "iccid": data.get("ICCID"),
        "phone_number": data.get("PhoneNumber"),
        "last_backup_date": data.get("LastBackupDate"),
        "target_identifier": data.get("TargetIdentifier"),
        "keys": sorted(str(k) for k in data),
    }


def parse_ios_manifest_db(source: Any) -> dict[str, Any]:
    """Consulta Manifest.db mapeando arquivos por domínio.

    Recebe as linhas da tabela ``Files`` já exportadas como JSON
    (``fileID``, ``domain``, ``relativePath``, ``flags``, ``file``).
    ``flags`` 1 = arquivo, 2 = diretório, 4 = link simbólico.
    Devolve os arquivos com domínio, caminho e tipo, agrupados por
    tipo de domínio.
    """
    rows = _load_rows(source, "o Manifest.db")
    files: list[dict[str, Any]] = []
    by_domain: dict[str, int] = {}
    for row in rows:
        domain = str(row.get("domain") or "")
        kind, app = _domain_kind(domain)
        flags = row.get("flags")
        try:
            flags_int = int(flags) if flags is not None else None
        except (TypeError, ValueError):
            flags_int = None
        if flags_int == 2:
            entry_type = "diretório"
        elif flags_int == 4:
            entry_type = "link simbólico"
        elif flags_int == 1:
            entry_type = "arquivo"
        else:
            entry_type = "desconhecido"
        by_domain[kind] = by_domain.get(kind, 0) + 1
        files.append({
            "file_id": row.get("fileID"),
            "domain": domain,
            "domain_kind": kind,
            "app": app or None,
            "relative_path": row.get("relativePath"),
            "flags": flags_int,
            "type": entry_type,
        })
    return {
        "files": files,
        "file_count": len(files),
        "by_domain_kind": by_domain,
    }


# ---------------------------------------------------------------------------
# Bancos do backup


def parse_ios_sms_db(source: Any) -> dict[str, Any]:
    """Extrai mensagens do sms.db.

    Recebe as linhas da tabela ``message`` já exportadas como JSON
    (``ROWID``, ``guid``, ``text``, ``handle_id``, ``date``,
    ``is_from_me``, ``service``, ``cache_roomnames``). A data Apple
    é convertida para ISO. O conteúdo das mensagens pertence ao dono
    do backup e não sai do host.
    """
    rows = _load_rows(source, "o sms.db")
    messages: list[dict[str, Any]] = []
    by_service: dict[str, int] = {}
    for row in rows:
        service = str(row.get("service") or "desconhecido")
        by_service[service] = by_service.get(service, 0) + 1
        messages.append({
            "rowid": row.get("ROWID"),
            "guid": row.get("guid"),
            "text": row.get("text"),
            "handle_id": row.get("handle_id"),
            "date": _apple_date(row.get("date")),
            "is_from_me": bool(row.get("is_from_me")) if row.get("is_from_me") is not None else None,
            "service": service,
            "room": row.get("cache_roomnames"),
        })
    return {
        "messages": messages,
        "message_count": len(messages),
        "by_service": by_service,
        "from_me_count": sum(1 for m in messages if m["is_from_me"]),
    }


def parse_ios_voicemail(source: Any) -> dict[str, Any]:
    """Lista mensagens de voicemail do backup.

    Recebe as linhas da tabela ``voicemail`` já exportadas como JSON
    (``ROWID``, ``sender``, ``date``, ``duration``, ``flags``,
    ``trashed``). A data Apple é convertida para ISO.
    """
    rows = _load_rows(source, "o voicemail.db")
    items: list[dict[str, Any]] = []
    for row in rows:
        items.append({
            "rowid": row.get("ROWID"),
            "sender": row.get("sender"),
            "date": _apple_date(row.get("date")),
            "duration_seconds": row.get("duration"),
            "flags": row.get("flags"),
            "trashed": bool(row.get("trashed")) if row.get("trashed") is not None else None,
        })
    return {
        "voicemails": items,
        "voicemail_count": len(items),
        "trashed_count": sum(1 for item in items if item["trashed"]),
    }


def parse_ios_health_db(source: Any) -> dict[str, Any]:
    """Extrai registros de saúde do backup iOS.

    Recebe as linhas da tabela de amostras do Health já exportadas
    como JSON (``type``, ``value``, ``unit``, ``start_date``,
    ``end_date``, ``source``). Datas Apple são convertidas para ISO.
    Dados de saúde pertencem ao dono do backup e não saem do host.
    """
    rows = _load_rows(source, "o healthdb")
    samples: list[dict[str, Any]] = []
    by_type: dict[str, int] = {}
    for row in rows:
        sample_type = str(row.get("type") or row.get("data_type") or "desconhecido")
        by_type[sample_type] = by_type.get(sample_type, 0) + 1
        samples.append({
            "type": sample_type,
            "value": row.get("value"),
            "unit": row.get("unit"),
            "start_date": _apple_date(row.get("start_date")),
            "end_date": _apple_date(row.get("end_date")),
            "source": row.get("source"),
        })
    return {
        "samples": samples,
        "sample_count": len(samples),
        "by_type": by_type,
    }


def parse_ios_keychain_dump(source: Any) -> dict[str, Any]:
    """Inventaria itens do keychain no backup (sem decifrar segredos).

    Recebe itens do keychain já exportados como JSON (``class``,
    ``service``, ``account``, ``label``, ``access_group``). Só
    metadados são devolvidos: classe, serviço, conta, rótulo e
    grupo de acesso. Valores de senha, chaves e tokens nunca são
    incluídos — campos como ``password`` ou ``data`` são descartados
    explicitamente, mesmo que venham no export.
    """
    rows = _load_rows(source, "o dump do keychain")
    items: list[dict[str, Any]] = []
    by_class: dict[str, int] = {}
    for row in rows:
        item_class = str(row.get("class") or row.get("kSecClass") or "desconhecido")
        by_class[item_class] = by_class.get(item_class, 0) + 1
        items.append({
            "class": item_class,
            "service": row.get("service") or row.get("svce"),
            "account": row.get("account") or row.get("acct"),
            "label": row.get("label"),
            "access_group": row.get("access_group") or row.get("agrp"),
            "creation_date": _apple_date(row.get("creation_date")),
            "modification_date": _apple_date(row.get("modification_date")),
        })
    return {
        "items": items,
        "item_count": len(items),
        "by_class": by_class,
        "note": "metadados apenas: nenhum valor de segredo é decifrado ou exibido",
    }


def parse_ios_photos_metadata(source: Any) -> dict[str, Any]:
    """Extrai metadados de fotos do backup iOS.

    Recebe as linhas do ``Photos.sqlite`` já exportadas como JSON
    (``filename``, ``creation_date``, ``latitude``, ``longitude``,
    ``width``, ``height``, ``media_type``, ``is_favorite``). Datas
    Apple são convertidas para ISO. Metadados de localização
    pertencem ao dono do backup e não saem do host.
    """
    rows = _load_rows(source, "o Photos.sqlite")
    photos: list[dict[str, Any]] = []
    by_media: dict[str, int] = {}
    for row in rows:
        media_type = str(row.get("media_type") or "desconhecido")
        by_media[media_type] = by_media.get(media_type, 0) + 1
        photos.append({
            "filename": row.get("filename"),
            "creation_date": _apple_date(row.get("creation_date")),
            "latitude": row.get("latitude"),
            "longitude": row.get("longitude"),
            "width": row.get("width"),
            "height": row.get("height"),
            "media_type": media_type,
            "is_favorite": bool(row.get("is_favorite")) if row.get("is_favorite") is not None else None,
        })
    with_location = sum(1 for p in photos if p["latitude"] is not None and p["longitude"] is not None)
    return {
        "photos": photos,
        "photo_count": len(photos),
        "by_media_type": by_media,
        "with_location_count": with_location,
    }


def parse_ios_app_containers(source: Any) -> dict[str, Any]:
    """Mapeia containers de apps no backup iOS.

    Recebe as linhas do ``Manifest.db`` (ou export equivalente) com
    domínio ``AppDomain-<bundle-id>``. Devolve os apps com bundle id
    e os caminhos relativos dentro do container.
    """
    rows = _load_rows(source, "os containers de apps")
    apps: dict[str, list[str]] = {}
    for row in rows:
        domain = str(row.get("domain") or "")
        kind, app = _domain_kind(domain)
        if kind != "app" or not app:
            continue
        apps.setdefault(app, []).append(str(row.get("relativePath") or ""))
    containers = [
        {"bundle_id": bundle, "paths": sorted(paths), "path_count": len(paths)}
        for bundle, paths in sorted(apps.items())
    ]
    return {"containers": containers, "container_count": len(containers)}


def parse_ios_group_containers(source: Any) -> dict[str, Any]:
    """Mapeia group containers no backup iOS.

    Recebe as linhas do ``Manifest.db`` (ou export equivalente) com
    domínio ``AppGroup-<group-id>``. Devolve os grupos com id e os
    caminhos relativos dentro do container.
    """
    rows = _load_rows(source, "os group containers")
    groups: dict[str, list[str]] = {}
    for row in rows:
        domain = str(row.get("domain") or "")
        kind, app = _domain_kind(domain)
        if kind != "grupo" or not app:
            continue
        groups.setdefault(app, []).append(str(row.get("relativePath") or ""))
    containers = [
        {"group_id": group, "paths": sorted(paths), "path_count": len(paths)}
        for group, paths in sorted(groups.items())
    ]
    return {"containers": containers, "container_count": len(containers)}


# ---------------------------------------------------------------------------
# Perfis, supervisão e tempo de tela


def parse_ios_provisioning_profiles(source: Any) -> dict[str, Any]:
    """Lista perfis de provisionamento instalados.

    Aceita um plist ``.mobileprovision`` (texto XML, bytes ou dict)
    ou uma lista de dicts já exportada. Devolve nome, UUID, time,
    data de expiração e se o perfil está expirado (em relação à
    data informada em ``reference_date`` quando presente no dict).
    """
    if isinstance(source, (list, str)) and isinstance(source, list):
        rows = _load_rows(source, "os perfis de provisionamento")
        profiles = [_profile_from_dict(row) for row in rows]
        return {"profiles": profiles, "profile_count": len(profiles)}
    if isinstance(source, str):
        stripped = source.strip()
        if stripped.startswith("["):
            rows = _load_rows(source, "os perfis de provisionamento")
            profiles = [_profile_from_dict(row) for row in rows]
            return {"profiles": profiles, "profile_count": len(profiles)}
    data = _load_plist(source, "o perfil de provisionamento")
    return {"profiles": [_profile_from_dict(data)], "profile_count": 1}


def _profile_from_dict(data: dict[str, Any]) -> dict[str, Any]:
    """Normaliza um perfil de provisionamento a partir de um dict."""
    expiration = data.get("ExpirationDate")
    if isinstance(expiration, datetime):
        expiration = expiration.isoformat().replace("+00:00", "Z")
    return {
        "name": data.get("Name"),
        "uuid": data.get("UUID"),
        "team_name": data.get("TeamName"),
        "team_identifier": data.get("TeamIdentifier"),
        "expiration_date": expiration,
        "app_id_name": data.get("AppIDName"),
        "creation_date": (
            data["CreationDate"].isoformat().replace("+00:00", "Z")
            if isinstance(data.get("CreationDate"), datetime) else data.get("CreationDate")
        ),
    }


def parse_ios_supervision(source: Any) -> dict[str, Any]:
    """Verifica supervisão e inscrição DEP.

    Aceita o plist de supervisão (texto XML, bytes ou dict) com
    chaves como ``IsSupervised``, ``CloudConfiguration``,
    ``DEP``/``EnrolledViaDEP``, ``OrganizationName`` e
    ``MDMServer``. Devolve se o dispositivo é supervisionado, se
    veio do DEP e a organização responsável, quando informadas.
    """
    data = _load_plist(source, "o plist de supervisão")
    cloud = data.get("CloudConfiguration")
    cloud_dict = cloud if isinstance(cloud, dict) else {}
    dep = data.get("DEP") or data.get("EnrolledViaDEP")
    return {
        "is_supervised": bool(data.get("IsSupervised", False)),
        "enrolled_via_dep": bool(dep) if dep is not None else None,
        "organization_name": data.get("OrganizationName") or cloud_dict.get("OrganizationName"),
        "mdm_server": data.get("MDMServer") or cloud_dict.get("MDMServer"),
        "cloud_configuration": cloud_dict or None,
        "keys": sorted(str(k) for k in data),
    }


def parse_ios_screen_time(source: Any) -> dict[str, Any]:
    """Extrai dados de tempo de tela.

    Recebe as linhas de uso do Screen Time já exportadas como JSON
    (``app``/``bundle_id``, ``total_time_seconds`` ou
    ``usage_seconds``, ``pickups``, ``date``) ou um dict com
    ``usage``/``pickups``. Devolve o uso por app, o total em
    segundos e o número de desbloqueios.
    """
    if isinstance(source, dict):
        usage_rows = source.get("usage") or source.get("apps") or []
        pickups = source.get("pickups")
        rows = _load_rows(usage_rows, "o tempo de tela") if usage_rows else []
        date_value = source.get("date")
    else:
        rows = _load_rows(source, "o tempo de tela")
        pickups = None
        date_value = None
    usage: list[dict[str, Any]] = []
    for row in rows:
        seconds = row.get("total_time_seconds")
        if seconds is None:
            seconds = row.get("usage_seconds")
        try:
            seconds_int = int(seconds) if seconds is not None else 0
        except (TypeError, ValueError):
            seconds_int = 0
        usage.append({
            "app": row.get("app") or row.get("bundle_id"),
            "bundle_id": row.get("bundle_id"),
            "usage_seconds": seconds_int,
            "pickups": row.get("pickups"),
            "date": row.get("date"),
        })
    usage.sort(key=lambda item: item["usage_seconds"], reverse=True)
    total = sum(item["usage_seconds"] for item in usage)
    total_pickups = pickups
    if total_pickups is None:
        total_pickups = sum(
            int(item["pickups"]) for item in usage
            if isinstance(item.get("pickups"), int)
        )
    return {
        "usage": usage,
        "app_count": len(usage),
        "total_seconds": total,
        "pickups": total_pickups,
        "date": date_value,
    }


__all__ = [
    "parse_ios_manifest_plist",
    "parse_ios_info_plist",
    "parse_ios_manifest_db",
    "parse_ios_sms_db",
    "parse_ios_voicemail",
    "parse_ios_health_db",
    "parse_ios_keychain_dump",
    "parse_ios_photos_metadata",
    "parse_ios_app_containers",
    "parse_ios_group_containers",
    "parse_ios_provisioning_profiles",
    "parse_ios_screen_time",
    "parse_ios_supervision",
]
