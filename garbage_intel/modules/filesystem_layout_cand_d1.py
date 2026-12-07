"""Layout de sistemas de arquivos — lote D02, grupo D (candidatas).

Parsers offline e somente leitura de estruturas de NTFS (MFT, USN,
ADS, quota, reparse, Object IDs), ext2/3/4, XFS, F2FS, SquashFS,
overlayfs/Docker, LUKS/cryptsetup, bcache, mdadm, snapper, Timeshift e
inodes órfãos.

Tudo aqui trabalha sobre bytes, texto ou registros já extraídos e
fornecidos pelo próprio operador (por exemplo, imagem de disco, saída
de ferramenta ou dump de metadados). Nenhuma função acessa disco,
rede ou dado restrito por conta própria, nada burla autenticação e
nenhum dado pessoal é coletado: nomes de arquivo e SIDs aparecem só
quando já estão no material fornecido.

Limitação LGPD: nomes de arquivo, SIDs e UUIDs de volume podem ser
dados pessoais ou identificadores. As funções tratam apenas o
material que o operador forneceu no âmbito de uma investigação
legítima; nada aqui faz doxxing e nenhum dado restrito é acessado.
Os testes usam apenas fixtures sintéticas inventadas.
"""

from __future__ import annotations

import re
import struct
from datetime import datetime, timezone
from typing import Any

from ..errors import ValidationError

__all__ = [
    "parse_mft_slack",
    "parse_mft_deleted_entries",
    "parse_mft_filename_attributes",
    "detect_mft_timestomping",
    "parse_usn_reason_codes",
    "parse_usn_deleted_files",
    "parse_ntfs_ads_inventory",
    "parse_ntfs_quota_records",
    "parse_ntfs_reparse_points",
    "parse_ntfs_object_ids",
    "parse_ext_inode",
    "parse_ext_directory",
    "parse_xfs_inode",
    "parse_xfs_journal",
    "parse_f2fs_superblock",
    "parse_squashfs_metadata",
    "parse_overlayfs_layers",
    "parse_docker_overlay",
    "parse_luks_header",
    "parse_cryptsetup_status",
    "parse_bcache_config",
    "parse_mdadm_detail",
    "parse_snapper_snapshots",
    "parse_timeshift_snapshots",
    "parse_orphan_inodes",
]

_FILETIME_EPOCH_DIFF = 11644473600  # segundos entre 1601-01-01 e 1970-01-01
_GUID_RE = re.compile(
    r"^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$"
)

_USN_REASONS = {
    0x00000001: "DATA_OVERWRITE",
    0x00000002: "DATA_EXTEND",
    0x00000004: "DATA_TRUNCATION",
    0x00000010: "NAMED_DATA_OVERWRITE",
    0x00000020: "NAMED_DATA_EXTEND",
    0x00000040: "NAMED_DATA_TRUNCATION",
    0x00000100: "FILE_CREATE",
    0x00000200: "FILE_DELETE",
    0x00000400: "EA_CHANGE",
    0x00000800: "SECURITY_CHANGE",
    0x00001000: "RENAME_OLD_NAME",
    0x00002000: "RENAME_NEW_NAME",
    0x00004000: "INDEXABLE_CHANGE",
    0x00008000: "BASIC_INFO_CHANGE",
    0x00010000: "HARD_LINK_CHANGE",
    0x00020000: "COMPRESSION_CHANGE",
    0x00040000: "ENCRYPTION_CHANGE",
    0x00080000: "OBJECT_ID_CHANGE",
    0x00100000: "REPARSE_POINT_CHANGE",
    0x00200000: "STREAM_CHANGE",
    0x00400000: "TRANSACTED_CHANGE",
    0x80000000: "CLOSE",
}

_REPARSE_TAGS = {
    0xA000000C: "SYMLINK",
    0xA0000003: "JUNCTION",
    0xA000001D: "MOUNT_POINT",
    0x80000000: "MICROSOFT",
    0xA0000010: "DFS",
    0xA0000017: "DFSR",
    0xA0000022: "DEDUP",
    0xA0000008: "HSM",
    0xA0000009: "HSM2",
    0xA000000A: "SIS",
    0xA000000D: "WIM",
    0xA000000F: "CSV",
    0xA000001B: "ONE_DRIVE",
    0xA0000027: "LX_SYMLINK",
}

_SQUASHFS_COMPRESSIONS = {
    1: "gzip",
    2: "lzma",
    3: "lzo",
    4: "xz",
    5: "lz4",
    6: "zstd",
}


def _require_bytes(value: Any, name: str) -> bytes:
    """Valida um blob de bytes não vazio."""
    if isinstance(value, bytearray):
        value = bytes(value)
    if not isinstance(value, bytes) or not value:
        raise ValidationError(f"{name} deve ser bytes não vazios")
    return value


def _require_text(value: Any, name: str) -> str:
    """Valida um texto não vazio."""
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"{name} deve ser uma string não vazia")
    return value.strip()


def _require_records(value: Any, name: str) -> list[dict[str, Any]]:
    """Valida uma lista de registros (dicionários)."""
    if not isinstance(value, (list, tuple)):
        raise ValidationError(f"{name} deve ser uma lista de registros")
    records: list[dict[str, Any]] = []
    for item in value:
        if not isinstance(item, dict):
            raise ValidationError(f"{name} deve conter só dicionários")
        records.append(dict(item))
    return records


def _filetime_to_iso(value: int) -> str | None:
    """Converte um FILETIME (100 ns desde 1601) para ISO 8601 UTC."""
    if not value:
        return None
    seconds = value / 10_000_000 - _FILETIME_EPOCH_DIFF
    try:
        return datetime.fromtimestamp(seconds, timezone.utc).isoformat().replace("+00:00", "Z")
    except (OverflowError, OSError, ValueError):
        return None


def _unix_to_iso(value: int | float | None) -> str | None:
    """Converte um timestamp Unix para ISO 8601 UTC."""
    if value is None:
        return None
    try:
        return datetime.fromtimestamp(value, timezone.utc).isoformat().replace("+00:00", "Z")
    except (OverflowError, OSError, ValueError):
        return None


def _parse_mft_header(raw: bytes) -> dict[str, Any] | None:
    """Decodifica o cabeçalho de um registro MFT (assinatura FILE)."""
    if len(raw) < 48 or raw[:4] != b"FILE":
        return None
    usa_offset, usa_count = struct.unpack_from("<HH", raw, 4)
    lsn, sequence, link_count = struct.unpack_from("<QHH", raw, 8)
    attrs_offset, flags = struct.unpack_from("<HH", raw, 20)
    bytes_used, bytes_allocated = struct.unpack_from("<II", raw, 24)
    base_record, next_attr_id = struct.unpack_from("<QH", raw, 32)
    record_number = struct.unpack_from("<I", raw, 44)[0]
    return {
        "record_number": record_number,
        "sequence": sequence,
        "link_count": link_count,
        "flags": flags,
        "in_use": bool(flags & 0x01),
        "is_directory": bool(flags & 0x02),
        "bytes_used": bytes_used,
        "bytes_allocated": bytes_allocated,
        "attrs_offset": attrs_offset,
        "usa_offset": usa_offset,
        "usa_count": usa_count,
        "lsn": lsn,
        "base_record": base_record,
        "next_attr_id": next_attr_id,
    }


def _iter_mft_records(data: bytes, record_size: int) -> list[dict[str, Any]]:
    """Varre bytes à procura de registros MFT válidos (assinatura FILE)."""
    found: list[dict[str, Any]] = []
    start = 0
    while True:
        offset = data.find(b"FILE", start)
        if offset < 0:
            break
        start = offset + 1
        header = _parse_mft_header(data[offset:offset + record_size])
        if header is None:
            continue
        header["offset"] = offset
        header["aligned"] = offset % record_size == 0
        found.append(header)
    return found


def _extract_mft_attrs(raw: bytes, header: dict[str, Any]) -> dict[str, Any]:
    """Extrai $STANDARD_INFORMATION e $FILE_NAME de um registro MFT."""
    result: dict[str, Any] = {"standard_information": None, "file_name": None}
    attrs_offset = header["attrs_offset"]
    if attrs_offset <= 0 or attrs_offset >= len(raw):
        return result
    pos = attrs_offset
    while pos + 8 <= len(raw):
        attr_type, attr_len = struct.unpack_from("<II", raw, pos)
        if attr_type == 0xFFFFFFFF or attr_len < 8:
            break
        if pos + attr_len > len(raw):
            break
        non_resident = raw[pos + 8]
        if non_resident == 0 and pos + 24 <= len(raw):
            content_size, content_offset = struct.unpack_from("<IH", raw, pos + 16)
            content_start = pos + content_offset
            content = raw[content_start:content_start + content_size]
            if attr_type == 0x10 and len(content) >= 32:  # $STANDARD_INFORMATION
                creation, modification, mft_mod, access = struct.unpack_from("<QQQQ", content, 0)
                result["standard_information"] = {
                    "creation": _filetime_to_iso(creation),
                    "modification": _filetime_to_iso(modification),
                    "mft_modification": _filetime_to_iso(mft_mod),
                    "access": _filetime_to_iso(access),
                    "creation_raw": creation,
                    "modification_raw": modification,
                }
            elif attr_type == 0x30 and len(content) >= 66:  # $FILE_NAME
                creation, modification, mft_mod, access = struct.unpack_from("<QQQQ", content, 32)
                name_len = content[64]
                namespace = content[65]
                name_bytes = content[66:66 + name_len * 2]
                try:
                    name = name_bytes.decode("utf-16-le", errors="replace")
                except UnicodeDecodeError:
                    name = ""
                result["file_name"] = {
                    "name": name,
                    "namespace": namespace,
                    "creation": _filetime_to_iso(creation),
                    "modification": _filetime_to_iso(modification),
                    "mft_modification": _filetime_to_iso(mft_mod),
                    "access": _filetime_to_iso(access),
                    "creation_raw": creation,
                    "modification_raw": modification,
                }
        pos += attr_len
    return result


def _records_or_bytes(value: Any, record_size: int) -> list[dict[str, Any]]:
    """Aceita bytes de MFT ou lista de registros já parseados."""
    if isinstance(value, (bytes, bytearray)):
        data = _require_bytes(value, "data")
        records = _iter_mft_records(data, record_size)
        enriched: list[dict[str, Any]] = []
        for header in records:
            raw = data[header["offset"]:header["offset"] + record_size]
            attrs = _extract_mft_attrs(raw, header)
            enriched.append({**header, **attrs})
        return enriched
    return _require_records(value, "records")


def parse_mft_slack(data: bytes, record_size: int = 1024) -> dict[str, Any]:
    """Lê registros MFT presentes em slack ou espaço livre.

    Varre os bytes à procura da assinatura ``FILE`` e devolve os
    registros encontrados em offsets não alinhados ao tamanho do
    registro (típico de slack/espaço livre), além dos alinhados para
    referência. ``record_size`` deve ser potência de dois >= 512.
    """
    blob = _require_bytes(data, "data")
    if not isinstance(record_size, int) or record_size < 512 or record_size & (record_size - 1):
        raise ValidationError("record_size deve ser potência de dois >= 512")
    records = _iter_mft_records(blob, record_size)
    slack = [r for r in records if not r["aligned"]]
    return {
        "records": slack,
        "slack_count": len(slack),
        "aligned_count": len(records) - len(slack),
        "total_found": len(records),
        "scanned_bytes": len(blob),
        "record_size": record_size,
    }


def parse_mft_deleted_entries(data: Any, record_size: int = 1024) -> dict[str, Any]:
    """Lista entradas MFT marcadas como excluídas (flag in-use limpa).

    Aceita bytes de imagem MFT ou lista de registros já parseados
    (cada um com ``in_use`` e, opcionalmente, ``file_name``).
    """
    records = _records_or_bytes(data, record_size)
    deleted: list[dict[str, Any]] = []
    for record in records:
        if record.get("in_use"):
            continue
        fn = record.get("file_name") or {}
        deleted.append({
            "record_number": record.get("record_number"),
            "offset": record.get("offset"),
            "sequence": record.get("sequence"),
            "is_directory": bool(record.get("is_directory")),
            "file_name": fn.get("name") if isinstance(fn, dict) else None,
            "in_use": False,
        })
    return {"deleted": deleted, "count": len(deleted), "total_records": len(records)}


def parse_mft_filename_attributes(data: Any, record_size: int = 1024) -> dict[str, Any]:
    """Compara $FILE_NAME com $STANDARD_INFORMATION por entrada.

    Devolve, por registro, os dois conjuntos de timestamps e o nome,
    marcando divergências entre eles.
    """
    records = _records_or_bytes(data, record_size)
    compared: list[dict[str, Any]] = []
    mismatches = 0
    for record in records:
        si = record.get("standard_information") or {}
        fn = record.get("file_name") or {}
        entry = {
            "record_number": record.get("record_number"),
            "file_name": fn.get("name") if isinstance(fn, dict) else None,
            "standard_information": si if isinstance(si, dict) else None,
            "file_name_attr": fn if isinstance(fn, dict) else None,
            "differences": [],
        }
        if isinstance(si, dict) and isinstance(fn, dict) and si and fn:
            for field in ("creation_raw", "modification_raw"):
                if si.get(field) is not None and fn.get(field) is not None and si[field] != fn[field]:
                    entry["differences"].append(field.replace("_raw", ""))
            if entry["differences"]:
                mismatches += 1
        compared.append(entry)
    return {"entries": compared, "count": len(compared), "mismatch_count": mismatches}


def detect_mft_timestomping(data: Any, tolerance_seconds: float = 1.0, record_size: int = 1024) -> dict[str, Any]:
    """Sinaliza divergências de timestamps típicas de timestomping.

    Compara $SI com $FN: criação SI posterior à criação FN, qualquer
    par de timestamps divergindo além da tolerância, ou timestamp
    zerado num atributo e presente no outro. Devolve os registros
    sinalizados com o motivo.
    """
    if tolerance_seconds < 0:
        raise ValidationError("tolerance_seconds não pode ser negativo")
    records = _records_or_bytes(data, record_size)
    tolerance = tolerance_seconds * 10_000_000  # FILETIME: 100 ns
    flagged: list[dict[str, Any]] = []
    for record in records:
        si = record.get("standard_information") or {}
        fn = record.get("file_name") or {}
        reasons: list[str] = []
        if isinstance(si, dict) and isinstance(fn, dict) and si and fn:
            si_c = si.get("creation_raw") or 0
            fn_c = fn.get("creation_raw") or 0
            if si_c and fn_c and si_c > fn_c + tolerance:
                reasons.append("si_creation_after_fn_creation")
            for field in ("creation_raw", "modification_raw"):
                a, b = si.get(field) or 0, fn.get(field) or 0
                if a and b and abs(a - b) > tolerance:
                    reasons.append(f"{field.replace('_raw', '')}_diverges_si_fn")
                elif bool(a) != bool(b):
                    reasons.append(f"{field.replace('_raw', '')}_zeroed_in_one_attr")
        if reasons:
            flagged.append({
                "record_number": record.get("record_number"),
                "file_name": fn.get("name") if isinstance(fn, dict) else None,
                "reasons": sorted(set(reasons)),
            })
    return {"flagged": flagged, "count": len(flagged), "total_records": len(records)}


def parse_usn_reason_codes(reason: Any) -> dict[str, Any]:
    """Decodifica códigos de motivo do USN Journal (bitmask).

    Aceita inteiro ou string hexadecimal (``"0x..."``). Devolve os
    nomes dos motivos ativos e os bits desconhecidos, se houver.
    """
    if isinstance(reason, str):
        text = reason.strip()
        try:
            value = int(text, 16) if text.lower().startswith("0x") else int(text)
        except ValueError:
            raise ValidationError("reason deve ser inteiro ou hexadecimal válido") from None
    elif isinstance(reason, int) and not isinstance(reason, bool):
        value = reason
    else:
        raise ValidationError("reason deve ser inteiro ou string hexadecimal")
    if value < 0 or value > 0xFFFFFFFF:
        raise ValidationError("reason fora do intervalo de 32 bits")
    names = [name for bit, name in sorted(_USN_REASONS.items()) if value & bit]
    known = 0
    for bit in _USN_REASONS:
        known |= bit
    unknown = value & ~known
    return {"reason": value, "reason_hex": f"0x{value:08X}", "names": names, "unknown_bits": f"0x{unknown:08X}" if unknown else None}


def parse_usn_deleted_files(records: list[dict[str, Any]]) -> dict[str, Any]:
    """Lista arquivos excluídos reconstruídos via USN Journal.

    Cada registro precisa de ``file_name`` e ``reason`` (inteiro
    bitmask ou lista de nomes já decodificados). Um registro conta
    como exclusão quando traz FILE_DELETE, ou CLOSE combinado com
    FILE_DELETE/RENAME_OLD_NAME.
    """
    items = _require_records(records, "records")
    deleted: list[dict[str, Any]] = []
    for record in items:
        name = record.get("file_name") or record.get("name")
        if not name:
            continue
        raw_reason = record.get("reason")
        if isinstance(raw_reason, (list, tuple)):
            names = [str(x) for x in raw_reason]
        elif raw_reason is not None:
            names = parse_usn_reason_codes(raw_reason)["names"]
        else:
            names = []
        is_delete = "FILE_DELETE" in names
        if is_delete:
            deleted.append({
                "file_name": str(name),
                "parent": record.get("parent_file_name") or record.get("parent"),
                "reasons": names,
                "timestamp": record.get("timestamp"),
            })
    return {"deleted": deleted, "count": len(deleted), "total_records": len(items)}


def parse_ntfs_ads_inventory(entries: Any) -> dict[str, Any]:
    """Inventaria fluxos de dados alternativos (ADS) com tamanho.

    Aceita lista de dicionários ``{path, stream, size_bytes}`` ou
    texto com uma entrada por linha no formato
    ``caminho:fluxo tamanho``. Sinaliza fluxos fora do padrão
    (diferentes de ``$DATA``/``Zone.Identifier``) e fluxos com
    extensão executável ou tamanho incomum.
    """
    if isinstance(entries, str):
        parsed: list[dict[str, Any]] = []
        for line in entries.splitlines():
            line = line.strip()
            if not line:
                continue
            parts = line.rsplit(None, 1)
            if len(parts) != 2 or not parts[1].isdigit():
                raise ValidationError(f"linha ADS inválida: {line!r}")
            target, size = parts
            if ":" not in target:
                raise ValidationError(f"linha ADS sem fluxo: {line!r}")
            path, _, stream = target.rpartition(":")
            parsed.append({"path": path, "stream": stream, "size_bytes": int(size)})
        entries = parsed
    items = _require_records(entries, "entries")
    streams: list[dict[str, Any]] = []
    suspicious: list[dict[str, Any]] = []
    total_bytes = 0
    for item in items:
        path = item.get("path")
        stream = item.get("stream") or item.get("stream_name")
        size = item.get("size_bytes", item.get("size", 0))
        if not path or not stream:
            raise ValidationError("cada ADS precisa de path e stream")
        if not isinstance(size, int) or isinstance(size, bool) or size < 0:
            raise ValidationError("size_bytes deve ser inteiro >= 0")
        entry = {"path": str(path), "stream": str(stream), "size_bytes": size}
        streams.append(entry)
        total_bytes += size
        reasons: list[str] = []
        if stream not in ("$DATA", "Zone.Identifier"):
            reasons.append("non_standard_stream")
        if str(stream).lower().endswith((".exe", ".dll", ".ps1", ".bat", ".vbs", ".js")):
            reasons.append("executable_stream")
        if size > 10 * 1024 * 1024:
            reasons.append("large_stream")
        if reasons:
            suspicious.append({**entry, "reasons": reasons})
    return {
        "streams": streams,
        "count": len(streams),
        "total_bytes": total_bytes,
        "suspicious": suspicious,
        "suspicious_count": len(suspicious),
    }


def parse_ntfs_quota_records(records: list[dict[str, Any]]) -> dict[str, Any]:
    """Lê registros de quota NTFS ($Quota).

    Cada registro traz ``sid``, ``bytes_used``, ``limit_bytes`` e,
    opcionalmente, ``warning_bytes``. Sinaliza uso acima do limite
    ou do aviso.
    """
    items = _require_records(records, "records")
    parsed: list[dict[str, Any]] = []
    over_limit = 0
    for item in items:
        sid = item.get("sid")
        if not sid:
            raise ValidationError("cada registro de quota precisa de sid")
        used = item.get("bytes_used", 0)
        limit = item.get("limit_bytes")
        warning = item.get("warning_bytes")
        for field, value in (("bytes_used", used), ("limit_bytes", limit), ("warning_bytes", warning)):
            if value is not None and (not isinstance(value, int) or isinstance(value, bool) or value < 0):
                raise ValidationError(f"{field} deve ser inteiro >= 0")
        entry = {
            "sid": str(sid),
            "bytes_used": used,
            "limit_bytes": limit,
            "warning_bytes": warning,
            "over_limit": bool(limit is not None and limit > 0 and used > limit),
            "over_warning": bool(warning is not None and warning > 0 and used > warning),
        }
        if entry["over_limit"]:
            over_limit += 1
        parsed.append(entry)
    return {"quotas": parsed, "count": len(parsed), "over_limit_count": over_limit}


def parse_ntfs_reparse_points(entries: list[dict[str, Any]]) -> dict[str, Any]:
    """Lista pontos de reparse (symlinks, junctions, mounts).

    Cada entrada traz ``path``, ``tag`` (inteiro ou hexadecimal) e,
    opcionalmente, ``target``. A tag é decodificada para o tipo
    conhecido; tags desconhecidas são marcadas como tais.
    """
    items = _require_records(entries, "entries")
    parsed: list[dict[str, Any]] = []
    unknown = 0
    for item in items:
        path = item.get("path")
        tag = item.get("tag")
        if not path or tag is None:
            raise ValidationError("cada ponto de reparse precisa de path e tag")
        if isinstance(tag, str):
            try:
                tag_value = int(tag, 16) if tag.lower().startswith("0x") else int(tag)
            except ValueError:
                raise ValidationError(f"tag de reparse inválida: {tag!r}") from None
        elif isinstance(tag, int) and not isinstance(tag, bool):
            tag_value = tag
        else:
            raise ValidationError("tag de reparse deve ser inteiro ou hexadecimal")
        kind = _REPARSE_TAGS.get(tag_value, "UNKNOWN")
        if kind == "UNKNOWN":
            unknown += 1
        parsed.append({
            "path": str(path),
            "tag": tag_value,
            "tag_hex": f"0x{tag_value:08X}",
            "type": kind,
            "target": item.get("target"),
        })
    return {"reparse_points": parsed, "count": len(parsed), "unknown_tag_count": unknown}


def parse_ntfs_object_ids(records: list[dict[str, Any]]) -> dict[str, Any]:
    """Lista Object IDs NTFS ($ObjId).

    Cada registro traz ``object_id`` (GUID) e, opcionalmente,
    ``birth_volume_id``, ``birth_object_id`` e ``domain_id`` (GUIDs).
    GUIDs malformados são rejeitados.
    """
    items = _require_records(records, "records")
    parsed: list[dict[str, Any]] = []
    for item in items:
        object_id = item.get("object_id")
        if not object_id or not _GUID_RE.match(str(object_id)):
            raise ValidationError(f"object_id inválido: {object_id!r}")
        entry: dict[str, Any] = {"object_id": str(object_id), "file_name": item.get("file_name")}
        for field in ("birth_volume_id", "birth_object_id", "domain_id"):
            value = item.get(field)
            if value is not None:
                if not _GUID_RE.match(str(value)):
                    raise ValidationError(f"{field} inválido: {value!r}")
                entry[field] = str(value)
            else:
                entry[field] = None
        parsed.append(entry)
    return {"object_ids": parsed, "count": len(parsed)}


def parse_ext_inode(data: bytes, offset: int = 0) -> dict[str, Any]:
    """Decodifica um inode ext2/3/4 com tempos e blocos.

    Lê a estrutura de 128 bytes a partir de ``offset``: modo, uid,
    tamanho, tempos de acesso/criação/modificação/exclusão,
    contagem de links, contagem de blocos e flags. O tamanho usa o
    campo de 64 bits (i_size_high) quando presente.
    """
    blob = _require_bytes(data, "data")
    if not isinstance(offset, int) or offset < 0 or offset + 128 > len(blob):
        raise ValidationError("offset fora do intervalo do inode (precisa de 128 bytes)")
    mode, uid, size_lo, atime, ctime, mtime, dtime = struct.unpack_from("<HHIIIII", blob, offset)
    gid, links, blocks_lo = struct.unpack_from("<HHI", blob, offset + 24)
    flags, = struct.unpack_from("<I", blob, offset + 32)
    size_high, = struct.unpack_from("<I", blob, offset + 108)
    size = size_lo | (size_high << 32)
    file_type = (mode >> 12) & 0xF
    type_names = {0x4: "directory", 0x8: "regular", 0xA: "symlink", 0x2: "char", 0x6: "block", 0x1: "fifo", 0xC: "socket"}
    return {
        "mode": mode,
        "mode_octal": oct(mode & 0o7777),
        "file_type": type_names.get(file_type, "unknown"),
        "uid": uid,
        "gid": gid,
        "size_bytes": size,
        "atime": _unix_to_iso(atime),
        "ctime": _unix_to_iso(ctime),
        "mtime": _unix_to_iso(mtime),
        "dtime": _unix_to_iso(dtime) if dtime else None,
        "deleted": bool(dtime),
        "links_count": links,
        "blocks_512": blocks_lo,
        "flags": flags,
        "flags_hex": f"0x{flags:08X}",
    }


def parse_ext_directory(data: bytes) -> dict[str, Any]:
    """Lista entradas de diretório ext com inodes.

    Percorre entradas ``{inode, rec_len, name_len, file_type,
    name}`` até o fim dos bytes ou até uma entrada inválida.
    """
    blob = _require_bytes(data, "data")
    entries: list[dict[str, Any]] = []
    pos = 0
    type_names = {1: "regular", 2: "directory", 3: "char", 4: "block", 5: "fifo", 6: "socket", 7: "symlink"}
    while pos + 8 <= len(blob):
        inode, rec_len, name_len, file_type = struct.unpack_from("<IHBB", blob, pos)
        name_bytes = blob[pos + 8:pos + 8 + name_len]
        try:
            name = name_bytes.decode("utf-8", errors="replace")
        except UnicodeDecodeError:
            name = ""
        if inode == 0 and name_len == 0:
            break
        entries.append({
            "inode": inode,
            "name": name,
            "file_type": type_names.get(file_type, "unknown"),
            "rec_len": rec_len,
            "offset": pos,
        })
        pos += rec_len
    return {"entries": entries, "count": len(entries), "bytes_consumed": pos}


def parse_xfs_inode(data: bytes, offset: int = 0) -> dict[str, Any]:
    """Decodifica um inode XFS (dinode).

    Lê o cabeçalho de 96 bytes: magic ``IN``, modo, versão, formato,
    tamanho, tempos (segundos + nanossegundos), contagem de links e
    de blocos.
    """
    blob = _require_bytes(data, "data")
    if not isinstance(offset, int) or offset < 0 or offset + 96 > len(blob):
        raise ValidationError("offset fora do intervalo do inode XFS (precisa de 96 bytes)")
    magic = blob[offset:offset + 2]
    if magic != b"IN":
        raise ValidationError("magic de inode XFS inválido (esperado 'IN')")
    mode, version, format_ = struct.unpack_from(">HBB", blob, offset + 2)
    nlink, = struct.unpack_from(">I", blob, offset + 16)
    size, nblocks = struct.unpack_from(">qQ", blob, offset + 56)
    atime_sec, atime_nsec, mtime_sec, mtime_nsec, ctime_sec, ctime_nsec = struct.unpack_from(">iIiIiI", blob, offset + 32)
    # Layout real: atime/mtime/ctime ficam em offsets 32..55 como (sec i32, nsec u32) cada.
    return {
        "magic": "IN",
        "mode": mode,
        "mode_octal": oct(mode & 0o7777),
        "version": version,
        "format": format_,
        "size_bytes": size,
        "nblocks": nblocks,
        "nlink": nlink,
        "atime": _unix_to_iso(atime_sec + atime_nsec / 1e9),
        "mtime": _unix_to_iso(mtime_sec + mtime_nsec / 1e9),
        "ctime": _unix_to_iso(ctime_sec + ctime_nsec / 1e9),
    }


def parse_xfs_journal(data: bytes) -> dict[str, Any]:
    """Lê o journal XFS para operações recentes.

    Varre registros de log: cada um começa com o magic
    ``0xFEEDBABE`` (big-endian), seguido de ciclo, versão e
    comprimento. Registros truncados encerram a varredura.
    """
    blob = _require_bytes(data, "data")
    records: list[dict[str, Any]] = []
    pos = 0
    while pos + 16 <= len(blob):
        magic, cycle, version, length = struct.unpack_from(">IIII", blob, pos)
        if magic != 0xFEEDBABE:
            # Procura o próximo magic para não perder registros.
            nxt = blob.find(b"\xfe\xed\xba\xbe", pos + 1)
            if nxt < 0:
                break
            pos = nxt
            continue
        if length < 16 or pos + length > len(blob):
            break
        records.append({
            "offset": pos,
            "cycle": cycle,
            "version": version,
            "length": length,
        })
        pos += length
    return {"records": records, "count": len(records), "bytes_scanned": len(blob)}


def parse_f2fs_superblock(data: bytes) -> dict[str, Any]:
    """Lê o superblock F2FS com contadores.

    ``data`` é a região do superblock (a partir do seu primeiro
    byte). Valida o magic ``0xF2F52010`` e devolve versões,
    tamanhos de setor/bloco/segmento e contadores de seção,
    segmento e blocos.
    """
    blob = _require_bytes(data, "data")
    if len(blob) < 68:
        raise ValidationError("superblock F2FS precisa de ao menos 68 bytes")
    magic, = struct.unpack_from("<I", blob, 0)
    if magic != 0xF2F52010:
        raise ValidationError("magic F2FS inválido (esperado 0xF2F52010)")
    major, minor = struct.unpack_from("<HH", blob, 4)
    log_sectorsize, log_sectors_per_block, log_blocksize, log_blocks_per_seg = struct.unpack_from("<IIII", blob, 8)
    segs_per_sec, secs_per_zone, checksum_offset = struct.unpack_from("<III", blob, 24)
    block_count, = struct.unpack_from("<Q", blob, 36)
    section_count, segment_count, segment_count_ckpt = struct.unpack_from("<III", blob, 44)
    return {
        "magic": f"0x{magic:08X}",
        "major_version": major,
        "minor_version": minor,
        "log_sectorsize": log_sectorsize,
        "sector_size": 1 << log_sectorsize if log_sectorsize < 31 else None,
        "log_sectors_per_block": log_sectors_per_block,
        "log_blocksize": log_blocksize,
        "block_size": 1 << log_blocksize if log_blocksize < 31 else None,
        "log_blocks_per_seg": log_blocks_per_seg,
        "segs_per_sec": segs_per_sec,
        "secs_per_zone": secs_per_zone,
        "checksum_offset": checksum_offset,
        "block_count": block_count,
        "section_count": section_count,
        "segment_count": segment_count,
        "segment_count_ckpt": segment_count_ckpt,
    }


def parse_squashfs_metadata(data: bytes) -> dict[str, Any]:
    """Lê metadados de imagens SquashFS (superblock).

    Valida o magic ``hsqs`` (0x73717368) e devolve contagem de
    inodes, tamanho de bloco, compressão, versão, bytes usados e
    offsets das tabelas.
    """
    blob = _require_bytes(data, "data")
    if len(blob) < 96:
        raise ValidationError("superblock SquashFS precisa de ao menos 96 bytes")
    magic, inodes, mkfs_time, block_size, fragments = struct.unpack_from("<IIIII", blob, 0)
    if magic != 0x73717368:
        raise ValidationError("magic SquashFS inválido (esperado 'hsqs')")
    compression, block_log, flags, no_ids, s_major, s_minor = struct.unpack_from("<HHHHHH", blob, 20)
    root_inode, bytes_used = struct.unpack_from("<QQ", blob, 32)
    id_table_start, xattr_id_table_start, inode_table_start = struct.unpack_from("<QQQ", blob, 48)
    directory_table_start, fragment_table_start, export_table_start = struct.unpack_from("<QQQ", blob, 72)
    return {
        "magic": "hsqs",
        "inodes": inodes,
        "mkfs_time": _unix_to_iso(mkfs_time),
        "block_size": block_size,
        "fragments": fragments,
        "compression": _SQUASHFS_COMPRESSIONS.get(compression, f"unknown({compression})"),
        "compression_id": compression,
        "block_log": block_log,
        "flags": flags,
        "flags_hex": f"0x{flags:04X}",
        "no_ids": no_ids,
        "version": f"{s_major}.{s_minor}",
        "root_inode": root_inode,
        "bytes_used": bytes_used,
        "id_table_start": id_table_start,
        "xattr_id_table_start": xattr_id_table_start,
        "inode_table_start": inode_table_start,
        "directory_table_start": directory_table_start,
        "fragment_table_start": fragment_table_start,
        "export_table_start": export_table_start,
    }


def parse_overlayfs_layers(text: str) -> dict[str, Any]:
    """Lista camadas overlayfs (upper, lower, work).

    Aceita uma linha de ``/proc/mounts`` ou a string de opções de
    montagem (``lowerdir=...,upperdir=...,workdir=...``). Devolve
    cada diretório separadamente; ``lowerdir`` pode ter várias
    camadas separadas por ``:``.
    """
    raw = _require_text(text, "text")
    options = raw
    # Linha de /proc/mounts: "<dev> <mp> overlay <opts> 0 0".
    parts = raw.split()
    for part in parts:
        if "lowerdir=" in part or "upperdir=" in part or "workdir=" in part:
            options = part
            break
    fields: dict[str, str] = {}
    for chunk in options.split(","):
        if "=" in chunk:
            key, _, value = chunk.partition("=")
            fields[key.strip()] = value.strip()
    lower_raw = fields.get("lowerdir", "")
    lower = [d for d in lower_raw.split(":") if d]
    return {
        "lowerdir": lower,
        "upperdir": fields.get("upperdir"),
        "workdir": fields.get("workdir"),
        "layer_count": len(lower) + (1 if fields.get("upperdir") else 0),
        "has_upper": bool(fields.get("upperdir")),
    }


def parse_docker_overlay(entries: Any) -> dict[str, Any]:
    """Mapeia camadas overlay do Docker por container.

    Aceita lista de dicionários ``{container_id, layer_id, path,
    size_bytes}`` ou texto com uma camada por linha no formato
    ``container_id layer_id caminho tamanho``. Agrupa as camadas
    por container e soma os tamanhos.
    """
    if isinstance(entries, str):
        parsed: list[dict[str, Any]] = []
        for line in entries.splitlines():
            line = line.strip()
            if not line:
                continue
            parts = line.split()
            if len(parts) != 4 or not parts[3].isdigit():
                raise ValidationError(f"linha overlay Docker inválida: {line!r}")
            parsed.append({
                "container_id": parts[0],
                "layer_id": parts[1],
                "path": parts[2],
                "size_bytes": int(parts[3]),
            })
        entries = parsed
    items = _require_records(entries, "entries")
    containers: dict[str, dict[str, Any]] = {}
    for item in items:
        container = item.get("container_id")
        layer = item.get("layer_id")
        if not container or not layer:
            raise ValidationError("cada camada precisa de container_id e layer_id")
        size = item.get("size_bytes", 0)
        if not isinstance(size, int) or isinstance(size, bool) or size < 0:
            raise ValidationError("size_bytes deve ser inteiro >= 0")
        bucket = containers.setdefault(str(container), {"layers": [], "total_bytes": 0})
        bucket["layers"].append({
            "layer_id": str(layer),
            "path": item.get("path"),
            "size_bytes": size,
        })
        bucket["total_bytes"] += size
    result = {}
    for container, bucket in containers.items():
        result[container] = {
            "layers": bucket["layers"],
            "layer_count": len(bucket["layers"]),
            "total_bytes": bucket["total_bytes"],
        }
    return {"containers": result, "container_count": len(result)}


def parse_luks_header(data: bytes) -> dict[str, Any]:
    """Lê cabeçalho LUKS (slots, cifras, UUID) sem abrir o volume.

    Suporta LUKS1 (magic ``LUKS\\xba\\xbe``) e LUKS2 (magic
    ``SKUL``). Devolve versão, cifra, hash, UUID e o estado de
    cada slot de chave. Nunca tenta desbloquear o volume.
    """
    blob = _require_bytes(data, "data")
    if len(blob) < 6:
        raise ValidationError("cabeçalho LUKS muito curto")
    if blob[:6] == b"LUKS\xba\xbe":
        if len(blob) < 592:
            raise ValidationError("cabeçalho LUKS1 precisa de ao menos 592 bytes")
        version, = struct.unpack_from(">H", blob, 6)
        cipher = blob[8:40].split(b"\x00", 1)[0].decode("ascii", errors="replace")
        cipher_mode = blob[40:72].split(b"\x00", 1)[0].decode("ascii", errors="replace")
        hash_spec = blob[72:104].split(b"\x00", 1)[0].decode("ascii", errors="replace")
        payload_offset, key_bytes = struct.unpack_from(">II", blob, 104)
        mkdigest_iterations, = struct.unpack_from(">I", blob, 164)
        uuid = blob[168:208].split(b"\x00", 1)[0].decode("ascii", errors="replace")
        slots: list[dict[str, Any]] = []
        for index in range(8):
            base = 208 + index * 48
            active, = struct.unpack_from(">I", blob, base)
            iterations, = struct.unpack_from(">I", blob, base + 4)
            key_offset, = struct.unpack_from(">I", blob, base + 40)
            stripes, = struct.unpack_from(">I", blob, base + 44)
            slots.append({
                "slot": index,
                "active": active == 0xAC71F3,
                "state": "active" if active == 0xAC71F3 else ("disabled" if active == 0x0000DEAD else "unknown"),
                "iterations": iterations,
                "key_material_offset": key_offset,
                "stripes": stripes,
            })
        return {
            "format": "LUKS1",
            "version": version,
            "cipher": cipher,
            "cipher_mode": cipher_mode,
            "hash_spec": hash_spec,
            "payload_offset_sectors": payload_offset,
            "key_bytes": key_bytes,
            "mkdigest_iterations": mkdigest_iterations,
            "uuid": uuid,
            "key_slots": slots,
            "active_slots": sum(1 for s in slots if s["active"]),
        }
    if blob[:4] == b"SKUL":
        if len(blob) < 208:
            raise ValidationError("cabeçalho LUKS2 precisa de ao menos 208 bytes")
        version, = struct.unpack_from("<H", blob, 4)
        hdr_size, seqid = struct.unpack_from("<QQ", blob, 8)
        label = blob[24:72].split(b"\x00", 1)[0].decode("ascii", errors="replace")
        checksum_alg = blob[72:104].split(b"\x00", 1)[0].decode("ascii", errors="replace")
        uuid = blob[168:208].split(b"\x00", 1)[0].decode("ascii", errors="replace")
        return {
            "format": "LUKS2",
            "version": version,
            "header_size": hdr_size,
            "seqid": seqid,
            "label": label,
            "checksum_alg": checksum_alg,
            "uuid": uuid,
            "key_slots": [],
            "active_slots": None,
        }
    raise ValidationError("magic LUKS inválido (esperado LUKS1 ou LUKS2)")


def parse_cryptsetup_status(text: str) -> dict[str, Any]:
    """Lê status de volumes cryptsetup/dm-crypt.

    Interpreta a saída de ``cryptsetup status <nome>`` (linhas
    ``chave: valor``) e devolve os campos normalizados, incluindo
    ``type``, ``cipher``, ``keysize``, ``device``, ``size`` e
    ``mode`` quando presentes.
    """
    raw = _require_text(text, "text")
    fields: dict[str, Any] = {}
    for line in raw.splitlines():
        if ":" not in line:
            continue
        key, _, value = line.partition(":")
        key = key.strip().lower().replace(" ", "_")
        value = value.strip()
        if key and value:
            fields[key] = value
    if not fields:
        raise ValidationError("saída cryptsetup sem campos 'chave: valor'")
    for numeric in ("keysize", "sector_size", "offset", "size"):
        if numeric in fields and str(fields[numeric]).split()[0].isdigit():
            fields[numeric] = int(str(fields[numeric]).split()[0])
    return {"status": fields, "field_count": len(fields)}


def parse_bcache_config(entries: Any) -> dict[str, Any]:
    """Lista configuração de cache bcache.

    Aceita lista de dicionários ``{name, type, cache_mode, state}``
    ou texto com um dispositivo por linha no formato
    ``nome tipo modo estado``. ``type`` é ``cache`` ou ``backing``.
    """
    if isinstance(entries, str):
        parsed: list[dict[str, Any]] = []
        for line in entries.splitlines():
            line = line.strip()
            if not line:
                continue
            parts = line.split()
            if len(parts) != 4:
                raise ValidationError(f"linha bcache inválida: {line!r}")
            parsed.append({"name": parts[0], "type": parts[1], "cache_mode": parts[2], "state": parts[3]})
        entries = parsed
    items = _require_records(entries, "entries")
    devices: list[dict[str, Any]] = []
    for item in items:
        name = item.get("name")
        kind = item.get("type")
        if not name or kind not in ("cache", "backing"):
            raise ValidationError("cada dispositivo bcache precisa de name e type 'cache' ou 'backing'")
        devices.append({
            "name": str(name),
            "type": kind,
            "cache_mode": item.get("cache_mode"),
            "state": item.get("state"),
        })
    modes = sorted({d["cache_mode"] for d in devices if d["cache_mode"]})
    return {
        "devices": devices,
        "count": len(devices),
        "cache_count": sum(1 for d in devices if d["type"] == "cache"),
        "backing_count": sum(1 for d in devices if d["type"] == "backing"),
        "cache_modes": modes,
    }


def parse_mdadm_detail(text: str) -> dict[str, Any]:
    """Detalha arrays RAID via export mdadm.

    Interpreta a saída de ``mdadm --detail /dev/mdX``: nível RAID,
    tamanho, estado, contadores de dispositivos e a tabela de
    dispositivos membros (Number/Major/Minor/RaidDevice/State).
    """
    raw = _require_text(text, "text")
    fields: dict[str, Any] = {}
    devices: list[dict[str, Any]] = []
    in_devices = False
    for line in raw.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.startswith("Number") and "Major" in stripped:
            in_devices = True
            continue
        if in_devices:
            parts = stripped.split()
            if len(parts) >= 6 and parts[0].isdigit():
                devices.append({
                    "number": int(parts[0]),
                    "major": int(parts[1]),
                    "minor": int(parts[2]),
                    "raid_device": None if parts[3] == "-" else int(parts[3]),
                    "state": " ".join(parts[4:]),
                })
            continue
        if ":" in stripped:
            key, _, value = stripped.partition(":")
            key = key.strip().lower().replace(" ", "_")
            fields[key] = value.strip()
    if not fields and not devices:
        raise ValidationError("saída mdadm sem campos reconhecíveis")
    for numeric in ("raid_devices", "total_devices", "active_devices", "working_devices", "failed_devices", "spare_devices", "events"):
        if numeric in fields and str(fields[numeric]).split()[0].isdigit():
            fields[numeric] = int(str(fields[numeric]).split()[0])
    return {"array": fields, "devices": devices, "device_count": len(devices)}


def parse_snapper_snapshots(entries: Any) -> dict[str, Any]:
    """Lista snapshots snapper com descrição e data.

    Aceita a saída de ``snapper list`` (linhas separadas por ``|``)
    ou lista de dicionários ``{number, type, date, user,
    description}``.
    """
    if isinstance(entries, str):
        parsed: list[dict[str, Any]] = []
        for line in entries.splitlines():
            line = line.strip()
            if not line or line.startswith("#") or set(line) <= set("|- "):
                continue
            parts = [p.strip() for p in line.split("|")]
            if len(parts) < 7 or not parts[0].isdigit():
                continue
            parsed.append({
                "number": int(parts[0]),
                "type": parts[1],
                "pre_number": None if parts[2] in ("", "-") else int(parts[2]),
                "date": parts[3],
                "user": parts[4],
                "cleanup": parts[5],
                "description": parts[6],
            })
        entries = parsed
    items = _require_records(entries, "entries")
    snapshots: list[dict[str, Any]] = []
    for item in items:
        number = item.get("number")
        if number is None:
            raise ValidationError("cada snapshot snapper precisa de number")
        snapshots.append({
            "number": int(number),
            "type": item.get("type"),
            "pre_number": item.get("pre_number"),
            "date": item.get("date"),
            "user": item.get("user"),
            "cleanup": item.get("cleanup"),
            "description": item.get("description"),
        })
    return {"snapshots": snapshots, "count": len(snapshots)}


def parse_timeshift_snapshots(entries: Any) -> dict[str, Any]:
    """Lista snapshots Timeshift com tipo e data.

    Aceita a saída de ``timeshift --list`` (linhas
    ``Num  Name  Tags  Description``) ou lista de dicionários
    ``{number, name, tags, description}``.
    """
    if isinstance(entries, str):
        parsed: list[dict[str, Any]] = []
        for line in entries.splitlines():
            line = line.strip()
            if not line or line.lower().startswith("num"):
                continue
            parts = line.split(None, 3)
            if len(parts) < 2 or not parts[0].rstrip(".").isdigit():
                continue
            parsed.append({
                "number": int(parts[0].rstrip(".")),
                "name": parts[1],
                "tags": parts[2] if len(parts) > 2 else None,
                "description": parts[3] if len(parts) > 3 else None,
            })
        entries = parsed
    items = _require_records(entries, "entries")
    snapshots: list[dict[str, Any]] = []
    for item in items:
        number = item.get("number")
        name = item.get("name")
        if number is None or not name:
            raise ValidationError("cada snapshot Timeshift precisa de number e name")
        snapshots.append({
            "number": int(number),
            "name": str(name),
            "tags": item.get("tags"),
            "description": item.get("description"),
        })
    return {"snapshots": snapshots, "count": len(snapshots)}


def parse_orphan_inodes(inodes: list[dict[str, Any]], directory_entries: list[dict[str, Any]]) -> dict[str, Any]:
    """Identifica inodes órfãos sem entrada de diretório.

    Compara a lista de inodes (``{inode, nlink}``) com as entradas
    de diretório (``{inode, name}``): órfão é o inode com links
    que nenhum diretório referencia; referências pendentes são
    entradas de diretório que apontam para inodes inexistentes.
    """
    inode_items = _require_records(inodes, "inodes")
    dir_items = _require_records(directory_entries, "directory_entries")
    known: dict[int, dict[str, Any]] = {}
    for item in inode_items:
        number = item.get("inode")
        if number is None or not isinstance(number, int) or isinstance(number, bool):
            raise ValidationError("cada inode precisa de número inteiro")
        known[number] = item
    referenced: set[int] = set()
    dangling: list[dict[str, Any]] = []
    for entry in dir_items:
        number = entry.get("inode")
        if number is None:
            raise ValidationError("cada entrada de diretório precisa de inode")
        referenced.add(number)
        if number not in known:
            dangling.append({"inode": number, "name": entry.get("name")})
    orphans: list[dict[str, Any]] = []
    for number, item in known.items():
        nlink = item.get("nlink", 1)
        if number not in referenced and nlink and nlink > 0:
            orphans.append({"inode": number, "nlink": nlink, "size_bytes": item.get("size_bytes")})
    return {
        "orphans": orphans,
        "orphan_count": len(orphans),
        "dangling_references": dangling,
        "dangling_count": len(dangling),
        "total_inodes": len(known),
    }
