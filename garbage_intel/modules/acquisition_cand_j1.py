"""Planejamento e execução de aquisições forenses (grupo J, lote J03).

Funções em memória, offline, só biblioteca padrão: plano de aquisição,
estimativa de tamanho e duração, aquisição lógica de arquivos (a partir
de conteúdo fornecido em memória, com hashes por arquivo), captura de
rede a partir de pacotes já coletados, verificação de hash, divisão e
reunião de imagens com hashes por segmento e registro de consentimento.

Nada aqui acessa disco, dispositivo ou rede por conta própria: os
conteúdos entram como argumentos (bytes ou registros), e a captura de
rede trabalha sobre pacotes já fornecidos pelo operador. A aquisição
real de um dispositivo exige autorização registrada
(:func:`record_acquisition_consent`) e meios lícitos.

Limitação LGPD: aquisição de dispositivo de terceiro sem autorização é
ilícita; o consentimento registrado aqui é administrativo e não
substitui ordem judicial quando ela for exigida.
"""

from __future__ import annotations

import hashlib
import re
import uuid
from collections.abc import Iterable, Mapping
from datetime import datetime, timezone
from typing import Any

from ..errors import ValidationError

__all__ = [
    "plan_acquisition",
    "estimate_acquisition_size",
    "acquire_logical_files",
    "acquire_network_capture",
    "verify_acquisition_hash",
    "split_acquisition_image",
    "reassemble_acquisition_image",
    "record_acquisition_consent",
]

_MAX_FILES = 10_000
_MAX_PACKETS = 100_000
_MAX_DATA_BYTES = 512 * 1024 * 1024
_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")

ACQUISITION_METHODS = ("logical", "physical", "live", "network", "cloud", "memory")
CONSENT_SCOPES = ("device", "account", "network", "files")


def _text(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"{field} must be a non-empty string")
    return value.strip()


def _timestamp(value: Any, field: str = "timestamp") -> str:
    """Normaliza carimbo ISO 8601; sem valor, usa o instante atual (UTC)."""
    if value is None:
        return datetime.now(timezone.utc).isoformat()
    if not isinstance(value, str):
        raise ValidationError(f"{field} must be an ISO 8601 string")
    try:
        moment = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValidationError(f"{field} must be ISO 8601") from exc
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.isoformat()


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _new_id() -> str:
    return uuid.uuid4().hex


def plan_acquisition(
    source: Any,
    *,
    destination: Any,
    method: Any,
    risks: Any = None,
    authorized_by: Any = None,
) -> dict[str, Any]:
    """Planeja aquisição com fonte, destino, método e riscos.

    ``method`` precisa ser um dos métodos conhecidos (logical,
    physical, live, network, cloud, memory). ``risks`` é a lista de
    riscos identificados (texto livre). Devolve o plano com id único e
    status ``planned``.
    """
    source = _text(source, "source")
    destination = _text(destination, "destination")
    method = _text(method, "method")
    if method not in ACQUISITION_METHODS:
        raise ValidationError(f"unknown acquisition method: {method}")
    if authorized_by is not None:
        authorized_by = _text(authorized_by, "authorized_by")
    risk_list: list[str] = []
    if risks is not None:
        if isinstance(risks, (str, bytes, Mapping)) or not isinstance(risks, Iterable):
            raise ValidationError("risks must be a sequence of strings")
        risk_list = [_text(item, "risk") for item in risks]
    return {
        "plan_id": _new_id(),
        "source": source,
        "destination": destination,
        "method": method,
        "risks": risk_list,
        "authorized_by": authorized_by,
        "status": "planned",
        "created_at": datetime.now(timezone.utc).isoformat(),
    }


def estimate_acquisition_size(items: Any, *, rate_bytes_per_second: Any = None) -> dict[str, Any]:
    """Estima tamanho e duração da aquisição.

    Recebe itens ``{size_bytes}`` (ou números diretos) e soma os
    tamanhos. Com ``rate_bytes_per_second``, estima a duração em
    segundos (tamanho total / taxa). Devolve total de bytes, contagem
    de itens, tamanho legível e duração estimada.
    """
    if isinstance(items, (str, bytes, Mapping)) or not isinstance(items, Iterable):
        raise ValidationError("items must be a sequence")
    total = 0
    count = 0
    for item in items:
        if isinstance(item, Mapping):
            size = item.get("size_bytes")
        else:
            size = item
        if isinstance(size, bool) or not isinstance(size, int) or size < 0:
            raise ValidationError("each item size_bytes must be a non-negative integer")
        total += size
        count += 1
    duration: float | None = None
    if rate_bytes_per_second is not None:
        if isinstance(rate_bytes_per_second, bool) or not isinstance(rate_bytes_per_second, (int, float)) or rate_bytes_per_second <= 0:
            raise ValidationError("rate_bytes_per_second must be a positive number")
        duration = total / rate_bytes_per_second
    units = ["B", "KiB", "MiB", "GiB", "TiB"]
    size_value, unit_index = float(total), 0
    while size_value >= 1024 and unit_index < len(units) - 1:
        size_value /= 1024
        unit_index += 1
    return {
        "item_count": count,
        "total_bytes": total,
        "human_readable": f"{size_value:.2f} {units[unit_index]}",
        "rate_bytes_per_second": rate_bytes_per_second,
        "estimated_seconds": round(duration, 2) if duration is not None else None,
    }


def acquire_logical_files(files: Any, *, case_id: Any = None) -> dict[str, Any]:
    """Adquire arquivos lógicos com hashes por arquivo.

    Recebe arquivos em memória ``{path, content}`` (conteúdo em bytes
    ou texto) e devolve o manifesto: por arquivo, caminho, tamanho e
    SHA-256, mais o hash do conjunto. Caminhos duplicados ou com
    travessia (``..``) são rejeitados. Nada é lido do disco.
    """
    if isinstance(files, (str, bytes, Mapping)) or not isinstance(files, Iterable):
        raise ValidationError("files must be a sequence of mappings")
    if case_id is not None:
        case_id = _text(case_id, "case_id")
    entries: list[dict[str, Any]] = []
    seen: set[str] = set()
    total = 0
    for item in files:
        if not isinstance(item, Mapping):
            raise ValidationError("each file must be a mapping")
        path = _text(item.get("path"), "path")
        if ".." in path.split("/") or path.startswith("/"):
            raise ValidationError(f"unsafe path: {path}")
        if path in seen:
            raise ValidationError(f"duplicate path: {path}")
        seen.add(path)
        content = item.get("content")
        if isinstance(content, str):
            data = content.encode("utf-8")
        elif isinstance(content, (bytes, bytearray)):
            data = bytes(content)
        else:
            raise ValidationError("file content must be bytes or str")
        if len(data) > _MAX_DATA_BYTES:
            raise ValidationError("file exceeds the size limit")
        total += len(data)
        entries.append({"path": path, "size_bytes": len(data), "sha256": _sha256(data)})
    if len(entries) > _MAX_FILES:
        raise ValidationError(f"acquisition exceeds the {_MAX_FILES} file limit")
    entries.sort(key=lambda entry: entry["path"])
    combined = "".join(entry["sha256"] for entry in entries)
    return {
        "acquisition_id": _new_id(),
        "case_id": case_id,
        "file_count": len(entries),
        "total_bytes": total,
        "files": entries,
        "manifest_sha256": _sha256(combined.encode("utf-8")),
        "acquired_at": datetime.now(timezone.utc).isoformat(),
    }


def acquire_network_capture(
    packets: Any,
    *,
    window_seconds: Any,
    capture_filter: Any = None,
) -> dict[str, Any]:
    """Captura tráfego de rede com janela e filtro definidos.

    Recebe pacotes já coletados ``{timestamp, protocol, src, dst,
    length}`` e seleciona os que caem na janela (do primeiro pacote
    até ``window_seconds`` depois dele). ``capture_filter`` opcional é
    um filtro simples: protocolo (``tcp``/``udp``/``icmp``) ou
    ``port N`` (casa com ``src_port``/``dst_port``). Devolve o resumo
    da captura com contagens por protocolo e hash do conjunto.
    """
    if isinstance(packets, (str, bytes, Mapping)) or not isinstance(packets, Iterable):
        raise ValidationError("packets must be a sequence of mappings")
    if isinstance(window_seconds, bool) or not isinstance(window_seconds, (int, float)) or window_seconds <= 0:
        raise ValidationError("window_seconds must be a positive number")
    if capture_filter is not None:
        capture_filter = _text(capture_filter, "capture_filter").lower()
    items = list(packets)
    if len(items) > _MAX_PACKETS:
        raise ValidationError(f"capture exceeds the {_MAX_PACKETS} packet limit")
    parsed: list[dict[str, Any]] = []
    for index, packet in enumerate(items):
        if not isinstance(packet, Mapping):
            raise ValidationError(f"packet {index} must be a mapping")
        stamp = _timestamp(packet.get("timestamp"), "timestamp")
        protocol = _text(packet.get("protocol"), "protocol").lower()
        length = packet.get("length", 0)
        if isinstance(length, bool) or not isinstance(length, int) or length < 0:
            raise ValidationError("packet length must be a non-negative integer")
        parsed.append({**packet, "timestamp": stamp, "protocol": protocol, "length": length})
    parsed.sort(key=lambda packet: packet["timestamp"])
    if not parsed:
        return {"capture_id": _new_id(), "packet_count": 0, "total_bytes": 0,
                "protocols": {}, "capture_sha256": _sha256(b""), "window_seconds": window_seconds,
                "capture_filter": capture_filter}
    start = datetime.fromisoformat(parsed[0]["timestamp"])
    selected: list[dict[str, Any]] = []
    for packet in parsed:
        moment = datetime.fromisoformat(packet["timestamp"])
        if (moment - start).total_seconds() > window_seconds:
            continue
        if capture_filter:
            if capture_filter.startswith("port "):
                try:
                    port = int(capture_filter.split(" ", 1)[1])
                except ValueError as exc:
                    raise ValidationError("capture_filter port must be an integer") from exc
                if packet.get("src_port") != port and packet.get("dst_port") != port:
                    continue
            elif packet["protocol"] != capture_filter:
                continue
        selected.append(packet)
    protocols: dict[str, int] = {}
    for packet in selected:
        protocols[packet["protocol"]] = protocols.get(packet["protocol"], 0) + 1
    digest = _sha256("".join(
        f"{p['timestamp']}{p['protocol']}{p.get('src')}{p.get('dst')}{p['length']}"
        for p in selected).encode("utf-8"))
    return {
        "capture_id": _new_id(),
        "packet_count": len(selected),
        "total_bytes": sum(p["length"] for p in selected),
        "protocols": protocols,
        "capture_sha256": digest,
        "window_seconds": window_seconds,
        "capture_filter": capture_filter,
        "window_start": parsed[0]["timestamp"],
    }


def verify_acquisition_hash(data: Any, expected_sha256: Any) -> dict[str, Any]:
    """Verifica hash da aquisição contra valor registrado.

    ``data`` pode ser bytes, texto ou um manifesto (mapeamento com
    ``manifest_sha256``). Devolve ``{match, actual_sha256,
    expected_sha256}``; não levanta exceção quando o hash diverge —
    divergência é resultado, não erro de uso.
    """
    if not isinstance(expected_sha256, str) or not _SHA256_RE.match(expected_sha256):
        raise ValidationError("expected_sha256 must be a 64-character hex digest")
    if isinstance(data, Mapping):
        actual = data.get("manifest_sha256") or data.get("sha256")
        if not isinstance(actual, str):
            raise ValidationError("manifest must contain manifest_sha256 or sha256")
    elif isinstance(data, str):
        actual = _sha256(data.encode("utf-8"))
    elif isinstance(data, (bytes, bytearray)):
        actual = _sha256(bytes(data))
    else:
        raise ValidationError("data must be bytes, str or a manifest mapping")
    actual = actual.lower()
    return {"match": actual == expected_sha256.lower(),
            "actual_sha256": actual, "expected_sha256": expected_sha256.lower()}


def split_acquisition_image(data: Any, *, segment_size: int) -> dict[str, Any]:
    """Divide imagem em segmentos com hashes individuais.

    ``data`` é o conteúdo em bytes; ``segment_size`` é o tamanho de
    cada segmento (último pode ser menor). Devolve os segmentos
    ``{index, size_bytes, sha256}`` e o hash da imagem inteira. O
    conteúdo dos segmentos não é devolvido — só os metadados — para
    não duplicar dados grandes em memória.
    """
    if not isinstance(data, (bytes, bytearray)):
        raise ValidationError("data must be bytes")
    data = bytes(data)
    if isinstance(segment_size, bool) or not isinstance(segment_size, int) or segment_size < 1:
        raise ValidationError("segment_size must be a positive integer")
    if not data:
        raise ValidationError("data must not be empty")
    segments: list[dict[str, Any]] = []
    offset = 0
    index = 0
    while offset < len(data):
        chunk = data[offset:offset + segment_size]
        segments.append({"index": index, "offset": offset,
                         "size_bytes": len(chunk), "sha256": _sha256(chunk)})
        offset += segment_size
        index += 1
    return {
        "image_sha256": _sha256(data),
        "total_bytes": len(data),
        "segment_size": segment_size,
        "segment_count": len(segments),
        "segments": segments,
    }


def reassemble_acquisition_image(segments: Any, *, data_parts: Any = None) -> dict[str, Any]:
    """Reúne segmentos verificando hashes de cada parte.

    Recebe os segmentos ``{index, sha256}`` e, em ``data_parts``, o
    conteúdo em bytes de cada segmento (na mesma ordem dos índices).
    Verifica o hash de cada parte antes de juntar; qualquer divergência
    ou índice fora de ordem levanta ``ValidationError``. Devolve os
    bytes reunidos e o hash da imagem.
    """
    if isinstance(segments, (str, bytes, Mapping)) or not isinstance(segments, Iterable):
        raise ValidationError("segments must be a sequence of mappings")
    if isinstance(data_parts, (str, bytes, Mapping)) or not isinstance(data_parts, Iterable):
        raise ValidationError("data_parts must be a sequence of bytes")
    seg_list = list(segments)
    parts = list(data_parts)
    if not seg_list:
        raise ValidationError("segments must not be empty")
    if len(seg_list) != len(parts):
        raise ValidationError("segments and data_parts must have the same length")
    ordered = sorted(seg_list, key=lambda item: item.get("index"))
    for position, segment in enumerate(ordered):
        if not isinstance(segment, Mapping):
            raise ValidationError("each segment must be a mapping")
        if segment.get("index") != position:
            raise ValidationError("segment indexes must be sequential starting at 0")
        expected = segment.get("sha256")
        if not isinstance(expected, str) or not _SHA256_RE.match(expected):
            raise ValidationError("each segment needs a valid sha256")
        part = parts[position]
        if not isinstance(part, (bytes, bytearray)):
            raise ValidationError("each data part must be bytes")
        if _sha256(bytes(part)) != expected.lower():
            raise ValidationError(f"segment {position} hash mismatch")
    joined = b"".join(bytes(part) for part in parts)
    return {"data": joined, "total_bytes": len(joined),
            "image_sha256": _sha256(joined), "segment_count": len(parts),
            "verified": True}


def record_acquisition_consent(
    device_id: Any,
    *,
    authorized_by: Any,
    scope: Any,
    granted_at: Any = None,
    expires_at: Any = None,
    legal_basis: Any = None,
) -> dict[str, Any]:
    """Registra autorização para aquisição de dispositivo.

    ``scope`` é uma das escopos conhecidos (device, account, network,
    files) ou uma lista deles. Sem ``expires_at``, a autorização não
    tem prazo registrado. Devolve o registro de consentimento com id
    único e status ``granted``. É registro administrativo: não autoriza
    por si só acesso que exija ordem judicial.
    """
    device_id = _text(device_id, "device_id")
    authorized_by = _text(authorized_by, "authorized_by")
    if isinstance(scope, str):
        scopes = [scope]
    elif isinstance(scope, Iterable) and not isinstance(scope, (bytes, Mapping)):
        scopes = list(scope)
    else:
        raise ValidationError("scope must be a string or a sequence of strings")
    scopes = [_text(item, "scope") for item in scopes]
    if not scopes:
        raise ValidationError("scope must not be empty")
    for item in scopes:
        if item not in CONSENT_SCOPES:
            raise ValidationError(f"unknown consent scope: {item}")
    granted = _timestamp(granted_at, "granted_at")
    expires = _timestamp(expires_at, "expires_at") if expires_at is not None else None
    if expires is not None and expires <= granted:
        raise ValidationError("expires_at must be after granted_at")
    if legal_basis is not None:
        legal_basis = _text(legal_basis, "legal_basis")
    return {
        "consent_id": _new_id(),
        "device_id": device_id,
        "authorized_by": authorized_by,
        "scope": scopes,
        "legal_basis": legal_basis,
        "status": "granted",
        "granted_at": granted,
        "expires_at": expires,
    }
