"""File carving — lote D03 (grupo D).

Recuperação de arquivos e estruturas de espaço não alocado a partir
de bytes fornecidos pelo operador (imagem, dump ou trecho de disco):
JPEG, PNG, PDF, ZIP, SQLite, EVTX, hives de registro, registros
MFT, mensagens de e-mail, documentos Office, entradas de diretório
excluídas, remontagem de fragmentos, varredura de entropia,
deduplicação de achados e pontuação de confiança.

Tudo é offline e somente leitura: os bytes de entrada ficam em
memória, nada é executado, nada é escrito em disco e nenhuma rede é
acessada. As funções recebem ``bytes`` (ou ``bytearray`` /
``memoryview``) e devolvem dicts/listagens com offsets, tamanhos,
hashes SHA-256 e um sinalizador ``complete`` quando o fim do objeto
foi localizado.

Limitação LGPD: este módulo só processa bytes já coletados pelo
próprio operador em hosts sob sua responsabilidade. O conteúdo
recuperado pode conter dados pessoais do próprio host; nada aqui
busca dados de terceiros, nada sai do host e nada serve para doxxing.
"""

from __future__ import annotations

import hashlib
import math
import re
from typing import Any

from ..errors import ValidationError

_MAX_BYTES = 64 * 1024 * 1024
_MAX_HITS = 4096
_MAX_FRAGMENTS = 1024

_JPEG_SOI = b"\xff\xd8\xff"
_JPEG_EOI = b"\xff\xd9"
_PNG_SIG = b"\x89PNG\r\n\x1a\n"
_PDF_SIG = b"%PDF-"
_ZIP_LOCAL = b"PK\x03\x04"
_ZIP_EOCD = b"PK\x05\x06"
_SQLITE_SIG = b"SQLite format 3\x00"
_EVTX_SIG = b"ElfChnk\x00"
_REGF_SIG = b"regf"
_MFT_SIG = b"FILE"
_OLE_SIG = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"

_KNOWN_TYPES = {
    "jpeg", "png", "pdf", "zip", "sqlite", "evtx", "registry_hive",
    "mft_record", "email", "office", "directory_entry",
}


def _require_bytes(data: Any, what: str) -> bytes:
    """Valida que a entrada são bytes dentro do limite."""
    if isinstance(data, (bytearray, memoryview)):
        data = bytes(data)
    if not isinstance(data, bytes):
        raise ValidationError(f"{what} precisa ser bytes")
    if len(data) > _MAX_BYTES:
        raise ValidationError(f"{what} excede o limite de {_MAX_BYTES} bytes")
    return data


def _find_all(data: bytes, signature: bytes, start: int = 0):
    """Gera todos os offsets de ``signature`` em ``data``."""
    pos = start
    while True:
        pos = data.find(signature, pos)
        if pos < 0:
            return
        yield pos
        pos += max(1, len(signature))


def _sha256(chunk: bytes) -> str:
    """SHA-256 hexadecimal de um trecho de bytes."""
    return hashlib.sha256(chunk).hexdigest()


def _hit(kind: str, offset: int, end: int, complete: bool,
         data: bytes, **extra: Any) -> dict[str, Any]:
    """Monta o dict canônico de um achado de carving."""
    carved = data[offset:end]
    hit: dict[str, Any] = {
        "type": kind,
        "offset": offset,
        "end_offset": end,
        "size_bytes": len(carved),
        "sha256": _sha256(carved),
        "complete": complete,
    }
    hit.update(extra)
    return hit


def _check_hits(hits: list[dict[str, Any]]) -> None:
    """Recusa listas de achados acima do limite."""
    if len(hits) > _MAX_HITS:
        raise ValidationError(f"achados excedem o limite de {_MAX_HITS}")


# ---------------------------------------------------------------------------
# Formatos de arquivo


def carve_jpeg_files(data: Any, max_hits: int = _MAX_HITS) -> dict[str, Any]:
    """Recupera arquivos JPEG de espaço não alocado.

    Procura o marcador SOI (``FF D8 FF``) e corta no primeiro
    marcador EOI (``FF D9``) seguinte. Sem EOI, o achado vai até o
    fim dos bytes e ``complete`` é falso.
    """
    data = _require_bytes(data, "os bytes")
    if max_hits < 1:
        raise ValidationError("max_hits precisa ser maior que zero")
    hits: list[dict[str, Any]] = []
    for start in _find_all(data, _JPEG_SOI):
        end_marker = data.find(_JPEG_EOI, start + 3)
        if end_marker >= 0:
            end = end_marker + 2
            complete = True
        else:
            end = len(data)
            complete = False
        hits.append(_hit("jpeg", start, end, complete, data))
        if len(hits) >= max_hits:
            break
    _check_hits(hits)
    return {"hits": hits, "hit_count": len(hits)}


def carve_png_files(data: Any, max_hits: int = _MAX_HITS) -> dict[str, Any]:
    """Recupera arquivos PNG de espaço não alocado.

    Valida a assinatura de 8 bytes e percorre os chunks
    (``comprimento + tipo + dados + CRC``) até o chunk ``IEND``.
    Chunk com tipo inválido ou comprimento fora dos bytes encerra
    o achado como incompleto.
    """
    data = _require_bytes(data, "os bytes")
    if max_hits < 1:
        raise ValidationError("max_hits precisa ser maior que zero")
    hits: list[dict[str, Any]] = []
    for start in _find_all(data, _PNG_SIG):
        pos = start + len(_PNG_SIG)
        complete = False
        chunks = 0
        valid = True
        while pos + 8 <= len(data):
            length = int.from_bytes(data[pos:pos + 4], "big")
            chunk_type = data[pos + 4:pos + 8]
            if (
                len(chunk_type) != 4
                or not all(65 <= b <= 90 or 97 <= b <= 122 for b in chunk_type)
                or length > len(data)
            ):
                valid = False
                break
            chunks += 1
            end = pos + 8 + length + 4
            if end > len(data):
                valid = False
                break
            if chunk_type == b"IEND":
                pos = end
                complete = True
                break
            pos = end
        end = pos if complete or valid else len(data)
        if not complete:
            end = len(data)
        hits.append(_hit("png", start, end, complete, data,
                         chunk_count=chunks))
        if len(hits) >= max_hits:
            break
    _check_hits(hits)
    return {"hits": hits, "hit_count": len(hits)}


def carve_pdf_files(data: Any, max_hits: int = _MAX_HITS) -> dict[str, Any]:
    """Recupera PDFs de espaço não alocado.

    Procura o cabeçalho ``%PDF-`` (com a versão) e corta no
    primeiro marcador ``%%EOF`` seguinte. Sem ``%%EOF``, o achado
    vai até o fim dos bytes e ``complete`` é falso.
    """
    data = _require_bytes(data, "os bytes")
    if max_hits < 1:
        raise ValidationError("max_hits precisa ser maior que zero")
    hits: list[dict[str, Any]] = []
    for start in _find_all(data, _PDF_SIG):
        line_end = data.find(b"\n", start, start + 32)
        header = data[start:line_end if line_end >= 0 else start + 8]
        try:
            version = header[5:].decode("ascii").strip()
        except UnicodeDecodeError:
            version = ""
        eof = data.find(b"%%EOF", start + 5)
        if eof >= 0:
            end = eof + 5
            complete = True
        else:
            end = len(data)
            complete = False
        hits.append(_hit("pdf", start, end, complete, data,
                         version=version or None))
        if len(hits) >= max_hits:
            break
    _check_hits(hits)
    return {"hits": hits, "hit_count": len(hits)}


def carve_zip_archives(data: Any, max_hits: int = _MAX_HITS) -> dict[str, Any]:
    """Recupera arquivos ZIP de espaço não alocado.

    Lê o cabeçalho local (``PK\\x03\\x04``): método, tamanhos e
    nome do primeiro arquivo. O achado termina no registro EOCD
    (``PK\\x05\\x06``) quando presente — nesse caso ``complete`` é
    verdadeiro — ou no próximo cabeçalho local / fim dos bytes.
    Com o bit 3 dos flags (data descriptor), o tamanho comprimido
    do cabeçalho é zero e o fim é estimado pelo próximo marcador.
    """
    data = _require_bytes(data, "os bytes")
    if max_hits < 1:
        raise ValidationError("max_hits precisa ser maior que zero")
    hits: list[dict[str, Any]] = []
    for start in _find_all(data, _ZIP_LOCAL):
        if start + 30 > len(data):
            hits.append(_hit("zip", start, len(data), False, data,
                             first_file=None, method=None))
            continue
        flags = int.from_bytes(data[start + 6:start + 8], "little")
        method = int.from_bytes(data[start + 8:start + 10], "little")
        comp_size = int.from_bytes(data[start + 18:start + 22], "little")
        name_len = int.from_bytes(data[start + 26:start + 28], "little")
        extra_len = int.from_bytes(data[start + 28:start + 30], "little")
        name_start = start + 30
        name_end = name_start + name_len
        first_file = None
        if 0 < name_len <= 4096 and name_end <= len(data):
            first_file = data[name_start:name_end].decode("utf-8", "replace")
        data_start = name_end + extra_len
        eocd = data.find(_ZIP_EOCD, data_start)
        if eocd >= 0 and eocd + 22 <= len(data):
            comment_len = int.from_bytes(data[eocd + 20:eocd + 22], "little")
            end = min(len(data), eocd + 22 + comment_len)
            complete = True
        else:
            nxt = data.find(_ZIP_LOCAL, data_start)
            if flags & 0x08 or comp_size == 0:
                end = nxt if nxt >= 0 else len(data)
            else:
                end = min(len(data), data_start + comp_size)
                if nxt >= 0 and nxt < end:
                    end = nxt
            complete = False
        hits.append(_hit("zip", start, end, complete, data,
                         first_file=first_file, method=method))
        if len(hits) >= max_hits:
            break
    _check_hits(hits)
    return {"hits": hits, "hit_count": len(hits)}


def carve_sqlite_databases(data: Any, max_hits: int = _MAX_HITS) -> dict[str, Any]:
    """Recupera bancos SQLite de espaço não alocado.

    Valida o cabeçalho ``SQLite format 3\\0`` e lê o tamanho da
    página (offset 16, ``1`` significa 65536) e o tamanho do banco
    em páginas (offset 28). O fim é o tamanho declarado quando ele
    cabe nos bytes; caso contrário o achado é incompleto.
    """
    data = _require_bytes(data, "os bytes")
    if max_hits < 1:
        raise ValidationError("max_hits precisa ser maior que zero")
    hits: list[dict[str, Any]] = []
    for start in _find_all(data, _SQLITE_SIG):
        if start + 100 > len(data):
            hits.append(_hit("sqlite", start, len(data), False, data,
                             page_size=None, page_count=None))
            continue
        raw_page_size = int.from_bytes(data[start + 16:start + 18], "big")
        page_size = 65536 if raw_page_size == 1 else raw_page_size
        page_count = int.from_bytes(data[start + 28:start + 32], "big")
        valid_page_size = page_size in (512, 1024, 2048, 4096, 8192,
                                        16384, 32768, 65536)
        declared = page_size * page_count if valid_page_size else 0
        if valid_page_size and page_count > 0 and start + declared <= len(data):
            end = start + declared
            complete = True
        else:
            end = len(data)
            complete = False
        hits.append(_hit("sqlite", start, end, complete, data,
                         page_size=page_size if valid_page_size else None,
                         page_count=page_count,
                         header_valid=valid_page_size))
        if len(hits) >= max_hits:
            break
    _check_hits(hits)
    return {"hits": hits, "hit_count": len(hits)}


def carve_evtx_records(data: Any, max_hits: int = _MAX_HITS) -> dict[str, Any]:
    """Recupera registros EVTX de espaço não alocado.

    Procura a assinatura de chunk ``ElfChnk\\0`` e lê o tamanho do
    chunk (offset 8, little-endian). Chunks válidos têm 64 KiB; o
    achado termina no fim do chunk quando ele cabe nos bytes.
    """
    data = _require_bytes(data, "os bytes")
    if max_hits < 1:
        raise ValidationError("max_hits precisa ser maior que zero")
    hits: list[dict[str, Any]] = []
    for start in _find_all(data, _EVTX_SIG):
        if start + 512 > len(data):
            hits.append(_hit("evtx", start, len(data), False, data,
                             chunk_size=None))
            continue
        chunk_size = int.from_bytes(data[start + 8:start + 12], "little")
        valid = chunk_size == 65536
        if valid and start + chunk_size <= len(data):
            end = start + chunk_size
            complete = True
        else:
            end = min(len(data), start + chunk_size) if 0 < chunk_size <= len(data) else len(data)
            complete = False
        hits.append(_hit("evtx", start, end, complete, data,
                         chunk_size=chunk_size, chunk_valid=valid))
        if len(hits) >= max_hits:
            break
    _check_hits(hits)
    return {"hits": hits, "hit_count": len(hits)}


def carve_registry_hives(data: Any, max_hits: int = _MAX_HITS) -> dict[str, Any]:
    """Recupera hives de registro de espaço não alocado.

    Procura a assinatura ``regf`` e lê os números de sequência
    primário/secundário (offsets 4 e 8). O hive é considerado
    válido quando o primeiro bloco ``hbin`` aparece no offset
    0x1000. O fim é o próximo ``regf`` ou o fim dos bytes.
    """
    data = _require_bytes(data, "os bytes")
    if max_hits < 1:
        raise ValidationError("max_hits precisa ser maior que zero")
    hits: list[dict[str, Any]] = []
    for start in _find_all(data, _REGF_SIG):
        if start + 12 > len(data):
            hits.append(_hit("registry_hive", start, len(data), False, data,
                             sequence_primary=None, sequence_secondary=None,
                             has_hbin=False))
            continue
        seq_primary = int.from_bytes(data[start + 4:start + 8], "little")
        seq_secondary = int.from_bytes(data[start + 8:start + 12], "little")
        has_hbin = data[start + 0x1000:start + 0x1004] == b"hbin"
        nxt = data.find(_REGF_SIG, start + 4)
        end = nxt if nxt >= 0 else len(data)
        hits.append(_hit("registry_hive", start, end, has_hbin, data,
                         sequence_primary=seq_primary,
                         sequence_secondary=seq_secondary,
                         sequences_match=seq_primary == seq_secondary,
                         has_hbin=has_hbin))
        if len(hits) >= max_hits:
            break
    _check_hits(hits)
    return {"hits": hits, "hit_count": len(hits)}


def carve_mft_records(data: Any, max_hits: int = _MAX_HITS) -> dict[str, Any]:
    """Recupera registros MFT de espaço não alocado.

    Procura a assinatura ``FILE`` e valida o cabeçalho do registro:
    offset do primeiro atributo (>= 38), tamanho usado <= tamanho
    alocado, alocado múltiplo de 512 e número do registro. Registros
    inválidos ainda são listados, com ``header_valid`` falso.
    """
    data = _require_bytes(data, "os bytes")
    if max_hits < 1:
        raise ValidationError("max_hits precisa ser maior que zero")
    hits: list[dict[str, Any]] = []
    for start in _find_all(data, _MFT_SIG):
        if start + 48 > len(data):
            hits.append(_hit("mft_record", start, len(data), False, data,
                             record_number=None, in_use=None,
                             header_valid=False))
            continue
        first_attr = int.from_bytes(data[start + 20:start + 22], "little")
        flags = int.from_bytes(data[start + 22:start + 24], "little")
        used = int.from_bytes(data[start + 24:start + 28], "little")
        allocated = int.from_bytes(data[start + 28:start + 32], "little")
        record_number = int.from_bytes(data[start + 44:start + 48], "little")
        valid = (
            38 <= first_attr <= 1024
            and 0 < allocated <= 1024 * 1024
            and allocated % 512 == 0
            and used <= allocated
        )
        end = start + allocated if valid else min(len(data), start + 1024)
        hits.append(_hit("mft_record", start, end, valid, data,
                         record_number=record_number,
                         in_use=bool(flags & 0x01),
                         directory=bool(flags & 0x02),
                         used_size=used,
                         allocated_size=allocated,
                         header_valid=valid))
        if len(hits) >= max_hits:
            break
    _check_hits(hits)
    return {"hits": hits, "hit_count": len(hits)}


# ---------------------------------------------------------------------------
# E-mail, Office e diretórios


_HEADER_RE = re.compile(
    rb"^(From|To|Cc|Subject|Date|Message-ID|Received):[ \t]*(.*)$",
    re.IGNORECASE | re.MULTILINE,
)
_MBOX_FROM_RE = re.compile(rb"^From [^\s]+@[^\s]+ .+$", re.MULTILINE)


def carve_email_messages(data: Any, max_hits: int = _MAX_HITS) -> dict[str, Any]:
    """Recupera mensagens de e-mail de espaço não alocado.

    Localiza blocos de cabeçalho MIME (``From:``, ``To:``,
    ``Subject:``, ``Date:``, ``Message-ID:``) no início de uma
    linha e separadores ``From <remetente> <data>`` no formato
    mbox. Cada achado traz os cabeçalhos encontrados, o offset e
    uma prévia do corpo (até 200 caracteres).
    """
    data = _require_bytes(data, "os bytes")
    if max_hits < 1:
        raise ValidationError("max_hits precisa ser maior que zero")
    starts: list[int] = []
    for match in _MBOX_FROM_RE.finditer(data):
        starts.append(match.start())
    for match in _HEADER_RE.finditer(data):
        at_start = match.start() == 0 or data[match.start() - 1:match.start()] == b"\n"
        prev_blank = match.start() == 0 or data[max(0, match.start() - 2):match.start()] in (b"\n\n", b"\r\n\r\n", b"\n")
        if at_start and prev_blank:
            starts.append(match.start())
    starts = sorted(set(starts))
    hits: list[dict[str, Any]] = []
    for i, start in enumerate(starts):
        end = starts[i + 1] if i + 1 < len(starts) else len(data)
        block = data[start:end]
        headers: dict[str, str] = {}
        for match in _HEADER_RE.finditer(block):
            key = match.group(1).decode("ascii", "replace").lower()
            if key not in headers:
                headers[key] = match.group(2).decode("utf-8", "replace").strip()
        blank = block.find(b"\n\n")
        body = block[blank + 2:blank + 202] if blank >= 0 else b""
        hits.append(_hit("email", start, end, bool(headers), data,
                         headers=headers,
                         body_preview=body.decode("utf-8", "replace").strip(),
                         mbox_separator=block.startswith(b"From ")))
        if len(hits) >= max_hits:
            break
    _check_hits(hits)
    return {"hits": hits, "hit_count": len(hits)}


def carve_office_documents(data: Any, max_hits: int = _MAX_HITS) -> dict[str, Any]:
    """Recupera documentos Office de espaço não alocado.

    Detecta OLE (assinatura ``D0 CF 11 E0 A1 B1 1A E1``, formatos
    ``.doc``/``.xls``/``.ppt`` legados) e OOXML (ZIP cujo primeiro
    arquivo é ``[Content_Types].xml``, formatos ``.docx``/``.xlsx``/
    ``.pptx``). O fim do achado OLE é o próximo marcador ou o fim
    dos bytes; o do OOXML é o fim do ZIP (EOCD, quando presente).
    """
    data = _require_bytes(data, "os bytes")
    if max_hits < 1:
        raise ValidationError("max_hits precisa ser maior que zero")
    hits: list[dict[str, Any]] = []
    for start in _find_all(data, _OLE_SIG):
        nxt = min(
            [p for p in (
                data.find(_OLE_SIG, start + 8),
                data.find(_ZIP_LOCAL, start + 8),
            ) if p >= 0] or [len(data)]
        )
        hits.append(_hit("office", start, nxt, False, data,
                         format="ole"))
    for start in _find_all(data, _ZIP_LOCAL):
        if start + 30 > len(data):
            continue
        name_len = int.from_bytes(data[start + 26:start + 28], "little")
        name_end = start + 30 + name_len
        if name_end > len(data):
            continue
        first_name = data[start + 30:name_end].decode("utf-8", "replace")
        if first_name != "[Content_Types].xml":
            continue
        eocd = data.find(_ZIP_EOCD, start + 30)
        if eocd >= 0 and eocd + 22 <= len(data):
            comment_len = int.from_bytes(data[eocd + 20:eocd + 22], "little")
            end = min(len(data), eocd + 22 + comment_len)
            complete = True
        else:
            end = len(data)
            complete = False
        hits.append(_hit("office", start, end, complete, data,
                         format="ooxml", first_file=first_name))
    hits.sort(key=lambda h: h["offset"])
    hits = hits[:max_hits]
    _check_hits(hits)
    return {"hits": hits, "hit_count": len(hits)}


_FAT_NAME_CHARS = set(
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
    b"!#$%&'()-@^_`{}~ "
)


def carve_deleted_directories(data: Any, max_hits: int = _MAX_HITS) -> dict[str, Any]:
    """Recupera entradas de diretório excluídas.

    Varre entradas FAT de 32 bytes: nome 8.3 com caracteres
    válidos, atributo plausível (diretório, arquivo, volume ou
    LFN) e primeiro byte ``0xE5`` (excluída) ou válido (ativa).
    Entradas excluídas perdem o primeiro caractere do nome, que é
    relatado como ``?``. Devolve nome, atributo, cluster inicial
    e tamanho.
    """
    data = _require_bytes(data, "os bytes")
    if max_hits < 1:
        raise ValidationError("max_hits precisa ser maior que zero")
    hits: list[dict[str, Any]] = []
    for offset in range(0, max(0, len(data) - 31)):
        entry = data[offset:offset + 32]
        first = entry[0]
        if first == 0x00:
            continue
        deleted = first == 0xE5
        if not deleted and first not in _FAT_NAME_CHARS and first != 0x05:
            continue
        attr = entry[11]
        if attr == 0x0F:
            kind = "lfn"
        elif attr & 0x10:
            kind = "directory"
        elif attr & 0x3F in (0x01, 0x02, 0x04, 0x20, 0x22, 0x21):
            kind = "file"
        elif attr == 0x08:
            kind = "volume"
        else:
            continue
        name_raw = entry[1:11] if deleted else entry[0:11]
        if not all(b in _FAT_NAME_CHARS for b in name_raw):
            continue
        name = name_raw.decode("ascii", "replace")
        if deleted:
            # O primeiro byte do nome foi perdido (0xE5): restam 7
            # caracteres da base + 3 da extensão.
            base = name[:7].rstrip()
            ext = name[7:].rstrip()
            display = "?" + base
        else:
            base = name[:8].rstrip()
            ext = name[8:].rstrip()
            display = base
        if ext:
            display = f"{display}.{ext}"
        cluster = int.from_bytes(entry[26:28], "little")
        size = int.from_bytes(entry[28:32], "little")
        hits.append({
            "type": "directory_entry",
            "offset": offset,
            "size_bytes": 32,
            "name": display,
            "deleted": deleted,
            "attribute": attr,
            "kind": kind,
            "cluster": cluster,
            "file_size": size,
        })
        if len(hits) >= max_hits:
            break
    _check_hits(hits)
    return {"hits": hits, "hit_count": len(hits)}


# ---------------------------------------------------------------------------
# Fragmentos, entropia e pontuação


def carve_fragment_reassembly(fragments: Any,
                              min_overlap: int = 8) -> dict[str, Any]:
    """Remonta fragmentos de arquivos recuperados.

    Aceita uma lista de fragmentos (``bytes`` ou dicts com
    ``data`` e, opcionalmente, ``offset``). Com offsets, os
    fragmentos são posicionados e as lacunas e sobreposições são
    relatadas (lacunas preenchidas com zeros). Sem offsets, os
    fragmentos são fundidos pela maior sobreposição
    sufixo-prefixo (>= ``min_overlap``). Devolve os bytes
    remontados, quantos fragmentos foram usados e se a remontagem
    está completa.
    """
    if not isinstance(fragments, (list, tuple)):
        raise ValidationError("fragments precisa ser uma lista")
    if len(fragments) > _MAX_FRAGMENTS:
        raise ValidationError(f"fragments excede o limite de {_MAX_FRAGMENTS}")
    if min_overlap < 1:
        raise ValidationError("min_overlap precisa ser maior que zero")
    parsed: list[dict[str, Any]] = []
    for item in fragments:
        if isinstance(item, (bytes, bytearray, memoryview)):
            parsed.append({"data": bytes(item), "offset": None})
        elif isinstance(item, dict) and isinstance(
                item.get("data"), (bytes, bytearray, memoryview)):
            offset = item.get("offset")
            if offset is not None and not isinstance(offset, int):
                raise ValidationError("offset do fragmento precisa ser inteiro")
            parsed.append({"data": bytes(item["data"]), "offset": offset})
        else:
            raise ValidationError("cada fragmento precisa ser bytes ou dict com data")
    parsed = [p for p in parsed if p["data"]]
    if not parsed:
        return {"assembled": b"", "assembled_size": 0, "fragments_used": 0,
                "fragments_total": len(fragments), "gaps": [],
                "overlaps": [], "complete": True}
    if all(p["offset"] is not None for p in parsed):
        ordered = sorted(parsed, key=lambda p: p["offset"])
        start = ordered[0]["offset"]
        end = max(p["offset"] + len(p["data"]) for p in ordered)
        assembled = bytearray(b"\x00" * (end - start))
        gaps: list[dict[str, int]] = []
        overlaps: list[dict[str, int]] = []
        cursor = start
        for frag in ordered:
            off = frag["offset"]
            if off > cursor:
                gaps.append({"offset": cursor, "size_bytes": off - cursor})
            elif off < cursor:
                overlaps.append({"offset": off,
                                 "size_bytes": cursor - off})
            assembled[off - start:off - start + len(frag["data"])] = frag["data"]
            cursor = max(cursor, off + len(frag["data"]))
        return {"assembled": bytes(assembled), "assembled_size": len(assembled),
                "fragments_used": len(ordered),
                "fragments_total": len(fragments), "gaps": gaps,
                "overlaps": overlaps, "complete": not gaps}
    chunks = [(p["data"], i) for i, p in enumerate(parsed)]
    merged: list[bytes] = []
    remaining = list(chunks)
    while remaining:
        best: tuple[int, int, int] | None = None
        for i, (left, _li) in enumerate(remaining):
            for j, (right, _rj) in enumerate(remaining):
                if i == j:
                    continue
                max_len = min(len(left), len(right))
                for size in range(max_len, min_overlap - 1, -1):
                    if left[-size:] == right[:size]:
                        if best is None or size > best[0]:
                            best = (size, i, j)
                        break
        if best is None:
            # Sem encaixe: tira o fragmento de menor índice original,
            # preservando a ordem de entrada no resultado.
            idx = min(range(len(remaining)),
                      key=lambda k: remaining[k][1])
            merged.append(remaining.pop(idx)[0])
            continue
        size, i, j = best
        combined = remaining[i][0] + remaining[j][0][size:]
        first_idx = min(remaining[i][1], remaining[j][1])
        for idx in sorted((i, j), reverse=True):
            remaining.pop(idx)
        remaining.append((combined, first_idx))
    assembled = b"".join(merged)
    return {"assembled": assembled, "assembled_size": len(assembled),
            "fragments_used": len(parsed),
            "fragments_total": len(fragments),
            "gaps": [], "overlaps": [],
            "complete": len(merged) == 1}


def _shannon_entropy(chunk: bytes) -> float:
    """Entropia de Shannon (bits por byte) de um trecho."""
    if not chunk:
        return 0.0
    counts = [0] * 256
    for byte in chunk:
        counts[byte] += 1
    entropy = 0.0
    size = len(chunk)
    for count in counts:
        if count:
            p = count / size
            entropy -= p * math.log2(p)
    return entropy


def carve_entropy_scan(data: Any, window_size: int = 512,
                       step: int | None = None,
                       threshold: float = 7.5) -> dict[str, Any]:
    """Varre entropia para localizar dados comprimidos/criptografados.

    Calcula a entropia de Shannon em janelas deslizantes
    (``window_size`` bytes, passo ``step``) e agrupa as janelas
    com entropia >= ``threshold`` em regiões contíguas. Texto e
    estruturas conhecidas ficam abaixo de ~5 bits/byte; dados
    comprimidos ou criptografados ficam perto de 8.
    """
    data = _require_bytes(data, "os bytes")
    if window_size < 16:
        raise ValidationError("window_size precisa ser de ao menos 16 bytes")
    if step is None:
        step = window_size
    if step < 1:
        raise ValidationError("step precisa ser maior que zero")
    if not 0.0 <= threshold <= 8.0:
        raise ValidationError("threshold precisa estar entre 0 e 8")
    regions: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    for start in range(0, max(1, len(data) - window_size + 1), step):
        entropy = _shannon_entropy(data[start:start + window_size])
        if entropy >= threshold:
            if current is not None and start <= current["end_offset"]:
                current["end_offset"] = start + window_size
                current["size_bytes"] = current["end_offset"] - current["offset"]
                current["max_entropy"] = max(current["max_entropy"], entropy)
                current["window_count"] += 1
            else:
                if current is not None:
                    regions.append(current)
                current = {"offset": start, "end_offset": start + window_size,
                           "size_bytes": window_size, "max_entropy": entropy,
                           "window_count": 1}
    if current is not None:
        regions.append(current)
    return {"regions": regions, "region_count": len(regions),
            "window_size": window_size, "threshold": threshold}


def carve_deduplicate_hits(hits: Any) -> dict[str, Any]:
    """Remove duplicatas de achados de carving.

    Dois achados são o mesmo quando têm o mesmo ``sha256`` (se
    presente) ou o mesmo ``type`` + ``offset`` + ``size_bytes``.
    Mantém a primeira ocorrência de cada grupo e relata quantas
    duplicatas foram removidas.
    """
    if not isinstance(hits, (list, tuple)):
        raise ValidationError("hits precisa ser uma lista")
    if len(hits) > _MAX_HITS:
        raise ValidationError(f"hits excede o limite de {_MAX_HITS}")
    seen: set[Any] = set()
    unique: list[dict[str, Any]] = []
    duplicates = 0
    for hit in hits:
        if not isinstance(hit, dict):
            raise ValidationError("cada achado precisa ser um dicionário")
        key = hit.get("sha256")
        if not key:
            key = (hit.get("type"), hit.get("offset"), hit.get("size_bytes"))
        if key in seen:
            duplicates += 1
            continue
        seen.add(key)
        unique.append(hit)
    return {"hits": unique, "hit_count": len(unique),
            "duplicates_removed": duplicates}


def carve_confidence_score(hit: Any) -> dict[str, Any]:
    """Pontua confiança de cada achado de carving.

    Pontuação de 0 a 100 a partir de sinais de validação: tipo
    conhecido (+10), offset válido (+10), tamanho plausível
    (+15), fim localizado / ``complete`` (+40), hash presente
    (+10) e validação estrutural do formato (+15, quando o
    achado traz ``header_valid``/``chunk_valid``/``has_hbin``
    verdadeiro). >= 80 é ``alta``, >= 50 é ``média``.
    """
    if not isinstance(hit, dict):
        raise ValidationError("hit precisa ser um dicionário")
    score = 0
    reasons: list[str] = []
    if hit.get("type") in _KNOWN_TYPES:
        score += 10
        reasons.append("tipo conhecido")
    offset = hit.get("offset")
    if isinstance(offset, int) and offset >= 0:
        score += 10
        reasons.append("offset válido")
    size = hit.get("size_bytes")
    if isinstance(size, int) and 0 < size <= _MAX_BYTES:
        score += 15
        reasons.append("tamanho plausível")
    if hit.get("complete"):
        score += 40
        reasons.append("início e fim localizados")
    if hit.get("sha256"):
        score += 10
        reasons.append("hash presente")
    validated = any(hit.get(key) for key in
                    ("header_valid", "chunk_valid", "has_hbin",
                     "sequences_match"))
    if validated:
        score += 15
        reasons.append("estrutura interna validada")
    score = min(100, score)
    level = "alta" if score >= 80 else "média" if score >= 50 else "baixa"
    return {"score": score, "level": level, "reasons": reasons}


__all__ = [
    "carve_jpeg_files",
    "carve_png_files",
    "carve_pdf_files",
    "carve_zip_archives",
    "carve_sqlite_databases",
    "carve_evtx_records",
    "carve_registry_hives",
    "carve_mft_records",
    "carve_email_messages",
    "carve_office_documents",
    "carve_deleted_directories",
    "carve_fragment_reassembly",
    "carve_entropy_scan",
    "carve_deduplicate_hits",
    "carve_confidence_score",
]
