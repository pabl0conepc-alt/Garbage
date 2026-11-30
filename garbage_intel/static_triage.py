"""Triagem estática e documental de amostras suspeitas (área 17, G-0804..G-0817).

Este módulo complementa :mod:`garbage_intel.capa_import` (G-0801..G-0803) e
:mod:`garbage_intel.modules.fuzzy_hash` (G-0810) sem alterar nenhuma API
pública. Ele **nunca** executa, descompacta, desofusca, emula, instala ou
detona uma amostra, nunca abre conexões de rede e nunca lê arquivos do disco:
todos os dados entram como bytes fornecidos pelo operador ou como JSON já
coletado. Não há pessoas, identidades ou contas envolvidas.

Limitações compartilhadas por todas as funções:

* assinaturas de packer, regras CAPA, strings e APIs importadas são **indícios
  estruturais**, não conclusões sobre intenção ou autoria;
* metadados "públicos" são apenas o que o operador copiou para o relatório —
  nenhum download é feito;
* timestamps de cabeçalho são valores **declarados**, não datas reais de criação.

G-0801, G-0802, G-0803 e G-0810 já são cobertos por módulos existentes e não
são reimplementados aqui (veja ``docs/W3_17A.md``).

Unified offline implementations from:
- w3_17b
Bounded static-triage leads for suspicious samples (catalogue area 17).

This module covers G-0818 through G-0834.  Every entry point takes bytes that
the caller already has in memory and returns a JSON-ready dictionary of
*leads*.  Nothing here opens a file, runs a program, emulates or renders code,
extracts an archive to disk, follows a link, downloads anything or contacts a
person or an external service.

The parsers are intentionally shallow: they read declared headers, tables and
strings, stop at explicit ceilings, and describe what they could not read.
A name, high entropy or a declared field is a reason to look closer, not a
verdict about a sample.  Cryptographic signature verification and trust
decisions are deliberately out of scope for a standard-library-only module;
the signature helpers report *what is present* and leave verification to the
analyst's own, explicitly chosen policy.
- w3_17c
Static triage helpers for local files and scanner outputs (W3-17C).

This module implements ideas G-0835 to G-0850 of the catalogue: bounded,
offline inspection of local bytes and structured normalization of scanner
results. It is additive: nothing here changes an existing API, storage schema
or web surface.

Scope and non-goals
-------------------
Every function is read-only with respect to the analysed bytes. Samples are
never executed, emulated, detonated, fetched or opened by an application. No
network access is performed. Nothing here is a malware verdict: matches,
scores and scanner positions are signals that stay in separate fields. There
are no people or personal data in this module's outputs. ``store_sample`` is
the only function that writes bytes, and it does so only to an explicitly
chosen local directory with a strict size limit and private permissions.

Only the Python standard library and sibling read-only helpers are used."""

from __future__ import annotations

import base64
import binascii
import hashlib
import io
import json
import math
import os
import re
import struct
import uuid
import zipfile
import zlib

from .errors import ValidationError
from .modules import fuzzy_hash, yara_engine
from .modules.legacy_formats import CompoundFile, FormatError, analyse_iso
from .modules.x509 import parse_certificate
from collections import Counter
from collections.abc import Callable, Iterable, Mapping, Sequence
from datetime import datetime, timezone
from html.parser import HTMLParser
from typing import Any


# ---------------------------------------------------------------------------
# Limites defensivos e textos de limitation

TRIAGE_LIMITATION = (
    "Triagem estática e documental: nenhuma amostra é executada, descompactada "
    "ou baixada. Assinaturas, strings, APIs e metadados são indícios para "
    "revisão manual, não confirmação de comportamento, intenção ou autoria."
)

NO_INTENT_LIMITATION = (
    "Um marcador identificado por assinatura estática não implica intenção "
    "maliciosa: packs legítimos usam os mesmos marcadores. Nenhuma conclusão "
    "sobre intenção é inferida."
)

METADATA_LIMITATION = (
    "Metadados fornecidos pelo operador, sem acesso à rede e sem download de "
    "arquivos. Classificações externas não foram verificadas e não são "
    "conclusões sobre a amostra."
)

TIMESTAMP_LIMITATION = (
    "Timestamps são campos declarados no artefato ou no relatório. Uma "
    "anomalia é uma irregularidade estrutural explicada, não indício de "
    "manipulação dolosa nem uma data real de criação."
)

MAX_DATA_BYTES = 64 * 1024 * 1024

MAX_ITEMS = 500

MAX_STRINGS = 500

MAX_OFFSETS = 200

MAX_NAME_BYTES = 512

MAX_IMPORTS = 2000

MAX_DESCRIPTORS = 128

MAX_RESOURCE_ENTRIES = 512

MAX_RESOURCE_LEAVES = 256

MAX_VERSION_NODES = 200

MAX_TAG_COUNT = 50

MAX_SECTIONS = 96


# ---------------------------------------------------------------------------
# Utilitários pequenos e determinísticos


def _text(value: Any) -> str:
    """Texto curto e seguro; containers nunca são transformados em texto."""
    if isinstance(value, str):
        return value.strip()
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return str(value)
    return ""

def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, (list, tuple, set)):
        return list(value)
    return [value]

def _strings(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value.strip()] if value.strip() else []
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return [str(value)]
    if isinstance(value, (list, tuple, set)):
        result: list[str] = []
        for item in value:
            result.extend(_strings(item))
        return result
    if isinstance(value, dict):
        for key in ("value", "string", "text", "name", "id"):
            if key in value:
                return _strings(value[key])
    return []

def _bytes(value: Any, label: str = "data") -> bytes:
    """Aceita somente bytes-like já em memória, com teto de tamanho."""
    if not isinstance(value, (bytes, bytearray, memoryview)):
        raise ValidationError(f"{label} must be bytes-like")
    payload = bytes(value)
    if len(payload) > MAX_DATA_BYTES:
        raise ValidationError(f"{label} exceeds the {MAX_DATA_BYTES} byte triage limit")
    return payload

def _document(value: Any, label: str) -> dict[str, Any] | list[Any]:
    if isinstance(value, (str, bytes, bytearray)):
        try:
            value = json.loads(value)
        except (ValueError, UnicodeDecodeError) as exc:
            raise ValidationError(f"invalid {label} JSON: {exc}") from exc
    if isinstance(value, dict):
        return value
    if isinstance(value, (list, tuple)):
        return list(value)
    raise ValidationError(f"{label} must be a JSON object or list")

def _hex(offset: int) -> str:
    return f"0x{offset:x}"

def _utc(epoch: int) -> str | None:
    try:
        return datetime.fromtimestamp(epoch, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OverflowError, OSError, ValueError):
        return None

def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()



# ---------------------------------------------------------------------------
# G-0804 / G-0805 — floss e classificação de strings


def _offsets(value: Any) -> list[int]:
    """Normaliza offsets textuais (decimais ou ``0x...``) e inteiros."""
    found: set[int] = set()
    for item in _as_list(value):
        if isinstance(item, bool):
            continue
        if isinstance(item, int):
            found.add(item)
            continue
        raw = _text(item)
        if not raw:
            continue
        try:
            found.add(int(raw, 16) if raw.lower().startswith("0x") else int(raw, 10))
        except ValueError:
            continue
    return sorted(found)[:MAX_OFFSETS]

def _flatten_strings(value: Any, depth: int = 0,
                     truncated: list[bool] | None = None) -> list[Any]:
    """Coleta entradas de strings de um JSON floss sem decodificar nada.

    ``truncated`` registra quando um limite de itens foi aplicado, para que o
    relatório final avise em vez de esconder a perda de dados.
    """
    if depth > 5:
        return []
    if isinstance(value, list):
        result: list[Any] = []
        if len(value) > MAX_STRINGS and truncated is not None:
            truncated[0] = True
        for item in value[:MAX_STRINGS]:
            result.extend(_flatten_strings(item, depth + 1, truncated))
        return result
    if isinstance(value, dict):
        if any(key in value for key in ("value", "string", "text")):
            return [value]
        result: list[Any] = []
        for key in ("strings", "extracted", "decoded", "ascii", "utf16", "utf8", "result"):
            if key in value:
                result.extend(_flatten_strings(value[key], depth + 1, truncated))
        if result:
            return result
        # Dicionário simples de categoria -> lista de entradas.
        for item in value.values():
            result.extend(_flatten_strings(item, depth + 1, truncated))
        if len(result) > MAX_STRINGS and truncated is not None:
            truncated[0] = True
        return result[:MAX_STRINGS]
    return []

def import_floss_json(data: Any) -> dict[str, Any]:
    """G-0804: Importa um relatório floss fornecido pelo operador, sem rodar o floss.

    Strings e offsets são lidos do JSON. Quando o relatório não informa um
    offset, a lista fica vazia — nenhum offset é inventado.
    """
    document = _document(data, "floss")
    warnings: list[str] = []
    truncated: list[bool] = [False]
    raw_items = _flatten_strings(document, truncated=truncated)
    if len(raw_items) > MAX_STRINGS:
        truncated[0] = True
    if truncated[0]:
        warnings.append(f"strings truncadas a {MAX_STRINGS} itens")
    strings: list[dict[str, Any]] = []
    for raw in raw_items[:MAX_STRINGS]:
        if not isinstance(raw, dict):
            value = _text(raw)
            entry: dict[str, Any] = {
                "value": value,
                "length": len(value),
                "offsets": [],
                "encoding": "",
                "source": "",
            }
        else:
            value = _text(raw.get("value") or raw.get("string") or raw.get("text"))
            entry = {
                "value": value,
                "length": len(value),
                "offsets": [
                    {"raw": offset, "hex": _hex(offset)}
                    for offset in _offsets(
                        raw.get("offset") if "offset" in raw else raw.get("address")
                    )
                ],
                "encoding": _text(raw.get("encoding") or raw.get("type")),
                "source": _text(raw.get("source") or raw.get("origin") or raw.get("section")),
            }
        if not value:
            warnings.append("string vazia ignorada")
            continue
        strings.append(entry)
    return {
        "tool": "floss",
        "strings": strings,
        "total": len(strings),
        "warnings": warnings,
        "limitation": TRIAGE_LIMITATION,
    }

def associate_offsets_with_sections(
    imported: dict[str, Any], sections: Any
) -> dict[str, Any]:
    """G-0804: Rotula offsets do floss com seções declaradas pelo analista.

    ``sections`` é uma lista de ``{"name", "start", "end"}`` (inteiros ou
    ``0x...``). Nenhum arquivo é lido; apenas os números fornecidos são
    comparados.
    """
    if not isinstance(imported, dict) or not isinstance(sections, (list, tuple)):
        raise ValidationError("imported report and a section list are required")
    ranges: list[tuple[str, int, int]] = []
    for raw in sections[:MAX_ITEMS]:
        if not isinstance(raw, dict):
            continue
        start_list = _offsets(raw.get("start"))
        end_list = _offsets(raw.get("end"))
        if start_list and end_list:
            ranges.append((_text(raw.get("name")) or "section", start_list[0], end_list[0]))

    items: list[dict[str, Any]] = []
    for string in _as_list(imported.get("strings")):
        if not isinstance(string, dict):
            continue
        row = dict(string)
        labels: list[str] = []
        for item in _as_list(string.get("offsets")):
            offset = item.get("raw") if isinstance(item, dict) else None
            if not isinstance(offset, int):
                continue
            for name, start, end in ranges:
                if start <= offset < end:
                    labels.append(name)
                    break
        row["sections"] = sorted(set(labels))
        items.append(row)
    return {
        "strings": items,
        "total": len(items),
        "sections_checked": len(ranges),
        "limitation": TRIAGE_LIMITATION,
    }

_HEX_RE = re.compile(r"^(?:0[xX])?[0-9A-Fa-f]{8,}$")

_BASE64_RE = re.compile(r"^[A-Za-z0-9+/]+={0,2}$")

_ENCODING_ALIASES = {
    "ascii": "ascii",
    "utf8": "utf-8",
    "utf-8": "utf-8",
    "utf16le": "utf-16le",
    "utf-16le": "utf-16le",
    "utf16": "utf-16le",
    "utf-16": "utf-16le",
    "wide": "utf-16le",
    "unicode": "utf-16le",
    "hex": "hex",
    "base64": "base64",
}

def _classify_one(raw: Any) -> dict[str, Any]:
    declared = ""
    if isinstance(raw, dict):
        value = _text(raw.get("value") or raw.get("string") or raw.get("text"))
        declared = _text(raw.get("encoding") or raw.get("type"))
        # Offsets são preservados, mas nunca usados para ler bytes da amostra.
        offsets = raw.get("offsets")
    else:
        value = _text(raw)
        offsets = None
    if declared:
        category = _ENCODING_ALIASES.get(declared.casefold(), f"declared:{declared[:40]}")
        basis = "declared"
    elif not value:
        category, basis = "empty", "detected"
    elif re.fullmatch(r"[\x20-\x7e]+", value):
        if _HEX_RE.fullmatch(value):
            category = "hex"
        elif len(value) >= 8 and _BASE64_RE.fullmatch(value) and len(value) % 4 == 0:
            category = "base64"
        else:
            category = "ascii"
        basis = "detected"
    else:
        category, basis = "non_ascii_text", "detected"
    return {
        "value": value,
        "encoding": category,
        "basis": basis,
        "decode_attempted": False,
        "offsets_preserved": bool(offsets),
    }

def classify_strings(items: Any) -> dict[str, Any]:
    """G-0805: Classifica strings **textuais** pela codificação identificada.

    A função só aceita texto (ou o resultado de :func:`import_floss_json`).
    bytes são rejeitados: decodificar um payload executável não é uma operação
    de triagem documental. Nenhuma decodificação é tentada.
    """
    if isinstance(items, bytes):
        raise ValidationError("raw bytes are not accepted; supply the strings from a report")
    if isinstance(items, dict) and "strings" in items:
        raw_items = _as_list(items["strings"])
    else:
        raw_items = _as_list(items)
    classified = [_classify_one(item) for item in raw_items[:MAX_ITEMS]]
    groups: dict[str, list[str]] = {}
    for item in classified:
        groups.setdefault(item["encoding"], []).append(item["value"])
    return {
        "items": classified,
        "groups": {key: groups[key] for key in sorted(groups)},
        "totals": {key: len(value) for key, value in sorted(groups.items())},
        "decode_attempted": False,
        "limitation": (
            "Codificação inferida do texto ou declarada no relatório; nenhum "
            "payload executável é decodificado. " + TRIAGE_LIMITATION
        ),
    }



# ---------------------------------------------------------------------------
# G-0806 / G-0807 — marcadores de packer por assinatura estática

PACKER_SIGNATURES: tuple[dict[str, str], ...] = (
    {"name": "UPX", "marker": "UPX0"},
    {"name": "UPX", "marker": "UPX1"},
    {"name": "UPX", "marker": "UPX!"},
    {"name": "ASPack", "marker": "ASPack"},
    {"name": "ASPack", "marker": ".aspack"},
    {"name": "PECompact", "marker": "PEC2"},
    {"name": "PECompact", "marker": ".pecompact"},
    {"name": "MPRESS", "marker": ".MPRESS"},
    {"name": "Themida", "marker": "Themida"},
    {"name": "VMProtect", "marker": ".vmp0"},
    {"name": "VMProtect", "marker": "VMProtect"},
    {"name": "nSpack", "marker": ".nsp0"},
    {"name": "Petite", "marker": ".petite"},
)

def separate_packer_marker(marker: dict[str, Any]) -> dict[str, Any]:
    """G-0807: Deixa explícito que um marcador identificado não é um veredito."""
    if not isinstance(marker, dict):
        raise ValidationError("marker must be an object")
    return {
        "name": _text(marker.get("name")),
        "marker": _text(marker.get("marker")),
        "offsets": list(marker.get("offsets") or []),
        "intent": None,
        "intent_inference": "not_inferred",
        "is_confirmation": False,
        "explanation": NO_INTENT_LIMITATION,
    }

def detect_packer_markers(data: Any) -> dict[str, Any]:
    """G-0806: Procura marcadores de packer conhecidos em bytes já fornecidos.

    É uma busca de assinatura: não há extração, descompactação, desofuscação
    nem execução. Marcadores sobrepostos ou repetidos são agrupados por nome.
    """
    payload = _bytes(data)
    grouped: dict[str, dict[str, Any]] = {}
    for signature in PACKER_SIGNATURES:
        needle = signature["marker"].encode("ascii")
        offsets: list[int] = []
        position = payload.find(needle)
        while position >= 0 and len(offsets) < MAX_OFFSETS:
            offsets.append(position)
            position = payload.find(needle, position + len(needle))
        if not offsets:
            continue
        key = f"{signature['name']}:{signature['marker']}"
        previous = grouped.setdefault(
            key,
            {"name": signature["name"], "marker": signature["marker"], "offsets": []},
        )
        previous["offsets"] = sorted(set(previous["offsets"] + offsets))[:MAX_OFFSETS]

    markers = [separate_packer_marker(grouped[key]) for key in sorted(grouped)]
    return {
        "markers": markers,
        "total": len(markers),
        "intent": "not_inferred",
        "is_confirmation": False,
        "checked_signatures": len(PACKER_SIGNATURES),
        "limitation": NO_INTENT_LIMITATION + " " + TRIAGE_LIMITATION,
    }



# ---------------------------------------------------------------------------
# G-0808 / G-0809 — metadados externos fornecidos pelo operador (sem rede)

_HASH_LENGTHS = {"md5": 32, "sha1": 40, "sha256": 64}

def _entry_metadata(raw: Any, source: str, warnings: list[str]) -> dict[str, Any] | None:
    if not isinstance(raw, dict):
        warnings.append("entrada ignorada: objeto esperado")
        return None
    reference = _text(raw.get("reference"))
    if not reference:
        raise ValidationError("cada entrada precisa de uma reference fornecida pelo operador")
    entry: dict[str, Any] = {
        "source": _text(raw.get("source")) or source,
        "reference": reference,
        "family": _text(raw.get("family") or raw.get("signature") or raw.get("malware")),
        "file_type": _text(raw.get("file_type") or raw.get("filetype")),
        "first_seen": _text(raw.get("first_seen")),
        "last_seen": _text(raw.get("last_seen")),
        "classification": _text(raw.get("classification") or raw.get("verdict")),
        "hashes": {},
        "tags": [],
    }
    for name, length in _HASH_LENGTHS.items():
        value = _text(raw.get(name)).lower()
        if not value:
            continue
        if re.fullmatch(rf"[0-9a-f]{{{length}}}", value):
            entry["hashes"][name] = value
        else:
            warnings.append(f"hash {name} inválido ignorado em '{reference}'")
    tags: list[str] = []
    for tag in _strings(raw.get("tags") or raw.get("tag"))[:MAX_TAG_COUNT]:
        if tag and tag not in tags:
            tags.append(tag)
    entry["tags"] = tags
    entry["network_access"] = False
    entry["downloaded"] = False
    entry["is_confirmation"] = False
    return entry

def _import_sample_metadata(data: Any, default_source: str) -> dict[str, Any]:
    document = _document(data, "sample metadata")
    raw_entries = document if isinstance(document, list) else _as_list(
        document.get("entries") or document.get("samples") or document
    )
    if len(raw_entries) > MAX_ITEMS:
        raw_entries = raw_entries[:MAX_ITEMS]
    warnings: list[str] = []
    entries: list[dict[str, Any]] = []
    for raw in raw_entries:
        entry = _entry_metadata(raw, default_source, warnings)
        if entry is not None:
            entries.append(entry)
    if not entries:
        raise ValidationError("no usable sample metadata entry with a reference")
    return {
        "source": default_source,
        "entries": entries,
        "total": len(entries),
        "network_access": False,
        "downloaded": False,
        "is_confirmation": False,
        "warnings": warnings,
        "limitation": METADATA_LIMITATION,
    }

def import_malwarebazaar_metadata(data: Any) -> dict[str, Any]:
    """G-0808: Importa metadados do MalwareBazaar **copiados pelo operador**.

    A entrada precisa conter ``reference``: sem essa referência fornecida,
    nada é importado. Nenhuma consulta, download ou resolução de URL é
    realizada.
    """
    result = _import_sample_metadata(data, "MalwareBazaar")
    result["limitation"] = (
        "Metadados do MalwareBazaar fornecidos pelo operador; nenhuma consulta "
        "ou download foi feito. " + METADATA_LIMITATION
    )
    return result

def import_public_sample_metadata(data: Any) -> dict[str, Any]:
    """G-0809: Importa metadados públicos de amostras já presentes no relatório.

    Aceita qualquer fonte declarada no campo ``source``; a ausência dele usa
    ``public-sample-source``. Arquivos nunca são baixados automaticamente.
    """
    result = _import_sample_metadata(data, "public-sample-source")
    result["limitation"] = (
        "Metadados públicos transcriptos pelo operador; nenhum arquivo é "
        "baixado e nenhuma fonte é contatada. " + METADATA_LIMITATION
    )
    return result



# ---------------------------------------------------------------------------
# G-0811 — distância aproximada com limites e parâmetros explícitos


def _digest_pair(value: Any) -> tuple[str | None, str | None]:
    if isinstance(value, dict):
        return (
            _text(value.get("tlsh")) or None,
            _text(value.get("ssdeep")) or None,
        )
    text = _text(value)
    if not text:
        return None, None
    return (None, text) if ":" in text else (text, None)

def fuzzy_distance_report(left: Any, right: Any, *, tlsh_max_distance: int = 50,
                          ssdeep_min_score: int = 1) -> dict[str, Any]:
    """G-0811: Exibe distâncias TLSH/ssdeep com limites, parâmetros e ressalvas.

    Reusa :mod:`garbage_intel.modules.fuzzy_hash` (sem reimplementar os
    algoritmos). Digests inválidos viram ``error`` em vez de quebrar o
    relatório. Similaridade de bytes não implica mesma família ou intenção.
    """
    tlsh_max_distance = max(0, min(300, int(tlsh_max_distance)))
    ssdeep_min_score = max(0, min(100, int(ssdeep_min_score)))
    left_tlsh, left_ssdeep = _digest_pair(left)
    right_tlsh, right_ssdeep = _digest_pair(right)

    def compare(value_a: str | None, value_b: str | None, kind: str) -> dict[str, Any]:
        if not value_a or not value_b:
            return {"available": False, "value": None, "reason": "missing-digest"}
        function = fuzzy_hash.tlsh_distance if kind == "tlsh" else fuzzy_hash.ssdeep_compare
        try:
            return {"available": True, "value": int(function(value_a, value_b))}
        except (ValueError, TypeError) as exc:
            return {"available": False, "value": None, "error": str(exc)[:200]}

    tlsh = compare(left_tlsh, right_tlsh, "tlsh")
    ssdeep = compare(left_ssdeep, right_ssdeep, "ssdeep")
    return {
        "tlsh": tlsh,
        "ssdeep": ssdeep,
        "close": {
            "tlsh": tlsh["value"] is not None and tlsh["value"] <= tlsh_max_distance,
            "ssdeep": ssdeep["value"] is not None and ssdeep["value"] >= ssdeep_min_score,
        },
        "limits": {
            "tlsh_max_distance": tlsh_max_distance,
            "ssdeep_min_score": ssdeep_min_score,
            "tlsh_min_input_bytes": fuzzy_hash.TLSH_MIN_LENGTH,
            "max_digest_chars": fuzzy_hash.MAX_DIGEST_CHARS,
            "max_input_bytes": fuzzy_hash.MAX_INPUT_BYTES,
        },
        "parameters": {
            "engine": "garbage_intel.modules.fuzzy_hash",
            "tlsh_digests_supplied": bool(left_tlsh and right_tlsh),
            "ssdeep_digests_supplied": bool(left_ssdeep and right_ssdeep),
            "sample_executed": False,
        },
        "limitation": (
            "Limiares são parâmetros de comparação, não classificadores de "
            "família. Bytes semelhantes podem ter origens distintas. "
            + TRIAGE_LIMITATION
        ),
    }



# ---------------------------------------------------------------------------
# G-0812 — famílias disfarçadas pela extensão, via magic bytes

MAGIC_SIGNATURES: tuple[dict[str, str], ...] = (
    {"family": "pe", "label": "PE/COFF (MZ)", "pattern": "4d5a", "offset": "0"},
    {"family": "elf", "label": "ELF", "pattern": "7f454c46", "offset": "0"},
    {"family": "macho", "label": "Mach-O 32-bit LE", "pattern": "cefaedfe", "offset": "0"},
    {"family": "macho", "label": "Mach-O 32-bit BE", "pattern": "feedface", "offset": "0"},
    {"family": "macho", "label": "Mach-O 64-bit LE", "pattern": "cffaedfe", "offset": "0"},
    {"family": "macho", "label": "Mach-O 64-bit BE", "pattern": "feedfacf", "offset": "0"},
    {"family": "fat", "label": "Mach-O fat / Java class", "pattern": "cafebabe", "offset": "0"},
    {"family": "pdf", "label": "PDF", "pattern": "255044462d", "offset": "0"},
    {"family": "zip", "label": "ZIP", "pattern": "504b0304", "offset": "0"},
    {"family": "zip", "label": "ZIP (vazio)", "pattern": "504b0506", "offset": "0"},
    {"family": "zip", "label": "ZIP (continuação)", "pattern": "504b0708", "offset": "0"},
    {"family": "png", "label": "PNG", "pattern": "89504e470d0a1a0a", "offset": "0"},
    {"family": "gif", "label": "GIF", "pattern": "474946", "offset": "0"},
    {"family": "jpeg", "label": "JPEG", "pattern": "ffd8ff", "offset": "0"},
    {"family": "bmp", "label": "BMP", "pattern": "424d", "offset": "0"},
    {"family": "rar", "label": "RAR", "pattern": "526172211a07", "offset": "0"},
    {"family": "7z", "label": "7-Zip", "pattern": "377abcaf271c", "offset": "0"},
    {"family": "gzip", "label": "gzip", "pattern": "1f8b", "offset": "0"},
    {"family": "bzip2", "label": "bzip2", "pattern": "425a68", "offset": "0"},
    {"family": "xz", "label": "xz", "pattern": "fd377a585a00", "offset": "0"},
    {"family": "tar", "label": "tar (ustar)", "pattern": "7573746172", "offset": "257"},
    {"family": "ole", "label": "OLE/CFB", "pattern": "d0cf11e0a1b11ae1", "offset": "0"},
    {"family": "sqlite", "label": "SQLite 3", "pattern": "53616c7465645f5f20666f726d6174203300", "offset": "0"},
    {"family": "wasm", "label": "WebAssembly", "pattern": "0061736d", "offset": "0"},
    {"family": "dex", "label": "DEX", "pattern": "6465780a", "offset": "0"},
)

_EXTENSION_FAMILIES: dict[str, frozenset[str]] = {
    "exe": frozenset({"pe"}),
    "dll": frozenset({"pe"}),
    "sys": frozenset({"pe"}),
    "elf": frozenset({"elf"}),
    "so": frozenset({"elf"}),
    "dylib": frozenset({"macho", "fat"}),
    "app": frozenset({"macho", "fat"}),
    "pdf": frozenset({"pdf"}),
    "zip": frozenset({"zip"}),
    "png": frozenset({"png"}),
    "gif": frozenset({"gif"}),
    "jpg": frozenset({"jpeg"}),
    "jpeg": frozenset({"jpeg"}),
    "bmp": frozenset({"bmp"}),
    "gz": frozenset({"gzip"}),
    "bz2": frozenset({"bzip2"}),
    "xz": frozenset({"xz"}),
    "rar": frozenset({"rar"}),
    "7z": frozenset({"7z"}),
    "tar": frozenset({"tar"}),
    "db": frozenset({"sqlite"}),
    "sqlite": frozenset({"sqlite"}),
    "sqlite3": frozenset({"sqlite"}),
    "wasm": frozenset({"wasm"}),
    "dex": frozenset({"dex"}),
    "bin": frozenset({"pe", "elf", "macho", "fat", "ole", "dex", "wasm"}),
}

def detect_magic_family(data: Any) -> dict[str, Any]:
    """G-0812: Identifica famílias por magic bytes em bytes fornecidos em memória."""
    payload = _bytes(data)
    detected: list[dict[str, Any]] = []
    for signature in MAGIC_SIGNATURES:
        try:
            needle = bytes.fromhex(signature["pattern"])
        except ValueError:  # pragma: no cover - tabela é constante interna
            continue
        offset = int(signature["offset"])
        if offset + len(needle) <= len(payload) and payload[offset:offset + len(needle)] == needle:
            detected.append(
                {
                    "family": signature["family"],
                    "label": signature["label"],
                    "offset": offset,
                    "offset_hex": _hex(offset),
                }
            )
    return {
        "detected": detected,
        "families": sorted({item["family"] for item in detected}),
        "is_confirmation": False,
        "limitation": (
            "Assinatura de magic bytes identifica uma família candidata pelo "
            "formato, não pelo conteúdo ou pela intenção. " + TRIAGE_LIMITATION
        ),
    }

def audit_declared_extensions(items: Any) -> dict[str, Any]:
    """G-0812: Compara extensão declarada com a família detectada em cada item.

    ``items`` é uma lista de ``{"name": str, "data": bytes}``. Nenhum caminho é
    aberto; somente os bytes e o nome fornecidos são usados.
    """
    if not isinstance(items, (list, tuple)):
        raise ValidationError("items must be a list of {name, data} objects")
    results: list[dict[str, Any]] = []
    for raw in items[:MAX_ITEMS]:
        if not isinstance(raw, dict):
            raise ValidationError("each item must be an object with name and data")
        name = _text(raw.get("name") or raw.get("filename"))
        extension = name.rsplit(".", 1)[-1].casefold() if "." in name else ""
        detected = detect_magic_family(raw.get("data"))
        expected = _EXTENSION_FAMILIES.get(extension)
        families = set(detected["families"])
        mismatch = None if expected is None else (bool(families) and not (families & expected))
        results.append(
            {
                "name": name,
                "declared_extension": extension,
                "expected_families": sorted(expected) if expected else [],
                "detected": detected["detected"],
                "families": detected["families"],
                "mismatch": mismatch,
                "is_confirmation": False,
                "limitation": detected["limitation"],
            }
        )
    return {
        "items": results,
        "mismatch_count": sum(1 for item in results if item["mismatch"] is True),
        "total": len(results),
        "limitation": TRIAGE_LIMITATION,
    }



# ---------------------------------------------------------------------------
# Leitura de cabeçalho PE (somente bytes em memória; usada por G-0813/14/16/17)


def _pe_layout(data: bytes) -> dict[str, Any]:
    if len(data) < 0x40 or data[:2] != b"MZ":
        raise ValidationError("not a PE image: missing MZ header")
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    if pe + 24 > len(data) or data[pe:pe + 4] != b"PE\0\0":
        raise ValidationError("not a PE image: missing PE signature")
    coff = pe + 4
    machine, section_count, timestamp, symbols_ptr, symbols_count, opt_size, characteristics = (
        struct.unpack_from("<HHIIIHH", data, coff)
    )
    if section_count > MAX_SECTIONS:
        raise ValidationError(f"PE has too many sections ({section_count})")
    opt = coff + 20
    if opt + 2 > len(data):
        raise ValidationError("truncated PE optional header")
    magic = struct.unpack_from("<H", data, opt)[0]
    if magic == 0x10B:
        dd_offset = 96
    elif magic == 0x20B:
        dd_offset = 112
    else:
        raise ValidationError("unsupported PE optional header magic")
    if opt + opt_size > len(data) or opt_size < dd_offset + 8 * 3:
        raise ValidationError("truncated PE data directories")

    directories: list[tuple[int, int]] = []
    count = min(struct.unpack_from("<I", data, opt + dd_offset - 4)[0], 16)
    for index in range(count):
        position = opt + dd_offset + 8 * index
        if position + 8 > opt + opt_size:
            break
        rva, size = struct.unpack_from("<II", data, position)
        directories.append((rva, size))

    sections: list[dict[str, Any]] = []
    table = opt + opt_size
    for index in range(section_count):
        position = table + 40 * index
        if position + 40 > len(data):
            break
        raw_name = data[position:position + 8].rstrip(b"\0")
        name = raw_name.decode("ascii", errors="replace")
        virtual_size, virtual_address, raw_size, raw_offset = struct.unpack_from(
            "<IIII", data, position + 8
        )
        sections.append(
            {
                "name": name,
                "virtual_size": virtual_size,
                "virtual_address": virtual_address,
                "raw_size": raw_size,
                "raw_offset": raw_offset,
            }
        )
    return {
        "machine": machine,
        "section_count": section_count,
        "timestamp": timestamp,
        "symbols_ptr": symbols_ptr,
        "symbols_count": symbols_count,
        "characteristics": characteristics,
        "optional_magic": magic,
        "directories": directories,
        "sections": sections,
    }

def _rva_to_offset(layout: dict[str, Any], rva: int) -> int | None:
    if rva <= 0:
        return None
    for section in layout["sections"]:
        start = section["virtual_address"]
        size = max(section["virtual_size"], section["raw_size"])
        if start <= rva < start + size:
            offset = section["raw_offset"] + (rva - start)
            if offset < section["raw_offset"] + section["raw_size"]:
                return offset
    return None

def _cstring(data: bytes, offset: int) -> str | None:
    if offset < 0 or offset >= len(data):
        return None
    end = data.find(b"\0", offset, min(offset + MAX_NAME_BYTES, len(data)))
    if end < 0:
        return None
    return data[offset:end].decode("ascii", errors="replace")

def _directory(layout: dict[str, Any], index: int) -> tuple[int, int]:
    directories = layout["directories"]
    return directories[index] if index < len(directories) else (0, 0)



# ---------------------------------------------------------------------------
# G-0813 — recursos PE: version information e manifest


def _resource_entries(data: bytes, base: int, relative: int, limit: int,
                      warnings: list[str]) -> list[tuple[int, int]]:
    position = base + relative
    if relative < 0 or position + 16 > min(limit, len(data)):
        warnings.append(f"diretório de recursos fora dos limites em {_hex(relative)}")
        return []
    named, identified = struct.unpack_from("<HH", data, position + 12)
    count = min(named + identified, MAX_RESOURCE_ENTRIES)
    end = min(limit, len(data))
    entries: list[tuple[int, int]] = []
    for index in range(count):
        item = position + 16 + 8 * index
        if item + 8 > end:
            warnings.append("entradas de recurso truncadas")
            break
        entries.append(struct.unpack_from("<II", data, item))
    return entries

def _resource_label(data: bytes, base: int, value: int, limit: int) -> Any:
    if not value & 0x80000000:
        return value
    position = base + (value & 0x7FFFFFFF)
    if position + 2 > min(limit, len(data)):
        return ""
    length = struct.unpack_from("<H", data, position)[0]
    raw = data[position + 2:position + 2 + length * 2]
    return raw.decode("utf-16-le", errors="replace")

def _collect_resources(data: bytes, layout: dict[str, Any],
                       warnings: list[str]) -> list[dict[str, Any]]:
    rva, size = _directory(layout, 2)
    base = _rva_to_offset(layout, rva)
    if not rva or not size or base is None:
        return []
    limit = min(len(data), base + size)
    leaves: list[dict[str, Any]] = []
    for type_name, type_offset in _resource_entries(data, base, 0, limit, warnings):
        if not type_offset & 0x80000000:
            continue
        for id_name, id_offset in _resource_entries(data, base, type_offset & 0x7FFFFFFF, limit, warnings):
            if not id_offset & 0x80000000:
                continue
            for lang_name, lang_offset in _resource_entries(
                data, base, id_offset & 0x7FFFFFFF, limit, warnings
            ):
                if lang_offset & 0x80000000 or len(leaves) >= MAX_RESOURCE_LEAVES:
                    continue
                position = base + lang_offset
                if position + 16 > limit:
                    warnings.append("entrada de dados de recurso truncada")
                    continue
                data_rva, data_size, codepage, _reserved = struct.unpack_from(
                    "<IIII", data, position
                )
                file_offset = _rva_to_offset(layout, data_rva)
                leaves.append(
                    {
                        "type": _resource_label(data, base, type_name, limit),
                        "name": _resource_label(data, base, id_name, limit),
                        "language": _resource_label(data, base, lang_name, limit),
                        "rva": data_rva,
                        "size": data_size,
                        "offset": file_offset,
                        "codepage": codepage,
                    }
                )
    return leaves

def _align4(value: int) -> int:
    return (value + 3) & ~3

def _version_node(blob: bytes, start: int, warnings: list[str], depth: int = 0) -> dict[str, Any] | None:
    if start + 6 > len(blob) or depth > 6:
        return None
    length, value_length, kind = struct.unpack_from("<HHH", blob, start)
    if length < 6 or start + length > len(blob):
        warnings.append("nó VS_VERSIONINFO com tamanho inválido")
        return None
    end = start + length
    position = start + 6
    characters: list[str] = []
    while position + 2 <= end:
        character = struct.unpack_from("<H", blob, position)[0]
        position += 2
        if character == 0:
            break
        characters.append(chr(character))
    key = "".join(characters)
    value_start = _align4(position)
    node: dict[str, Any] = {
        "length": length,
        "key": key,
        "type": kind,
        "value_length": value_length,
        "value": "",
        "value_bytes": b"",
        "children": [],
    }
    unit = 2 if kind == 1 else 1
    if value_length and value_start + value_length * unit <= end:
        chunk = blob[value_start:value_start + value_length * unit]
        if kind == 1:
            node["value"] = chunk.decode("utf-16-le", errors="replace").rstrip("\x00")
        else:
            node["value_bytes"] = chunk
    child = _align4(value_start + value_length * unit)
    seen = 0
    while child + 6 <= end and seen < MAX_VERSION_NODES:
        parsed = _version_node(blob, child, warnings, depth + 1)
        if parsed is None or parsed["length"] <= 0:
            break
        node["children"].append(parsed)
        child += parsed["length"]
        seen += 1
    return node

def _node_walk(node: dict[str, Any]):
    yield node
    for child in node.get("children", []):
        yield from _node_walk(child)

def _version_details(blob: bytes, warnings: list[str]) -> dict[str, Any] | None:
    root = _version_node(blob, 0, warnings)
    if root is None:
        return None
    nodes = list(_node_walk(root))
    fixed = next(
        (node for node in nodes if node["key"].casefold() == "vs_version_info" and len(node["value_bytes"]) >= 52),
        None,
    )
    version: dict[str, Any] = {"strings": {}, "translations": []}
    if fixed is not None and len(fixed["value_bytes"]) >= 52:
        fields = struct.unpack_from("<13I", fixed["value_bytes"], 0)
        if fields[0] == 0xFEEF04BD:
            def quad(high: int, low: int) -> str:
                return f"{high >> 16}.{high & 0xFFFF}.{low >> 16}.{low & 0xFFFF}"

            version.update(
                {
                    "signature": "0xFEEF04BD",
                    "structure_version": f"{fields[1] >> 16}.{fields[1] & 0xFFFF}",
                    "file_version": quad(fields[2], fields[3]),
                    "product_version": quad(fields[4], fields[5]),
                    "file_flags_mask": fields[6],
                    "file_flags": fields[7],
                    "file_os": fields[8],
                    "file_type": fields[9],
                    "file_subtype": fields[10],
                    "file_date_ms": fields[11],
                    "file_date_ls": fields[12],
                }
            )
        else:
            warnings.append("VS_FIXEDFILEINFO com assinatura inesperada")
    for node in nodes:
        key = node["key"]
        if key.casefold() == "translation" and node["value_bytes"]:
            data = node["value_bytes"]
            version["translations"] = [
                f"{struct.unpack_from('<H', data, index)[0]:04x}"
                f"{struct.unpack_from('<H', data, index + 2)[0]:04x}"
                for index in range(0, len(data) - 3, 4)
            ][:MAX_ITEMS]
        elif key and len(key) <= 80 and node["type"] == 1 and node["value"] and key.casefold() not in {
            "vs_version_info", "stringfileinfo", "varfileinfo", "translation"
        }:
            version["strings"].setdefault(key, node["value"][:512])
    return version

def parse_pe_resources(data: Any) -> dict[str, Any]:
    """G-0813: Lê recursos RT_VERSION (16) e RT_MANIFEST (24) de um PE em memória.

    O XML do manifest **não é analisado nem carregado**: apenas presença,
    tamanho e hash são registrados. Strings de versão são metadados declarados,
    não uma data ou identidade verificada.
    """
    payload = _bytes(data)
    layout = _pe_layout(payload)
    warnings: list[str] = []
    leaves = _collect_resources(payload, layout, warnings)
    raw_version = next(
        (leaf for leaf in leaves if leaf["type"] == 16 and leaf["size"] > 0),
        None,
    )
    version = None
    if raw_version is not None:
        if raw_version["offset"] is None or raw_version["offset"] + raw_version["size"] > len(payload):
            warnings.append("recurso de versão fora do intervalo do arquivo")
        else:
            blob = payload[raw_version["offset"]:raw_version["offset"] + raw_version["size"]]
            version = _version_details(blob, warnings)
            if version is not None:
                version.update(
                    {
                        "rva": raw_version["rva"],
                        "size": raw_version["size"],
                        "sha256": _sha256(blob),
                    }
                )

    manifests: list[dict[str, Any]] = []
    for leaf in leaves:
        if leaf["type"] != 24:
            continue
        item = {
            "name": leaf["name"],
            "language": leaf["language"],
            "rva": leaf["rva"],
            "size": leaf["size"],
            "offset": leaf["offset"],
            "sha256": None,
            "xml_loaded": False,
        }
        if leaf["offset"] is not None and leaf["offset"] + leaf["size"] <= len(payload):
            item["sha256"] = _sha256(payload[leaf["offset"]:leaf["offset"] + leaf["size"]])
        else:
            warnings.append("recurso de manifest fora do intervalo do arquivo")
        manifests.append(item)

    return {
        "format": "pe",
        "machine": _hex(layout["machine"]),
        "sections": [section["name"] for section in layout["sections"]],
        "version_info": version,
        "manifests": manifests,
        "warnings": warnings,
        "limitation": (
            "Versão e manifest são recursos declarados no binário. O XML do "
            "manifest não é carregado e nenhum valor é tratado como prova. "
            + TRIAGE_LIMITATION
        ),
    }



# ---------------------------------------------------------------------------
# G-0814 / G-0815 — metadados de compilação e anomalias de timestamp


def extract_build_metadata(data: Any) -> dict[str, Any]:
    """G-0814: Extrai metadados de build declarados, sem inferir data de criação.

    Aceita bytes de um PE ou um dicionário de metadados já coletado. O campo
    ``creation_date_inferred`` é sempre ``False``.
    """
    result: dict[str, Any] = {
        "source": "",
        "machine": "",
        "section_count": None,
        "timestamp": {"raw": None, "hex": None, "utc": None,
                      "meaning": "campo declarado; não é data real de criação"},
        "build_tool": "",
        "creation_date_inferred": False,
        "limitation": TIMESTAMP_LIMITATION,
    }
    if isinstance(data, (bytes, bytearray, memoryview)):
        layout = _pe_layout(_bytes(data))
        raw = layout["timestamp"]
        result.update(
            {
                "source": "pe-coff-header",
                "machine": _hex(layout["machine"]),
                "section_count": layout["section_count"],
            }
        )
    elif isinstance(data, dict):
        raw_value = data.get("timestamp", data.get("time_date_stamp", data.get("time_date_stamp_utc")))
        raw = raw_value if isinstance(raw_value, int) and not isinstance(raw_value, bool) else None
        if raw is None:
            text = _text(raw_value)
            try:
                raw = int(text, 0)
            except ValueError:
                raw = None
        result.update(
            {
                "source": "supplied-metadata",
                "machine": _text(data.get("machine")),
                "section_count": len(_as_list(data.get("sections"))) or None,
                "build_tool": _text(data.get("build_tool") or data.get("compiler")),
            }
        )
    else:
        raise ValidationError("build metadata must be PE bytes or a metadata object")
    result["timestamp"]["raw"] = raw
    result["timestamp"]["hex"] = _hex(raw) if raw is not None else None
    result["timestamp"]["utc"] = _utc(raw) if raw is not None else None
    return result

def _epoch(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    text = _text(value)
    if not text:
        return None
    if text.lower().startswith("0x"):
        try:
            return int(text, 16)
        except ValueError:
            return None
    if text.isdigit() or (text.startswith("-") and text[1:].isdigit()):
        return int(text, 10)
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return int(parsed.timestamp())

def analyze_timestamp_anomalies(timestamps: Any, *, as_of: Any = None) -> dict[str, Any]:
    """G-0815: Sinaliza anomalias estruturais em timestamps, com explicação.

    ``as_of`` é uma referência fornecida pelo analista (epoch ou ISO). Sem ela,
    a checagem "futuro" não é feita e isso fica registrado em
    ``checked_against_reference``. Nenhuma anomalia é chamada de maliciosa.
    """
    reference = _epoch(as_of)
    raw_items = _as_list(timestamps)
    if len(raw_items) > MAX_ITEMS:
        raw_items = raw_items[:MAX_ITEMS]
    items: list[dict[str, Any]] = []
    for raw in raw_items:
        epoch = _epoch(raw.get("timestamp", raw.get("raw")) if isinstance(raw, dict) else raw)
        anomalies: list[dict[str, str]] = []
        if epoch is None:
            anomalies.append(
                {"kind": "unparseable_timestamp",
                 "explanation": "O valor não pôde ser interpretado como epoch ou ISO; nada foi inferido."}
            )
        else:
            if epoch == 0:
                anomalies.append(
                    {"kind": "zero_timestamp",
                     "explanation": "Campo zerado: ausência de valor declarado, não uma data."}
                )
            if epoch < 315532800:  # 1980-01-01
                anomalies.append(
                    {"kind": "pre_1980",
                     "explanation": "Valor anterior a 1980; compatível com campos não inicializados ou convenções antigas."}
                )
            if epoch > 4102444800:  # 2100-01-01
                anomalies.append(
                    {"kind": "beyond_2100",
                     "explanation": "Valor posterior a 2100; pode refletir estouro ou convenção de epochs alternativa."}
                )
            if isinstance(raw, dict):
                raw_number = raw.get("raw")
                if isinstance(raw_number, int) and not 0 <= raw_number <= 0xFFFFFFFF:
                    anomalies.append(
                        {"kind": "outside_32bit",
                         "explanation": "Valor fora do intervalo de 32 bits do campo PE/COFF."}
                    )
            if reference is not None and epoch > reference:
                anomalies.append(
                    {"kind": "future_relative_to_reference",
                     "explanation": "Posterior à referência informada; pode ser diferença de relógio ou fuso, não manipulação."}
                )
        items.append(
            {
                "raw": raw if isinstance(raw, (int, str)) else raw.get("timestamp", raw.get("raw")),
                "epoch": epoch,
                "utc": _utc(epoch) if epoch is not None else None,
                "anomalies": anomalies,
            }
        )
    return {
        "items": items,
        "anomaly_count": sum(len(item["anomalies"]) for item in items),
        "reference_epoch": reference,
        "reference_utc": _utc(reference) if reference is not None else None,
        "checked_against_reference": reference is not None,
        "is_confirmation": False,
        "limitation": TIMESTAMP_LIMITATION,
    }



# ---------------------------------------------------------------------------
# G-0816 / G-0817 — importações sensíveis e subsistemas Windows


def parse_pe_imports(data: Any) -> dict[str, Any]:
    """G-0816: Lista DLLs e funções importadas de um PE em memória (somente leitura).

    Nenhuma biblioteca é carregada e nenhum endereço é chamado. Ordinais são
    mantidos como números, sem resolução para nomes.
    """
    payload = _bytes(data)
    layout = _pe_layout(payload)
    warnings: list[str] = []
    rva, size = _directory(layout, 1)
    base = _rva_to_offset(layout, rva)
    if not rva or base is None:
        return {"imports": [], "total": 0, "warnings": warnings, "limitation": TRIAGE_LIMITATION}

    stride = 8 if layout["optional_magic"] == 0x20B else 4
    mask = 0x8000000000000000 if stride == 8 else 0x80000000
    ordinal_mask = 0xFFFF
    limit = min(len(payload), base + size) if size else len(payload)
    imports: list[dict[str, Any]] = []
    function_total = 0
    for index in range(MAX_DESCRIPTORS):
        position = base + 20 * index
        if position + 20 > limit:
            warnings.append("descritor de importação truncado")
            break
        original, _stamp, _forwarder, name_rva, first_thunk = struct.unpack_from(
            "<IIIII", payload, position
        )
        if not any((original, name_rva, first_thunk)):
            break
        dll_offset = _rva_to_offset(layout, name_rva)
        dll = _cstring(payload, dll_offset) if dll_offset is not None else None
        if not dll:
            warnings.append(f"DLL ilegível no descritor {index}")
            continue
        thunk_rva = original or first_thunk
        thunk_offset = _rva_to_offset(layout, thunk_rva)
        functions: list[dict[str, Any]] = []
        seen: set[int] = set()
        cursor = 0
        while thunk_offset is not None and function_total < MAX_IMPORTS:
            position = thunk_offset + cursor * stride
            if position + stride > len(payload):
                warnings.append("tabela de thunks truncada")
                break
            value = int.from_bytes(payload[position:position + stride], "little")
            if value == 0:
                break
            if value & mask:
                ordinal = value & ordinal_mask
                key = -ordinal
                if key not in seen:
                    seen.add(key)
                    functions.append({"name": "", "ordinal": ordinal, "hint": None})
            else:
                name_offset = _rva_to_offset(layout, value)
                name = _cstring(payload, name_offset + 2) if name_offset is not None else None
                hint = None
                if name_offset is not None and name_offset + 2 <= len(payload):
                    hint = struct.unpack_from("<H", payload, name_offset)[0]
                if name:
                    key = hash((dll.casefold(), name.casefold()))
                    if key not in seen:
                        seen.add(key)
                        functions.append({"name": name, "ordinal": None, "hint": hint})
            cursor += 1
            function_total += 1
            if cursor > MAX_IMPORTS:
                break
        imports.append({"dll": dll, "functions": functions})
    return {
        "imports": imports,
        "total": sum(len(item["functions"]) for item in imports),
        "warnings": warnings,
        "limitation": (
            "Tabela de importações lida do cabeçalho; nenhuma biblioteca é "
            "carregada. " + TRIAGE_LIMITATION
        ),
    }

SENSITIVE_API_CATEGORIES: dict[str, tuple[str, ...]] = {
    "process_injection": (
        "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "NtUnmapViewOfSection",
        "QueueUserAPC", "SetThreadContext", "ReadProcessMemory",
    ),
    "process_discovery": (
        "CreateToolhelp32Snapshot", "Process32FirstW", "Process32NextW", "EnumProcesses",
        "OpenProcess", "Process32FirstA", "Process32NextA",
    ),
    "filesystem": (
        "CreateFileA", "CreateFileW", "DeleteFileA", "DeleteFileW", "CopyFileA", "CopyFileW",
        "MoveFileExW", "CreateFileMappingA", "FindFirstFileW",
    ),
    "registry": (
        "RegOpenKeyExA", "RegOpenKeyExW", "RegSetValueExA", "RegSetValueExW", "RegCreateKeyExA",
        "RegDeleteValueW", "RegQueryValueExA",
    ),
    "network": (
        "socket", "connect", "send", "recv", "WSAStartup", "InternetOpenA", "InternetOpenW",
        "InternetOpenUrlA", "HttpSendRequestA", "URLDownloadToFileA", "HttpOpenRequestA",
    ),
    "crypto": (
        "CryptEncrypt", "CryptDecrypt", "CryptGenKey", "CryptAcquireContextA", "BCryptEncrypt",
        "CryptHashData",
    ),
    "execution": (
        "WinExec", "ShellExecuteA", "ShellExecuteW", "CreateProcessA", "CreateProcessW", "system",
    ),
    "persistence": (
        "CreateServiceA", "CreateServiceW", "OpenSCManagerA", "StartServiceA", "RegSetValueExW",
    ),
    "anti_analysis": (
        "IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess",
        "GetTickCount", "OutputDebugStringA",
    ),
    "privilege": (
        "AdjustTokenPrivileges", "OpenProcessToken", "LookupPrivilegeValueA",
        "ImpersonateLoggedOnUser",
    ),
}

_API_TO_CATEGORIES: dict[str, tuple[str, ...]] = {
    name.casefold(): tuple(
        category for category, names in SENSITIVE_API_CATEGORIES.items() if name in names
    )
    for names in SENSITIVE_API_CATEGORIES.values()
    for name in names
}

def _imported_api_rows(imports: Any) -> list[dict[str, Any]]:
    if isinstance(imports, dict) and "imports" in imports:
        imports = imports["imports"]
    if isinstance(imports, dict) and "functions" in imports:
        imports = [imports]
    rows: list[dict[str, Any]] = []
    for item in _as_list(imports)[:MAX_IMPORTS]:
        if not isinstance(item, dict):
            name = _text(item)
            if name:
                rows.append({"dll": "", "name": name, "ordinal": None, "hint": None})
            continue
        dll = _text(item.get("dll") or item.get("library"))
        functions = item.get("functions") or item.get("apis")
        if functions is None:
            name = _text(item.get("name") or item.get("api"))
            if name:
                rows.append({"dll": dll, "name": name, "ordinal": None, "hint": None})
            continue
        for function in _as_list(functions)[:MAX_IMPORTS]:
            if isinstance(function, dict):
                rows.append(
                    {
                        "dll": dll,
                        "name": _text(function.get("name")),
                        "ordinal": function.get("ordinal"),
                        "hint": function.get("hint"),
                    }
                )
            else:
                rows.append({"dll": dll, "name": _text(function), "ordinal": None, "hint": None})
    return rows

def classify_sensitive_imports(imports: Any) -> dict[str, Any]:
    """G-0816: Agrupa APIs importadas por categorias documentadas.

    Aceita a saída de :func:`parse_pe_imports` ou uma lista fornecida. Cada
    entrada sensível recebe ``is_indicator_only=True``: presença de API é
    capacidade possível, não confirmação de uso.
    """
    rows = _imported_api_rows(imports)
    matches: list[dict[str, Any]] = []
    for row in rows:
        name = row["name"]
        categories = _API_TO_CATEGORIES.get(name.casefold(), ()) if name else ()
        if not categories:
            continue
        matches.append(
            {
                "name": name,
                "dll": row["dll"],
                "ordinal": row["ordinal"],
                "category": categories[0],
                "categories": list(categories),
                "is_indicator_only": True,
                "is_confirmation": False,
            }
        )
    groups: dict[str, list[str]] = {key: [] for key in SENSITIVE_API_CATEGORIES}
    for match in matches:
        for category in match["categories"]:
            groups[category].append(match["name"])
    return {
        "matches": matches,
        "groups": {key: sorted(set(value)) for key, value in groups.items() if value},
        "total": len(matches),
        "categories_documented": sorted(SENSITIVE_API_CATEGORIES),
        "limitation": (
            "Categorias documentadas por funcionalidade declarada da API. "
            "Uma API na tabela de importações não prova que foi chamada. "
            + TRIAGE_LIMITATION
        ),
    }

DLL_SUBSYSTEMS: dict[str, str] = {
    "kernel32.dll": "base_system",
    "kernelbase.dll": "base_system",
    "ntdll.dll": "native_system",
    "advapi32.dll": "security_and_registry",
    "user32.dll": "user_interface",
    "gdi32.dll": "graphics",
    "shell32.dll": "shell",
    "shlwapi.dll": "shell",
    "ole32.dll": "com",
    "oleaut32.dll": "com",
    "ws2_32.dll": "networking",
    "wsock32.dll": "networking",
    "wininet.dll": "networking",
    "winhttp.dll": "networking",
    "urlmon.dll": "networking",
    "iphlpapi.dll": "network_configuration",
    "netapi32.dll": "network_management",
    "crypt32.dll": "cryptography",
    "bcrypt.dll": "cryptography",
    "psapi.dll": "process_status",
    "toolhelp32.dll": "process_status",
    "version.dll": "version_information",
    "setupapi.dll": "setup",
    "wtsapi32.dll": "terminal_services",
    "rpcrt4.dll": "rpc",
    "userenv.dll": "environment",
    "msvcrt.dll": "c_runtime",
    "msvcp140.dll": "c_runtime",
    "vcruntime140.dll": "c_runtime",
}

def group_apis_by_subsystem(imports: Any) -> dict[str, Any]:
    """G-0817: Agrupa importações por subsistema Windows e funcionalidade declarada.

    A funcionalidade vem das categorias documentadas em
    :func:`classify_sensitive_imports`; DLLs desconhecidas ficam em
    ``ungrouped`` em vez de receber um rótulo inventado.
    """
    rows = _imported_api_rows(imports)
    sensitive = {
        (match["dll"].casefold(), match["name"].casefold()): tuple(match["categories"])
        for match in classify_sensitive_imports(rows)["matches"]
    }
    by_subsystem: dict[str, dict[str, Any]] = {}
    ungrouped: list[dict[str, Any]] = []
    for row in rows:
        dll = row["dll"]
        subsystem = DLL_SUBSYSTEMS.get(dll.casefold())
        categories = sensitive.get((dll.casefold(), row["name"].casefold()), ())
        if subsystem is None:
            ungrouped.append(
                {
                    "dll": dll,
                    "name": row["name"],
                    "declared_functionality": categories[0] if categories else None,
                    "declared_functionalities": list(categories),
                    "reason": "dll_sem_subsistema_documentado",
                }
            )
            continue
        group = by_subsystem.setdefault(
            subsystem, {"dlls": set(), "apis": [], "functionalities": set()}
        )
        group["dlls"].add(dll)
        group["apis"].append(row["name"])
        for category in categories:
            group["functionalities"].add(category)

    subsystems: dict[str, Any] = {}
    for name in sorted(by_subsystem):
        group = by_subsystem[name]
        subsystems[name] = {
            "dlls": sorted(group["dlls"]),
            "apis": sorted(set(group["apis"])),
            "declared_functionalities": sorted(group["functionalities"]),
            "count": len(set(group["apis"])),
            "is_confirmation": False,
        }
    return {
        "subsystems": subsystems,
        "ungrouped": sorted(ungrouped, key=lambda item: (item["dll"].casefold(), item["name"].casefold())),
        "subsystem_count": len(subsystems),
        "documented_dlls": len(DLL_SUBSYSTEMS),
        "limitation": (
            "Subsistema é inferido do nome da DLL e funcionalidade das "
            "categorias documentadas; não é uma classificação de comportamento. "
            + TRIAGE_LIMITATION
        ),
    }

MAX_INPUT_BYTES = 4 * 1024 * 1024

MAX_SVG_BYTES = 1024 * 1024

MAX_SECTIONS__w3_17b = 256

MAX_SYMBOLS = 400

MAX_ENTRIES = 400

MAX_OBJECTS = 300

MAX_CERTIFICATES = 60

MAX_CHAINS = 40

MAX_CHAIN_DEPTH = 8

MAX_RESOURCE_ENTRIES__w3_17b = 256

MAX_RESOURCE_DEPTH = 6

MAX_NAME = 240

MAX_STRING_BYTES = 256

MAX_SNIPPET = 500

MAX_PART_BYTES = 512 * 1024

MAX_STREAM_BYTES = 64 * 1024

MAX_DECODED_BYTES = 256 * 1024

ENTROPY_THRESHOLD = 7.2

COMMON_LIMITATIONS = (
    "Read-only inspection of the bytes supplied by the caller; nothing is executed, emulated, rendered, detonated or extracted to disk.",
    "Structural observations are leads for manual review, not proof of malicious intent or of safe behaviour.",
    "Truncated or malformed structures can hide fields that were not examined.",
)

_TRUST_POLICIES = (
    "embedded-only",
    "local-trust-anchor",
    "external-tsa",
)

_POLICY_NOTES = {
    "embedded-only": "Timestamp read only from the file; there is no external corroboration.",
    "local-trust-anchor": "A local trust anchor must be supplied explicitly by the caller; none was evaluated here.",
    "external-tsa": "An external time-stamping authority would have to be verified offline; no token was verified here.",
}

_CERT_SOURCES = ("embedded-in-sample", "local-trust-store", "user-supplied")

_NETWORK_LIBRARIES = {
    "libcurl": "HTTP client",
    "libsocket": "BSD sockets",
    "libresolv": "DNS resolution",
    "libnss_dns": "DNS resolution",
    "libnss3": "TLS (NSS)",
    "libssl": "TLS",
    "libgnutls": "TLS",
    "libwolfssl": "TLS",
    "libmbedtls": "TLS",
    "libssh": "SSH",
    "libssh2": "SSH",
    "libldap": "LDAP",
    "libpcap": "packet capture",
    "libnet": "raw network access",
    "libsmbclient": "SMB client",
}

_CRYPTO_LIBRARIES = {
    "libcrypto": "general cryptography",
    "libsodium": "general cryptography",
    "libnacl": "general cryptography",
    "libgcrypt": "general cryptography",
    "libnettle": "general cryptography",
    "libmbedcrypto": "general cryptography",
    "libtomcrypt": "general cryptography",
    "libgmp": "arbitrary-precision arithmetic",
    "libargon2": "password hashing",
    "libcrypt": "password hashing",
}

_ROUTINE_PATTERNS = (
    (
        "network",
        re.compile(
            r"^(?:socket|connect|bind|listen|accept|send|sendto|recv|recvfrom|"
            r"getaddrinfo|getnameinfo|gethostbyname\w*|gethostbyaddr\w*|"
            r"inet_pton|inet_ntop|curl_\w*|CURL\w*|SSL_\w*|ssl_\w*|"
            r"gnutls_\w*|WinHttp\w*|InternetOpen\w*|URLDownloadToFile\w*)$"
        ),
    ),
    (
        "crypto",
        re.compile(
            r"^(?:EVP_\w*|AES_\w*|RSA_\w*|SHA\d*\w*|MD5\w*|HMAC\w*|"
            r"PKCS5_\w*|RAND_bytes|sodium_\w*|gcry_\w*|mbedtls_\w*|"
            r"crypto_\w*|bcrypt\w*|argon2\w*)$"
        ),
    ),
)

_ELF_DATA_SECTIONS = frozenset(
    {".data", ".data1", ".rodata", ".rdata", ".text", ".dynstr", ".dynsym", ".got", ".plt"}
)

_PE_RESOURCE_TYPES = {
    1: "cursor", 2: "bitmap", 3: "icon", 4: "menu", 5: "dialog", 6: "string",
    7: "fontdir", 8: "font", 9: "accelerator", 10: "rcdata", 11: "messagetable",
    12: "groupcursor", 14: "groupicon", 16: "version", 17: "dlginclude",
    19: "plugplay", 20: "vxd", 21: "ani", 22: "clr", 23: "manifest",
}

_OLE_CLASSES = {
    "0002081000000000c000000000000046": "Excel workbook",
    "0002082000000000c000000000000046": "Excel worksheet",
    "000209ff00000000c000000000000046": "Word document",
    "00021b0200000000c000000000000046": "PowerPoint presentation",
    "0002ce0200000000c000000000000046": "Equation Editor object",
    "0003000c00000000c000000000000046": "OLE package",
    "0003000a00000000c000000000000046": "sound object",
    "0003000100000000c000000000000046": "linked object",
}

_NESTED_SUFFIXES = (
    ".zip", ".rar", ".7z", ".tar", ".gz", ".bz2", ".xz", ".cab", ".iso",
    ".msi", ".jar", ".apk", ".docm", ".xlsm", ".pptm",
)

_OLVEBA_KEYWORDS = (
    "AutoOpen", "Auto_Open", "Document_Open", "DocumentOpen", "Workbook_Open",
    "AutoClose", "AutoExec", "Shell", "WScript.Shell", "ShellExecute", "CreateObject",
    "GetObject", "CallByName", "URLDownloadToFile", "XMLHTTP", "WinHttp", "InternetOpen",
    "Net.WebClient", "ADODB.Stream", "SaveToFile", "CreateProcess", "VirtualAlloc",
    "CreateThread", "WriteProcessMemory", "Chr(", "ChrW(", "StrReverse", "Base64",
    "FromBase64String", "Xor", "PowerShell", "cmd.exe", "mshta", "rundll32",
    "regsvr32", "certutil", "wscript", "cscript", "Environ", "ExecuteExcel4Macro",
)

_SVG_ACTIVE_ELEMENTS = frozenset(
    {"foreignobject", "use", "image", "animate", "set", "iframe", "embed", "object"}
)

_SVG_ATTRS = frozenset(
    {"type", "href", "xlink:href", "id", "class", "src", "values", "from", "to"}
)



# ---------------------------------------------------------------------------
# Shared helpers


def _bytes__w3_17b(value: object, *, field: str = "data", max_bytes: int = MAX_INPUT_BYTES) -> bytes:
    if not isinstance(value, (bytes, bytearray, memoryview)):
        raise ValidationError(f"{field} must be bytes")
    view = memoryview(value)
    if len(view) > max_bytes:
        raise ValidationError(f"{field} exceeds the {max_bytes} byte limit")
    return bytes(view)

def _bounded_int(value: object, field: str, default: int, *, maximum: int) -> int:
    if value is None:
        return default
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValidationError(f"{field} must be a non-negative integer")
    if value > maximum:
        raise ValidationError(f"{field} must not exceed {maximum}")
    return value

def _u(data: bytes, offset: int, size: int, endian: str = "little") -> int:
    if offset < 0 or size < 1 or offset + size > len(data):
        raise ValueError("structure field outside the supplied bytes")
    return int.from_bytes(data[offset : offset + size], endian)

def _name(raw: bytes, limit: int = MAX_NAME) -> str:
    return raw.split(b"\x00", 1)[0].decode("utf-8", "replace")[:limit].strip()

def _snippet(text: str, limit: int = MAX_SNIPPET) -> str:
    return " ".join(text.split())[:limit]

def _clean(value: object, limit: int = MAX_NAME) -> str:
    return _snippet(str(value or ""), limit)

def _entropy(sample: bytes) -> float:
    if not sample:
        return 0.0
    total = len(sample)
    return -sum(
        (count / total) * math.log2(count / total) for count in Counter(sample).values()
    )

def _result(idea: str, analysis: str, **fields: Any) -> dict[str, Any]:
    result: dict[str, Any] = {
        "idea": idea,
        "analysis": analysis,
        "source": "bytes supplied by the caller",
        "execution": "none",
        "extraction": "none",
        "limitations": list(COMMON_LIMITATIONS),
    }
    result.update(fields)
    return result

def _library_role(libraries: dict[str, str], library: str) -> str:
    base = library.replace("\\", "/").split("/")[-1].lower()
    base = re.sub(r"\.so(?:\.\d+)*$", "", base)
    for prefix in sorted(libraries, key=len, reverse=True):
        if base.startswith(prefix):
            return libraries[prefix]
    return ""

def _routine_category(name: str) -> str:
    for category, pattern in _ROUTINE_PATTERNS:
        if pattern.fullmatch(name):
            return category
    return ""



# --- ELF tables -----------------------------------------------------------


def _elf(data: bytes) -> dict[str, Any] | None:
    if len(data) < 52 or data[:4] != b"\x7fELF" or data[4] not in (1, 2) or data[5] not in (1, 2):
        return None
    bits = 64 if data[4] == 2 else 32
    endian = "little" if data[5] == 1 else "big"
    word = 8 if bits == 64 else 4
    try:
        shoff = _u(data, 40, word, endian)
        shentsize = _u(data, 58, 2, endian)
        shnum = _u(data, 60, 2, endian)
        shstrndx = _u(data, 62, 2, endian)
    except ValueError:
        return None
    section_size = 64 if bits == 64 else 40
    sections: list[dict[str, Any]] = []
    notes: list[str] = []
    if shoff and shentsize >= section_size and shnum:
        if shoff + shnum * shentsize > len(data):
            notes.append("ELF section header table extends past the supplied bytes")
        names = b""
        if shstrndx < min(shnum, MAX_SECTIONS__w3_17b):
            base = shoff + shstrndx * shentsize
            if base + shentsize <= len(data):
                # The section header at e_shstrndx *describes* the string
                # table: its sh_offset/sh_size are the table's location.
                name_offset = _u(data, base + (24 if bits == 64 else 16), word, endian)
                name_size = _u(data, base + (32 if bits == 64 else 20), word, endian)
                if name_offset < len(data):
                    names = data[name_offset : name_offset + min(name_size, 200_000)]
        for index in range(min(shnum, MAX_SECTIONS__w3_17b)):
            base = shoff + index * shentsize
            if base + section_size > len(data):
                notes.append(f"ELF section {index} is truncated")
                break
            offset_field = 24 if bits == 64 else 16
            size_field = 32 if bits == 64 else 20
            entry_field = 56 if bits == 64 else 36
            name_offset = _u(data, base, 4, endian)
            sections.append(
                {
                    "index": index,
                    "name": _name(names[name_offset:]) if name_offset < len(names) else "",
                    "type": _u(data, base + 4, 4, endian),
                    "flags": _u(data, base + 8, word, endian),
                    "offset": _u(data, base + offset_field, word, endian),
                    "size": _u(data, base + size_field, word, endian),
                    "entsize": _u(data, base + entry_field, word, endian),
                }
            )
    by_name = {item["name"]: item for item in sections if item["name"]}
    table = by_name.get(".dynstr")
    strings = b""
    if table and table["offset"] < len(data):
        strings = data[table["offset"] : table["offset"] + min(table["size"], 200_000)]

    def string_at(offset: int) -> str:
        if not strings or offset >= len(strings):
            return ""
        return _name(strings[offset:], MAX_STRING_BYTES)

    needed: list[str] = []
    soname = ""
    dynamic = by_name.get(".dynamic")
    if dynamic and dynamic["offset"] < len(data):
        step = 16 if bits == 64 else 8
        count = min(dynamic["size"] // step, MAX_ENTRIES)
        for index in range(count):
            base = dynamic["offset"] + index * step
            if base + step > len(data):
                break
            tag = _u(data, base, word, endian)
            value = _u(data, base + word, word, endian)
            if tag == 1:  # DT_NEEDED
                item = string_at(value)
                if item and item not in needed:
                    needed.append(item)
            elif tag == 14:  # DT_SONAME
                soname = string_at(value)

    symbols: list[dict[str, Any]] = []
    dynsym = by_name.get(".dynsym")
    if dynsym and dynsym["offset"] < len(data):
        step = dynsym["entsize"] or (24 if bits == 64 else 16)
        if step >= (24 if bits == 64 else 16):
            for index in range(min(dynsym["size"] // step, MAX_SYMBOLS)):
                base = dynsym["offset"] + index * step
                if base + step > len(data):
                    break
                symbol_name = string_at(_u(data, base, 4, endian))
                info = data[base + 4] if bits == 64 else data[base + 12]
                shndx = _u(data, base + (6 if bits == 64 else 14), 2, endian)
                binding = {1: "global", 2: "weak", 10: "unique"}.get(info >> 4, "local")
                kind = {0: "notype", 1: "object", 2: "function", 10: "ifunc"}.get(info & 15, "other")
                value = _u(data, base + (8 if bits == 64 else 4), word, endian)
                size = _u(data, base + (16 if bits == 64 else 8), word, endian)
                if not symbol_name:
                    continue
                symbols.append(
                    {
                        "name": symbol_name,
                        "binding": binding,
                        "type": kind,
                        "shndx": shndx,
                        "value": hex(value),
                        "size_bytes": size,
                        "definition": "imported" if shndx == 0 else "defined",
                    }
                )
    return {
        "bits": bits,
        "endian": endian,
        "sections": sections,
        "by_name": by_name,
        "needed": needed,
        "soname": soname,
        "symbols": symbols,
        "notes": notes,
    }



# --- PE tables ------------------------------------------------------------


def _pe(data: bytes) -> dict[str, Any] | None:
    if len(data) < 64 or data[:2] != b"MZ":
        return None
    try:
        pe_offset = _u(data, 0x3C, 4)
        if pe_offset + 24 > len(data) or data[pe_offset : pe_offset + 4] != b"PE\x00\x00":
            return None
        section_count = _u(data, pe_offset + 6, 2)
        optional_size = _u(data, pe_offset + 20, 2)
        optional = pe_offset + 24
        magic = _u(data, optional, 2)
        bits = 32 if magic == 0x10B else 64 if magic == 0x20B else 0
        if not bits or optional + optional_size > len(data):
            return None
        count_offset = optional + (92 if bits == 32 else 108)
        directory_base = optional + (96 if bits == 32 else 112)
        directory_count = min(_u(data, count_offset, 4), 16)
        directories = [
            (_u(data, directory_base + 8 * index, 4), _u(data, directory_base + 8 * index + 4, 4))
            for index in range(directory_count)
            if directory_base + 8 * index + 8 <= len(data)
        ]
    except ValueError:
        return None
    sections: list[dict[str, Any]] = []
    table = optional + optional_size
    for index in range(min(section_count, MAX_SECTIONS__w3_17b)):
        base = table + index * 40
        if base + 40 > len(data):
            break
        sections.append(
            {
                "name": _name(data[base : base + 8], 16),
                "virtual_size": _u(data, base + 8, 4),
                "virtual_address": _u(data, base + 12, 4),
                "raw_size": _u(data, base + 16, 4),
                "raw_pointer": _u(data, base + 20, 4),
            }
        )

    def rva_to_offset(rva: int) -> int | None:
        for item in sections:
            start = item["virtual_address"]
            size = max(item["virtual_size"], item["raw_size"])
            if start <= rva < start + max(1, size):
                return item["raw_pointer"] + (rva - start)
        return None

    return {
        "bits": bits,
        "sections": sections,
        "directories": directories,
        "rva_to_offset": rva_to_offset,
        "notes": [],
    }



# --- Containers -----------------------------------------------------------


def _tar_entries(data: bytes, notes: list[str]) -> list[dict[str, Any]]:
    entries: list[dict[str, Any]] = []
    offset = 0
    while offset + 512 <= len(data) and len(entries) < MAX_ENTRIES:
        header = data[offset : offset + 512]
        if not header.strip(b"\x00"):
            break
        if header[257 : 262] not in (b"ustar", b"usta"):
            notes.append("TAR magic missing; member listing stopped")
            break
        prefix = _name(header[345:500])
        name = _name(header[:100])
        path = f"{prefix}/{name}" if prefix else name
        try:
            size = int((header[124:136].strip(b"\x00 ") or b"0"), 8)
        except ValueError:
            notes.append(f"TAR member {path!r} has an invalid size field")
            break
        if size < 0:
            notes.append(f"TAR member {path!r} has a negative size")
            break
        padded = ((size + 511) // 512) * 512
        typeflag = chr(header[156])
        entries.append(
            {
                "container": "tar",
                "path": path[:300],
                "declared_size_bytes": size,
                "compressed_bytes": None,
                "encrypted": False,
                "directory": typeflag == "5" or path.endswith("/"),
                "typeflag": typeflag,
                "data_offset": offset + 512,
                "padded_bytes": padded,
            }
        )
        offset += 512 + padded
        if size > MAX_INPUT_BYTES * 8:
            notes.append("TAR declares a member far beyond the analysed bytes; listing stopped")
            break
    return entries

def _container_entries(data: bytes) -> tuple[list[dict[str, Any]], list[str]]:
    """List declared members of one container without reading member bytes."""

    entries: list[dict[str, Any]] = []
    notes: list[str] = []
    if data[:4] in (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"):
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as archive:
                for info in archive.infolist()[:MAX_ENTRIES]:
                    entries.append(
                        {
                            "container": "zip",
                            "path": info.filename.replace("\x00", "")[:300],
                            "declared_size_bytes": info.file_size,
                            "compressed_bytes": info.compress_size,
                            "encrypted": bool(info.flag_bits & 0x1),
                            "directory": info.is_dir(),
                        }
                    )
                if len(archive.infolist()) > MAX_ENTRIES:
                    notes.append("ZIP member listing truncated")
        except (zipfile.BadZipFile, NotImplementedError, OSError, ValueError, RuntimeError) as exc:
            notes.append(f"unreadable ZIP central directory: {type(exc).__name__}")
    elif len(data) > 512 and data[257 : 262] in (b"ustar", b"usta"):
        entries = _tar_entries(data, notes)
    elif data.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        try:
            compound = CompoundFile(data)
            for item in compound.streams:
                if item["storage"]:
                    continue
                entries.append(
                    {
                        "container": "ole",
                        "path": item["path"][:300],
                        "declared_size_bytes": item["size"],
                        "compressed_bytes": None,
                        "encrypted": False,
                        "directory": False,
                    }
                )
            notes.extend(compound.notes)
        except (FormatError, ValueError, OSError):
            notes.append("unreadable OLE directory; no member list")
    elif len(data) >= 0x8800 and data[0x8001 : 0x8006] == b"CD001":
        try:
            image = analyse_iso(data)
            for item in image["entries"]:
                entries.append(
                    {
                        "container": "iso",
                        "path": item["path"][:300],
                        "declared_size_bytes": item["size_bytes"] or 0,
                        "compressed_bytes": None,
                        "encrypted": False,
                        "directory": item["path"].endswith("/"),
                    }
                )
            notes.extend(image["notes"])
        except (FormatError, ValueError, OSError):
            notes.append("unreadable ISO directory; no member list")
    else:
        notes.append("no recognised container in the supplied bytes")
    return entries, notes



# --- G-0818 ---------------------------------------------------------------


def elf_dynamic_dependencies(data: bytes) -> dict[str, Any]:
    """G-0818: ELF dynamic dependencies and network/crypto routine names.

    Library and symbol names are read from ``.dynamic``/``.dynsym`` only.  No
    symbol is resolved, linked, called or loaded.
    """

    raw = _bytes__w3_17b(data)
    parsed = _elf(raw)
    if parsed is None:
        return _result(
            "G-0818",
            "ELF dynamic dependency triage",
            format="not-elf",
            libraries=[],
            routines=[],
            counts={"network_libraries": 0, "crypto_libraries": 0, "network_routines": 0, "crypto_routines": 0},
            notes=["The bytes do not contain a readable ELF header."],
        )
    libraries: list[dict[str, str]] = []
    for library in parsed["needed"]:
        network_role = _library_role(_NETWORK_LIBRARIES, library)
        crypto_role = _library_role(_CRYPTO_LIBRARIES, library)
        category = "network" if network_role else "crypto" if crypto_role else "other"
        libraries.append(
            {
                "name": library,
                "category": category,
                "role": network_role or crypto_role or "unclassified",
            }
        )
    routines: list[dict[str, str]] = []
    for symbol in parsed["symbols"]:
        category = _routine_category(symbol["name"])
        if category:
            routines.append(
                {
                    "name": symbol["name"],
                    "category": category,
                    "definition": symbol["definition"],
                    "symbol_offset": symbol["value"],
                }
            )
    counts = {
        "network_libraries": sum(1 for item in libraries if item["category"] == "network"),
        "crypto_libraries": sum(1 for item in libraries if item["category"] == "crypto"),
        "network_routines": sum(1 for item in routines if item["category"] == "network"),
        "crypto_routines": sum(1 for item in routines if item["category"] == "crypto"),
    }
    notes = list(parsed["notes"])
    notes.append("Names are declarations; a network or crypto symbol does not describe observed behaviour.")
    return _result(
        "G-0818",
        "ELF dynamic dependency triage",
        format="elf",
        soname=parsed["soname"],
        libraries=libraries,
        routines=routines,
        counts=counts,
        notes=notes,
    )



# --- G-0819 ---------------------------------------------------------------


def exported_symbols(data: bytes) -> dict[str, Any]:
    """G-0819: catalogue exported symbols of an ELF object or PE DLL.

    Only export tables are read; no symbol is invoked and no library is loaded.
    """

    raw = _bytes__w3_17b(data)
    elf = _elf(raw)
    if elf is not None:
        symbols = [
            {
                "name": item["name"],
                "binding": item["binding"],
                "type": item["type"],
                "address": item["value"],
                "size_bytes": item["size_bytes"],
            }
            for item in elf["symbols"]
            if item["shndx"] != 0 and item["binding"] in ("global", "weak", "unique")
        ]
        return _result(
            "G-0819",
            "Exported symbol catalogue",
            format="elf",
            soname=elf["soname"],
            symbols=symbols[:MAX_SYMBOLS],
            count=len(symbols),
            notes=[*elf["notes"], "Dynamic symbols were read from the table; none was called."],
        )

    pe = _pe(raw)
    if pe is None:
        return _result(
            "G-0819",
            "Exported symbol catalogue",
            format="not-recognised",
            symbols=[],
            count=0,
            notes=["The bytes contain neither a readable ELF nor a readable PE export table."],
        )
    symbols: list[dict[str, Any]] = []
    notes: list[str] = []
    if not pe["directories"] or not pe["directories"][0][0]:
        notes.append("No PE export directory is declared.")
    else:
        export_rva, export_size = pe["directories"][0]
        base = pe["rva_to_offset"](export_rva)
        if base is None or base + 40 > len(raw):
            notes.append("PE export directory is outside the supplied sections.")
        else:
            try:
                function_count = _u(raw, base + 20, 4)
                name_count = _u(raw, base + 24, 4)
                functions_rva = _u(raw, base + 28, 4)
                names_rva = _u(raw, base + 32, 4)
                ordinals_rva = _u(raw, base + 36, 4)
                for index in range(min(name_count, MAX_SYMBOLS)):
                    name_address = pe["rva_to_offset"](names_rva + 4 * index)
                    if name_address is None or name_address + 4 > len(raw):
                        break
                    string_address = pe["rva_to_offset"](_u(raw, name_address, 4))
                    if string_address is None or string_address >= len(raw):
                        continue
                    name = _name(raw[string_address : string_address + MAX_STRING_BYTES], MAX_STRING_BYTES)
                    ordinal = index
                    if ordinals_rva:
                        ordinal_address = pe["rva_to_offset"](ordinals_rva + 2 * index)
                        if ordinal_address is not None and ordinal_address + 2 <= len(raw):
                            ordinal = _u(raw, ordinal_address, 2)
                    address_rva = 0
                    if functions_rva and ordinal < function_count:
                        function_address = pe["rva_to_offset"](functions_rva + 4 * ordinal)
                        if function_address is not None and function_address + 4 <= len(raw):
                            address_rva = _u(raw, function_address, 4)
                    forwarded = export_rva <= address_rva < export_rva + max(1, export_size)
                    forward_name = ""
                    if forwarded:
                        forward_address = pe["rva_to_offset"](address_rva)
                        if forward_address is not None:
                            forward_name = _name(
                                raw[forward_address : forward_address + MAX_STRING_BYTES], MAX_STRING_BYTES
                            )
                    symbols.append(
                        {
                            "name": name,
                            "ordinal": ordinal,
                            "address_rva": hex(address_rva),
                            "forwarded_to": forward_name,
                        }
                    )
            except (ValueError, OverflowError):
                notes.append("PE export directory is malformed; listing stopped")
    return _result(
        "G-0819",
        "Exported symbol catalogue",
        format="pe",
        symbols=symbols,
        count=len(symbols),
        notes=notes,
    )



# --- G-0820 ---------------------------------------------------------------


def _pe_resource_entropy(pe: dict[str, Any], raw: bytes) -> tuple[list[dict[str, Any]], list[str]]:
    resources: list[dict[str, Any]] = []
    notes: list[str] = []
    if len(pe["directories"]) < 3 or not pe["directories"][2][0]:
        return resources, ["No PE resource directory is declared."]
    base_rva, _directory_size = pe["directories"][2]
    visited: set[int] = set()

    def walk(rva: int, path: tuple[str, ...], depth: int) -> None:
        if depth > MAX_RESOURCE_DEPTH or rva in visited or len(resources) >= MAX_ENTRIES:
            if depth > MAX_RESOURCE_DEPTH:
                notes.append("resource tree depth limit reached")
            return
        visited.add(rva)
        base = pe["rva_to_offset"](rva)
        if base is None or base + 16 > len(raw):
            notes.append("resource directory outside the supplied sections")
            return
        name_count = _u(raw, base + 12, 2)
        id_count = _u(raw, base + 14, 2)
        for index in range(min(name_count + id_count, MAX_RESOURCE_ENTRIES__w3_17b)):
            entry = base + 16 + 8 * index
            if entry + 8 > len(raw):
                notes.append("resource entry truncated")
                break
            identifier = _u(raw, entry, 4)
            target = _u(raw, entry + 4, 4)
            if identifier & 0x80000000:
                label = "named"
            else:
                label = _PE_RESOURCE_TYPES.get(identifier, str(identifier))
            if not path and not identifier & 0x80000000:
                label = f"{identifier} ({label})"
            if target & 0x80000000:
                walk(base_rva + (target & 0x7FFFFFFF), path + (label,), depth + 1)
                continue
            data_entry = pe["rva_to_offset"](base_rva + target)
            if data_entry is None or data_entry + 8 > len(raw):
                notes.append("resource data entry outside the supplied sections")
                continue
            data_rva = _u(raw, data_entry, 4)
            data_size = _u(raw, data_entry + 4, 4)
            offset = pe["rva_to_offset"](data_rva)
            if offset is None or offset >= len(raw) or data_size <= 0:
                notes.append("resource data outside the supplied sections")
                continue
            sample = raw[offset : offset + min(data_size, MAX_STREAM_BYTES)]
            value = round(_entropy(sample), 3)
            resources.append(
                {
                    "path": "/".join(path + (label,)),
                    "type": path[0] if path else "",
                    "size_bytes": data_size,
                    "sampled_bytes": len(sample),
                    "entropy": value,
                    "high_entropy": value >= ENTROPY_THRESHOLD,
                }
            )

    walk(base_rva, (), 0)
    return resources, notes

def high_entropy_resources(data: bytes) -> dict[str, Any]:
    """G-0820: high-entropy resource/data sections in an executable.

    Entropy is computed on a bounded prefix of each declared region and is a
    reason to inspect a region manually, never a classification of intent.
    """

    raw = _bytes__w3_17b(data)
    pe = _pe(raw)
    if pe is not None:
        resources, notes = _pe_resource_entropy(pe, raw)
        return _result(
            "G-0820",
            "Resource entropy triage",
            format="pe",
            threshold=ENTROPY_THRESHOLD,
            sample_limit_bytes=MAX_STREAM_BYTES,
            resources=resources,
            sections=[],
            flagged=sum(1 for item in resources if item["high_entropy"]),
            notes=[*notes, "High entropy is consistent with compression or encryption; it is not proof of maliciousness."],
        )
    elf = _elf(raw)
    if elf is None:
        return _result(
            "G-0820",
            "Resource entropy triage",
            format="not-executable",
            threshold=ENTROPY_THRESHOLD,
            resources=[],
            sections=[],
            flagged=0,
            notes=["The bytes contain neither a readable PE nor a readable ELF header."],
        )
    sections: list[dict[str, Any]] = []
    for item in elf["sections"]:
        if not item["size"] or item["type"] == 8 or item["offset"] >= len(raw):
            continue
        sample = raw[item["offset"] : item["offset"] + min(item["size"], MAX_STREAM_BYTES)]
        value = round(_entropy(sample), 3)
        sections.append(
            {
                "name": item["name"],
                "type": item["type"],
                "size_bytes": item["size"],
                "sampled_bytes": len(sample),
                "entropy": value,
                "resource_like": item["name"] in _ELF_DATA_SECTIONS,
                "high_entropy": value >= ENTROPY_THRESHOLD,
            }
        )
    sections.sort(key=lambda item: item["entropy"], reverse=True)
    return _result(
        "G-0820",
        "Resource entropy triage",
        format="elf",
        threshold=ENTROPY_THRESHOLD,
        sample_limit_bytes=MAX_STREAM_BYTES,
        resources=[],
        sections=sections[:MAX_SECTIONS__w3_17b],
        flagged=sum(1 for item in sections if item["high_entropy"]),
        notes=[
            *elf["notes"],
            "High entropy is consistent with compression or encryption; it is not proof of maliciousness.",
        ],
    )



# --- G-0821 ---------------------------------------------------------------


_PEM_MARKERS = (
    (b"-----BEGIN PKCS7-----", "pkcs7"),
    (b"-----BEGIN CMS-----", "cms"),
    (b"-----BEGIN SIGNED MESSAGE-----", "signed-message"),
    (b"-----BEGIN CERTIFICATE-----", "certificate"),
)

def signature_inventory(data: bytes) -> dict[str, Any]:
    """G-0821: absent, malformed or unverifiable signature declarations.

    This is an inventory of declarations, not a verification.  No trust store,
    signing key, digest algorithm or timestamp token is evaluated here.
    """

    raw = _bytes__w3_17b(data)
    checks: list[dict[str, str]] = []
    pe = _pe(raw)
    elf = _elf(raw)
    if pe is not None:
        if len(pe["directories"]) < 5 or not pe["directories"][4][0]:
            checks.append(
                {
                    "kind": "authenticode",
                    "status": "absent",
                    "detail": "The PE certificate table directory is empty.",
                    "offset": "",
                }
            )
        else:
            certificate_rva, certificate_size = pe["directories"][4]
            # A PE security directory holds a file offset, not an RVA.  Fall
            # back to section mapping only for malformed producer output.
            offset = certificate_rva if certificate_rva + 8 <= len(raw) else pe["rva_to_offset"](certificate_rva)
            if offset is None or offset + 8 > len(raw):
                checks.append(
                    {
                        "kind": "authenticode",
                        "status": "malformed",
                        "detail": "The declared certificate table is outside the supplied sections.",
                        "offset": hex(certificate_rva),
                    }
                )
            else:
                try:
                    declared = _u(raw, offset, 4)
                    revision = _u(raw, offset + 4, 2)
                    certificate_type = _u(raw, offset + 6, 2)
                except ValueError:
                    declared, revision, certificate_type = 0, 0, 0
                lengths = {0x0100: "WIN_CERT_REVISION_1_0", 0x0200: "WIN_CERT_REVISION_2_0"}
                if declared < 8 or declared > certificate_size or offset + declared > len(raw):
                    status = "malformed"
                    detail = "The WIN_CERTIFICATE length is inconsistent with the declared table."
                else:
                    status = "declared"
                    detail = (
                        f"revision {lengths.get(revision, hex(revision))}, "
                        f"type {certificate_type}, {declared} declared bytes"
                    )
                checks.append(
                    {
                        "kind": "authenticode",
                        "status": status,
                        "detail": detail,
                        "offset": hex(offset),
                    }
                )
    elif elf is not None:
        names = [
            name
            for name in elf["by_name"]
            if name in (".sig", ".signature", ".sign", ".note.signature") or "signature" in name.lower()
        ]
        checks.append(
            {
                "kind": "elf-signature-section",
                "status": "declared" if names else "absent",
                "detail": ", ".join(names[:8]) if names else "No signature-named section was found.",
                "offset": "",
            }
        )
    else:
        checks.append(
            {
                "kind": "portable-signature",
                "status": "not-applicable",
                "detail": "No readable PE or ELF structure was found.",
                "offset": "",
            }
        )

    for marker, kind in _PEM_MARKERS:
        positions: list[int] = []
        start = 0
        while len(positions) < 20:
            position = raw.find(marker, start)
            if position < 0:
                break
            positions.append(position)
            start = position + len(marker)
        if positions:
            checks.append(
                {
                    "kind": f"pem-{kind}",
                    "status": "declared",
                    "detail": f"{len(positions)} marker(s); first at {hex(positions[0])}",
                    "offset": hex(positions[0]),
                }
            )

    if any(item["status"] == "malformed" for item in checks):
        status = "malformed"
    elif any(item["status"] == "declared" for item in checks):
        status = "present-unverified"
    elif any(item["status"] == "absent" for item in checks):
        status = "absent"
    else:
        status = "not-applicable"
    return _result(
        "G-0821",
        "Signature declaration inventory",
        status=status,
        checks=checks,
        verified=False,
        verification_status="not-performed",
        notes=[
            "Signature bytes were located structurally; cryptographic verification was not performed.",
            "A missing signature does not imply a modified file, and a declared signature does not imply a trusted signer.",
        ],
    )



# --- G-0822 ---------------------------------------------------------------


def certificate_provenance(observations: list[dict[str, Any]]) -> dict[str, Any]:
    """G-0822: keep local trust separate from a certificate merely in a file.

    Every observation is supplied by the caller; presence in a sample never
    becomes trust and a local trust store is never inferred from a file.
    """

    if not isinstance(observations, (list, tuple)):
        raise ValidationError("observations must be a list of certificate sightings")
    grouped: dict[str, dict[str, Any]] = {}
    for index, item in enumerate(observations[:MAX_ENTRIES]):
        if not isinstance(item, dict):
            raise ValidationError(f"observation {index} must be a dictionary")
        digest = str(item.get("sha256") or "").strip().lower()
        if not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise ValidationError(f"observation {index} needs a 64-character hex sha256")
        source = str(item.get("source") or "")
        if source not in _CERT_SOURCES:
            raise ValidationError(
                f"observation {index} source must be one of: " + ", ".join(_CERT_SOURCES)
            )
        entry = grouped.setdefault(
            digest,
            {"sha256": digest, "sources": set(), "labels": set(), "count": 0},
        )
        entry["sources"].add(source)
        entry["count"] += 1
        label = _clean(item.get("label"), 120)
        if label:
            entry["labels"].add(label)

    certificates: list[dict[str, Any]] = []
    for digest, entry in sorted(grouped.items()):
        sources = sorted(entry["sources"])
        embedded = "embedded-in-sample" in sources
        trusted = "local-trust-store" in sources
        if embedded and trusted:
            classification = "embedded-and-locally-trusted"
        elif embedded:
            classification = "embedded-only"
        elif trusted:
            classification = "local-trust-store-only"
        else:
            classification = "user-supplied-only"
        certificates.append(
            {
                "sha256": digest,
                "sources": sources,
                "present_in_file": embedded,
                "locally_trusted": trusted,
                "classification": classification,
                "observation_count": entry["count"],
                "labels": sorted(entry["labels"]),
            }
        )
    counts: dict[str, int] = {}
    for item in certificates:
        counts[item["classification"]] = counts.get(item["classification"], 0) + 1
    return _result(
        "G-0822",
        "Certificate provenance separation",
        source="caller-supplied certificate sightings (no file opened)",
        certificates=certificates,
        counts=counts,
        notes=[
            "A certificate present in a file is not thereby trusted; a local trust anchor must be observed explicitly.",
            "No chain validation, revocation check or signature verification was performed.",
        ],
    )



# --- G-0823 ---------------------------------------------------------------


def signature_timestamp_review(observation: dict[str, Any], *, trust_policy: str) -> dict[str, Any]:
    """G-0823: review a declared signature timestamp under an explicit policy.

    ``trust_policy`` has no default: the caller must name the policy being
    applied.  The result describes what was observed and marks every
    cryptographic step as not performed.
    """

    if not isinstance(trust_policy, str) or trust_policy not in _TRUST_POLICIES:
        raise ValidationError("trust_policy must be one of: " + ", ".join(_TRUST_POLICIES))
    if not isinstance(observation, dict):
        raise ValidationError("observation must be a dictionary")
    declared = observation.get("declared_timestamp", "")
    present = isinstance(declared, str) and bool(declared.strip())
    normalised = ""
    parseable = False
    aware = False
    if present:
        try:
            moment = datetime.fromisoformat(declared.strip().replace("Z", "+00:00"))
            normalised = moment.isoformat()
            parseable = True
            aware = moment.tzinfo is not None
        except ValueError:
            parseable = False
    token_present = bool(observation.get("token_present", False))
    checks = [
        {"name": "trust-policy-selected", "result": "observed", "detail": trust_policy},
        {"name": "timestamp-present", "result": "observed" if present else "missing", "detail": ""},
        {
            "name": "timestamp-format",
            "result": "observed" if parseable else "invalid" if present else "missing",
            "detail": normalised,
        },
        {
            "name": "timezone",
            "result": "observed" if aware else "not-stated" if parseable else "missing",
            "detail": "",
        },
        {
            "name": "timestamp-token",
            "result": "declared" if token_present else "absent",
            "detail": "Caller-supplied declaration only; no token was decoded.",
        },
        {"name": "cryptographic-verification", "result": "not-performed", "detail": ""},
        {"name": "trust-decision", "result": "not-performed", "detail": ""},
    ]
    return _result(
        "G-0823",
        "Signature timestamp policy review",
        source="caller-supplied signature observation",
        trust_policy=trust_policy,
        policy_note=_POLICY_NOTES[trust_policy],
        declared_timestamp=_clean(declared, 120),
        normalised_timestamp=normalised,
        status="unverified",
        checks=checks,
        notes=[
            "Timestamp shape and presence were checked; no cryptographic verification is available offline here.",
            "A declared signing time is not proof of when a signature was created.",
        ],
    )



# --- G-0824 ---------------------------------------------------------------


def _der_length(data: bytes, offset: int) -> tuple[int, int] | None:
    """Return (header size, content length) for a definite-length DER SEQUENCE."""

    if offset + 2 > len(data) or data[offset] != 0x30:
        return None
    first = data[offset + 1]
    if first < 0x80:
        return 2, first
    count = first & 0x7F
    if not 1 <= count <= 3 or offset + 2 + count > len(data):
        return None
    length = int.from_bytes(data[offset + 2 : offset + 2 + count], "big")
    return 2 + count, length

def embedded_certificate_chains(data: bytes) -> dict[str, Any]:
    """G-0824: certificate chains embedded in a package, matched by name.

    Certificates are decoded with the local DER reader and grouped by subject
    and issuer strings.  No signature, revocation or trust path is validated.
    """

    raw = _bytes__w3_17b(data)
    certificates: list[dict[str, Any]] = []
    seen: set[str] = set()
    candidates = 0
    position = 0
    while position + 2 <= len(raw) and len(certificates) < MAX_CERTIFICATES and candidates < MAX_ENTRIES * 4:
        position = raw.find(b"\x30", position)
        if position < 0:
            break
        parsed = _der_length(raw, position)
        position += 1
        if parsed is None:
            continue
        header, length = parsed
        if not 64 <= length <= 64 * 1024 or position - 1 + header + length > len(raw):
            continue
        candidates += 1
        block = raw[position - 1 : position - 1 + header + length]
        try:
            certificate = parse_certificate(block)
        except Exception:
            continue
        digest = certificate["sha256"]
        if digest in seen:
            continue
        seen.add(digest)
        certificates.append(
            {
                **{
                    key: certificate[key]
                    for key in (
                        "sha256", "subject", "issuer", "self_issued", "not_before", "not_after",
                        "signature_algorithm", "weak_signature",
                    )
                },
                "source": "der",
                "offset": hex(position - 1),
            }
        )

    for match in re.finditer(
        rb"-----BEGIN (?:X509 )?CERTIFICATE-----\s*(.*?)\s*-----END (?:X509 )?CERTIFICATE-----",
        raw,
        re.DOTALL,
    ):
        if len(certificates) >= MAX_CERTIFICATES:
            break
        try:
            block = base64.b64decode(re.sub(rb"\s+", b"", match.group(1)), validate=False)
        except (binascii.Error, ValueError):
            continue
        if not block or len(block) > 64 * 1024:
            continue
        try:
            certificate = parse_certificate(block)
        except Exception:
            continue
        if certificate["sha256"] in seen:
            continue
        seen.add(certificate["sha256"])
        certificates.append(
            {
                **{
                    key: certificate[key]
                    for key in (
                        "sha256", "subject", "issuer", "self_issued", "not_before", "not_after",
                        "signature_algorithm", "weak_signature",
                    )
                },
                "source": "pem",
                "offset": hex(match.start()),
            }
        )

    by_subject: dict[str, list[dict[str, Any]]] = {}
    for item in certificates:
        by_subject.setdefault(item["subject"], []).append(item)
    chains: list[dict[str, Any]] = []
    issuer_names = {item["issuer"] for item in certificates}
    # Walk from a leaf (a subject nobody names as an issuer) towards a root.
    starts = [item for item in certificates if item["subject"] not in issuer_names] or list(certificates)
    for start in starts[:MAX_CHAINS]:
        members: list[str] = []
        seen_chain: set[str] = set()
        current = start
        while current and len(members) < MAX_CHAIN_DEPTH and current["sha256"] not in seen_chain:
            seen_chain.add(current["sha256"])
            members.append(current["sha256"])
            candidates_parents = [
                item
                for item in by_subject.get(current["issuer"], [])
                if item["sha256"] not in seen_chain
            ]
            current = candidates_parents[0] if candidates_parents else None
        if len(members) < 2 and not start["self_issued"]:
            continue
        last = next(item for item in certificates if item["sha256"] == members[-1])
        chains.append(
            {
                "members": members,
                "depth": len(members),
                "ends_at_self_issued_anchor": last["self_issued"],
                "start_source": start["source"],
            }
        )
    linked = {digest for chain in chains for digest in chain["members"]}
    unlinked = [item["sha256"] for item in certificates if item["sha256"] not in linked]
    return _result(
        "G-0824",
        "Embedded certificate chain triage",
        certificates=certificates,
        chains=chains,
        unlinked=unlinked,
        counts={
            "certificates": len(certificates),
            "chains": len(chains),
            "unlinked": len(unlinked),
        },
        notes=[
            "Chains follow issuer/subject name equality only; no certificate signature or trust path was verified.",
            "Validity dates are structural fields and do not establish when the package was built.",
        ],
    )



# --- G-0825 ---------------------------------------------------------------


def declared_attachments(data: bytes) -> dict[str, Any]:
    """G-0825: attachments declared by a container, without extraction.

    Only central directories, stream directories and PDF object declarations
    are read.  No member is carved, decompressed into a file or opened.
    """

    raw = _bytes__w3_17b(data)
    entries, notes = _container_entries(raw)
    attachments: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for item in entries:
        if item["directory"] or not item["path"]:
            continue
        key = (item["container"], item["path"])
        if key in seen:
            continue
        seen.add(key)
        attachments.append(
            {
                "container": item["container"],
                "path": item["path"],
                "declared_size_bytes": item["declared_size_bytes"],
                "compressed_bytes": item.get("compressed_bytes"),
                "encrypted": bool(item.get("encrypted", False)),
            }
        )
    if raw.startswith(b"%PDF"):
        text = raw[: min(len(raw), MAX_PART_BYTES * 4)].decode("latin-1", "replace")
        if re.search(r"/(?:EmbeddedFile|Filespec)\b", text):
            for match in re.finditer(
                r"/(?:F|UF)\s*\(([^)]{1,200})\)", text[: MAX_PART_BYTES * 2]
            ):
                name = _name(match.group(1).encode("latin-1", "replace"), MAX_NAME)
                if not name:
                    continue
                key = ("pdf", name)
                if key in seen:
                    continue
                seen.add(key)
                tail = text[match.end() : match.end() + 400]
                size_match = re.search(r"/Size\s+(\d+)", tail)
                attachments.append(
                    {
                        "container": "pdf",
                        "path": name,
                        "declared_size_bytes": int(size_match.group(1)) if size_match else None,
                        "compressed_bytes": None,
                        "encrypted": "/Encrypt" in text,
                    }
                )
    counts: dict[str, int] = {}
    for item in attachments:
        counts[item["container"]] = counts.get(item["container"], 0) + 1
    return _result(
        "G-0825",
        "Declared attachment inventory",
        attachments=attachments,
        counts=counts,
        notes=[*notes, "Attachments were listed from declarations only; none was opened or written to disk."],
    )



# --- G-0826 ---------------------------------------------------------------


def package_tree(data: bytes, *, max_depth: int = 8, max_nodes: int = MAX_ENTRIES) -> dict[str, Any]:
    """G-0826: bounded in-memory file tree of one package.

    Both depth and node count are caller-controlled; paths past either limit
    are reported as omitted instead of being added to the tree.
    """

    raw = _bytes__w3_17b(data)
    max_depth = _bounded_int(max_depth, "max_depth", 8, maximum=64)
    max_nodes = _bounded_int(max_nodes, "max_nodes", MAX_ENTRIES, maximum=2000)
    entries, notes = _container_entries(raw)
    root: dict[str, Any] = {
        "name": "",
        "path": "",
        "directory": True,
        "depth": 0,
        "declared_size_bytes": None,
        "children": [],
    }
    nodes = 1
    files = 0
    directories = 0
    omitted: list[str] = []
    for item in entries:
        parts = [part for part in item["path"].replace("\\", "/").split("/") if part]
        if not parts:
            continue
        if len(parts) > max_depth:
            omitted.append(item["path"])
            continue
        cursor = root
        for depth, part in enumerate(parts, 1):
            child = next((node for node in cursor["children"] if node["name"] == part), None)
            if child is None:
                if nodes >= max_nodes:
                    omitted.append(item["path"])
                    break
                child = {
                    "name": part,
                    "path": "/".join(parts[:depth]),
                    "directory": depth < len(parts) or item["directory"],
                    "depth": depth,
                    "declared_size_bytes": None,
                    "children": [],
                }
                cursor["children"].append(child)
                nodes += 1
                if child["directory"]:
                    directories += 1
            cursor = child
        else:
            cursor["declared_size_bytes"] = item["declared_size_bytes"]
            if not cursor["directory"]:
                files += 1
    return _result(
        "G-0826",
        "Bounded package tree",
        tree=root,
        stats={
            "nodes": nodes,
            "files": files,
            "directories": directories,
            "omitted": len(omitted),
        },
        limits={"max_depth": max_depth, "max_nodes": max_nodes},
        omitted=omitted[:MAX_ENTRIES],
        notes=[*notes, "The tree was built from declared paths; no file was created or extracted."],
    )



# --- G-0827 ---------------------------------------------------------------


def expansion_budget(
    data: bytes,
    *,
    max_total_bytes: int = 64 * 1024 * 1024,
    max_entries: int = MAX_ENTRIES,
    max_depth: int = 8,
) -> dict[str, Any]:
    """G-0827: declared expansion against an explicit safety budget.

    Counts and sizes are charged against the budget before anything is
    decompressed.  Nested packages are flagged by their declared name, never
    opened.
    """

    raw = _bytes__w3_17b(data)
    max_total_bytes = _bounded_int(max_total_bytes, "max_total_bytes", 64 * 1024 * 1024, maximum=2**40)
    max_entries = _bounded_int(max_entries, "max_entries", MAX_ENTRIES, maximum=100_000)
    max_depth = _bounded_int(max_depth, "max_depth", 8, maximum=64)
    entries, notes = _container_entries(raw)
    flagged: list[dict[str, Any]] = []
    running = 0
    first_over = ""
    for item in entries[:max_entries]:
        size = max(0, item["declared_size_bytes"] or 0)
        running += size
        depth = len([part for part in item["path"].replace("\\", "/").split("/") if part])
        reasons: list[str] = []
        if size > max_total_bytes:
            reasons.append("single member exceeds the byte budget")
        if depth > max_depth:
            reasons.append("path depth exceeds the limit")
        suffix = "." + item["path"].rsplit(".", 1)[-1].lower() if "." in item["path"] else ""
        if suffix in _NESTED_SUFFIXES:
            reasons.append("nested archive declared by name")
        if not first_over and running > max_total_bytes:
            first_over = item["path"]
        if reasons:
            flagged.append(
                {
                    "path": item["path"],
                    "container": item["container"],
                    "declared_size_bytes": size,
                    "depth": depth,
                    "reasons": reasons,
                }
            )
    total_declared = sum(max(0, item["declared_size_bytes"] or 0) for item in entries[:max_entries])
    verdict = "over-budget" if first_over or len(entries) > max_entries or flagged else "within-budget"
    return _result(
        "G-0827",
        "Declared expansion budget",
        verdict=verdict,
        budget={
            "max_total_bytes": max_total_bytes,
            "max_entries": max_entries,
            "max_depth": max_depth,
        },
        declared_total_bytes=total_declared,
        entries_checked=min(len(entries), max_entries),
        entries_declared=len(entries),
        first_over_budget_path=first_over,
        flagged=flagged,
        notes=[
            *notes,
            "No member was decompressed or extracted; sizes are the container's own declarations.",
            "A within-budget result does not prove that member contents are safe or well formed.",
        ],
    )



# --- G-0828 ---------------------------------------------------------------


def header_size_consistency(data: bytes) -> dict[str, Any]:
    """G-0828: declared header sizes that disagree with the supplied bytes."""

    raw = _bytes__w3_17b(data)
    checks: list[dict[str, Any]] = []

    def record(fmt: str, field: str, declared: Any, observed: Any, consistent: bool, note: str = "") -> None:
        checks.append(
            {
                "format": fmt,
                "field": field,
                "declared": declared,
                "observed": observed,
                "consistent": consistent,
                "note": note,
            }
        )

    if raw[:4] in (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"):
        central: dict[str, tuple[int, int]] = {}
        try:
            with zipfile.ZipFile(io.BytesIO(raw)) as archive:
                for info in archive.infolist()[:MAX_ENTRIES]:
                    central[info.filename] = (info.file_size, info.compress_size)
        except (zipfile.BadZipFile, OSError, ValueError, RuntimeError):
            record("zip", "central directory", "readable", "unreadable", False)
        position = 0
        local_count = 0
        while local_count < MAX_ENTRIES and raw.find(b"PK\x03\x04", position) >= 0:
            position = raw.find(b"PK\x03\x04", position)
            if position + 30 > len(raw):
                break
            name_length = _u(raw, position + 26, 2)
            extra_length = _u(raw, position + 28, 2)
            flags = _u(raw, position + 6, 2)
            compressed = _u(raw, position + 18, 4)
            uncompressed = _u(raw, position + 22, 4)
            end = position + 30 + name_length + extra_length + compressed
            name = _name(raw[position + 30 : position + 30 + name_length], MAX_NAME)
            expected = central.get(name)
            if expected is not None and (expected[0], expected[1]) != (uncompressed, compressed):
                record(
                    "zip",
                    f"local header sizes for {name!r}",
                    list(expected),
                    [uncompressed, compressed],
                    False,
                )
            if not flags & 0x8 and compressed and end > len(raw):
                record(
                    "zip",
                    f"local member extent for {name!r}",
                    end,
                    len(raw),
                    False,
                    "declared compressed data extends past the supplied bytes",
                )
            local_count += 1
            position += 4
        record("zip", "local headers checked", local_count, len(central), True)
    elif len(raw) > 512 and raw[257 : 262] in (b"ustar", b"usta"):
        notes: list[str] = []
        entries = _tar_entries(raw, notes)
        for item in entries:
            end = item["data_offset"] + item["padded_bytes"]
            if end > len(raw):
                record("tar", f"member extent for {item['path']!r}", end, len(raw), False)
        record("tar", "members checked", len(entries), len(entries), True)
    else:
        for parsed in (_elf(raw), _pe(raw)):
            if parsed is None:
                continue
            if "directories" not in parsed:
                for section in parsed["sections"]:
                    if section.get("type") == 8 or not section["size"]:
                        continue
                    end = section["offset"] + section["size"]
                    record(
                        "elf",
                        f"section {section['name']!r} extent",
                        end,
                        len(raw),
                        end <= len(raw),
                    )
            else:
                for section in parsed["sections"]:
                    if not section["raw_size"]:
                        continue
                    end = section["raw_pointer"] + section["raw_size"]
                    record(
                        "pe",
                        f"section {section['name']!r} extent",
                        end,
                        len(raw),
                        end <= len(raw),
                    )
        if not checks:
            record("generic", "format", "known container or executable", "unrecognised", False)

    inconsistencies = [item for item in checks if not item["consistent"]]
    return _result(
        "G-0828",
        "Header and declared-size consistency",
        checks=checks[:MAX_ENTRIES],
        inconsistencies=inconsistencies[:MAX_ENTRIES],
        counts={"checks": len(checks), "inconsistencies": len(inconsistencies)},
        notes=[
            "A mismatch can be truncation, a data descriptor, a sparse field or a malformed header; it is not proof of tampering.",
            "Only declared fields were compared; member contents were not read.",
        ],
    )



# --- G-0830 ---------------------------------------------------------------


def _associations_from_json(document: Any) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []

    def emit(stream: str, keyword: str, line: Any, description: str, snippet: str) -> None:
        if len(found) >= MAX_ENTRIES:
            return
        found.append(
            {
                "stream": _clean(stream, 200),
                "keyword": _clean(keyword, 200),
                "line": line if isinstance(line, int) and not isinstance(line, bool) and 0 <= line <= 1_000_000 else None,
                "description": _clean(description, MAX_SNIPPET),
                "snippet": _snippet(snippet),
            }
        )

    def walk(node: Any, stream: str) -> None:
        if len(found) >= MAX_ENTRIES:
            return
        if isinstance(node, dict):
            current = str(
                node.get("stream") or node.get("module") or node.get("path") or node.get("name") or ""
            ) or stream
            if any(key in node for key in ("keyword", "description", "line", "snippet")):
                emit(
                    current,
                    str(node.get("keyword") or node.get("type") or ""),
                    node.get("line"),
                    str(node.get("description") or ""),
                    str(node.get("snippet") or node.get("code") or ""),
                )
            for key, value in node.items():
                if key in ("code", "snippet"):
                    continue
                walk(value, current)
        elif isinstance(node, list):
            for item in node[:MAX_ENTRIES]:
                if isinstance(item, (str, int, float)) and not isinstance(item, bool):
                    parts = [str(part) for part in node[:6]]
                    keyword = parts[0]
                    if any(word.lower() in keyword.lower() for word in _OLVEBA_KEYWORDS):
                        line = int(parts[2]) if len(parts) > 2 and parts[2].isdigit() else None
                        emit(parts[3] if len(parts) > 3 else stream, keyword, line, parts[1] if len(parts) > 1 else "", "")
                    break
                walk(item, stream)

    walk(document, "")
    return found

def _associations_from_text(text: str) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []
    for line_number, line in enumerate(text.splitlines()[: MAX_ENTRIES * 2], 1):
        if len(found) >= MAX_ENTRIES:
            break
        parts = [part.strip() for part in line.split("|")]
        stream_match = re.search(
            r"(?:VBA[/\\])?(?:ThisDocument|Module\d+|Sheet\d+|class\d+|[\w.-]{1,60})",
            parts[0] if len(parts) > 1 else "",
            re.IGNORECASE,
        )
        stream = stream_match.group(0) if stream_match else ""
        description = parts[-1] if len(parts) > 1 else line.strip()
        for keyword in _OLVEBA_KEYWORDS:
            if re.search(rf"(?<!\w){re.escape(keyword)}(?!\w)", line, re.IGNORECASE):
                found.append(
                    {
                        "stream": _clean(stream, 200),
                        "keyword": keyword,
                        "line": line_number,
                        "description": _clean(description, MAX_SNIPPET),
                        "snippet": _snippet(line),
                    }
                )
                break
    return found

def import_olevba_report(report: Any) -> dict[str, Any]:
    """G-0830: import an olevba report and tie findings to document streams.

    The report is caller-supplied output from a separate tool.  No Office
    document is opened and no macro text is evaluated.
    """

    if isinstance(report, (bytes, bytearray, memoryview)):
        raw = _bytes__w3_17b(report, field="report")
        text = raw.decode("utf-8", "replace")
    elif isinstance(report, str):
        text = report
    elif isinstance(report, (dict, list)):
        text = ""
    else:
        raise ValidationError("report must be an olevba JSON object, list or text")
    if len(text) > MAX_INPUT_BYTES:
        raise ValidationError(f"report exceeds the {MAX_INPUT_BYTES} byte limit")
    document: Any = report
    report_format = "structured"
    if not isinstance(report, (dict, list)):
        try:
            document = json.loads(text)
            report_format = "json"
        except (json.JSONDecodeError, ValueError):
            document = text
            report_format = "text"
    associations = (
        _associations_from_json(document)
        if isinstance(document, (dict, list))
        else _associations_from_text(document)
    )
    streams = sorted({item["stream"] for item in associations if item["stream"]})
    return _result(
        "G-0830",
        "olevba report import",
        source="caller-supplied olevba report (no document opened)",
        format=report_format,
        associations=associations,
        streams=streams,
        total=len(associations),
        notes=[
            "Stream associations are taken from the report; they were not checked against a document.",
            "Imported keywords are tool output, not an independent confirmation of behaviour.",
        ],
    )



# --- G-0831 ---------------------------------------------------------------


def ole_object_inventory(data: bytes) -> dict[str, Any]:
    """G-0831: linked and embedded OLE objects, by declared type and size.

    Only directory entries and the small class header of native streams are
    read.  Objects are never instantiated or opened.
    """

    raw = _bytes__w3_17b(data)
    if not raw.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        return _result(
            "G-0831",
            "OLE object inventory",
            format="not-ole",
            objects=[],
            notes=["The bytes are not an OLE compound file."],
        )
    try:
        compound = CompoundFile(raw)
    except (FormatError, ValueError, OSError) as exc:
        return _result(
            "G-0831",
            "OLE object inventory",
            format="ole",
            objects=[],
            notes=[f"unreadable OLE directory: {type(exc).__name__}"],
        )
    objects: list[dict[str, Any]] = []
    for item in compound.streams:
        if item["storage"]:
            continue
        name = item["name"]
        if name not in ("\x01Ole10Native", "\x01CompObj", "\x01Ole", "\x01Link") and "ObjectPool" not in item["path"]:
            continue
        parent = item["path"].rsplit("/", 1)[0]
        siblings = {other["name"] for other in compound.streams if other["path"].rsplit("/", 1)[0] == parent}
        if "\x01Link" in siblings:
            kind = "linked"
        elif "ObjectPool" in item["path"]:
            kind = "embedded-object-pool"
        else:
            kind = "embedded-native"
        clsid = ""
        clsid_label = ""
        if name == "\x01CompObj":
            try:
                header = compound.stream(item["path"])
                if len(header) >= 24:
                    clsid = str(uuid.UUID(bytes_le=header[8:24])).upper()
                    clsid_label = _OLE_CLASSES.get(clsid.replace("-", "").lower(), "unrecognised class")
            except (FormatError, ValueError, OSError):
                pass
        declared_size: int | None = None
        if name == "\x01Ole10Native":
            try:
                native = compound.stream(item["path"])
                if len(native) >= 4:
                    declared_size = int.from_bytes(native[:4], "little")
            except (FormatError, ValueError, OSError):
                pass
        objects.append(
            {
                "path": item["path"],
                "kind": kind,
                "stream_name": name,
                "clsid": clsid,
                "clsid_label": clsid_label,
                "stream_size_bytes": item["size"],
                "declared_native_size_bytes": declared_size,
                "storage": parent,
            }
        )
    notes = list(compound.notes)
    notes.append("Objects were listed from directory entries; none was instantiated, rendered or executed.")
    return _result(
        "G-0831",
        "OLE object inventory",
        format="ole",
        objects=objects[:MAX_ENTRIES],
        counts={
            "linked": sum(1 for item in objects if item["kind"] == "linked"),
            "embedded": sum(1 for item in objects if item["kind"] != "linked"),
        },
        notes=notes,
    )



# --- G-0832 ---------------------------------------------------------------


def _office_reference_findings(data: bytes) -> tuple[list[dict[str, str]], list[str]]:
    findings: list[dict[str, str]] = []
    notes: list[str] = []
    field_pattern = re.compile(
        r"\b(?:DDEAUTO|DDE|INCLUDETEXT|HYPERLINK|LINK)\b|(?<!\w)https?://|\\\\",
        re.IGNORECASE,
    )
    if data[:4] in (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"):
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as archive:
                for info in archive.infolist()[:MAX_ENTRIES]:
                    name = info.filename
                    lower = name.lower()
                    if not lower.endswith((".rels", ".xml")) or info.file_size > MAX_PART_BYTES:
                        if lower.endswith((".rels", ".xml")):
                            notes.append(f"part {name!r} is too large to inspect")
                        continue
                    try:
                        text = archive.read(info).decode("utf-8", "replace")
                    except (zipfile.BadZipFile, OSError, RuntimeError, ValueError):
                        notes.append(f"part {name!r} could not be read")
                        continue
                    if lower.endswith(".rels"):
                        for match in re.finditer(r"<Relationship\b[^>]*>", text):
                            tag = match.group(0)
                            if not re.search(r"TargetMode\s*=\s*['\"]External['\"]", tag, re.IGNORECASE):
                                continue
                            target_match = re.search(r"\bTarget\s*=\s*['\"]([^'\"]*)['\"]", tag, re.IGNORECASE)
                            type_match = re.search(r"\bType\s*=\s*['\"]([^'\"]*)['\"]", tag, re.IGNORECASE)
                            findings.append(
                                {
                                    "kind": "external-relationship",
                                    "location": name,
                                    "element": "Relationship",
                                    "value": _clean(target_match.group(1) if target_match else "", 300),
                                    "detail": _clean(
                                        type_match.group(1).rsplit("/", 1)[-1] if type_match else "", 120
                                    ),
                                    "line": str(text.count("\n", 0, match.start()) + 1),
                                }
                            )
                    else:
                        for match in re.finditer(
                            r"<w:instrText\b[^>]*>(.*?)</w:instrText>", text, re.IGNORECASE | re.DOTALL
                        ):
                            instruction = _snippet(re.sub(r"<[^>]+>", "", match.group(1)), MAX_SNIPPET)
                            if field_pattern.search(instruction):
                                findings.append(
                                    {
                                        "kind": "field-instruction",
                                        "location": name,
                                        "element": "w:instrText",
                                        "value": instruction,
                                        "detail": "field code read as text",
                                        "line": str(text.count("\n", 0, match.start()) + 1),
                                    }
                                )
                        if re.search(r"<w:updateFields\b[^>]*w:val=[\"'](?:1|true)[\"']", text, re.IGNORECASE):
                            findings.append(
                                {
                                    "kind": "field-update-setting",
                                    "location": name,
                                    "element": "w:updateFields",
                                    "value": "enabled",
                                    "detail": "document asks readers to refresh fields",
                                    "line": "",
                                }
                            )
        except (zipfile.BadZipFile, OSError, ValueError, RuntimeError) as exc:
            notes.append(f"unreadable OOXML package: {type(exc).__name__}")
        return findings[:MAX_ENTRIES], notes

    if data.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        try:
            compound = CompoundFile(data)
        except (FormatError, ValueError, OSError) as exc:
            return [], [f"unreadable OLE compound file: {type(exc).__name__}"]
        for path in ("WordDocument", "1Table", "Data"):
            try:
                raw_part = compound.stream(path)
            except (FormatError, ValueError, OSError):
                continue
            text = raw_part[:MAX_PART_BYTES].decode("latin-1", "replace")
            for label, readable in (("utf16", text), ("ascii", text.replace("\x00", ""))):
                for match in field_pattern.finditer(readable):
                    if len(findings) >= MAX_ENTRIES:
                        break
                    findings.append(
                        {
                            "kind": "ole-field-text",
                            "location": path,
                            "element": label,
                            "value": _snippet(readable[max(0, match.start() - 80) : match.end() + 80]),
                            "detail": "DDE or external-reference text in a stream",
                            "line": "",
                        }
                    )
        notes.extend(compound.notes)
    else:
        notes.append("The bytes are neither an OOXML package nor an OLE compound document.")
    return findings[:MAX_ENTRIES], notes

def office_external_references(data: bytes) -> dict[str, Any]:
    """G-0832: DDE fields and external references declared in Office files.

    Links are not resolved, documents are not opened and field instructions
    are not evaluated.  A field code is a lead for manual review.
    """

    raw = _bytes__w3_17b(data)
    findings, notes = _office_reference_findings(raw)
    counts: dict[str, int] = {}
    for item in findings:
        counts[item["kind"]] = counts.get(item["kind"], 0) + 1
    return _result(
        "G-0832",
        "Office DDE and external-reference triage",
        findings=findings,
        counts=counts,
        notes=[*notes, "External targets were recorded as strings; none was fetched, opened or executed."],
    )



# --- G-0833 ---------------------------------------------------------------


def _decode_pdf_stream(body: str, filters: list[str]) -> bytes:
    match = re.search(r"stream\r?\n", body)
    if not match:
        return b""
    end = body.find("endstream", match.end())
    raw = body[match.end() : end if end >= 0 else min(len(body), MAX_DECODED_BYTES * 2)]
    raw = raw.encode("latin-1", "replace")[: MAX_DECODED_BYTES * 2]
    if "FlateDecode" in filters or "Fl" in filters:
        try:
            return zlib.decompressobj().decompress(raw, MAX_DECODED_BYTES)
        except zlib.error:
            return b""
    if "ASCIIHexDecode" in filters or "AHx" in filters:
        hex_only = bytes(char for char in raw if chr(char) in "0123456789abcdefABCDEF")
        try:
            return binascii.unhexlify(hex_only[: MAX_DECODED_BYTES * 2])[:MAX_DECODED_BYTES]
        except binascii.Error:
            return b""
    if "ASCII85Decode" in filters or "A85" in filters:
        # PDF streams put a newline between the encoded bytes and
        # ``endstream``; a85decode(adobe=True) rejects data after ``~>``.
        compact = bytes(char for char in raw if not chr(char).isspace())
        if compact.startswith(b"<~"):
            compact = compact[2:]
        if compact.endswith(b"~>"):
            compact = compact[:-2]
        try:
            return base64.a85decode(compact[: MAX_DECODED_BYTES * 2])[:MAX_DECODED_BYTES]
        except (binascii.Error, ValueError):
            return b""
    return raw[:MAX_DECODED_BYTES]

def pdf_javascript_catalog(data: bytes) -> dict[str, Any]:
    """G-0833: embedded PDF JavaScript, catalogued as text.

    Streams are decoded only when a standard PDF filter is declared.  The
    code is never parsed as JavaScript, executed or rendered.
    """

    raw = _bytes__w3_17b(data)
    if not raw.startswith(b"%PDF"):
        return _result(
            "G-0833",
            "PDF JavaScript catalogue",
            format="not-pdf",
            scripts=[],
            actions=[],
            notes=["The bytes do not start with a PDF header."],
        )
    text = raw[: min(len(raw), MAX_INPUT_BYTES)].decode("latin-1", "replace")
    objects: dict[int, dict[str, Any]] = {}
    for match in re.finditer(r"(?<!\d)(\d{1,7})\s+(\d{1,5})\s+obj\b", text):
        number = int(match.group(1))
        if number in objects or len(objects) >= MAX_OBJECTS:
            continue
        end = text.find("endobj", match.end())
        stop = end if 0 <= end <= match.end() + MAX_PART_BYTES else match.end() + MAX_PART_BYTES
        objects[number] = {
            "number": number,
            "generation": int(match.group(2)),
            "offset": match.start(),
            "body": text[match.end() : stop],
        }

    scripts: list[dict[str, Any]] = []
    actions: list[dict[str, Any]] = []
    js_objects = {
        number
        for number, obj in objects.items()
        if re.search(r"/(?:JS|JavaScript)\b", obj["body"])
    }
    for number, obj in objects.items():
        body = obj["body"]
        action_names = [
            name
            for name in ("OpenAction", "AA", "Names", "Launch")
            if re.search(rf"/{name}\b", body)
        ]
        referenced = {int(value) for value in re.findall(r"(\d{1,7})\s+\d{1,5}\s+R", body)}
        if ("OpenAction" in action_names or "AA" in action_names) and (
            number in js_objects or referenced & js_objects
        ):
            actions.append(
                {
                    "object": number,
                    "offset": hex(obj["offset"]),
                    "actions": action_names,
                    "detail": "JavaScript is referenced by an action dictionary; it was not triggered.",
                }
            )
        if number not in js_objects:
            continue
        filters = re.findall(r"/Filter\s*(?:/(\w+)|\[([^\]]{1,80})\])", body[:MAX_PART_BYTES])
        filter_names = [first or second for first, second in filters]
        reference = re.search(r"/JS\s+(\d{1,7})\s+(\d{1,5})\s+R", body)
        code = ""
        source = "inline"
        if reference:
            target = objects.get(int(reference.group(1)))
            if target is not None:
                source = f"indirect-object-{target['number']}"
                target_filters = re.findall(
                    r"/Filter\s*(?:/(\w+)|\[([^\]]{1,80})\])", target["body"][:MAX_PART_BYTES]
                )
                filter_names = [first or second for first, second in target_filters]
                code = _decode_pdf_stream(target["body"], filter_names)
                if not code:
                    literal = re.search(r"\(([^)]{1,4000})\)", target["body"], re.DOTALL)
                    code = literal.group(1).encode("latin-1", "replace") if literal else b""
        else:
            code = _decode_pdf_stream(body, filter_names)
            if not code:
                literal = re.search(r"/JS\s*\(([^)]{1,4000})\)", body, re.DOTALL)
                code = literal.group(1).encode("latin-1", "replace") if literal else b""
        name_match = re.search(r"\(([^)]{1,120})\)\s*\d+\s+\d+\s+R", body)
        if len(scripts) < MAX_ENTRIES:
            scripts.append(
                {
                    "object": number,
                    "generation": obj["generation"],
                    "offset": hex(obj["offset"]),
                    "name": _clean(name_match.group(1), 120) if name_match else "",
                    "source": source,
                    "filters": filter_names,
                    "decoded_bytes": len(code),
                    "snippet": _snippet(code.decode("latin-1", "replace")),
                    "truncated": len(code) > MAX_SNIPPET or len(code) >= MAX_DECODED_BYTES,
                }
            )
    return _result(
        "G-0833",
        "PDF JavaScript catalogue",
        format="pdf",
        scripts=scripts,
        actions=actions,
        counts={"script_objects": len(scripts), "action_objects": len(actions)},
        notes=[
            "JavaScript was decoded for reading only; it was not executed, interpreted, rendered or allowed to act.",
            "Objects are located by declared object syntax; incremental updates can leave older versions in the file.",
        ],
    )



# --- G-0834 ---------------------------------------------------------------


def _line_of(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1

def _nearest_tag(text: str, offset: int) -> str:
    before = text[max(0, offset - 600) : offset]
    matches = list(re.finditer(r"<([A-Za-z][\w:.-]*)", before))
    return matches[-1].group(1) if matches else ""

def _svg_attrs(chunk: str) -> dict[str, str]:
    attrs: dict[str, str] = {}
    for match in re.finditer(r"([\w:.-]+)\s*=\s*(['\"])(.*?)\2", chunk, re.DOTALL):
        key = match.group(1)
        if key in _SVG_ATTRS:
            attrs[key] = _snippet(match.group(3), 300)
    return attrs

def svg_script_catalog(data: bytes) -> dict[str, Any]:
    """G-0834: scripts and event handlers in an SVG, with their elements.

    Markup is scanned as text with hard ceilings; no XML entity expansion,
    rendering, browsing or reference fetching takes place.
    """

    raw = _bytes__w3_17b(data, field="svg", max_bytes=MAX_SVG_BYTES)
    text = raw.decode("utf-8", "replace")
    if text.startswith("\ufeff"):
        text = text[1:]
    limited = text[:MAX_SVG_BYTES]
    notes: list[str] = []
    if not re.search(r"<svg\b", limited[: 64 * 1024], re.IGNORECASE):
        notes.append("No SVG root element was found in the supplied text.")

    scripts: list[dict[str, Any]] = []
    for match in re.finditer(r"(?is)<script\b([^>]*)>(.*?)</script\s*>", limited):
        if len(scripts) >= MAX_ENTRIES:
            notes.append("script listing truncated")
            break
        code = match.group(2)
        scripts.append(
            {
                "element": "script",
                "line": _line_of(limited, match.start()),
                "attributes": _svg_attrs(match.group(1)),
                "snippet": _snippet(code),
                "code_bytes": len(code),
            }
        )
    handlers: list[dict[str, str]] = []
    for match in re.finditer(r"(?is)\bon[a-z]{3,24}\s*=\s*(['\"])(.*?)\1", limited):
        if len(handlers) >= MAX_ENTRIES:
            notes.append("event handler listing truncated")
            break
        attribute = match.group(0).split("=", 1)[0].strip()
        handlers.append(
            {
                "element": _nearest_tag(limited, match.start()),
                "attribute": attribute,
                "value": _snippet(match.group(2)),
                "line": str(_line_of(limited, match.start())),
            }
        )
    references: list[dict[str, Any]] = []
    for match in re.finditer(r"(?is)<([A-Za-z][\w:.-]*)\b([^>]*)>", limited):
        if len(references) >= MAX_ENTRIES:
            notes.append("active element listing truncated")
            break
        element = match.group(1)
        attrs = _svg_attrs(match.group(2))
        joined = " ".join(attrs.values()).lower()
        if element.lower() in _SVG_ACTIVE_ELEMENTS or "javascript:" in joined or "data:" in joined:
            references.append(
                {
                    "element": element,
                    "line": _line_of(limited, match.start()),
                    "attributes": attrs,
                }
            )
    return _result(
        "G-0834",
        "SVG script catalogue",
        format="svg",
        scripts=scripts,
        event_handlers=handlers,
        active_elements=references,
        counts={
            "scripts": len(scripts),
            "event_handlers": len(handlers),
            "active_elements": len(references),
        },
        notes=[*notes, "Scripts and references were catalogued as text; nothing was rendered, fetched or executed."],
    )


# --- shared bounds ---------------------------------------------------------

MAX_INPUT_BYTES__w3_17c = 8 * 1024 * 1024

MAX_YARA_SOURCE_BYTES = 2 * 1024 * 1024

MAX_SCAN_BYTES = 1024 * 1024

MAX_BENIGN_BYTES = 256 * 1024

MAX_SAMPLE_STORE_BYTES = 1024 * 1024

MAX_ISO_ENTRIES = 300

MAX_ISO_FILE_BYTES = 64 * 1024

MAX_RECORDS = 100

MAX_PREVIEW = 200

_SHA256 = re.compile(r"[0-9a-f]{64}\Z", re.IGNORECASE)

_FILENAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,120}\Z")

_ATTR_EVENT = re.compile(r"on[a-z]{3,32}\Z", re.IGNORECASE)

_JS_URL = re.compile(r"\s*javascript\s*:", re.IGNORECASE)

_AUTORUN_NAME = "AUTORUN.INF"

_SIG_VERSION = re.compile(r"(\d{4,8})\b")

_HEX = re.compile(r"[0-9a-fA-F]{64}\Z")

def _bytes__w3_17c(data: object, field: str, *, limit: int = MAX_INPUT_BYTES__w3_17c) -> bytes:
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise ValidationError(f"{field} must be bytes")
    raw = bytes(data)
    if len(raw) > limit:
        raise ValidationError(f"{field} exceeds the {limit} byte limit")
    return raw

def _text__w3_17c(value: object, field: str, *, limit: int = MAX_PREVIEW) -> str:
    if not isinstance(value, str):
        raise ValidationError(f"{field} must be a string")
    if len(value) > limit:
        raise ValidationError(f"{field} exceeds {limit} characters")
    return value.strip()

def _preview(value: object, limit: int = MAX_PREVIEW) -> str:
    return " ".join(str(value or "").split())[:limit]

def _sha256__w3_17c(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()

def _u16(data: bytes, offset: int) -> int:
    if offset < 0 or offset + 2 > len(data):
        return 0
    return struct.unpack_from("<H", data, offset)[0]

def _u32(data: bytes, offset: int) -> int:
    if offset < 0 or offset + 4 > len(data):
        return 0
    return struct.unpack_from("<I", data, offset)[0]



# ---------------------------------------------------------------------------
# G-0835 — event handlers in local HTML, without opening the page
# ---------------------------------------------------------------------------


class _HandlerCollector(HTMLParser):
    """Collect inline event handlers and script references from markup text."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=False)
        self.handlers: list[dict[str, Any]] = []
        self.javascript_urls: list[dict[str, str]] = []
        self.external_scripts: list[dict[str, str]] = []
        self.inline_documents = 0
        self.count = 0
        self.truncated = False

    def _record(self, tag: str, name: str, value: str | None, kind: str) -> None:
        self.count += 1
        if len(self.handlers) >= MAX_RECORDS:
            self.truncated = True
            return
        self.handlers.append(
            {
                "kind": kind,
                "tag": tag.lower()[:40],
                "attribute": name.lower()[:40],
                "value_preview": _preview(value or ""),
            }
        )

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        for name, value in attrs:
            lowered = name.lower()
            if _ATTR_EVENT.fullmatch(lowered):
                self._record(tag, name, value, "event-handler")
            elif lowered in {"href", "src", "action", "formaction", "data", "xlink:href"} and value and _JS_URL.match(value):
                if len(self.javascript_urls) < MAX_RECORDS:
                    self.javascript_urls.append({"tag": tag.lower()[:40], "attribute": lowered, "value_preview": _preview(value)})
                else:
                    self.truncated = True
            elif lowered == "srcdoc":
                self.inline_documents += 1
                self._record(tag, name, value, "inline-document")
            elif tag.lower() == "script" and lowered == "src" and value:
                if len(self.external_scripts) < MAX_RECORDS:
                    self.external_scripts.append({"attribute": "src", "value_preview": _preview(value)})
                else:
                    self.truncated = True

def html_event_handlers(data: object) -> dict[str, Any]:
    """G-0835: list event-handler attributes in local HTML, without loading it.

    The bytes are parsed as text only: no URL is fetched, no script runs and no
    page is opened. Long inputs are capped and overlong attribute values are
    shown as truncated previews.
    """

    raw = _bytes__w3_17c(data, "data")
    collector = _HandlerCollector()
    try:
        collector.feed(raw.decode("utf-8", errors="replace"))
        collector.close()
    except AssertionError:  # defensive: a malformed parser state is not a verdict
        pass
    return {
        "format": "html",
        "event_handlers": collector.handlers,
        "javascript_urls": collector.javascript_urls,
        "external_scripts": collector.external_scripts,
        "inline_documents": collector.inline_documents,
        "count": collector.count,
        "truncated": collector.truncated,
        "not_executed": True,
        "notes": [
            "Attributes are declared in the markup; the page was not opened and no handler was executed.",
            "Presence of a handler is a lead, not proof of malicious intent.",
        ],
    }



# ---------------------------------------------------------------------------
# G-0836 — LNK analysis already exists in modules/legacy_formats.analyse_lnk
# (declared targets, arguments, string data, extra blocks and target ID list).
# Intentionally not duplicated here; see docs/W3_17C.md.
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# G-0837 — boot entries and declared autorun files in ISO 9660 images
# ---------------------------------------------------------------------------


def _iso_directories(data: bytes) -> tuple[dict[str, Any], bool, list[str]]:
    """Return the primary descriptor, the boot flag and opening notes."""

    notes: list[str] = []
    if len(data) < 0x8800 or data[0x8001 : 0x8006] != b"CD001":
        raise ValidationError("not an ISO 9660 image")
    primary: dict[str, Any] | None = None
    boot = False
    boot_catalog: int | None = None
    for index in range(16, 80):
        offset = index * 2048
        descriptor = data[offset : offset + 2048]
        if len(descriptor) < 2048 or descriptor[1:6] != b"CD001":
            break
        kind = descriptor[0]
        if kind == 255:
            break
        if kind == 0:
            boot = boot or descriptor[7:30].startswith(b"EL TORITO SPECIFICATION")
            if boot and boot_catalog is None:
                boot_catalog = _u32(descriptor, 71)
        elif kind == 1 and primary is None:
            primary = {
                "root_extent": _u32(descriptor, 158),
                "root_size": _u32(descriptor, 166),
                "logical": _u16(descriptor, 128) or 2048,
            }
    if primary is None:
        raise ValidationError("missing primary volume descriptor")
    if boot_catalog is not None:
        notes.append(f"boot catalogue declared at sector {boot_catalog}; not followed")
    if boot:
        notes.append("El Torito boot descriptor declared; boot code was not read or executed")
    primary["boot"] = boot
    return primary, boot, notes

def _iso_entries(data: bytes, primary: dict[str, Any]) -> tuple[list[dict[str, Any]], bool]:
    logical = primary["logical"]
    queue: list[tuple[int, int, str, int]] = [(primary["root_extent"], primary["root_size"], "", 0)]
    seen: set[int] = set()
    entries: list[dict[str, Any]] = []
    truncated = False
    while queue and len(entries) < MAX_ISO_ENTRIES:
        extent, size, prefix, depth = queue.pop(0)
        if extent in seen or depth > 6:
            continue
        seen.add(extent)
        raw = data[extent * logical : extent * logical + min(size, 256 * 1024)]
        position = 0
        while position < len(raw) and len(entries) < MAX_ISO_ENTRIES:
            length = raw[position]
            if length == 0:
                position = (position // logical + 1) * logical
                continue
            record = raw[position : position + length]
            position += length
            if len(record) < 34:
                break
            name_length = record[32]
            name_raw = record[33 : 33 + name_length]
            if name_raw in (b"\0", b"\1"):
                continue
            if name_length > 1 and name_raw[:1] == b"\x00":
                # Joliet names are UTF-16BE; only needed to locate autorun.inf.
                name = name_raw.decode("utf-16-be", errors="replace")
            else:
                name = name_raw.decode("ascii", errors="replace")
            name = name.split(";", 1)[0].rstrip(".").strip()
            directory = bool(record[25] & 2)
            child_extent = _u32(record, 2)
            child_size = _u32(record, 10)
            path = f"{prefix}{name}" + ("/" if directory else "")
            entries.append({"path": _preview(path, 300), "extent": child_extent, "size": child_size, "directory": directory})
            if directory:
                queue.append((child_extent, child_size, path, depth + 1))
    if len(entries) >= MAX_ISO_ENTRIES:
        truncated = True
    return entries, truncated

def _autorun_directives(raw: bytes) -> list[dict[str, str]]:
    directives: list[dict[str, str]] = []
    section = ""
    for line in raw[:MAX_ISO_FILE_BYTES].decode("cp1252", errors="replace").splitlines():
        text = line.strip()
        if not text or text.startswith((";", "#")):
            continue
        header = re.fullmatch(r"\[([^\]]{1,80})\]", text)
        if header:
            section = header.group(1).strip()
            continue
        if "=" not in text:
            continue
        key, value = text.split("=", 1)
        key, value = key.strip().lower(), value.strip()
        if not key or not section.lower().startswith("autorun") and key not in {"useautoplay", "open", "shellexecute"}:
            continue
        if len(directives) >= MAX_RECORDS:
            break
        directives.append(
            {
                "section": _preview(section, 80),
                "key": _preview(key, 80),
                "value": _preview(value),
                "declares_execution": key in {"open", "shellexecute"} or key.endswith("\\command"),
            }
        )
    return directives

def iso_boot_autorun(data: object) -> dict[str, Any]:
    """G-0837: report boot descriptors and declared autorun files in an ISO.

    The image is parsed as bytes. Directives are declarations found in
    ``autorun.inf`` records; nothing is booted, mounted or opened.
    """

    raw = _bytes__w3_17c(data, "data")
    primary, _boot, notes = _iso_directories(raw)
    entries, truncated = _iso_entries(raw, primary)
    autorun_files = [item for item in entries if not item["directory"] and item["path"].upper().split("/")[-1].startswith(_AUTORUN_NAME)]
    directives: list[dict[str, str]] = []
    for item in autorun_files[:10]:
        start = item["extent"] * primary["logical"]
        directives.extend(_autorun_directives(raw[start : start + min(item["size"], MAX_ISO_FILE_BYTES)]))
    if truncated:
        notes.append("entry listing was capped; additional files may exist")
    return {
        "format": "iso",
        "boot": primary["boot"],
        "autorun_files": [item["path"] for item in autorun_files[:MAX_RECORDS]],
        "autorun_directives": directives[:MAX_RECORDS],
        "entry_count": len(entries),
        "truncated": truncated,
        "not_executed": True,
        "notes": notes + ["Autorun directives are text declarations; no file was opened or run."],
    }



# ---------------------------------------------------------------------------
# G-0838 — metadata of YARA scans with per-rule hash and declared version
# ---------------------------------------------------------------------------


def _compile(source: object) -> Any:
    if not isinstance(source, str):
        raise ValidationError("source must be a string")
    if len(source.encode("utf-8", errors="replace")) > MAX_YARA_SOURCE_BYTES:
        raise ValidationError(f"source exceeds the {MAX_YARA_SOURCE_BYTES} byte limit")
    try:
        return yara_engine.compile_rules(source)
    except yara_engine.YaraError as exc:
        raise ValidationError(f"YARA rule error: {exc}") from exc

def _rule_digest(rule: Any) -> str:
    canonical = {
        "name": rule.name,
        "tags": list(rule.tags),
        "meta": {str(key): str(value) for key, value in sorted(rule.meta.items(), key=lambda item: str(item[0]))},
        "strings": [
            {"identifier": item.identifier, "kind": item.kind, "pattern": (item.literal.hex() if item.literal is not None else str(item.pattern.pattern))}
            for item in rule.strings
        ],
        "private": bool(rule.private),
        "global": bool(rule.is_global),
    }
    return _sha256__w3_17c(json.dumps(canonical, sort_keys=True, ensure_ascii=False).encode("utf-8"))

def yara_rule_metadata(source: object, *, scan: object = None) -> dict[str, Any]:
    """G-0838: normalize scan metadata, preserving each rule's hash/version.

    The original source is never modified and no file is scanned here unless a
    caller-supplied ``scan`` result is attached. Rules come from the local
    stdlib-compatible engine; no external YARA binary is invoked.
    """

    ruleset = _compile(source)
    rules = []
    for rule in ruleset.rules:
        version = next((str(value) for key, value in rule.meta.items() if str(key).lower() == "version"), None)
        rules.append(
            {
                "name": rule.name[:200],
                "tags": [str(tag)[:80] for tag in rule.tags][:20],
                "version": _preview(version, 80) if version else None,
                "sha256": _rule_digest(rule),
                "string_count": len(rule.strings),
                "private": bool(rule.private),
                "global": bool(rule.is_global),
            }
        )
    payload: dict[str, Any] = {
        "source_sha256": _sha256__w3_17c(source.encode("utf-8")),
        "rule_count": len(rules),
        "rules": rules,
        "notes": ["Hashes identify the declared rule content; they are not reputation or a verdict."],
    }
    if scan is not None:
        if not isinstance(scan, Mapping):
            raise ValidationError("scan must be a mapping")
        payload["scan"] = {
            "match_count": scan.get("match_count", len(scan.get("matches") or [])),
            "timed_out": bool(scan.get("timed_out", False)),
            "engine": _preview(scan.get("engine", ""), 80),
        }
    return payload



# ---------------------------------------------------------------------------
# G-0839 — only approved rules, over a bounded local evidence copy
# ---------------------------------------------------------------------------


def approved_yara_scan(
    source: object,
    *,
    approved: Iterable[object],
    data: object,
    max_bytes: int = MAX_SCAN_BYTES,
) -> dict[str, Any]:
    """G-0839: scan a bounded copy of local bytes with approved rules only.

    ``approved`` names select rules from ``source``; every other rule is
    excluded. Only the first ``max_bytes`` bytes are copied into the scan. The
    bytes are never executed and no external process is started.
    """

    ruleset = _compile(source)
    if not isinstance(approved, Iterable) or isinstance(approved, (str, bytes)):
        raise ValidationError("approved must be an iterable of rule names")
    names = sorted({_text__w3_17c(name, "approved name", limit=200) for name in approved})
    if not isinstance(max_bytes, int) or isinstance(max_bytes, bool) or not 1 <= max_bytes <= MAX_SCAN_BYTES:
        raise ValidationError(f"max_bytes must be between 1 and {MAX_SCAN_BYTES}")
    raw = _bytes__w3_17c(data, "data", limit=MAX_INPUT_BYTES__w3_17c)
    selected = [rule for rule in ruleset.rules if rule.name in names]
    excluded = [rule.name[:200] for rule in ruleset.rules if rule.name not in names]
    unknown = [name for name in names if name not in {rule.name for rule in ruleset.rules}]
    sample = raw[:max_bytes]
    result = yara_engine.scan(yara_engine.RuleSet(rules=selected), sample)
    matches = [
        {"rule": str(match.get("rule", ""))[:200], "tags": [str(tag)[:80] for tag in match.get("tags", [])][:20]}
        for match in result.get("matches", [])
    ]
    notes = ["Only approved rules were used; a match is a pattern observation, not a verdict."]
    if unknown:
        notes.append("Unknown approved names were ignored: " + ", ".join(unknown[:10]))
    if len(raw) > max_bytes:
        notes.append(f"Evidence copy was capped at {max_bytes} bytes; later bytes were not scanned")
    return {
        "approved": names,
        "excluded": excluded[:MAX_RECORDS],
        "selected_count": len(selected),
        "scanned_bytes": len(sample),
        "source_bytes": len(raw),
        "truncated": len(raw) > max_bytes,
        "matches": matches[:MAX_RECORDS],
        "match_count": len(matches),
        "not_executed": True,
        "notes": notes,
    }



# ---------------------------------------------------------------------------
# G-0840 — benign corpus gate before bulk use
# ---------------------------------------------------------------------------


def validate_yara_for_bulk(source: object, *, benign: Mapping[str, object]) -> dict[str, Any]:
    """G-0840: check a rule set against benign bytes before allowing bulk use.

    ``benign`` maps a sample label to in-memory bytes. Nothing is written to
    disk or executed. ``allowed`` is false when any rule matches a benign
    sample or when the corpus is empty.
    """

    ruleset = _compile(source)
    if not isinstance(benign, Mapping) or not benign:
        raise ValidationError("benign must be a non-empty mapping of label to bytes")
    false_positives: list[dict[str, Any]] = []
    checked = 0
    for label, value in benign.items():
        name = _text__w3_17c(label, "benign label", limit=120)
        raw = _bytes__w3_17c(value, f"benign[{name}]", limit=MAX_BENIGN_BYTES)
        checked += 1
        result = yara_engine.scan(ruleset, raw)
        matched = sorted({str(match.get("rule", ""))[:200] for match in result.get("matches", [])})
        if matched:
            false_positives.append({"sample": name, "rules": matched[:20]})
    return {
        "valid": True,
        "allowed": not false_positives,
        "sample_count": checked,
        "false_positives": false_positives[:MAX_RECORDS],
        "notes": [
            "A clean result on a synthetic corpus is not proof of a low false-positive rate on real files.",
            "Bulk use remains gated by the explicit 'allowed' flag; no rule was auto-enabled.",
        ],
    }



# ---------------------------------------------------------------------------
# G-0841 — separate YARA, heuristic and antivirus signals
# ---------------------------------------------------------------------------

_HEURISTIC_WEIGHTS = {
    "high-entropy": 2,
    "extension-mismatch": 2,
    "lnk-command": 3,
    "lnk-padded-arguments": 2,
    "pdf-active-content": 2,
    "iso-executable-content": 2,
    "msi-custom-actions": 2,
    "embedded-executable": 3,
    "embedded-private-key": 3,
    "truncated-structure": 1,
    "structural-note": 1,
    "rtf-active-content": 2,
    "ole-embedded-objects": 1,
}

def separate_signals(analysis: object) -> dict[str, Any]:
    """G-0841: keep YARA matches, heuristic score and AV verdict in distinct fields."""

    if not isinstance(analysis, Mapping):
        raise ValidationError("analysis must be a mapping")
    yara = analysis.get("yara") if isinstance(analysis.get("yara"), Mapping) else {}
    yara_matches: list[str] = []
    for item in yara.get("rulesets") or []:
        if isinstance(item, Mapping):
            for match in item.get("matches") or []:
                if isinstance(match, Mapping):
                    yara_matches.append(f"{item.get('ruleset', '')}:{match.get('rule', '')}")
    findings = [item for item in analysis.get("findings") or [] if isinstance(item, Mapping)]
    reasons = [
        {"code": _preview(item.get("code", ""), 80), "level": _preview(item.get("level", ""), 20)}
        for item in findings
        if item.get("code") in _HEURISTIC_WEIGHTS
    ][:MAX_RECORDS]
    score = sum(_HEURISTIC_WEIGHTS.get(item.get("code"), 0) for item in findings)
    antivirus = analysis.get("antivirus") if isinstance(analysis.get("antivirus"), Mapping) else {}
    return {
        "yara": {
            "matches": yara_matches[:MAX_RECORDS],
            "match_count": len(yara_matches),
        },
        "heuristic": {
            "score": min(score, 100),
            "scale_max": 100,
            "reasons": reasons,
        },
        "antivirus": {
            "status": _preview(antivirus.get("status", "not-run"), 40),
            "signature": _preview(antivirus.get("signature", ""), 120),
            "engine": _preview(antivirus.get("engine", ""), 120),
            "error": _preview(antivirus.get("error", ""), 120),
        },
        "notes": ["Signals are independent observations; this module does not combine them into a verdict."],
    }



# ---------------------------------------------------------------------------
# G-0842 — structured import of ClamAV results, with signature version
# ---------------------------------------------------------------------------


def _signature_version(text: str) -> str:
    match = _SIG_VERSION.search(text)
    return match.group(1) if match else ""

def import_clamav_result(scan: object, *, engine: object = None) -> dict[str, Any]:
    """G-0842: normalize a ClamAV result, preserving engine/signature versions."""

    if not isinstance(scan, Mapping):
        raise ValidationError("scan must be a mapping")
    status = str(scan.get("status", ""))
    if status not in {"clean", "infected", "error", "unavailable"}:
        raise ValidationError("scan.status must be clean, infected, error or unavailable")
    engine_map = engine if isinstance(engine, Mapping) else {}
    version_text = str(engine_map.get("version", scan.get("engine", "")))
    return {
        "scanner": "ClamAV",
        "status": status,
        "signature": _preview(scan.get("signature", ""), 200) if status == "infected" else "",
        "error": _preview(scan.get("error", ""), 200) if status == "error" else "",
        "engine_version": _preview(version_text, 200),
        "signature_version": _signature_version(version_text),
        "mode": _preview(scan.get("mode", ""), 40),
        "elapsed_ms": scan.get("elapsed_ms") if isinstance(scan.get("elapsed_ms"), int) else None,
        "notes": ["Engine and signature versions identify the database used; they are not a verdict."],
    }



# ---------------------------------------------------------------------------
# G-0843 — compare independent scanners without choosing a winner
# ---------------------------------------------------------------------------


def compare_scanner_results(results: Sequence[object]) -> dict[str, Any]:
    """G-0843: align diagnoses from independent scanners, no automatic winner."""

    if not isinstance(results, Sequence) or isinstance(results, (str, bytes)) or not results:
        raise ValidationError("results must be a non-empty sequence")
    scanners: list[dict[str, Any]] = []
    for item in results:
        if not isinstance(item, Mapping):
            raise ValidationError("each result must be a mapping")
        name = _text__w3_17c(item.get("scanner", item.get("engine", "unknown")), "scanner", limit=120)
        verdict = str(item.get("verdict", item.get("status", "unknown"))).lower()
        if verdict not in {"clean", "infected", "error", "unknown", "unavailable"}:
            verdict = "unknown"
        scanners.append(
            {
                "scanner": name,
                "verdict": verdict,
                "detail": _preview(item.get("signature", item.get("detail", "")), 200),
                "version": _preview(item.get("version", ""), 200),
            }
        )
    positions: dict[str, list[str]] = {"infected": [], "clean": [], "other": []}
    for item in scanners:
        bucket = "other" if item["verdict"] not in ("infected", "clean") else item["verdict"]
        positions[bucket].append(item["scanner"])
    decisive = [item for item in scanners if item["verdict"] in {"infected", "clean"}]
    agreement = bool(decisive) and len({item["verdict"] for item in decisive}) == 1
    return {
        "scanners": scanners,
        "verdicts": {item["scanner"]: item["verdict"] for item in scanners},
        "positions": positions,
        "agreement": agreement,
        "conflicting": not agreement and len(decisive) > 1,
        "winner": None,
        "notes": [
            "No scanner is chosen automatically; disagreements stay visible for contextual review.",
            "Different signatures, engines or scopes can legitimately disagree.",
        ],
    }



# ---------------------------------------------------------------------------
# G-0844 — catalog of static behavioural indicators by format family
# ---------------------------------------------------------------------------


STATIC_INDICATOR_CATALOG: dict[str, tuple[dict[str, str], ...]] = {
    "html": (
        {"code": "html-event-handler", "meaning": "Inline on* attribute declared in markup", "signal": "scripting lead", "not": "execution proof"},
        {"code": "html-js-url", "meaning": "javascript: URI in a navigation attribute", "signal": "scripting lead", "not": "reputation"},
        {"code": "html-remote-script", "meaning": "External script reference", "signal": "fetch lead (not fetched)", "not": "content of the script"},
    ),
    "lnk": (
        {"code": "lnk-command", "meaning": "Target/arguments reference a script host or remote path", "signal": "execution lead", "not": "confirmation the target exists"},
        {"code": "lnk-padded-arguments", "meaning": "Long whitespace hides the command in a dialog", "signal": "obfuscation lead", "not": "maliciousness"},
        {"code": "lnk-tracker", "meaning": "Tracker extra block with machine identifier", "signal": "provenance lead", "not": "attribution"},
    ),
    "iso": (
        {"code": "iso-el-torito", "meaning": "El Torito boot descriptor declared", "signal": "boot capability", "not": "boot code inspection"},
        {"code": "iso-autorun", "meaning": "autorun.inf declares an action", "signal": "auto-play lead", "not": "policy state of a host"},
        {"code": "iso-executable-content", "meaning": "Executable/script file listed in the image", "signal": "delivery lead", "not": "file behaviour"},
    ),
    "pdf": (
        {"code": "pdf-active-content", "meaning": "JavaScript, open action or launch action declared", "signal": "active-content lead", "not": "execution"},
        {"code": "pdf-encrypted", "meaning": "Encryption declared", "signal": "coverage gap", "not": "maliciousness"},
    ),
    "ole": (
        {"code": "ole-embedded-objects", "meaning": "Embedded OLE objects listed", "signal": "nested-content lead", "not": "object content"},
        {"code": "msi-custom-actions", "meaning": "CustomAction table declared", "signal": "install-time action lead", "not": "action outcome"},
    ),
    "rtf": (
        {"code": "rtf-remote-template", "meaning": "Remote template reference", "signal": "fetch lead", "not": "retrieved content"},
        {"code": "rtf-active-content", "meaning": "Active control or object declaration", "signal": "active-content lead", "not": "execution"},
    ),
    "executable": (
        {"code": "embedded-executable", "meaning": "Another executable header appears inside the file", "signal": "packing/nesting lead", "not": "carved payload"},
        {"code": "executable-static-only", "meaning": "Headers and sections parsed statically", "signal": "structure", "not": "runtime behaviour"},
    ),
    "archive": (
        {"code": "archive-many-entries", "meaning": "Large member count", "signal": "bulk lead", "not": "extracted content"},
        {"code": "archive-nested", "meaning": "Archive nested inside an archive", "signal": "layering lead", "not": "member behaviour"},
    ),
    "image": (
        {"code": "exif-gps", "meaning": "GPS coordinates in metadata", "signal": "provenance lead", "not": "origin proof"},
        {"code": "appended-data", "meaning": "Bytes appended after image markers", "signal": "staging lead", "not": "decoded payload"},
    ),
    "text": (
        {"code": "high-entropy", "meaning": "High byte entropy", "signal": "compression/encryption lead", "not": "maliciousness"},
        {"code": "embedded-indicator", "meaning": "Syntactic URL/IP/hash-like string", "signal": "pivot lead", "not": "reputation"},
    ),
}

def static_indicator_catalog(kind: object = None) -> dict[str, Any]:
    """G-0844: return the static-indicator catalog, optionally for one family."""

    if kind is not None:
        family = _text__w3_17c(kind, "kind", limit=80).lower()
        if family not in STATIC_INDICATOR_CATALOG:
            raise ValidationError("unknown format family: " + family)
        families = {family: STATIC_INDICATOR_CATALOG[family]}
    else:
        families = dict(STATIC_INDICATOR_CATALOG)
    return {
        "families": {name: [dict(item) for item in items] for name, items in families.items()},
        "family_count": len(families),
        "note": "Indicators are static observations with explicit 'not' limits; none is a verdict.",
    }



# ---------------------------------------------------------------------------
# G-0845 — regions that justify review with a specialized tool
# ---------------------------------------------------------------------------

_REVIEW_TOOLS = {
    "high-entropy": "entropy/hex inspection",
    "extension-mismatch": "header and hex inspection",
    "lnk-command": "shortcut property/hex inspection",
    "lnk-padded-arguments": "shortcut property/hex inspection",
    "pdf-active-content": "PDF structure inspector",
    "iso-executable-content": "disc-image browser",
    "iso-autorun": "disc-image browser",
    "msi-custom-actions": "MSI table viewer",
    "embedded-executable": "carving/hex editor",
    "embedded-private-key": "credential-handling tool",
    "truncated-structure": "original untruncated file",
    "structural-note": "binary structure viewer",
    "ole-embedded-objects": "OLE object viewer",
    "rtf-active-content": "RTF structure inspector",
    "yara-match": "rule source and matched-byte viewer",
    "antivirus-detection": "isolated analysis environment",
}

def manual_review_regions(analysis: object) -> dict[str, Any]:
    """G-0845: list regions worth a specialist tool, with explicit reasons."""

    if not isinstance(analysis, Mapping):
        raise ValidationError("analysis must be a mapping")
    regions: list[dict[str, Any]] = []
    for finding in analysis.get("findings") or []:
        if not isinstance(finding, Mapping):
            continue
        code = str(finding.get("code", ""))
        if len(regions) >= MAX_RECORDS:
            break
        regions.append(
            {
                "area": _preview(code, 80),
                "reason": _preview(finding.get("message", ""), 240),
                "tool": _REVIEW_TOOLS.get(code, "structure/hex inspection"),
                "priority": "high" if finding.get("level") == "warning" else "review",
            }
        )
    embedded = analysis.get("embedded")
    if isinstance(embedded, Mapping):
        for item in embedded.get("items") or []:
            if not isinstance(item, Mapping) or len(regions) >= MAX_RECORDS:
                continue
            regions.append(
                {
                    "area": "embedded-signature",
                    "offset": f"0x{item.get('offset', 0):x}" if isinstance(item.get("offset"), int) else "",
                    "reason": _preview(item.get("label", "signature appears at an offset"), 240),
                    "tool": "carving/hex editor",
                    "priority": "review",
                }
            )
    return {
        "regions": regions[:MAX_RECORDS],
        "count": len(regions),
        "truncated": len(regions) >= MAX_RECORDS,
        "note": "Regions are leads for review with a specialized tool; no tool was run and no conclusion is drawn.",
    }



# ---------------------------------------------------------------------------
# G-0846 — explicit static coverage report (what was not examined)
# ---------------------------------------------------------------------------


def static_coverage_report(analysis: object) -> dict[str, Any]:
    """G-0846: highlight explicitly everything a static pass did not examine."""

    if not isinstance(analysis, Mapping):
        raise ValidationError("analysis must be a mapping")
    examined = [key for key in ("format", "hashes", "structure", "metadata", "strings", "indicators", "text") if key in analysis]
    limitations = [str(item)[:400] for item in analysis.get("limitations") or [] if isinstance(item, str)]
    not_examined = [
        "Sample bytes were not executed, emulated, detonated or opened by an application.",
        "No network request, reputation lookup or remote content fetch was made.",
        "Archive members were listed but not extracted to disk.",
        "Embedded signatures were located but not carved or validated.",
        "Encrypted or compressed inner content was not decrypted or decompressed past bounded headers.",
        "Runtime behaviour, persistence and memory-resident activity were not observed.",
        "OCR and specialized parsers were not forced when unavailable or inconclusive.",
        "No malware verdict, attribution or intent inference was produced.",
    ]
    for item in limitations:
        if item not in not_examined:
            not_examined.append(item)
    return {
        "examined": examined,
        "not_examined": not_examined,
        "limitations": limitations,
        "explicit": True,
        "note": "Coverage is stated explicitly: absence of a finding is not evidence of safety.",
    }



# ---------------------------------------------------------------------------
# G-0847 — storing a sample only with an explicit directory and local limits
# ---------------------------------------------------------------------------


def store_sample(
    data: object,
    *,
    directory: object,
    filename: object = "",
    max_bytes: int = MAX_SAMPLE_STORE_BYTES,
) -> dict[str, Any]:
    """G-0847: write bytes to an explicitly chosen directory, with a hard cap.

    There is deliberately no default directory. An existing target is never
    overwritten (``O_EXCL``) and the file is created with mode 0600.
    """

    raw = _bytes__w3_17c(data, "data", limit=MAX_SAMPLE_STORE_BYTES)
    if not isinstance(max_bytes, int) or isinstance(max_bytes, bool) or not 1 <= max_bytes <= MAX_SAMPLE_STORE_BYTES:
        raise ValidationError(f"max_bytes must be between 1 and {MAX_SAMPLE_STORE_BYTES}")
    if len(raw) > max_bytes:
        raise ValidationError(f"sample exceeds the {max_bytes} byte limit")
    folder = _text__w3_17c(directory, "directory", limit=4096)
    if not folder:
        raise ValidationError("directory must be chosen explicitly")
    resolved = os.path.realpath(folder)
    if not os.path.isdir(resolved):
        raise ValidationError("directory does not exist")
    digest = _sha256__w3_17c(raw)
    name = _text__w3_17c(filename, "filename", limit=160) if filename is not None else ""
    if name:
        if not _FILENAME.fullmatch(name):
            raise ValidationError("filename must be a simple name without separators")
        if name.startswith("."):
            raise ValidationError("filename must not be hidden")
    else:
        name = "sample-" + digest[:16] + ".bin"
    path = os.path.join(resolved, name)
    try:
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError as exc:
        raise ValidationError("target file already exists; it was not overwritten") from exc
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(raw)
    except BaseException:
        try:
            os.unlink(path)
        except OSError:
            pass
        raise
    return {
        "stored": True,
        "path": path,
        "filename": name,
        "size_bytes": len(raw),
        "sha256": digest,
        "mode": "0600",
        "notes": ["Stored only because the caller chose this directory explicitly; the sample was not opened or executed."],
    }



# ---------------------------------------------------------------------------
# G-0848 — hash-only reference mode
# ---------------------------------------------------------------------------


def hash_reference(data: object = None, *, sha256: object = None) -> dict[str, Any]:
    """G-0848: reference a sample by hash without keeping any of its bytes."""

    has_data = data is not None
    has_digest = sha256 is not None
    if has_data == has_digest:
        raise ValidationError("provide either data or sha256, not both")
    if has_data:
        raw = _bytes__w3_17c(data, "data")
        digest = _sha256__w3_17c(raw)
        fingerprints = {"sha1": hashlib.sha1(raw).hexdigest(), "md5": hashlib.md5(raw).hexdigest()}
    else:
        digest = _text__w3_17c(sha256, "sha256", limit=64).lower()
        if not _HEX.fullmatch(digest):
            raise ValidationError("sha256 must be 64 hexadecimal characters")
        fingerprints = {"sha1": None, "md5": None}
    return {
        "mode": "hash-only",
        "sha256": digest,
        **fingerprints,
        "bytes_stored": False,
        "note": "Only the digest is retained; sample bytes are neither written nor kept in the result.",
    }



# ---------------------------------------------------------------------------
# G-0849 — benign in-memory corpus for parser false-positive checks
# ---------------------------------------------------------------------------


def benign_corpus() -> dict[str, bytes]:
    """G-0849: return small synthetic benign samples, generated in memory."""

    return {
        "plain.txt": b"Hello world. This is ordinary text with no active content.\n",
        "page.html": b"<!doctype html><html><head><title>Notes</title></head><body><p>Plain notes.</p></body></html>",
        "data.json": b'{"title":"notes","items":[1,2,3],"active":false}',
        "data.xml": b"<?xml version='1.0'?><catalog><item id='1'>book</item></catalog>",
        "table.csv": b"name,value\nalpha,1\nbeta,2\n",
        "readme.md": b"# Notes\n\nA short, harmless document.\n",
    }

def check_parser_false_positives(
    parser: Callable[[bytes], object],
    *,
    corpus: object = None,
) -> dict[str, Any]:
    """G-0849: run a parser over benign bytes and report false positives.

    A crash or a non-empty ``findings``/``flags`` result on benign input is
    reported as a possible false positive; it is not a verdict on the parser.
    """

    if not callable(parser):
        raise ValidationError("parser must be callable")
    samples = benign_corpus() if corpus is None else corpus
    if not isinstance(samples, Mapping) or not samples:
        raise ValidationError("corpus must be a non-empty mapping of label to bytes")
    failures: list[dict[str, str]] = []
    flagged: list[dict[str, Any]] = []
    checked = 0
    for label, value in samples.items():
        name = _text__w3_17c(label, "corpus label", limit=120)
        raw = _bytes__w3_17c(value, f"corpus[{name}]", limit=MAX_BENIGN_BYTES)
        checked += 1
        try:
            result = parser(raw)
        except Exception as exc:  # a parser crash on benign input is the signal
            failures.append({"sample": name, "error": _preview(str(exc), 200)})
            continue
        if isinstance(result, Mapping):
            hits = list(result.get("findings") or []) + list(result.get("flags") or [])
            if hits:
                flagged.append({"sample": name, "count": min(len(hits), 3)})
    return {
        "sample_count": checked,
        "failures": failures[:MAX_RECORDS],
        "flagged": flagged[:MAX_RECORDS],
        "clean": checked - len(failures) - len(flagged),
        "notes": ["Benign inputs are synthetic; results are triage leads for parser review, not proof of a defect."],
    }



# ---------------------------------------------------------------------------
# G-0850 — warnings against opening suspicious files in common applications
# ---------------------------------------------------------------------------

_OPEN_RISK_EXTENSIONS = frozenset(
    {"exe", "dll", "scr", "com", "pif", "lnk", "js", "jse", "vbs", "vbe", "wsf", "hta", "bat", "cmd", "ps1", "msi", "cpl", "iso", "img", "vhd", "jar", "docm", "xlsm", "pptm"}
)

_APP_BY_EXTENSION = {
    "iso": ("disc/image mounter or burner", "file manager double-click"),
    "img": ("disc/image mounter or burner", "file manager double-click"),
    "lnk": ("shortcut property viewer", "file manager double-click"),
    "js": ("text editor", "script host"),
    "vbs": ("text editor", "script host"),
    "ps1": ("text editor", "script host"),
    "hta": ("text editor", "web browser"),
    "docm": ("office suite in protected view", "office suite with macros enabled"),
    "xlsm": ("office suite in protected view", "office suite with macros enabled"),
    "pptm": ("office suite in protected view", "office suite with macros enabled"),
    "exe": ("isolated analysis environment", "double-click from a file manager"),
    "scr": ("isolated analysis environment", "file manager double-click"),
    "msi": ("isolated analysis environment", "installer double-click"),
}

def open_warnings(filename: object = "", *, analysis: object = None) -> dict[str, Any]:
    """G-0850: advisory warnings to avoid opening a suspicious file normally.

    Nothing is opened, previewed or launched by this function; the result is
    purely advisory text derived from the declared name and prior findings.
    """

    name = _text__w3_17c(filename, "filename", limit=300)
    extension = name.rsplit(".", 1)[-1].lower() if "." in name else ""
    report = analysis if isinstance(analysis, Mapping) else {}
    codes = [str(item.get("code", "")) for item in report.get("findings") or [] if isinstance(item, Mapping)]
    av = report.get("antivirus") if isinstance(report.get("antivirus"), Mapping) else {}
    yara = report.get("yara") if isinstance(report.get("yara"), Mapping) else {}
    signals = [code for code in codes if code in _REVIEW_TOOLS]
    infected = av.get("status") == "infected"
    yara_hits = bool(yara.get("match_count"))
    if infected or extension in {"exe", "scr", "com", "pif", "dll"}:
        level = "high"
    elif extension in _OPEN_RISK_EXTENSIONS or signals or yara_hits:
        level = "medium"
    elif name:
        level = "low"
    else:
        level = "unknown"
    warnings: list[str] = []
    if extension in _OPEN_RISK_EXTENSIONS:
        warnings.append(f"The extension '{extension}' is associated with executable or active content.")
    if infected:
        warnings.append("An antivirus engine reported a signature; treat the file as suspicious.")
    if yara_hits:
        warnings.append("Local YARA rules matched the bytes; a match is a pattern observation, not a verdict.")
    for code in signals[:5]:
        warnings.append(f"Static signal '{code}' was recorded; see the structured finding.")
    if not warnings:
        warnings.append("No specific static signal was supplied; the file was not inspected by this advisory.")
    apps = _APP_BY_EXTENSION.get(extension, ("structure/hex inspection", "default application double-click"))
    return {
        "filename": name,
        "risk_level": level,
        "warnings": warnings[:MAX_RECORDS],
        "do_not_open_with": [apps[1]],
        "open_only_with": [apps[0]],
        "guidance": [
            "Keep the original bytes unchanged and work on a copy in an isolated environment.",
            "Inspect structure and metadata with a read-only tool before any application opens the file.",
        ],
        "not_opened": True,
        "note": "Advisory only: nothing was opened, previewed or executed, and no verdict is issued.",
    }

__all__ = [
    'MAX_INPUT_BYTES__w3_17c',
    'MAX_SAMPLE_STORE_BYTES',
    'STATIC_INDICATOR_CATALOG',
    'approved_yara_scan',
    'benign_corpus',
    'certificate_provenance',
    'check_parser_false_positives',
    'compare_scanner_results',
    'declared_attachments',
    'elf_dynamic_dependencies',
    'embedded_certificate_chains',
    'expansion_budget',
    'exported_symbols',
    'hash_reference',
    'header_size_consistency',
    'high_entropy_resources',
    'html_event_handlers',
    'import_clamav_result',
    'import_olevba_report',
    'iso_boot_autorun',
    'manual_review_regions',
    'office_external_references',
    'ole_object_inventory',
    'open_warnings',
    'package_tree',
    'pdf_javascript_catalog',
    'separate_signals',
    'signature_inventory',
    'signature_timestamp_review',
    'static_coverage_report',
    'static_indicator_catalog',
    'store_sample',
    'svg_script_catalog',
    'validate_yara_for_bulk',
    'yara_rule_metadata',
]
