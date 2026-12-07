"""Detecção e extração de instaladores NSIS e Inno Setup (lote E05, grupo E).

Análise estática e offline: localiza as assinaturas conhecidas dos dois
empacotadores dentro dos bytes do instalador, interpreta os cabeçalhos e
tenta recuperar o script (o script compilado fica comprimido — zlib, LZMA
ou bzip2 — e é descompactado em memória; quando a descompressão não é
possível, devolve as strings legíveis da região, assinalando o método).

Nada é executado nem escrito em disco; só os bytes fornecidos são lidos.
"""

from __future__ import annotations

import bz2
import lzma
import re
import struct
import zlib
from typing import Any

from ..errors import ValidationError

__all__ = [
    "detect_nsis_installer",
    "detect_inno_installer",
    "extract_nsis_script",
    "extract_inno_script",
]

MAX_FILE_BYTES = 64 * 1024 * 1024
MAX_DECOMPRESSED = 16 * 1024 * 1024
MAX_SCRIPT_CHARS = 200_000

_NSIS_MAGIC = b"NullsoftInst"
_NSIS_SIGINFO = 0xDEADBEEF
_NSIS_VERSION_RE = re.compile(rb"Nullsoft Install System v?([0-9][0-9A-Za-z._-]*)")
_INNO_DATA_RE = re.compile(rb"Inno Setup Setup Data \(([0-9][0-9A-Za-z._-]*)\)")
_INNO_VERSION_RE = re.compile(rb"Inno Setup[^\r\n]{0,80}?([0-9]+\.[0-9]+(?:\.[0-9]+)?)")
_INNO_MAGIC = b"Inno Setup Setup Data"

_NSIS_SCRIPT_TOKENS = (
    "Section", "Function", "StrCpy", "MessageBox", "File", "WriteRegStr",
    "WriteRegDWORD", "DeleteRegKey", "CreateDirectory", "SetOutPath",
    "Exec", "ExecWait", "CopyFiles", "Delete", "RMDir", "WriteINIStr",
    "ReadRegStr", "IfFileExists", "Goto", "Call", "Return", "DetailPrint",
    "SetRegView", "RequestExecutionLevel", "Name", "OutFile", "InstallDir",
)
_INNO_SECTION_RE = re.compile(r"^\[(Setup|Files|Dirs|Registry|Run|Icons|Tasks|Languages|Types|Components|Code|UninstallDelete)\]", re.MULTILINE)
_STRING_RE = re.compile(rb"[\x20-\x7e]{4,400}")
_STRING16_RE = re.compile(rb"(?:[\x20-\x7e]\x00){4,400}")


def _as_bytes(data: Any, label: str = "data") -> bytes:
    """Valida bytes de entrada dentro do teto de tamanho."""
    if isinstance(data, (bytearray, memoryview)):
        data = bytes(data)
    if not isinstance(data, bytes):
        raise ValidationError(f"{label} deve ser bytes")
    if not data:
        raise ValidationError(f"{label} não pode estar vazio")
    if len(data) > MAX_FILE_BYTES:
        raise ValidationError(f"{label} excede {MAX_FILE_BYTES} bytes")
    return data


def _strings(data: bytes) -> list[dict[str, Any]]:
    """Extrai strings ASCII e UTF-16LE com offset (só leitura)."""
    found: list[dict[str, Any]] = []
    for match in _STRING_RE.finditer(data):
        found.append({"offset": match.start(), "encoding": "ascii", "value": match.group().decode("latin-1")})
    for match in _STRING16_RE.finditer(data):
        found.append({"offset": match.start(), "encoding": "utf-16le", "value": match.group().decode("utf-16-le", errors="replace")})
    found.sort(key=lambda item: item["offset"])
    return found


def _decompress_limited(kind: str, chunk: bytes) -> bytes:
    """Descompacta com teto de saída (protege contra bomba de compressão)."""
    if kind == "zlib":
        obj = zlib.decompressobj()
    elif kind == "lzma-alone":
        obj = lzma.LZMADecompressor(format=lzma.FORMAT_ALONE)
    elif kind == "lzma-raw":
        obj = lzma.LZMADecompressor(format=lzma.FORMAT_RAW, filters=[
            {"id": lzma.FILTER_LZMA1, "dict_size": 1 << 23, "lc": 3, "lp": 0, "pb": 2}])
    elif kind == "bz2":
        obj = bz2.BZ2Decompressor()
    else:  # pragma: no cover - defesa
        raise ValueError(kind)
    out = obj.decompress(chunk, MAX_DECOMPRESSED + 1)
    if len(out) > MAX_DECOMPRESSED:
        raise ValueError("saída descompactada excede o teto")
    return out


def _try_decompress(blob: bytes) -> tuple[bytes | None, str | None]:
    """Tenta zlib, LZMA (alone e raw) e bzip2 sobre o início do blob.

    Os instaladores comprimem o bloco de dados; o formato exato varia com
    a versão e as opções de compilação, por isso tenta-se cada formato no
    início do bloco e também depois de um eventual cabeçalho curto.
    """
    for start in (0, 1, 2, 4, 5, 6, 8, 10, 12, 16, 20, 32):
        if start >= len(blob):
            break
        chunk = blob[start:start + MAX_DECOMPRESSED]
        for kind in ("zlib", "lzma-alone", "lzma-raw", "bz2"):
            try:
                out = _decompress_limited(kind, chunk)
            except (ValueError, EOFError, lzma.LZMAError, zlib.error, OSError):
                continue
            if out:
                return out, f"{kind}@{start}"
    return None, None


def _script_lines(text: str, tokens: tuple[str, ...]) -> list[str]:
    """Filtra linhas que parecem comandos de script de instalador."""
    lines: list[str] = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or len(line) > 500:
            continue
        first = line.split(None, 1)[0].strip("\"'") if line.split() else ""
        if first in tokens or line.startswith((";", "#")) or _INNO_SECTION_RE.match(line):
            lines.append(line)
    return lines


# ---------------------------------------------------------------------------
# NSIS
# ---------------------------------------------------------------------------


def detect_nsis_installer(data: bytes) -> dict[str, Any]:
    """Detecta instalador NSIS (assinatura e cabeçalho).

    Procura a assinatura ``NullsoftInst`` e o ``siginfo`` 0xDEADBEEF do
    firstheader NSIS, e a string de versão ``Nullsoft Install System``.
    Devolve ``detected`` e os offsets encontrados; sem a assinatura,
    ``detected`` é falso (a presença isolada da string, sem o siginfo, é
    assinalada como fraca).
    """
    payload = _as_bytes(data)
    offsets = [m.start() for m in re.finditer(re.escape(_NSIS_MAGIC), payload)]
    siginfo_offsets: list[int] = []
    for offset in offsets:
        window = payload[offset:offset + 512]
        for index in range(0, len(window) - 3, 4):
            if struct.unpack_from("<I", window, index)[0] == _NSIS_SIGINFO:
                siginfo_offsets.append(offset + index)
                break
    version_match = _NSIS_VERSION_RE.search(payload)
    version = version_match.group(1).decode("latin-1", errors="replace") if version_match else None
    strong = bool(siginfo_offsets)
    return {
        "detected": bool(offsets) and strong,
        "weak_match": bool(offsets) and not strong,
        "format": "nsis",
        "signature": "NullsoftInst",
        "signature_offsets": offsets[:10],
        "siginfo": "0xDEADBEEF",
        "siginfo_offsets": siginfo_offsets[:10],
        "version": version,
        "is_pe": payload[:2] == b"MZ",
    }


def extract_nsis_script(data: bytes) -> dict[str, Any]:
    """Extrai o script NSIS do instalador.

    Localiza o firstheader NSIS, tenta descompactar o bloco de dados
    (zlib/LZMA/bzip2) em memória e recolhe as linhas que parecem comandos
    NSIS (Section, Function, WriteRegStr, ...). Se a descompressão falhar,
    cai para as strings legíveis da região a seguir ao cabeçalho, com o
    método assinalado. O script NSIS é compilado para opcodes, por isso o
    resultado é uma recuperação das strings/comandos, não o fonte original.
    """
    payload = _as_bytes(data)
    detection = detect_nsis_installer(payload)
    if not detection["signature_offsets"]:
        raise ValidationError("assinatura NSIS (NullsoftInst) não encontrada")
    start = detection["signature_offsets"][0]
    # O firstheader tem 5 dwords (flags, siginfo, 3x nsinst) + tamanhos;
    # o bloco comprimido começa logo a seguir à assinatura/cabeçalho.
    blob_start = start + len(_NSIS_MAGIC)
    decompressed, method = _try_decompress(payload[blob_start:blob_start + MAX_DECOMPRESSED])
    notes: list[str] = []
    if decompressed is not None:
        text = decompressed.decode("utf-8", errors="replace")
        lines = _script_lines(text, _NSIS_SCRIPT_TOKENS)
        strings = [item["value"] for item in _strings(decompressed)]
        script = "\n".join(lines) if lines else "\n".join(strings[:500])
    else:
        notes.append("bloco de dados não descompactou com zlib/LZMA/bzip2; a usar strings legíveis")
        region = payload[blob_start:blob_start + MAX_DECOMPRESSED]
        strings = [item["value"] for item in _strings(region)]
        lines = _script_lines("\n".join(strings), _NSIS_SCRIPT_TOKENS)
        script = "\n".join(lines) if lines else "\n".join(strings[:500])
        method = "strings-fallback"
    script = script[:MAX_SCRIPT_CHARS]
    return {
        "format": "nsis",
        "found": True,
        "method": method,
        "signature_offset": start,
        "version": detection["version"],
        "script": script,
        "script_lines": script.count("\n") + 1 if script else 0,
        "script_chars": len(script),
        "notes": notes,
    }


# ---------------------------------------------------------------------------
# Inno Setup
# ---------------------------------------------------------------------------


def detect_inno_installer(data: bytes) -> dict[str, Any]:
    """Detecta instalador Inno Setup (assinatura e cabeçalho).

    Procura a assinatura ``Inno Setup Setup Data`` (com a versão entre
    parênteses) e a string de versão do stub. Devolve ``detected`` e os
    offsets; a versão é extraída quando presente.
    """
    payload = _as_bytes(data)
    offsets = [m.start() for m in re.finditer(re.escape(_INNO_MAGIC), payload)]
    version_match = _INNO_DATA_RE.search(payload)
    version = version_match.group(1).decode("latin-1", errors="replace") if version_match else None
    if version is None:
        alt = _INNO_VERSION_RE.search(payload)
        version = alt.group(1).decode("latin-1", errors="replace") if alt else None
    generic = [m.start() for m in re.finditer(rb"Inno Setup", payload)]
    return {
        "detected": bool(offsets),
        "weak_match": not offsets and bool(generic),
        "format": "inno",
        "signature": "Inno Setup Setup Data",
        "signature_offsets": offsets[:10],
        "inno_setup_offsets": generic[:10],
        "version": version,
        "is_pe": payload[:2] == b"MZ",
    }


def extract_inno_script(data: bytes) -> dict[str, Any]:
    """Extrai o script Inno Setup do instalador.

    Localiza o bloco ``Inno Setup Setup Data``, tenta descompactar os
    dados compilados (zlib/LZMA/bzip2) em memória e recolhe as secções
    do script (``[Setup]``, ``[Files]``, ``[Registry]``, ...) e as linhas
    de comandos. Sem descompressão, cai para as strings legíveis da
    região. O script compilado não guarda o fonte original, por isso o
    resultado é uma recuperação das secções e valores.
    """
    payload = _as_bytes(data)
    detection = detect_inno_installer(payload)
    if not detection["signature_offsets"] and not detection["inno_setup_offsets"]:
        raise ValidationError("assinatura Inno Setup não encontrada")
    start = (detection["signature_offsets"] or detection["inno_setup_offsets"])[0]
    blob_start = start + len(_INNO_MAGIC)
    decompressed, method = _try_decompress(payload[blob_start:blob_start + MAX_DECOMPRESSED])
    notes: list[str] = []
    sections: list[str] = []
    if decompressed is not None:
        text = decompressed.decode("utf-8", errors="replace")
        sections = sorted(set(_INNO_SECTION_RE.findall(text)))
        strings = [item["value"] for item in _strings(decompressed)]
        script = text if _INNO_SECTION_RE.search(text) else "\n".join(strings[:500])
    else:
        notes.append("bloco de dados não descompactou com zlib/LZMA/bzip2; a usar strings legíveis")
        region = payload[blob_start:blob_start + MAX_DECOMPRESSED]
        strings = [item["value"] for item in _strings(region)]
        joined = "\n".join(strings)
        sections = sorted(set(_INNO_SECTION_RE.findall(joined)))
        script = joined
        method = "strings-fallback"
    script = script[:MAX_SCRIPT_CHARS]
    return {
        "format": "inno",
        "found": True,
        "method": method,
        "signature_offset": start,
        "version": detection["version"],
        "script": script,
        "sections": sections,
        "script_lines": script.count("\n") + 1 if script else 0,
        "script_chars": len(script),
        "notes": notes,
    }
