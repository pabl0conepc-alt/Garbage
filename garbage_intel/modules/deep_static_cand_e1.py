"""Classificação do overlay de PE (lote E05, grupo E).

Função pura e offline: localiza os bytes a seguir ao fim dos dados
mapeados de um PE (overlay) e classifica o conteúdo — PE embutido, ZIP,
gzip, ELF, texto, dados de alta entropia (cifrados ou comprimidos) ou
preenchimento de zeros. Só lê os bytes fornecidos; nada é executado nem
extraído para disco.
"""

from __future__ import annotations

import hashlib
import math
import struct
from collections import Counter
from typing import Any

from ..errors import ValidationError

__all__ = ["classify_overlay_content"]

MAX_FILE_BYTES = 64 * 1024 * 1024
MAX_SECTIONS = 96


def _u16(data: bytes, offset: int) -> int | None:
    if offset < 0 or offset + 2 > len(data):
        return None
    return struct.unpack_from("<H", data, offset)[0]


def _u32(data: bytes, offset: int) -> int | None:
    if offset < 0 or offset + 4 > len(data):
        return None
    return struct.unpack_from("<I", data, offset)[0]


def _entropy(data: bytes) -> float:
    """Entropia de Shannon de um bloco de bytes (0 a 8)."""
    if not data:
        return 0.0
    counts = Counter(data)
    total = len(data)
    return round(-sum((c / total) * math.log2(c / total) for c in counts.values()), 3)


def _printable_ratio(data: bytes) -> float:
    """Fração de bytes imprimíveis ASCII (inclui \\r\\n\\t)."""
    if not data:
        return 0.0
    printable = sum(1 for byte in data if 0x20 <= byte <= 0x7E or byte in (0x09, 0x0A, 0x0D))
    return round(printable / len(data), 3)


def _mapped_end(data: bytes) -> tuple[int, bool]:
    """Fim dos dados mapeados de um PE (ou 0 quando não é PE)."""
    if len(data) < 64 or data[:2] != b"MZ":
        return 0, False
    pe_offset = _u32(data, 0x3C)
    if pe_offset is None or pe_offset + 24 > len(data) or data[pe_offset:pe_offset + 4] != b"PE\x00\x00":
        return 0, False
    section_count = _u16(data, pe_offset + 6)
    optional_size = _u16(data, pe_offset + 20)
    if section_count is None or optional_size is None or section_count > MAX_SECTIONS:
        return 0, False
    section_offset = pe_offset + 24 + optional_size
    end = section_offset + section_count * 40
    for index in range(section_count):
        base = section_offset + index * 40
        if base + 40 > len(data):
            break
        raw_size = _u32(data, base + 16)
        raw_pointer = _u32(data, base + 20)
        if raw_size is None or raw_pointer is None:
            continue
        end = max(end, raw_pointer + raw_size)
    return min(end, len(data)), True


def classify_overlay_content(data: bytes) -> dict[str, Any]:
    """Classifica o conteúdo do overlay (PE embutido, ZIP, dados cifrados, texto).

    O overlay são os bytes a seguir ao fim dos dados mapeados do PE.
    A classificação usa a assinatura no início do overlay, a entropia e
    a fração imprimível: ``embedded_pe``, ``zip``, ``gzip``, ``elf``,
    ``text``, ``encrypted_or_compressed`` (alta entropia, poucos bytes
    legíveis), ``zero_padding`` ou ``unknown``. A confiança é ``alta``
    quando há assinatura conhecida, ``média`` para texto/preenchimento e
    ``baixa`` para o caso entrópico (que não distingue cifra de compressão).
    Sem overlay, devolve ``present`` falso.
    """
    if isinstance(data, (bytearray, memoryview)):
        data = bytes(data)
    if not isinstance(data, bytes) or not data:
        raise ValidationError("data deve ser bytes não vazios")
    if len(data) > MAX_FILE_BYTES:
        raise ValidationError(f"data excede {MAX_FILE_BYTES} bytes")
    end, is_pe = _mapped_end(data)
    if not is_pe:
        return {
            "present": False, "is_pe": False, "classification": "not_a_pe",
            "overlay_offset": None, "overlay_size": 0, "overlay_sha256": None,
            "entropy": None, "printable_ratio": None, "confidence": "alta",
            "magic": None, "notes": ["os bytes não são um PE reconhecível"],
        }
    if end >= len(data):
        return {
            "present": False, "is_pe": True, "classification": "none",
            "overlay_offset": None, "overlay_size": 0, "overlay_sha256": None,
            "entropy": None, "printable_ratio": None, "confidence": "alta",
            "magic": None, "notes": ["sem bytes a seguir ao fim dos dados mapeados"],
        }
    overlay = data[end:]
    entropy = _entropy(overlay)
    printable = _printable_ratio(overlay)
    magic = overlay[:16].hex()
    notes: list[str] = []
    if overlay.startswith(b"MZ"):
        classification, confidence = "embedded_pe", "alta"
        notes.append("o overlay começa com a assinatura MZ de um executável PE")
    elif overlay.startswith(b"PK\x03\x04") or overlay.startswith(b"PK\x05\x06"):
        classification, confidence = "zip", "alta"
        notes.append("o overlay começa com a assinatura PK de um ZIP")
    elif overlay.startswith(b"\x1f\x8b"):
        classification, confidence = "gzip", "alta"
        notes.append("o overlay começa com a assinatura gzip")
    elif overlay.startswith(b"\x7fELF"):
        classification, confidence = "elf", "alta"
        notes.append("o overlay começa com a assinatura ELF")
    elif overlay.startswith(b"7z\xbc\xaf\x27\x1c"):
        classification, confidence = "7z", "alta"
        notes.append("o overlay começa com a assinatura 7-Zip")
    elif overlay.startswith(b"Rar!\x1a\x07"):
        classification, confidence = "rar", "alta"
        notes.append("o overlay começa com a assinatura RAR")
    elif overlay.startswith(b"\x89PNG\r\n\x1a\n"):
        classification, confidence = "png", "alta"
        notes.append("o overlay começa com a assinatura PNG")
    elif overlay.startswith(b"%PDF-"):
        classification, confidence = "pdf", "alta"
        notes.append("o overlay começa com a assinatura PDF")
    elif not any(overlay):
        classification, confidence = "zero_padding", "média"
        notes.append("o overlay é só zeros (preenchimento)")
    elif printable >= 0.85:
        classification, confidence = "text", "média"
        notes.append("o overlay é quase todo texto legível")
    elif entropy >= 7.5:
        classification, confidence = "encrypted_or_compressed", "baixa"
        notes.append("alta entropia sem assinatura conhecida: cifrado ou comprimido (indistinguível por estatística)")
    else:
        classification, confidence = "unknown", "baixa"
        notes.append("sem assinatura conhecida e sem padrão claro")
    return {
        "present": True,
        "is_pe": True,
        "classification": classification,
        "overlay_offset": end,
        "overlay_size": len(overlay),
        "overlay_sha256": hashlib.sha256(overlay).hexdigest(),
        "entropy": entropy,
        "printable_ratio": printable,
        "confidence": confidence,
        "magic": magic,
        "notes": notes,
    }
