"""Detecção de packers/protectores — lote E03, grupo E (malware e engenharia reversa).

Detectores offline, somente leitura, de UPX, Themida/WinLicense, VMProtect,
ASPack, PECompact, MPRESS, Enigma, Armadillo, Obsidium, PELock, MoleBox,
FSG, UPack, RLPack, NsPack e kkrunchy, por nomes de seção, marcadores de
stub e strings presentes nos bytes fornecidos pelo operador.

Os resultados são indicadores de triagem com nível de confiança; um
packer pode ser detectado por heurística e a ausência de marcadores não
prova que o binário não está empacotado. Nada aqui executa o binário,
acessa a rede ou dado restrito.
"""

from __future__ import annotations

import re
from typing import Any

from ..errors import ValidationError

__all__ = [
    "detect_upx",
    "detect_themida",
    "detect_vmprotect",
    "detect_aspack",
    "detect_pecompact",
    "detect_mpress",
    "detect_enigma",
    "detect_armadillo",
    "detect_obsidium",
    "detect_pelock",
    "detect_molebox",
    "detect_fsg",
    "detect_upack",
    "detect_rlpack",
    "detect_nspack",
    "detect_kkrunchy",
]

MAX_INPUT_BYTES = 64 * 1024 * 1024


def _checked(data: Any) -> bytes:
    """Valida bytes de entrada; levanta ValidationError se inválidos."""
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise ValidationError("data deve ser bytes", field="data")
    raw = bytes(data)
    if not raw:
        raise ValidationError("data vazia", field="data")
    if len(raw) > MAX_INPUT_BYTES:
        raise ValidationError(f"data excede {MAX_INPUT_BYTES} bytes", field="data")
    return raw


def _section_names(raw: bytes) -> list[str]:
    """Extrai nomes de seção de PE ou ELF, com fallback para varredura bruta."""
    names: list[str] = []
    if raw[:2] == b"MZ" and len(raw) >= 64:
        e_lfanew = int.from_bytes(raw[0x3C:0x40], "little")
        if 0 < e_lfanew < len(raw) - 4 and raw[e_lfanew : e_lfanew + 4] == b"PE\x00\x00":
            n_sections = int.from_bytes(raw[e_lfanew + 6 : e_lfanew + 8], "little")
            opt_size = int.from_bytes(raw[e_lfanew + 20 : e_lfanew + 22], "little")
            sec_off = e_lfanew + 24 + opt_size
            for i in range(min(n_sections, 96)):
                off = sec_off + i * 40
                if off + 8 > len(raw):
                    break
                names.append(raw[off : off + 8].rstrip(b"\x00").decode("utf-8", "replace"))
            return names
    if raw[:4] == b"\x7fELF" and len(raw) >= 64:
        is64 = raw[4] == 2
        endian = "little" if raw[5] == 1 else "big"
        if is64:
            shoff = int.from_bytes(raw[40:48], endian)
            shentsize = int.from_bytes(raw[58:60], endian) or 64
            shnum = int.from_bytes(raw[60:62], endian)
            shstrndx = int.from_bytes(raw[62:64], endian)
        else:
            shoff = int.from_bytes(raw[32:36], endian)
            shentsize = int.from_bytes(raw[46:48], endian) or 40
            shnum = int.from_bytes(raw[48:50], endian)
            shstrndx = int.from_bytes(raw[50:52], endian)
        headers: list[tuple[int, int, int]] = []
        for i in range(min(shnum, 256)):
            off = shoff + i * shentsize
            if off + shentsize > len(raw):
                break
            if is64:
                name_off = int.from_bytes(raw[off : off + 4], endian)
                secoff = int.from_bytes(raw[off + 24 : off + 32], endian)
                secsize = int.from_bytes(raw[off + 32 : off + 40], endian)
            else:
                name_off = int.from_bytes(raw[off : off + 4], endian)
                secoff = int.from_bytes(raw[off + 16 : off + 20], endian)
                secsize = int.from_bytes(raw[off + 20 : off + 24], endian)
            headers.append((name_off, secoff, secsize))
        if 0 <= shstrndx < len(headers):
            _, str_off, str_size = headers[shstrndx]
            shstr = raw[str_off : str_off + str_size]
            for name_off, _, _ in headers:
                if name_off < len(shstr):
                    end = shstr.find(b"\x00", name_off)
                    names.append(shstr[name_off : end if end >= 0 else len(shstr)].decode("utf-8", "replace"))
            return names
    return names


def _strings(raw: bytes, min_length: int = 4) -> list[str]:
    return [m.group().decode("ascii") for m in re.finditer(rb"[\x20-\x7e]{%d,}" % min_length, raw)]


def _detect(
    data: bytes,
    packer: str,
    *,
    sections: tuple[str, ...] = (),
    markers: tuple[bytes, ...] = (),
    strings: tuple[str, ...] = (),
    stub: tuple[bytes, ...] = (),
) -> dict[str, Any]:
    """Núcleo comum: pontua evidências de seção, marcador, string e stub."""
    raw = _checked(data)
    found_sections = [s for s in _section_names(raw) if s in sections or s.lower() in {x.lower() for x in sections}]
    evidence: list[str] = []
    score = 0
    for section in found_sections:
        evidence.append(f"seção {section}")
        score += 3
    for marker in markers:
        if marker in raw:
            evidence.append(f"marcador {marker!r}")
            score += 3
    found_strings = _strings(raw)
    lowered = [s.lower() for s in found_strings]
    for needle in strings:
        if any(needle.lower() in s for s in lowered):
            evidence.append(f"string {needle!r}")
            score += 2
    for pattern in stub:
        if pattern in raw:
            evidence.append(f"stub {pattern.hex()}")
            score += 2
    detected = score >= 3
    if score >= 6:
        confidence = "alta"
    elif score >= 3:
        confidence = "média"
    elif score > 0:
        confidence = "baixa"
    else:
        confidence = "nenhuma"
    return {"packer": packer, "detected": detected, "confidence": confidence,
            "evidence": evidence, "score": score,
            "sections": found_sections}


def detect_upx(data: bytes) -> dict[str, Any]:
    """Detecta UPX por nomes de seção (UPX0/UPX1), stub e strings."""
    return _detect(data, "UPX", sections=("UPX0", "UPX1", "UPX2"),
                   markers=(b"UPX!", b"$Id: UPX"),
                   strings=("UPX", "UPX0", "UPX1"),
                   stub=(b"\x60\xbe\x00\x00\x00\x00\x8d\xbe",))


def detect_themida(data: bytes) -> dict[str, Any]:
    """Detecta Themida/WinLicense por seções, imports e marcadores."""
    return _detect(data, "Themida/WinLicense",
                   sections=(".themida", ".winlice", ".vmp0"),
                   markers=(b"Themida", b"WinLicense", b"Oreans"),
                   strings=("Themida", "WinLicense", "Oreans", "Themida  "),
                   stub=(b"\x60\xe8\x00\x00\x00\x00\x5d\x81\xed",))


def detect_vmprotect(data: bytes) -> dict[str, Any]:
    """Detecta VMProtect por seções (.vmp0/.vmp1), imports e marcadores."""
    return _detect(data, "VMProtect",
                   sections=(".vmp0", ".vmp1", ".vmp2"),
                   markers=(b"VMProtect", b".vmp0", b"VMProtectSDK"),
                   strings=("VMProtect", "VMProtectSDK", "vmp"),
                   stub=(b"\x68\x00\x00\x00\x00\xc3",))


def detect_aspack(data: bytes) -> dict[str, Any]:
    """Detecta ASPack por seções (.aspack) e stub de descompressão."""
    return _detect(data, "ASPack",
                   sections=(".aspack", ".adata"),
                   markers=(b"ASPack", b"aPack"),
                   strings=("ASPack",),
                   stub=(b"\x60\xe8\x03\x00\x00\x00\xe9\xeb\x04", b"\x9c\x60\xe8\x00\x00\x00\x00\x5d"))


def detect_pecompact(data: bytes) -> dict[str, Any]:
    """Detecta PECompact por seções e marcadores de stub."""
    return _detect(data, "PECompact",
                   sections=(".pec1", ".pec2", ".pec3"),
                   markers=(b"PECompact", b"PEC2", b"PECompact2"),
                   strings=("PECompact",),
                   stub=(b"\xeb\x00\x5e\x83\xee",))


def detect_mpress(data: bytes) -> dict[str, Any]:
    """Detecta MPRESS por seções e stub."""
    return _detect(data, "MPRESS",
                   sections=(".MPRESS1", ".MPRESS2", ".mpress1", ".mpress2"),
                   markers=(b"MPRESS",),
                   strings=("MPRESS",),
                   stub=(b"\x60\xe8\x00\x00\x00\x00\x58\x83\xe8",))


def detect_enigma(data: bytes) -> dict[str, Any]:
    """Detecta Enigma Protector por seções e marcadores."""
    return _detect(data, "Enigma Protector",
                   sections=(".enigma", ".enigma1", ".enigma2"),
                   markers=(b"Enigma Protector", b"Enigma"),
                   strings=("Enigma Protector", "Enigma"),
                   stub=(b"\x55\x8b\xec\x83\xec\x20\x53\x56\x57",))


def detect_armadillo(data: bytes) -> dict[str, Any]:
    """Detecta Armadillo por seções e strings de proteção."""
    return _detect(data, "Armadillo",
                   sections=(".arm", ".armadillo", ".silk"),
                   markers=(b"Armadillo", b"Silicon Realms"),
                   strings=("Armadillo", "Silicon Realms", "DebugBlocker"),
                   stub=(b"\x55\x8b\xec\x6a\xff\x68",))


def detect_obsidium(data: bytes) -> dict[str, Any]:
    """Detecta Obsidium por seções e marcadores."""
    return _detect(data, "Obsidium",
                   sections=(".obsidium", ".obs", ".obsidium1"),
                   markers=(b"Obsidium",),
                   strings=("Obsidium",),
                   stub=(b"\x60\x9c\xe8\x00\x00\x00\x00\x5d",))


def detect_pelock(data: bytes) -> dict[str, Any]:
    """Detecta PELock por seções e marcadores."""
    return _detect(data, "PELock",
                   sections=(".pelock", ".pelock1"),
                   markers=(b"PELock",),
                   strings=("PELock",),
                   stub=(b"\x60\xe8\x00\x00\x00\x00\x5d\x81\xed",))


def detect_molebox(data: bytes) -> dict[str, Any]:
    """Detecta MoleBox por seções e strings."""
    return _detect(data, "MoleBox",
                   sections=(".molebox", ".molebox1"),
                   markers=(b"MoleBox",),
                   strings=("MoleBox",),
                   stub=(b"\x60\xe8\x00\x00\x00\x00\x5d",))


def detect_fsg(data: bytes) -> dict[str, Any]:
    """Detecta FSG por assinatura de stub e tamanho de seção.

    O stub do FSG começa com pushad/call e o binário costuma ter uma
    única seção de código pequena; o marcador ``FSG`` e o padrão de
    stub são usados como evidência, com confiança menor que a de
    packers com seção própria.
    """
    raw = _checked(data)
    result = _detect(raw, "FSG",
                     markers=(b"FSG!", b"FSG v"),
                     strings=("FSG",),
                     stub=(b"\x9c\x60\xbe\x00\x00\x00\x00\x8d\xbe\x00\x00\x00\x00",
                           b"\x60\xe8\x00\x00\x00\x00\x5d\x81\xed\x00\x00\x00\x00"))
    if not result["detected"] and len(raw) < 65536 and raw[:2] == b"MZ":
        sections = _section_names(raw)
        if len(sections) == 1:
            result["evidence"].append("binário PE pequeno com seção única (típico de FSG)")
            result["score"] += 1
    return result


def detect_upack(data: bytes) -> dict[str, Any]:
    """Detecta UPack por stub e características de seção."""
    return _detect(data, "UPack",
                   sections=(".UPack", ".upack", ".UPack1"),
                   markers=(b"UPack",),
                   strings=("UPack",),
                   stub=(b"\x60\xe8\x00\x00\x00\x00\x5d\x83\xed",))


def detect_rlpack(data: bytes) -> dict[str, Any]:
    """Detecta RLPack por marcadores de stub."""
    return _detect(data, "RLPack",
                   sections=(".rlpack", ".RLPack"),
                   markers=(b"RLPack", b"RL!"),
                   strings=("RLPack",),
                   stub=(b"\x60\xbe\x00\x00\x00\x00\x8d\xbe",))


def detect_nspack(data: bytes) -> dict[str, Any]:
    """Detecta NsPack por seções e stub."""
    return _detect(data, "NsPack",
                   sections=(".nsp0", ".nsp1", ".nsp2"),
                   markers=(b"NsPack",),
                   strings=("NsPack",),
                   stub=(b"\x60\xe8\x00\x00\x00\x00\x5d\x81\xed",))


def detect_kkrunchy(data: bytes) -> dict[str, Any]:
    """Detecta kkrunchy por stub e tamanho reduzido."""
    raw = _checked(data)
    result = _detect(raw, "kkrunchy",
                     markers=(b"kkrunchy", b"kkrunchy by"),
                     strings=("kkrunchy",),
                     stub=(b"\x60\x9c\xe8\x00\x00\x00\x00\x5d\x81\xed",))
    if result["detected"] and len(raw) < 65536:
        result["evidence"].append("binário pequeno (< 64 KiB, típico de kkrunchy)")
        result["score"] += 1
        result["confidence"] = "alta" if result["score"] >= 6 else result["confidence"]
    return result
