"""Identificação de compilador e empacotador a partir de bytes de binário.

Análise estática e passiva: só procura marcadores conhecidos (assinaturas de
build info Go, tabelas pclntab, strings de runtime Rust, VCL/Delphi, VB6,
AutoIt, PyInstaller/cx_Freeze/Nuitka e Electron) nos bytes fornecidos pelo
operador. Nada aqui executa o binário, baixa nada ou acessa rede.

Um marcador diz apenas que aqueles bytes se parecem com o artefato de uma
toolchain; não é prova de origem nem veredito de malícia. Binários
ofuscados ou removidos de símbolos (stripped) podem não ter marcador nenhum.
"""

from __future__ import annotations

import math
import re
import struct
from typing import Any

from ..errors import ValidationError

__all__ = [
    "detect_go_binary",
    "parse_go_build_info",
    "parse_go_pclntab",
    "extract_go_function_names",
    "extract_go_module_paths",
    "detect_go_garble",
    "parse_go_runtime_version",
    "detect_rust_binary",
    "extract_rust_crate_names",
    "detect_delphi_binary",
    "detect_vb6_binary",
    "detect_autoit_binary",
    "detect_python_packaged",
    "detect_electron_app",
]

MAX_INPUT_BYTES = 512 * 1024 * 1024

_GO_BUILD_MAGIC = b"\xff Go buildinf:"
_GO_VERSION_RE = re.compile(rb"go1\.\d+(?:\.\d+)?(?:[a-z0-9.\-]*)")
_PCLNTAB_MAGICS = {0xFFFFFFF0, 0xFFFFFFF1, 0xFFFFFFF2, 0xFFFFFFFA, 0xFFFFFFFB}
_GO_FUNC_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_./\-\[\]]*\.[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z0-9_]+)*$")
_PRINTABLE_RE = re.compile(rb"[\x20-\x7e]{4,}")


def _require_bytes(data: Any, name: str = "data") -> bytes:
    """Valida que a entrada é bytes dentro do limite."""
    if isinstance(data, bytearray):
        data = bytes(data)
    if not isinstance(data, bytes):
        raise ValidationError(f"{name} deve ser bytes")
    if len(data) > MAX_INPUT_BYTES:
        raise ValidationError(f"{name} excede {MAX_INPUT_BYTES} bytes")
    return data


def _printable_strings(data: bytes, minimum: int = 4) -> list[tuple[int, str]]:
    """Lista (offset, texto) das sequências ASCII imprimíveis."""
    out: list[tuple[int, str]] = []
    pattern = re.compile(rb"[\x20-\x7e]{%d,}" % minimum)
    for match in pattern.finditer(data):
        out.append((match.start(), match.group(0).decode("ascii")))
    return out


def _entropy(data: bytes) -> float:
    """Entropia de Shannon dos bytes."""
    if not data:
        return 0.0
    counts = [0] * 256
    for byte in data:
        counts[byte] += 1
    total = len(data)
    return -sum((c / total) * math.log2(c / total) for c in counts if c)


def detect_go_binary(data: bytes) -> dict[str, Any]:
    """Detecta binário Go por build info, pclntab e strings de runtime.

    Retorna ``is_go``, a lista de evidências encontradas, a versão do
    runtime quando visível e se há build info e/ou pclntab.
    """
    data = _require_bytes(data)
    evidence: list[str] = []
    if _GO_BUILD_MAGIC in data:
        evidence.append("go_build_info_magic")
    if _GO_VERSION_RE.search(data):
        evidence.append("go_version_string")
    if b"runtime.main" in data or b"runtime.goexit" in data:
        evidence.append("go_runtime_symbols")
    if b"/usr/local/go/src/runtime/" in data or b"GOROOT" in data:
        evidence.append("go_source_paths")
    pclntab = parse_go_pclntab(data)
    if pclntab["found"]:
        evidence.append("go_pclntab_magic")
    version = parse_go_runtime_version(data)
    return {
        "is_go": bool(evidence),
        "evidence": evidence,
        "go_version": version["version"] if version["found"] else None,
        "has_build_info": _GO_BUILD_MAGIC in data,
        "has_pclntab": pclntab["found"],
        "pclntab_offset": pclntab["offset"],
    }


def parse_go_build_info(data: bytes) -> dict[str, Any]:
    """Parseia o build info Go (versão, caminho, módulos e settings).

    Procura o marcador ``\\xff Go buildinf:`` e, a partir dele, a string de
    versão e as linhas de modinfo (``path``, ``mod``, ``dep`` e ``build``,
    separadas por tabulação). Sem o marcador, retorna ``found=False``.
    """
    data = _require_bytes(data)
    start = data.find(_GO_BUILD_MAGIC)
    if start == -1:
        return {"found": False, "version": None, "path": None, "mods": [],
                "settings": {}, "offset": None}
    region = data[start:]
    version_match = _GO_VERSION_RE.search(region[:4096])
    version = version_match.group(0).decode("ascii") if version_match else None
    path: str | None = None
    mods: list[dict[str, str]] = []
    settings: dict[str, str] = {}
    for line in region.split(b"\n"):
        text = line.split(b"\x00", 1)[0].decode("utf-8", "replace").strip()
        if not text or "\t" not in text:
            continue
        parts = text.split("\t")
        kind = parts[0]
        if kind == "path" and len(parts) >= 2:
            path = parts[1]
        elif kind == "mod" and len(parts) >= 3:
            mods.append({"path": parts[1], "version": parts[2],
                         "replace": parts[3] if len(parts) > 3 else ""})
        elif kind == "dep" and len(parts) >= 3:
            mods.append({"path": parts[1], "version": parts[2],
                         "replace": parts[3] if len(parts) > 3 else ""})
        elif kind == "build" and len(parts) >= 3:
            settings[parts[1]] = parts[2]
        elif kind not in ("path", "mod", "dep", "build"):
            # Fim do bloco de modinfo: linhas de outro formato encerram a leitura.
            if mods or path or settings:
                break
    return {"found": True, "version": version, "path": path, "mods": mods,
            "settings": settings, "offset": start}


def parse_go_pclntab(data: bytes) -> dict[str, Any]:
    """Parseia o cabeçalho do pclntab Go (tabela de funções e linhas).

    Reconhece os magics 0xfffffff0/0xfffffff1/0xfffffff2/0xfffffffa/
    0xfffffffb e lê ``nfunc``, ``nfiles``, ``textStart`` e os offsets das
    tabelas internas. Sem magic válido, retorna ``found=False``.
    """
    data = _require_bytes(data)
    candidates: list[int] = []
    for magic in sorted(_PCLNTAB_MAGICS):
        needle = struct.pack("<I", magic)
        start = 0
        while True:
            found_at = data.find(needle, start)
            if found_at == -1:
                break
            candidates.append(found_at)
            start = found_at + 1
    for offset in sorted(candidates):
        magic = struct.unpack_from("<I", data, offset)[0]
        if offset + 16 > len(data):
            continue
        _pad1, _pad2, min_lc, ptr_size = struct.unpack_from("<4B", data, offset + 4)
        if ptr_size not in (4, 8):
            continue
        fmt = "<Q" if ptr_size == 8 else "<I"
        fields = ("nfunc", "nfiles", "text_start", "funcname_offset",
                  "cu_offset", "filetab_offset", "pctab_offset", "pcln_offset")
        need = 8 + 8 * ptr_size
        if offset + need > len(data):
            continue
        values = struct.unpack_from("<" + ("Q" * 8 if ptr_size == 8 else "I" * 8),
                                    data, offset + 8)
        result: dict[str, Any] = {"found": True, "offset": offset,
                                  "magic": hex(magic), "min_lc": min_lc,
                                  "ptr_size": ptr_size}
        result.update(dict(zip(fields, values)))
        return result
    return {"found": False, "offset": None, "magic": None, "min_lc": None,
            "ptr_size": None, "nfunc": 0, "nfiles": 0, "text_start": None,
            "funcname_offset": None, "cu_offset": None, "filetab_offset": None,
            "pctab_offset": None, "pcln_offset": None}


def extract_go_function_names(data: bytes) -> dict[str, Any]:
    """Extrai nomes de funções Go da tabela de nomes do pclntab.

    Usa os offsets do cabeçalho do pclntab para ler a região de nomes
    (entre ``funcname_offset`` e ``cu_offset``) e devolve as strings
    terminadas em NUL com formato de nome de função Go. Sem pclntab
    válido, retorna lista vazia.
    """
    data = _require_bytes(data)
    header = parse_go_pclntab(data)
    if not header["found"]:
        return {"found": False, "functions": [], "count": 0}
    base = header["offset"]
    start = base + int(header["funcname_offset"])
    end = base + int(header["cu_offset"])
    if start < 0 or end <= start or end > len(data):
        return {"found": True, "functions": [], "count": 0}
    names: list[str] = []
    for chunk in data[start:end].split(b"\x00"):
        try:
            text = chunk.decode("ascii")
        except UnicodeDecodeError:
            continue
        if len(text) >= 3 and _GO_FUNC_RE.match(text):
            names.append(text)
    return {"found": True, "functions": names, "count": len(names)}


def extract_go_module_paths(data: bytes) -> dict[str, Any]:
    """Extrai caminhos de módulos Go do build info (``path`` e ``mod``)."""
    info = parse_go_build_info(data)
    paths = [mod["path"] for mod in info["mods"]]
    if info["path"]:
        paths.insert(0, info["path"])
    return {"found": info["found"], "main_path": info["path"],
            "module_paths": paths, "count": len(paths)}


def detect_go_garble(data: bytes) -> dict[str, Any]:
    """Detecta ofuscação Garble em binários Go.

    Sinais: presença da string ``garble``, build info ausente com pclntab
    presente, nomes de função curtos/aleatórios demais, ausência de nomes
    de pacote legíveis e alta entropia dos nomes extraídos. Retorna
    pontuação 0..1 e as evidências.
    """
    data = _require_bytes(data)
    evidence: list[str] = []
    score = 0.0
    if b"garble" in data.lower():
        evidence.append("garble_string_present")
        score += 0.5
    info = detect_go_binary(data)
    if info["has_pclntab"] and not info["has_build_info"]:
        evidence.append("pclntab_without_build_info")
        score += 0.2
    names = extract_go_function_names(data)
    if names["found"]:
        funcs = names["functions"]
        if funcs:
            short = sum(1 for f in funcs if len(f) < 8)
            if short / len(funcs) > 0.5:
                evidence.append("mostly_short_function_names")
                score += 0.2
            joined = "".join(funcs).encode("ascii", "ignore")
            if _entropy(joined) > 5.0:
                evidence.append("high_function_name_entropy")
                score += 0.1
        else:
            evidence.append("pclntab_without_readable_names")
            score += 0.2
    return {"likely_garbled": score >= 0.5, "score": round(min(score, 1.0), 2),
            "evidence": evidence}


def parse_go_runtime_version(data: bytes) -> dict[str, Any]:
    """Extrai a versão do runtime Go (primeira string ``go1.x.y``)."""
    data = _require_bytes(data)
    match = _GO_VERSION_RE.search(data)
    if not match:
        return {"found": False, "version": None, "offset": None}
    return {"found": True, "version": match.group(0).decode("ascii"),
            "offset": match.start()}


def detect_rust_binary(data: bytes) -> dict[str, Any]:
    """Detecta binário Rust (versão rustc, strings de panic, seção .rustc)."""
    data = _require_bytes(data)
    evidence: list[str] = []
    if re.search(rb"rustc version [0-9]+\.[0-9]+\.[0-9]+", data):
        evidence.append("rustc_version_string")
    if b"/rustc/" in data:
        evidence.append("rustc_source_path")
    if b"panicked at" in data or b"core::panicking" in data:
        evidence.append("rust_panic_strings")
    if b"rust_begin_unwind" in data or b"rust_eh_personality" in data:
        evidence.append("rust_runtime_symbols")
    if b".rustc" in data:
        evidence.append("rustc_section_name")
    if b"library/std/src" in data or b"library/core/src" in data:
        evidence.append("rust_std_source_paths")
    version = None
    match = re.search(rb"rustc version ([0-9]+\.[0-9]+\.[0-9]+[^ \x00]*)", data)
    if match:
        version = match.group(1).decode("ascii", "replace")
    return {"is_rust": bool(evidence), "evidence": evidence,
            "rustc_version": version}


def extract_rust_crate_names(data: bytes) -> dict[str, Any]:
    """Extrai nomes de crates Rust do binário.

    Procura caminhos ``library/<crate>/`` e ``<crate>::`` nas strings
    imprimíveis, além de caminhos ``/rustc/<hash>/library/<crate>``.
    """
    data = _require_bytes(data)
    crates: set[str] = set()
    for _offset, text in _printable_strings(data, 4):
        for match in re.finditer(r"library/([a-z][a-z0-9_]*)/", text):
            crates.add(match.group(1))
        for match in re.finditer(r"\b([a-z][a-z0-9_]{1,40})::[a-zA-Z_]", text):
            crates.add(match.group(1))
    crates.discard("core")
    crates.discard("std")
    std_found = sorted(
        name for name in ("core", "std", "alloc", "proc_macro")
        if any(re.search(r"library/%s/" % name, text)
               for _offset, text in _printable_strings(data, 4))
    )
    return {"crates": sorted(crates), "count": len(crates),
            "std_crates": std_found}


def _marker_scan(data: bytes, markers: dict[str, bytes | list[bytes]]) -> list[str]:
    """Retorna os nomes dos marcadores presentes em ``data``."""
    found: list[str] = []
    for name, marker in markers.items():
        candidates = marker if isinstance(marker, list) else [marker]
        if any(c in data for c in candidates):
            found.append(name)
    return found


def detect_delphi_binary(data: bytes) -> dict[str, Any]:
    """Detecta binário Delphi (DFM, strings VCL, nomes de classes)."""
    data = _require_bytes(data)
    markers = {
        "dfm_object": b"object ",
        "vcl_tform": b"TForm",
        "vcl_tapplication": b"TApplication",
        "borland": b"Borland",
        "delphi": b"Delphi",
        "system_classes": b"System.Classes",
        "dfm_extension": b".dfm",
        "vcl_prefix": b"Vcl.",
    }
    found = _marker_scan(data, markers)
    return {"is_delphi": bool(found), "evidence": found}


def detect_vb6_binary(data: bytes) -> dict[str, Any]:
    """Detecta binário VB6 (runtime msvbvm, estruturas e strings VB)."""
    data = _require_bytes(data)
    markers = {
        "msvbvm60": b"MSVBVM60.DLL",
        "msvbvm50": b"MSVBVM50.DLL",
        "vb6_signature": b"VB6",
        "vb5_signature": b"VB5.0",
        "vba_runtime": b"__vba",
        "vb_header": b"VBHeader",
    }
    found = _marker_scan(data, markers)
    return {"is_vb6": bool(found), "evidence": found}


def detect_autoit_binary(data: bytes) -> dict[str, Any]:
    """Detecta binário AutoIt (script embutido e stub do interpretador)."""
    data = _require_bytes(data)
    markers = {
        "autoit_string": b"AutoIt",
        "au3_magic": b"AU3!",
        "au3_script": b"AU3_Script",
        "autoit_version": b"AutoIt v3",
        "autoit_stub": b"AutoIt3.exe",
    }
    found = _marker_scan(data, markers)
    return {"is_autoit": bool(found), "evidence": found}


def detect_python_packaged(data: bytes) -> dict[str, Any]:
    """Detecta executável Python empacotado (PyInstaller, cx_Freeze, Nuitka)."""
    data = _require_bytes(data)
    packagers: list[str] = []
    if b"PyInstaller" in data or b"_MEI" in data or b"pyi-" in data or b"MEI\x00" in data:
        packagers.append("PyInstaller")
    if b"cx_Freeze" in data or b"cxfreeze" in data.lower() or b"cx_Freeze" in data:
        packagers.append("cx_Freeze")
    if b"Nuitka" in data or b"nuitka" in data.lower():
        packagers.append("Nuitka")
    if b"py2exe" in data.lower():
        packagers.append("py2exe")
    if b"python3" in data.lower() and b"libpython" in data.lower():
        packagers.append("embedded_python")
    return {"is_packaged_python": bool(packagers), "packagers": packagers}


def detect_electron_app(data: bytes) -> dict[str, Any]:
    """Detecta app Electron (app.asar, runtime e caminhos típicos)."""
    data = _require_bytes(data)
    markers = {
        "app_asar": b"app.asar",
        "electron_string": b"Electron",
        "resources_app": b"resources/app",
        "electron_node": b"node_modules/electron",
        "chrome_runtime": b"Chrome/",
    }
    found = _marker_scan(data, markers)
    return {"is_electron": bool(found), "evidence": found}
