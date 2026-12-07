"""Forense de memória — lote D04 (grupo D).

Parsers offline e somente leitura de imagens de memória e de
exportações de ferramentas de análise de memória (Volatility e
similares) fornecidas pelo operador: cabeçalho da imagem, lista
e árvore de processos, DLLs, handles, conexões de rede, hives
de registro, módulos do kernel, árvore VAD, seções mapeadas e
detectores de hollowing, injeção de código e hooks (SSDT e
inline), além de extração de strings com offset.

As funções de lista/árvore aceitam linhas já exportadas como
JSON (lista de objetos) ou lista de dicts — nada aqui abre a
imagem de memória no disco nem executa código dela. A extração
de strings e o cabeçalho aceitam bytes em memória. As detecções
comparam apenas valores já exportados (bases, proteções e bytes
de referência) e sinalizam anomalias; não desmontam nem executam
nada.

Limitação LGPD: imagens de memória podem conter dados pessoais
(senhas, mensagens, documentos abertos). Este módulo só analisa
material que o próprio operador possui e forneceu; nada aqui sai
do host, nada é correlacionado com terceiros e nada serve para
doxxing.
"""

from __future__ import annotations

import re
import struct
from typing import Any

from ..errors import ValidationError
from ..offline_common import load_json

_MAX_BYTES = 100_000_000
_MAX_ROWS = 100_000
_MIN_STRING_LEN = 4

# Assinaturas de formatos de imagem de memória.
_FORMATS = (
    (b"EVF\x09\x0d\x0a\xff\x00", "ewf", "Expert Witness Format (E01)"),
    (b"LiME", "lime", "Linux Memory Extractor"),
    (b"PAGEDUMP", "crashdump", "Windows crash dump"),
    (b"PAGEDU64", "crashdump64", "Windows crash dump 64 bits"),
    (b"HIBR", "hiberfil", "Windows hibernation file"),
    (b"WN64", "winpmem", "WinPmem"),
    (b"\x4d\x44\x4d\x50", "minidump", "Windows minidump (MDMP)"),
)


def _load_rows(source: Any, what: str) -> list[dict[str, Any]]:
    """Normaliza linhas exportadas: JSON, lista ou dict único."""
    if isinstance(source, str):
        try:
            data = load_json(source, _MAX_BYTES, error=ValidationError)
        except ValidationError:
            raise
        except Exception as exc:
            raise ValidationError(f"{what} não é JSON válido: {exc}") from exc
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
    return [row for row in rows if isinstance(row, dict)]


def _require_bytes(data: Any, what: str) -> bytes:
    """Valida que a entrada são bytes dentro do limite."""
    if isinstance(data, (bytearray, memoryview)):
        data = bytes(data)
    if not isinstance(data, bytes):
        raise ValidationError(f"{what} precisa ser bytes")
    if not data:
        raise ValidationError(f"{what} está vazio")
    if len(data) > _MAX_BYTES:
        raise ValidationError(f"{what} excede o limite de {_MAX_BYTES} bytes")
    return data


def _get(row: dict[str, Any], *keys: str) -> Any:
    """Devolve o primeiro valor presente entre as chaves dadas."""
    for key in keys:
        if key in row and row[key] is not None:
            return row[key]
    return None


def _to_int(value: Any) -> int | None:
    """Converte valor para int, aceitando decimal e hexadecimal."""
    if value is None:
        return None
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value)
    if isinstance(value, str):
        text = value.strip()
        try:
            return int(text, 16) if text.lower().startswith("0x") else int(text)
        except ValueError:
            return None
    return None


def _norm_protection(value: Any) -> str:
    """Normaliza a proteção de uma região (ex.: PAGE_EXECUTE_READ)."""
    if value is None:
        return "unknown"
    text = str(value).upper()
    if "EXECUTE" in text or text in ("X", "RX", "RWX"):
        if "WRITE" in text or "RWX" in text:
            return "RWX"
        return "RX"
    if "WRITE" in text:
        return "RW"
    if "READ" in text:
        return "R"
    return text


# ---------------------------------------------------------------------------
# Cabeçalho da imagem
# ---------------------------------------------------------------------------


def parse_memory_image_header(data: bytes) -> dict[str, Any]:
    """Lê o cabeçalho de imagem de memória (formato, perfil, arquitetura).

    Identifica o formato pela assinatura (E01/EWF, LiME, crash
    dump, hiberfil, WinPmem, minidump) ou classifica como raw
    quando não há assinatura conhecida. Extrai ainda o tamanho,
    o tamanho de página do LiME e a arquitetura quando o formato
    a informa.
    """
    data = _require_bytes(data, "a imagem de memória")
    fmt = "raw"
    description = "Imagem raw (sem cabeçalho)"
    page_size = None
    architecture = None
    for magic, name, desc in _FORMATS:
        if data.startswith(magic):
            fmt, description = name, desc
            break
    if fmt == "lime" and len(data) >= 32:
        # Cabeçalho LiME: magic(4) version(4) s_addr(8) range_size(8).
        _version, _s_addr, _range_size = struct.unpack_from("<IQQ", data, 4)
        page_size = 4096
        architecture = "x86_64"
    elif fmt in ("crashdump", "crashdump64"):
        if len(data) >= 8:
            signature, valid_dump = struct.unpack_from("<II", data, 0)
            _ = signature, valid_dump
        architecture = "x86_64" if fmt == "crashdump64" else "x86"
    elif fmt == "minidump" and len(data) >= 32:
        _sig, _ver, _streams, _stream_dir, _checksum, _ts, _flags = struct.unpack_from(
            "<IHHIIII", data, 0
        )
        architecture = None
    return {
        "format": fmt,
        "description": description,
        "size_bytes": len(data),
        "page_size": page_size,
        "architecture": architecture,
        "header_hex": data[:16].hex(),
    }


# ---------------------------------------------------------------------------
# Processos
# ---------------------------------------------------------------------------


def parse_process_list_memory(source: Any) -> dict[str, Any]:
    """Lista processos a partir de imagem de memória.

    Aceita linhas exportadas (pslist) com pid, ppid, nome, offset
    e horário de criação. Devolve os processos ordenados por PID
    e o resumo por nome.
    """
    rows = _load_rows(source, "a lista de processos da memória")
    processes: list[dict[str, Any]] = []
    by_name: dict[str, int] = {}
    for row in rows:
        pid = _to_int(_get(row, "pid", "PID", "Pid"))
        name = _get(row, "name", "image_file_name", "process_name")
        if pid is None or not name:
            continue
        processes.append(
            {
                "pid": pid,
                "ppid": _to_int(_get(row, "ppid", "PPID", "parent_pid")),
                "name": str(name),
                "offset": _get(row, "offset", "physical_offset"),
                "create_time": _get(row, "create_time", "create_time_utc"),
                "threads": _to_int(_get(row, "threads", "thread_count")),
                "handles": _to_int(_get(row, "handles", "handle_count")),
            }
        )
        by_name[str(name)] = by_name.get(str(name), 0) + 1
    if not processes:
        raise ValidationError("nenhum processo encontrado na lista de memória")
    processes.sort(key=lambda p: p["pid"])
    return {"processes": processes, "total": len(processes), "by_name": by_name}


def parse_process_tree_memory(source: Any) -> dict[str, Any]:
    """Reconstrói a árvore de processos a partir de memória.

    Aceita as mesmas linhas de ``parse_process_list_memory`` e
    aninha cada processo sob o pai (PPID). Processos cujo pai não
    aparece na lista viram raízes órfãs e são listados à parte.
    """
    result = parse_process_list_memory(source)
    nodes: dict[int, dict[str, Any]] = {}
    for proc in result["processes"]:
        node = dict(proc)
        node["children"] = []
        nodes[proc["pid"]] = node
    roots: list[dict[str, Any]] = []
    orphans: list[dict[str, Any]] = []
    for proc in result["processes"]:
        node = nodes[proc["pid"]]
        ppid = proc["ppid"]
        if ppid is None or ppid == 0 or ppid == proc["pid"]:
            roots.append(node)
        elif ppid in nodes:
            nodes[ppid]["children"].append(node)
        else:
            orphans.append(node)
            roots.append(node)
    return {
        "tree": roots,
        "total": result["total"],
        "orphans": orphans,
        "orphan_count": len(orphans),
    }


def parse_memory_dlls(source: Any) -> dict[str, Any]:
    """Lista DLLs carregadas por processo em memória.

    Aceita linhas exportadas (dlllist) com pid, caminho da DLL,
    base e tamanho. Devolve as DLLs agrupadas por processo e o
    resumo das mais comuns.
    """
    rows = _load_rows(source, "a lista de DLLs da memória")
    dlls: list[dict[str, Any]] = []
    by_pid: dict[int, list[str]] = {}
    by_dll: dict[str, int] = {}
    for row in rows:
        pid = _to_int(_get(row, "pid", "PID"))
        path = _get(row, "path", "dll_path", "name", "full_dll_name")
        if pid is None or not path:
            continue
        dlls.append(
            {
                "pid": pid,
                "path": str(path),
                "base": _get(row, "base", "dll_base", "base_address"),
                "size": _to_int(_get(row, "size", "dll_size")),
                "load_count": _to_int(_get(row, "load_count")),
            }
        )
        by_pid.setdefault(pid, []).append(str(path))
        by_dll[str(path)] = by_dll.get(str(path), 0) + 1
    if not dlls:
        raise ValidationError("nenhuma DLL encontrada na memória")
    return {
        "dlls": dlls,
        "total": len(dlls),
        "by_pid": {str(k): v for k, v in by_pid.items()},
        "by_dll": by_dll,
    }


def parse_memory_handles(source: Any) -> dict[str, Any]:
    """Lista handles abertos por processo em memória.

    Aceita linhas exportadas (handles) com pid, valor do handle,
    tipo e nome do objeto. Devolve os handles e o resumo por tipo.
    """
    rows = _load_rows(source, "a lista de handles da memória")
    handles: list[dict[str, Any]] = []
    by_type: dict[str, int] = {}
    for row in rows:
        pid = _to_int(_get(row, "pid", "PID"))
        value = _get(row, "handle", "handle_value", "offset")
        if pid is None or value is None:
            continue
        handle_type = str(_get(row, "type", "handle_type", "object_type") or "unknown")
        handles.append(
            {
                "pid": pid,
                "handle": value,
                "type": handle_type,
                "object_name": _get(row, "object_name", "name", "target"),
                "granted_access": _get(row, "granted_access", "access"),
            }
        )
        by_type[handle_type] = by_type.get(handle_type, 0) + 1
    if not handles:
        raise ValidationError("nenhum handle encontrado na memória")
    return {"handles": handles, "total": len(handles), "by_type": by_type}


def parse_memory_network(source: Any) -> dict[str, Any]:
    """Lista conexões de rede encontradas em memória.

    Aceita linhas exportadas (netscan) com endereços locais e
    remotos, portas, pid, estado e protocolo. Devolve as conexões
    e o resumo por estado e por protocolo.
    """
    rows = _load_rows(source, "as conexões de rede da memória")
    connections: list[dict[str, Any]] = []
    by_state: dict[str, int] = {}
    by_protocol: dict[str, int] = {}
    for row in rows:
        local = _get(row, "local_address", "local_addr", "local")
        remote = _get(row, "foreign_address", "remote_address", "remote_addr", "remote")
        if not local and not remote:
            continue
        state = str(_get(row, "state", "tcp_state") or "unknown")
        protocol = str(_get(row, "protocol", "proto") or "TCP")
        connections.append(
            {
                "local_address": str(local) if local is not None else None,
                "remote_address": str(remote) if remote is not None else None,
                "pid": _to_int(_get(row, "pid", "PID", "owner_pid")),
                "process": _get(row, "process", "owner", "name"),
                "state": state,
                "protocol": protocol,
            }
        )
        by_state[state] = by_state.get(state, 0) + 1
        by_protocol[protocol] = by_protocol.get(protocol, 0) + 1
    if not connections:
        raise ValidationError("nenhuma conexão de rede encontrada na memória")
    return {
        "connections": connections,
        "total": len(connections),
        "by_state": by_state,
        "by_protocol": by_protocol,
    }


def parse_memory_registry_hives(source: Any) -> dict[str, Any]:
    """Localiza hives de registro carregados em memória.

    Aceita linhas exportadas (hivelist) com caminho do hive,
    offset e nome. Devolve os hives e o resumo por nome.
    """
    rows = _load_rows(source, "a lista de hives da memória")
    hives: list[dict[str, Any]] = []
    by_name: dict[str, int] = {}
    for row in rows:
        path = _get(row, "path", "hive_path", "file_path", "name")
        if not path:
            continue
        name = str(_get(row, "name", "hive_name") or str(path).split("\\")[-1])
        hives.append(
            {
                "name": name,
                "path": str(path),
                "offset": _get(row, "offset", "physical_offset"),
                "last_written": _get(row, "last_written", "last_write_time"),
            }
        )
        by_name[name] = by_name.get(name, 0) + 1
    if not hives:
        raise ValidationError("nenhum hive de registro encontrado na memória")
    return {"hives": hives, "total": len(hives), "by_name": by_name}


def parse_memory_kernel_modules(source: Any) -> dict[str, Any]:
    """Lista módulos do kernel em memória.

    Aceita linhas exportadas (modules) com nome, base, tamanho e
    caminho. Devolve os módulos ordenados por base e o total.
    """
    rows = _load_rows(source, "a lista de módulos do kernel")
    modules: list[dict[str, Any]] = []
    for row in rows:
        name = _get(row, "name", "module_name", "base_name")
        if not name:
            continue
        modules.append(
            {
                "name": str(name),
                "base": _get(row, "base", "base_address", "dll_base"),
                "size": _to_int(_get(row, "size", "module_size")),
                "path": _get(row, "path", "full_path"),
            }
        )
    if not modules:
        raise ValidationError("nenhum módulo do kernel encontrado na memória")

    def _base_key(item: dict[str, Any]) -> int:
        value = _to_int(item["base"])
        return value if value is not None else 0

    modules.sort(key=_base_key)
    return {"modules": modules, "total": len(modules)}


# ---------------------------------------------------------------------------
# VAD / seções
# ---------------------------------------------------------------------------


def parse_memory_vad_tree(source: Any) -> dict[str, Any]:
    """Reconstrói a árvore VAD de regiões de memória.

    Aceita linhas exportadas (vadinfo) com pid, início, fim,
    proteção, etiqueta e arquivo mapeado. Regiões contidas em
    outras viram filhas na árvore; regiões de topo viram raízes.
    Devolve a árvore por processo e o resumo por proteção.
    """
    rows = _load_rows(source, "a árvore VAD da memória")
    regions: list[dict[str, Any]] = []
    by_protection: dict[str, int] = {}
    for row in rows:
        pid = _to_int(_get(row, "pid", "PID"))
        start = _to_int(_get(row, "start", "start_address", "starting_vpn"))
        end = _to_int(_get(row, "end", "end_address", "ending_vpn"))
        if pid is None or start is None or end is None or end < start:
            continue
        protection = _norm_protection(_get(row, "protection", "protect"))
        regions.append(
            {
                "pid": pid,
                "start": start,
                "end": end,
                "size": end - start,
                "protection": protection,
                "tag": _get(row, "tag", "vad_tag"),
                "file": _get(row, "file", "file_name", "mapped_file"),
                "children": [],
            }
        )
        by_protection[protection] = by_protection.get(protection, 0) + 1
    if not regions:
        raise ValidationError("nenhuma região VAD encontrada na memória")
    by_pid: dict[int, list[dict[str, Any]]] = {}
    for region in regions:
        by_pid.setdefault(region["pid"], []).append(region)
    tree: dict[int, list[dict[str, Any]]] = {}
    for pid, pid_regions in by_pid.items():
        ordered = sorted(pid_regions, key=lambda r: (r["start"], -(r["end"] - r["start"])))
        roots: list[dict[str, Any]] = []
        stack: list[dict[str, Any]] = []
        for region in ordered:
            while stack and not (
                stack[-1]["start"] <= region["start"]
                and region["end"] <= stack[-1]["end"]
            ):
                stack.pop()
            if stack:
                stack[-1]["children"].append(region)
            else:
                roots.append(region)
            stack.append(region)
        tree[pid] = roots
    return {
        "tree": {str(k): v for k, v in tree.items()},
        "regions": regions,
        "total": len(regions),
        "by_protection": by_protection,
    }


def parse_memory_sections(source: Any) -> dict[str, Any]:
    """Lista seções de memória mapeadas.

    Aceita linhas exportadas com nome da seção, base, tamanho e
    arquivo. Devolve as seções e o resumo por nome.
    """
    rows = _load_rows(source, "as seções de memória")
    sections: list[dict[str, Any]] = []
    by_name: dict[str, int] = {}
    for row in rows:
        name = _get(row, "name", "section_name")
        if not name:
            continue
        sections.append(
            {
                "name": str(name),
                "base": _get(row, "base", "base_address", "address"),
                "size": _to_int(_get(row, "size", "section_size")),
                "file": _get(row, "file", "file_name", "mapped_file"),
                "pid": _to_int(_get(row, "pid", "PID")),
            }
        )
        by_name[str(name)] = by_name.get(str(name), 0) + 1
    if not sections:
        raise ValidationError("nenhuma seção de memória encontrada")
    return {"sections": sections, "total": len(sections), "by_name": by_name}


# ---------------------------------------------------------------------------
# Detecção de anomalias
# ---------------------------------------------------------------------------


def detect_process_hollowing(source: Any) -> dict[str, Any]:
    """Detecta process hollowing (PEB vs imagem em disco).

    Compara, por processo, a base da imagem informada pelo PEB
    com a base da imagem mapeada (VAD). Bases divergentes ou
    imagem sem arquivo correspondente são sinalizadas como
    suspeitas de hollowing.
    """
    rows = _load_rows(source, "os dados de hollowing")
    findings: list[dict[str, Any]] = []
    checked = 0
    for row in rows:
        pid = _to_int(_get(row, "pid", "PID"))
        name = _get(row, "name", "process_name")
        if pid is None or not name:
            continue
        checked += 1
        peb_base = _to_int(_get(row, "peb_image_base", "peb_base", "image_base"))
        vad_base = _to_int(_get(row, "vad_image_base", "mapped_base", "vad_base"))
        disk_path = _get(row, "disk_path", "image_path", "file")
        suspicious = False
        reasons: list[str] = []
        if peb_base is not None and vad_base is not None and peb_base != vad_base:
            suspicious = True
            reasons.append("peb_image_base difere de vad_image_base")
        if disk_path is None and peb_base is not None:
            suspicious = True
            reasons.append("imagem sem caminho em disco")
        if suspicious:
            findings.append(
                {
                    "pid": pid,
                    "name": str(name),
                    "peb_image_base": peb_base,
                    "vad_image_base": vad_base,
                    "disk_path": disk_path,
                    "reasons": reasons,
                }
            )
    if checked == 0:
        raise ValidationError("nenhum processo com dados de PEB/VAD para avaliar")
    return {
        "findings": findings,
        "total_suspicious": len(findings),
        "checked": checked,
    }


def detect_code_injection(source: Any) -> dict[str, Any]:
    """Detecta injeção de código (páginas executáveis anômalas).

    Sinaliza regiões VAD privadas e executáveis (RWX ou RX) sem
    arquivo mapeado — padrão típico de código injetado — e regiões
    RWX em geral. Recebe as mesmas linhas de ``parse_memory_vad_tree``.
    """
    rows = _load_rows(source, "as regiões VAD para detecção de injeção")
    findings: list[dict[str, Any]] = []
    checked = 0
    for row in rows:
        pid = _to_int(_get(row, "pid", "PID"))
        start = _to_int(_get(row, "start", "start_address"))
        end = _to_int(_get(row, "end", "end_address"))
        if pid is None or start is None or end is None:
            continue
        checked += 1
        protection = _norm_protection(_get(row, "protection", "protect"))
        mapped_file = _get(row, "file", "file_name", "mapped_file")
        is_executable = protection in ("RX", "RWX")
        is_private = not mapped_file
        reasons: list[str] = []
        if is_executable and is_private:
            reasons.append("página executável privada sem arquivo mapeado")
        if protection == "RWX":
            reasons.append("proteção RWX (leitura+escrita+execução)")
        if reasons:
            findings.append(
                {
                    "pid": pid,
                    "start": start,
                    "end": end,
                    "size": end - start,
                    "protection": protection,
                    "file": mapped_file,
                    "reasons": reasons,
                }
            )
    if checked == 0:
        raise ValidationError("nenhuma região VAD para avaliar injeção de código")
    return {
        "findings": findings,
        "total_suspicious": len(findings),
        "checked": checked,
    }


def detect_ssdt_hooks(source: Any) -> dict[str, Any]:
    """Detecta hooks na System Service Descriptor Table.

    Compara o endereço de cada serviço com a faixa esperada do
    kernel (base e tamanho informados por linha ou pelo módulo).
    Endereços fora da faixa do kernel são sinalizados como hooks.
    """
    rows = _load_rows(source, "a SSDT")
    findings: list[dict[str, Any]] = []
    checked = 0
    for row in rows:
        index = _to_int(_get(row, "index", "service_index", "number"))
        address = _to_int(_get(row, "address", "service_address", "target"))
        if address is None:
            continue
        checked += 1
        kernel_base = _to_int(_get(row, "kernel_base", "ntoskrnl_base"))
        kernel_size = _to_int(_get(row, "kernel_size", "ntoskrnl_size"))
        hooked = False
        reasons: list[str] = []
        if kernel_base is not None and kernel_size is not None:
            if not (kernel_base <= address < kernel_base + kernel_size):
                hooked = True
                reasons.append("endereço fora da faixa do kernel")
        expected = _to_int(_get(row, "expected_address", "original_address"))
        if expected is not None and expected != address:
            hooked = True
            reasons.append("endereço difere do esperado")
        if hooked:
            findings.append(
                {
                    "index": index,
                    "service": _get(row, "service", "service_name", "name"),
                    "address": address,
                    "expected_address": expected,
                    "module": _get(row, "module", "owner_module"),
                    "reasons": reasons,
                }
            )
    if checked == 0:
        raise ValidationError("nenhuma entrada da SSDT para avaliar")
    return {
        "findings": findings,
        "total_suspicious": len(findings),
        "checked": checked,
    }


def detect_inline_hooks(source: Any) -> dict[str, Any]:
    """Detecta hooks inline em funções do kernel.

    Compara os bytes atuais de cada função com os bytes de
    referência (hex). Bytes divergentes — em especial um salto
    inicial (0xE9/0xEB/0xFF) — são sinalizados como hook inline.
    """
    rows = _load_rows(source, "a comparação de bytes para hooks inline")
    findings: list[dict[str, Any]] = []
    checked = 0
    for row in rows:
        function = _get(row, "function", "name", "function_name")
        current = _get(row, "current_bytes", "bytes", "actual_bytes")
        expected = _get(row, "expected_bytes", "original_bytes", "reference_bytes")
        if not function or current is None or expected is None:
            continue
        checked += 1
        current_hex = re.sub(r"\s+", "", str(current)).lower()
        expected_hex = re.sub(r"\s+", "", str(expected)).lower()
        if current_hex != expected_hex:
            reasons = ["bytes atuais diferem dos bytes de referência"]
            if current_hex.startswith(("e9", "eb", "ff")):
                reasons.append("início com instrução de salto (possível trampolim)")
            findings.append(
                {
                    "function": str(function),
                    "module": _get(row, "module", "module_name"),
                    "current_bytes": current_hex,
                    "expected_bytes": expected_hex,
                    "reasons": reasons,
                }
            )
    if checked == 0:
        raise ValidationError("nenhuma função com bytes de referência para avaliar")
    return {
        "findings": findings,
        "total_suspicious": len(findings),
        "checked": checked,
    }


# ---------------------------------------------------------------------------
# Strings
# ---------------------------------------------------------------------------


def parse_memory_strings(
    data: bytes, min_length: int = _MIN_STRING_LEN
) -> dict[str, Any]:
    """Extrai strings de imagem de memória com offset.

    Varre os bytes em busca de sequências ASCII imprimíveis e de
    sequências UTF-16LE imprimíveis com ao menos ``min_length``
    caracteres. Devolve cada string com offset e codificação.
    """
    data = _require_bytes(data, "a imagem de memória")
    if not isinstance(min_length, int) or min_length < 1:
        raise ValidationError("min_length precisa ser um inteiro maior que zero")
    if min_length > 1024:
        raise ValidationError("min_length excede o limite de 1024")
    strings: list[dict[str, Any]] = []
    ascii_pattern = re.compile(rb"[\x20-\x7e]{%d,}" % min_length)
    for match in ascii_pattern.finditer(data):
        strings.append(
            {
                "offset": match.start(),
                "encoding": "ascii",
                "value": match.group(0).decode("ascii"),
            }
        )
    utf16_pattern = re.compile(
        (rb"(?:[\x20-\x7e]\x00){%d,}" % min_length)
    )
    for match in utf16_pattern.finditer(data):
        try:
            value = match.group(0).decode("utf-16-le")
        except UnicodeDecodeError:
            continue
        strings.append(
            {
                "offset": match.start(),
                "encoding": "utf-16le",
                "value": value,
            }
        )
    strings.sort(key=lambda s: s["offset"])
    by_encoding = {"ascii": 0, "utf-16le": 0}
    for item in strings:
        by_encoding[item["encoding"]] += 1
    return {
        "strings": strings,
        "total": len(strings),
        "by_encoding": by_encoding,
        "min_length": min_length,
    }
