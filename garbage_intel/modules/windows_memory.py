"""Memória do Windows — lote D05 (grupo D).

Parsers offline e somente leitura de artefatos de memória Windows
fornecidos pelo operador: minidumps (MINIDUMP_HEADER e streams),
hiberfil.sys, pagefile.sys, dumps de kernel, fila WER, diagnósticos
de memória, live dumps, indicadores de heap spray, logs do
Verificador de Driver e eventos de crash do sistema.

Limitação LGPD: este módulo só normaliza artefatos já coletados pelo
próprio operador em hosts sob sua responsabilidade. Dumps de memória
podem conter dados pessoais (senhas, documentos, conteúdo de
aplicativos); nada aqui envia dados para fora, nada busca dados de
terceiros e nada serve para doxxing. As funções recebem bytes ou
texto já exportado — nenhuma lê arquivo do disco por conta própria
e nenhuma faz rede.
"""

from __future__ import annotations

import re
import struct
from datetime import datetime, timezone
from typing import Any

from ..errors import ValidationError

_MAX_BYTES = 1_000_000_000
_MAX_TEXT = 50_000_000
_MAX_LINES = 200_000

_MINIDUMP_SIGNATURE = b"MDMP"
_HIBER_SIGNATURE = b"HIBR"
_KERNEL_DUMP_SIGNATURE = b"PAGE"
_KERNEL_DUMP_VALID = b"DUMP"

_STREAM_THREAD_LIST = 3
_STREAM_MODULE_LIST = 4
_STREAM_MEMORY_LIST = 5
_STREAM_EXCEPTION = 6
_STREAM_MEMORY64_LIST = 9

_EXCEPTION_CODES = {
    0xC0000005: "ACCESS_VIOLATION",
    0xC0000006: "IN_PAGE_ERROR",
    0xC000001D: "ILLEGAL_INSTRUCTION",
    0xC0000094: "INT_DIVIDE_BY_ZERO",
    0xC00000FD: "STACK_OVERFLOW",
    0xC0000409: "STACK_BUFFER_OVERRUN",
    0x80000003: "BREAKPOINT",
    0x80000004: "SINGLE_STEP",
    0xE06D7363: "CPP_EXCEPTION",
    0xC0000008: "INVALID_HANDLE",
    0xC0000025: "NONCONTINUABLE_EXCEPTION",
}

_BUGCHECK_NAMES = {
    0x0000000A: "IRQL_NOT_LESS_OR_EQUAL",
    0x0000001E: "KMODE_EXCEPTION_NOT_HANDLED",
    0x0000003B: "SYSTEM_SERVICE_EXCEPTION",
    0x00000050: "PAGE_FAULT_IN_NONPAGED_AREA",
    0x0000007E: "SYSTEM_THREAD_EXCEPTION_NOT_HANDLED",
    0x0000009F: "DRIVER_POWER_STATE_FAILURE",
    0x000000C4: "DRIVER_VERIFIER_DETECTED_VIOLATION",
    0x000000D1: "DRIVER_IRQL_NOT_LESS_OR_EQUAL",
    0x000000EF: "CRITICAL_PROCESS_DIED",
    0x00000109: "CRITICAL_STRUCTURE_CORRUPTION",
    0x00000124: "WHEA_UNCORRECTABLE_ERROR",
    0x00000133: "DPC_WATCHDOG_VIOLATION",
    0x00000139: "KERNEL_SECURITY_CHECK_FAILURE",
    0x000001A1: "MEMORY_MANAGEMENT",
}


def _require_bytes(data: Any, what: str) -> bytes:
    """Valida que a entrada é bytes dentro do limite."""
    if not isinstance(data, (bytes, bytearray)):
        raise ValidationError(f"{what} precisa ser bytes")
    if len(data) == 0:
        raise ValidationError(f"{what} está vazio")
    if len(data) > _MAX_BYTES:
        raise ValidationError(f"{what} excede o limite de {_MAX_BYTES} bytes")
    return bytes(data)


def _require_text(text: Any, what: str) -> str:
    """Valida que a entrada é texto não vazio e dentro do limite."""
    if not isinstance(text, str):
        raise ValidationError(f"{what} precisa ser texto")
    if not text.strip():
        raise ValidationError(f"{what} está vazio")
    if len(text) > _MAX_TEXT:
        raise ValidationError(f"{what} excede o limite de {_MAX_TEXT} caracteres")
    return text


def _lines(text: str) -> list[str]:
    """Divide o texto em linhas, respeitando o limite de linhas."""
    lines = text.splitlines()
    if len(lines) > _MAX_LINES:
        raise ValidationError(f"o texto excede o limite de {_MAX_LINES} linhas")
    return lines


def _u32(data: bytes, offset: int) -> int:
    """Lê um uint32 little-endian, validando o limite."""
    if offset < 0 or offset + 4 > len(data):
        raise ValidationError("offset fora dos limites do dump")
    return struct.unpack_from("<I", data, offset)[0]


def _u64(data: bytes, offset: int) -> int:
    """Lê um uint64 little-endian, validando o limite."""
    if offset < 0 or offset + 8 > len(data):
        raise ValidationError("offset fora dos limites do dump")
    return struct.unpack_from("<Q", data, offset)[0]


def _epoch_iso(timestamp: int) -> str | None:
    """Converte época Unix para ISO 8601 UTC, ou None se inválido."""
    try:
        return datetime.fromtimestamp(timestamp, timezone.utc).isoformat().replace("+00:00", "Z")
    except (ValueError, OverflowError, OSError):
        return None


def _minidump_header(data: bytes) -> dict[str, Any]:
    """Lê e valida o MINIDUMP_HEADER (32 bytes)."""
    data = _require_bytes(data, "o minidump")
    if len(data) < 32:
        raise ValidationError("o minidump é menor que o cabeçalho de 32 bytes")
    if data[0:4] != _MINIDUMP_SIGNATURE:
        raise ValidationError("assinatura de minidump inválida (esperado MDMP)")
    version, stream_count, stream_dir_rva, checksum, timestamp = struct.unpack_from(
        "<IIIII", data, 4
    )
    flags = struct.unpack_from("<Q", data, 24)[0]
    if stream_dir_rva + stream_count * 12 > len(data):
        raise ValidationError("o diretório de streams está fora dos limites do minidump")
    return {
        "signature": "MDMP",
        "version": version,
        "stream_count": stream_count,
        "stream_directory_rva": stream_dir_rva,
        "checksum": checksum,
        "timestamp": timestamp,
        "timestamp_iso": _epoch_iso(timestamp),
        "flags": flags,
    }


def _minidump_streams(data: bytes) -> dict[int, tuple[int, int]]:
    """Devolve {tipo: (rva, tamanho)} para os streams do minidump."""
    header = _minidump_header(data)
    streams: dict[int, tuple[int, int]] = {}
    base = header["stream_directory_rva"]
    for index in range(header["stream_count"]):
        stream_type, size, rva = struct.unpack_from("<III", data, base + index * 12)
        if rva + size > len(data):
            raise ValidationError(f"stream {stream_type} fora dos limites do minidump")
        streams[stream_type] = (rva, size)
    return streams


def _minidump_string(data: bytes, rva: int) -> str | None:
    """Lê uma MINIDUMP_STRING (tamanho em bytes + UTF-16LE)."""
    if rva + 4 > len(data):
        return None
    length = _u32(data, rva)
    if rva + 4 + length > len(data):
        return None
    try:
        return data[rva + 4: rva + 4 + length].decode("utf-16-le")
    except UnicodeDecodeError:
        return None


def _version_quad(ms: int, ls: int) -> str:
    """Formata FileVersionMS/LS como ``a.b.c.d``."""
    return f"{ms >> 16}.{ms & 0xFFFF}.{ls >> 16}.{ls & 0xFFFF}"


def _minidump_modules(data: bytes) -> list[dict[str, Any]]:
    """Extrai a lista de módulos do stream ModuleList (tipo 4)."""
    streams = _minidump_streams(data)
    if _STREAM_MODULE_LIST not in streams:
        raise ValidationError("o minidump não tem stream ModuleList")
    rva, size = streams[_STREAM_MODULE_LIST]
    if size < 4:
        raise ValidationError("stream ModuleList truncado")
    count = _u32(data, rva)
    modules: list[dict[str, Any]] = []
    entry_size = 108
    for index in range(count):
        offset = rva + 4 + index * entry_size
        if offset + entry_size > len(data):
            raise ValidationError("entrada de módulo fora dos limites do minidump")
        base = _u64(data, offset)
        image_size = _u32(data, offset + 8)
        checksum = _u32(data, offset + 12)
        timestamp = _u32(data, offset + 16)
        name_rva = _u32(data, offset + 20)
        file_version_ms = _u32(data, offset + 32)
        file_version_ls = _u32(data, offset + 36)
        modules.append({
            "base_address": hex(base),
            "base_address_int": base,
            "size_bytes": image_size,
            "checksum": checksum,
            "timestamp": timestamp,
            "timestamp_iso": _epoch_iso(timestamp),
            "name": _minidump_string(data, name_rva),
            "file_version": _version_quad(file_version_ms, file_version_ls),
        })
    return modules


# ---------------------------------------------------------------------------
# Minidump


def parse_minidump_header(data: bytes) -> dict[str, Any]:
    """Lê cabeçalho de minidump (assinatura, streams, versão).

    Valida a assinatura ``MDMP`` e devolve versão, número de
    streams, RVA do diretório de streams, checksum, timestamp (época
    Unix e ISO 8601) e flags.
    """
    return _minidump_header(data)


def parse_minidump_modules(data: bytes) -> dict[str, Any]:
    """Lista módulos carregados no momento do minidump.

    Lê o stream ModuleList (tipo 4): cada entrada de 108 bytes tem
    endereço base, tamanho da imagem, timestamp, RVA do nome
    (MINIDUMP_STRING em UTF-16LE) e versão do arquivo. Devolve os
    módulos ordenados por endereço base.
    """
    modules = sorted(_minidump_modules(data), key=lambda m: m["base_address_int"])
    return {"modules": modules, "module_count": len(modules)}


def parse_minidump_threads(data: bytes) -> dict[str, Any]:
    """Lista threads e stacks do minidump.

    Lê o stream ThreadList (tipo 3): cada entrada de 48 bytes tem
    ThreadId, SuspendCount, PriorityClass, Priority, TEB e o
    descritor da stack (início, tamanho e RVA dos dados).
    """
    data = _require_bytes(data, "o minidump")
    streams = _minidump_streams(data)
    if _STREAM_THREAD_LIST not in streams:
        raise ValidationError("o minidump não tem stream ThreadList")
    rva, size = streams[_STREAM_THREAD_LIST]
    if size < 4:
        raise ValidationError("stream ThreadList truncado")
    count = _u32(data, rva)
    threads: list[dict[str, Any]] = []
    entry_size = 48
    for index in range(count):
        offset = rva + 4 + index * entry_size
        if offset + entry_size > len(data):
            raise ValidationError("entrada de thread fora dos limites do minidump")
        thread_id, suspend, prio_class, prio = struct.unpack_from("<IIII", data, offset)
        teb = _u64(data, offset + 16)
        stack_start = _u64(data, offset + 24)
        stack_size = _u32(data, offset + 32)
        stack_rva = _u32(data, offset + 36)
        threads.append({
            "thread_id": thread_id,
            "suspend_count": suspend,
            "priority_class": prio_class,
            "priority": prio,
            "teb": hex(teb),
            "stack_start": hex(stack_start),
            "stack_size_bytes": stack_size,
            "stack_rva": stack_rva,
        })
    return {"threads": threads, "thread_count": len(threads)}


def parse_minidump_memory_ranges(data: bytes) -> dict[str, Any]:
    """Lista faixas de memória presentes no minidump.

    Lê o stream MemoryList (tipo 5, descritores de 12 bytes) e, se
    presente, o Memory64List (tipo 9, descritores de 16 bytes com
    tamanho de 64 bits). Devolve início, fim e tamanho de cada
    faixa, além do total de bytes cobertos.
    """
    data = _require_bytes(data, "o minidump")
    streams = _minidump_streams(data)
    ranges: list[dict[str, Any]] = []
    if _STREAM_MEMORY_LIST in streams:
        rva, size = streams[_STREAM_MEMORY_LIST]
        if size < 4:
            raise ValidationError("stream MemoryList truncado")
        count = _u32(data, rva)
        # MINIDUMP_MEMORY_DESCRIPTOR: StartOfMemoryRange (u64) +
        # Location (DataSize u32, Rva u32) = 16 bytes.
        for index in range(count):
            offset = rva + 4 + index * 16
            if offset + 16 > len(data):
                raise ValidationError("descritor de memória fora dos limites do minidump")
            start = _u64(data, offset)
            mem_size = _u32(data, offset + 8)
            ranges.append({
                "start": hex(start),
                "start_int": start,
                "size_bytes": mem_size,
                "end": hex(start + mem_size),
                "rva": _u32(data, offset + 12),
                "kind": "MemoryList",
            })
    if _STREAM_MEMORY64_LIST in streams:
        rva, size = streams[_STREAM_MEMORY64_LIST]
        if size < 16:
            raise ValidationError("stream Memory64List truncado")
        count = _u64(data, rva)
        base_rva = _u64(data, rva + 8)
        for index in range(count):
            offset = rva + 16 + index * 16
            if offset + 16 > len(data):
                raise ValidationError("descritor Memory64 fora dos limites do minidump")
            start = _u64(data, offset)
            mem_size = _u64(data, offset + 8)
            ranges.append({
                "start": hex(start),
                "start_int": start,
                "size_bytes": mem_size,
                "end": hex(start + mem_size),
                "rva": base_rva,
                "kind": "Memory64List",
            })
    ranges.sort(key=lambda r: r["start_int"])
    total = sum(r["size_bytes"] for r in ranges)
    for entry in ranges:
        del entry["start_int"]
    if _STREAM_MEMORY_LIST not in streams and _STREAM_MEMORY64_LIST not in streams:
        raise ValidationError("o minidump não tem stream MemoryList nem Memory64List")
    return {
        "ranges": ranges,
        "range_count": len(ranges),
        "total_bytes": total,
    }


# ---------------------------------------------------------------------------
# Hibernação e pagefile


def parse_hiberfil_header(data: bytes) -> dict[str, Any]:
    """Lê cabeçalho do hiberfil.sys (versão, páginas).

    Interpreta o ``PO_MEMORY_IMAGE``: assinatura ``HIBR``,
    versão, checksum, tamanho do próprio cabeçalho, página do
    cabeçalho, número da página atual e número total de páginas
    (todos uint32 little-endian). O tamanho da página padrão é
    4096 bytes.
    """
    data = _require_bytes(data, "o hiberfil.sys")
    if len(data) < 28:
        raise ValidationError("o hiberfil.sys é menor que o cabeçalho de 28 bytes")
    if data[0:4] != _HIBER_SIGNATURE:
        raise ValidationError("assinatura de hiberfil.sys inválida (esperado HIBR)")
    signature, version, checksum, length_self, page_self, page_no, num_pages = (
        struct.unpack_from("<7I", data, 0)
    )
    return {
        "signature": "HIBR",
        "version": version,
        "checksum": checksum,
        "length_self": length_self,
        "page_self": page_self,
        "page_number": page_no,
        "number_of_pages": num_pages,
        "estimated_size_bytes": num_pages * 4096,
    }


def parse_hiberfil_memory_map(data: bytes, page_size: int = 4096) -> dict[str, Any]:
    """Mapeia páginas de memória do arquivo de hibernação.

    Após o cabeçalho, a primeira página do arquivo contém a tabela
    de páginas: uma sequência de uint32 (um por página declarada no
    cabeçalho) com o número da página na memória original. Cada
    entrada vira um mapeamento ``file_page -> memory_page`` com o
    offset no arquivo. A tabela é lida a partir do offset
    ``page_size`` e limitada pelo tamanho real do arquivo.
    """
    data = _require_bytes(data, "o hiberfil.sys")
    if page_size <= 0 or page_size % 512 != 0:
        raise ValidationError("page_size precisa ser positivo e múltiplo de 512")
    header = parse_hiberfil_header(data)
    table_offset = page_size
    available = max(0, (len(data) - table_offset) // 4)
    count = min(header["number_of_pages"], available)
    mappings: list[dict[str, Any]] = []
    for index in range(count):
        memory_page = _u32(data, table_offset + index * 4)
        mappings.append({
            "file_page": index,
            "memory_page": memory_page,
            "file_offset": table_offset + index * 4,
            "memory_address": hex(memory_page * page_size),
        })
    return {
        "mappings": mappings,
        "mapping_count": len(mappings),
        "declared_pages": header["number_of_pages"],
        "truncated": count < header["number_of_pages"],
        "page_size": page_size,
    }


def parse_pagefile_strings(data: bytes, min_length: int = 4) -> dict[str, Any]:
    """Extrai strings do pagefile com offset e contexto.

    Varre os bytes em busca de sequências ASCII imprimíveis e de
    sequências UTF-16LE (caractere imprimível seguido de ``\\x00``)
    com ao menos ``min_length`` caracteres. Cada string traz offset,
    codificação, valor e um contexto com até 24 caracteres
    imprimíveis ao redor (ou ``None`` quando não há).
    """
    data = _require_bytes(data, "o pagefile.sys")
    if min_length < 1:
        raise ValidationError("min_length precisa ser ao menos 1")
    strings: list[dict[str, Any]] = []

    def context_for(start: int, end: int) -> str | None:
        before = data[max(0, start - 24): start]
        after = data[end: end + 24]
        context = "".join(
            chr(b) if 32 <= b < 127 else "." for b in before + after
        )
        return context or None

    index = 0
    while index < len(data):
        if 32 <= data[index] < 127:
            start = index
            while index < len(data) and 32 <= data[index] < 127:
                index += 1
            if index - start >= min_length:
                value = data[start:index].decode("ascii")
                strings.append({
                    "offset": start,
                    "encoding": "ascii",
                    "value": value,
                    "context": context_for(start, index),
                })
        else:
            index += 1
    index = 0
    while index + 1 < len(data):
        if 32 <= data[index] < 127 and data[index + 1] == 0:
            start = index
            chars: list[str] = []
            while index + 1 < len(data) and 32 <= data[index] < 127 and data[index + 1] == 0:
                chars.append(chr(data[index]))
                index += 2
            if len(chars) >= min_length:
                strings.append({
                    "offset": start,
                    "encoding": "utf-16le",
                    "value": "".join(chars),
                    "context": context_for(start, index),
                })
        else:
            index += 1
    strings.sort(key=lambda s: s["offset"])
    by_encoding: dict[str, int] = {}
    for entry in strings:
        by_encoding[entry["encoding"]] = by_encoding.get(entry["encoding"], 0) + 1
    return {
        "strings": strings,
        "string_count": len(strings),
        "by_encoding": by_encoding,
    }


# ---------------------------------------------------------------------------
# Resumos de crash, WER e eventos


def parse_crash_dump_summary(data: bytes) -> dict[str, Any]:
    """Resume dumps com bugcheck, driver suspeito e hora.

    Lê o cabeçalho do minidump e o stream Exception (tipo 6):
    código da exceção, endereço, thread e parâmetros. O módulo
    suspeito é o módulo carregado cujo intervalo
    ``[base, base + tamanho)`` contém o endereço da exceção.
    Códigos de exceção conhecidos são nomeados; o timestamp vem do
    cabeçalho.
    """
    data = _require_bytes(data, "o minidump")
    header = _minidump_header(data)
    streams = _minidump_streams(data)
    summary: dict[str, Any] = {
        "timestamp": header["timestamp"],
        "timestamp_iso": header["timestamp_iso"],
        "exception_code": None,
        "exception_name": None,
        "exception_address": None,
        "thread_id": None,
        "parameters": [],
        "suspect_module": None,
        "module_count": 0,
    }
    try:
        modules = _minidump_modules(data)
        summary["module_count"] = len(modules)
    except ValidationError:
        modules = []
    if _STREAM_EXCEPTION not in streams:
        return summary
    rva, size = streams[_STREAM_EXCEPTION]
    if size < 168:
        raise ValidationError("stream Exception truncado")
    thread_id = _u32(data, rva)
    code = _u32(data, rva + 8)
    address = _u64(data, rva + 24)
    num_params = _u32(data, rva + 32)
    params = [
        _u64(data, rva + 40 + i * 8)
        for i in range(min(num_params, 15))
    ]
    summary["thread_id"] = thread_id
    summary["exception_code"] = hex(code)
    summary["exception_name"] = _EXCEPTION_CODES.get(code)
    summary["exception_address"] = hex(address)
    summary["parameters"] = [hex(p) for p in params]
    for module in modules:
        base = module["base_address_int"]
        if base <= address < base + module["size_bytes"]:
            summary["suspect_module"] = module["name"]
            break
    return summary


def parse_wer_queue(text: str) -> dict[str, Any]:
    """Lista relatórios WER na fila (ReportQueue).

    Aceita o conteúdo de um ``Report.wer`` (``chave=valor`` por
    linha, com seções opcionais ``[Seção]``) ou uma listagem da
    fila com uma entrada por linha no formato
    ``nome<TAB>data<TAB>tipo``. Campos reconhecidos: ``EventType``,
    ``EventTime``, ``AppName``/``AppPath``, ``FriendlyEventName``,
    ``Response`` e ``Sig[...]`` (assinaturas do problema).
    """
    text = _require_text(text, "a fila WER")
    reports: list[dict[str, Any]] = []
    current: dict[str, Any] = {}
    for line in _lines(text):
        stripped = line.strip()
        if not stripped:
            if current:
                reports.append(current)
                current = {}
            continue
        tabbed = stripped.split("\t")
        if len(tabbed) >= 2 and tabbed[0].endswith((".wer", ".mdmp", ".hdmp")):
            reports.append({
                "file": tabbed[0],
                "timestamp": tabbed[1] if len(tabbed) > 1 else None,
                "event_type": tabbed[2] if len(tabbed) > 2 else None,
                "app": None,
                "signature": {},
            })
            continue
        if stripped.startswith("[") and stripped.endswith("]"):
            current.setdefault("section", stripped[1:-1])
            continue
        if "=" in stripped:
            key, value = stripped.split("=", 1)
            key = key.strip()
            value = value.strip()
            if key == "EventType":
                current["event_type"] = value
            elif key == "EventTime":
                current["timestamp"] = value
            elif key in ("AppName", "AppPath", "FriendlyEventName", "Response",
                         "ReportIdentifier", "BucketId"):
                current[key.lower()] = value
            elif key.startswith("Sig["):
                current.setdefault("signature", {})[key] = value
            else:
                current.setdefault("fields", {})[key] = value
            continue
        current.setdefault("unparsed_lines", []).append(stripped)
    if current:
        reports.append(current)
    for report in reports:
        report.setdefault("event_type", None)
        report.setdefault("timestamp", None)
        report.setdefault("app", report.get("appname") or report.get("friendlyeventname"))
        report.setdefault("signature", {})
    by_type: dict[str, int] = {}
    for report in reports:
        key = report.get("event_type") or "desconhecido"
        by_type[str(key)] = by_type.get(str(key), 0) + 1
    return {
        "reports": reports,
        "report_count": len(reports),
        "by_event_type": by_type,
    }


def parse_memory_diagnostics(text: str) -> dict[str, Any]:
    """Lê resultados do Diagnóstico de Memória do Windows.

    Interpreta linhas de eventos do
    ``Microsoft-Windows-MemoryDiagnostics-Results``: o ID 1101
    marca o início do teste, 1102 a conclusão, 1201 indica que
    nenhum erro foi detectado e 1202 que erros foram detectados.
    Aceita o formato ``data hora ID origem mensagem`` ou
    ``Event ID: NNNN`` seguido da mensagem. Devolve os eventos e o
    resultado agregado.
    """
    text = _require_text(text, "os resultados do diagnóstico de memória")
    events: list[dict[str, Any]] = []
    result: str | None = None
    for line in _lines(text):
        stripped = line.strip()
        if not stripped:
            continue
        match = re.match(
            r"^(?:(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2})\s+)?"
            r"(?:Event ID:\s*)?(\d{4})\s+(?:\S+\s+)?(.*)$",
            stripped,
        )
        if not match:
            continue
        event_id = int(match.group(2))
        if event_id not in (1101, 1102, 1201, 1202):
            continue
        message = match.group(3).strip()
        lowered = message.lower()
        if event_id == 1201 or "no errors" in lowered or "nenhum erro" in lowered:
            outcome = "no_errors"
            result = "no_errors"
        elif event_id == 1202 or "error" in lowered or "erro" in lowered:
            outcome = "errors_detected"
            result = "errors_detected"
        elif event_id == 1101:
            outcome = "test_started"
        else:
            outcome = "test_completed"
        events.append({
            "timestamp": match.group(1),
            "event_id": event_id,
            "message": message or None,
            "outcome": outcome,
        })
    return {
        "events": events,
        "event_count": len(events),
        "result": result,
        "errors_detected": result == "errors_detected",
    }


def parse_kernel_dump_info(data: bytes) -> dict[str, Any]:
    """Extrai informações de kernel dump completo.

    Interpreta o ``DUMP_HEADER64`` do ``MEMORY.DMP``: assinatura
    ``PAGE`` + ``DUMP``, versões, DirectoryTableBase, lista de
    módulos carregados, lista de processos ativos, tipo de imagem
    da máquina, número de processadores, código do bugcheck e seus
    4 parâmetros. Códigos de bugcheck conhecidos são nomeados.
    """
    data = _require_bytes(data, "o kernel dump")
    if len(data) < 0x2000:
        raise ValidationError("o kernel dump é menor que o cabeçalho esperado")
    if data[0:4] != _KERNEL_DUMP_SIGNATURE or data[4:8] != _KERNEL_DUMP_VALID:
        raise ValidationError("assinatura de kernel dump inválida (esperado PAGE/DUMP)")
    major = _u32(data, 8)
    minor = _u32(data, 12)
    dir_base = _u64(data, 16)
    pfn_base = _u64(data, 24)
    module_list = _u64(data, 32)
    process_head = _u64(data, 40)
    image_type = _u32(data, 48)
    num_processors = _u32(data, 52)
    bugcheck = _u32(data, 56)
    params = [_u64(data, 64 + i * 8) for i in range(4)]
    return {
        "signature": "PAGE",
        "valid_dump": "DUMP",
        "major_version": major,
        "minor_version": minor,
        "directory_table_base": hex(dir_base),
        "pfn_database": hex(pfn_base),
        "loaded_module_list": hex(module_list),
        "active_process_head": hex(process_head),
        "machine_image_type": hex(image_type),
        "processor_count": num_processors,
        "bugcheck_code": hex(bugcheck),
        "bugcheck_name": _BUGCHECK_NAMES.get(bugcheck),
        "bugcheck_parameters": [hex(p) for p in params],
    }


def parse_live_dump_info(text: str) -> dict[str, Any]:
    """Lista live dumps gerados pelo Windows.

    Aceita uma listagem de ``LiveKernelReports`` com uma entrada
    por linha no formato
    ``data hora nome.dmp [bugcheck 0xXXXX] [tamanho]`` ou apenas o
    nome do arquivo ``.dmp``/``.mdmp``. Devolve os dumps com data,
    código de bugcheck (quando informado) e tamanho.
    """
    text = _require_text(text, "a listagem de live dumps")
    dumps: list[dict[str, Any]] = []
    for line in _lines(text):
        stripped = line.strip()
        if not stripped or ".dmp" not in stripped.lower():
            continue
        timestamp: str | None = None
        ts_match = re.match(
            r"^(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(?::\d{2})?)\s+(.*)$", stripped
        )
        rest = stripped
        if ts_match:
            timestamp = ts_match.group(1)
            rest = ts_match.group(2)
        bugcheck: str | None = None
        bug_match = re.search(r"0x[0-9A-Fa-f]+", rest)
        if bug_match:
            bugcheck = bug_match.group(0).lower()
        name_match = re.search(r"(\S+\.dmp)", rest, re.IGNORECASE)
        if not name_match:
            continue
        size: str | None = None
        size_match = re.search(r"(\d+(?:\.\d+)?\s*(?:KB|MB|GB))", rest, re.IGNORECASE)
        if size_match:
            size = size_match.group(1)
        dumps.append({
            "name": name_match.group(1),
            "timestamp": timestamp,
            "bugcheck_code": bugcheck,
            "bugcheck_name": _BUGCHECK_NAMES.get(int(bugcheck, 16)) if bugcheck else None,
            "size": size,
        })
    return {"dumps": dumps, "dump_count": len(dumps)}


def parse_heap_spray_indicators(data: bytes) -> dict[str, Any]:
    """Sinaliza padrões de heap spray em dumps.

    Varre os bytes em busca de: NOP sleds (sequências de ``0x90``
    com 16+ bytes), repetições do mesmo dword (4 bytes idênticos
    repetidos 4+ vezes seguidas, como ``0x0c0c0c0c``) e blocos longos
    (32+ bytes) de um único byte repetido. Cada indicador traz
    offset, tipo, padrão em hexadecimal e tamanho. Nenhum padrão
    encontrado significa apenas ausência de evidência, não prova
    de ausência.
    """
    data = _require_bytes(data, "o dump")
    indicators: list[dict[str, Any]] = []
    index = 0
    while index < len(data):
        byte = data[index]
        end = index + 1
        while end < len(data) and data[end] == byte:
            end += 1
        run = end - index
        if byte == 0x90 and run >= 16:
            indicators.append({
                "offset": index,
                "kind": "nop_sled",
                "pattern": "90",
                "length_bytes": run,
            })
        elif byte != 0x00 and run >= 32:
            indicators.append({
                "offset": index,
                "kind": "repeated_byte",
                "pattern": f"{byte:02x}",
                "length_bytes": run,
            })
        index = end
    index = 0
    while index + 8 <= len(data):
        dword = data[index: index + 4]
        if dword == b"\x00\x00\x00\x00":
            index += 4
            continue
        end = index + 4
        while end + 4 <= len(data) and data[end: end + 4] == dword:
            end += 4
        run = end - index
        if run >= 16:
            indicators.append({
                "offset": index,
                "kind": "repeated_dword",
                "pattern": dword.hex(),
                "length_bytes": run,
            })
            index = end
        else:
            index += 4
    indicators.sort(key=lambda i: i["offset"])
    by_kind: dict[str, int] = {}
    for indicator in indicators:
        by_kind[indicator["kind"]] = by_kind.get(indicator["kind"], 0) + 1
    return {
        "indicators": indicators,
        "indicator_count": len(indicators),
        "by_kind": by_kind,
        "heap_spray_suspected": len(indicators) > 0,
    }


def parse_driver_verifier_logs(text: str) -> dict[str, Any]:
    """Lista violações do Verificador de Driver.

    Interpreta linhas de log/evento com
    ``DRIVER_VERIFIER_DETECTED_VIOLATION`` (bugcheck ``0xC4``) ou
    menções ao Driver Verifier, extraindo o driver (``*.sys``), o
    código do bugcheck, o timestamp e a mensagem. Linhas sem
    violação são ignoradas.
    """
    text = _require_text(text, "os logs do Verificador de Driver")
    violations: list[dict[str, Any]] = []
    for line in _lines(text):
        stripped = line.strip()
        if not stripped:
            continue
        lowered = stripped.lower()
        if "verifier" not in lowered and "0xc4" not in lowered:
            continue
        timestamp: str | None = None
        ts_match = re.match(
            r"^(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(?::\d{2})?)\s+(.*)$", stripped
        )
        rest = stripped
        if ts_match:
            timestamp = ts_match.group(1)
            rest = ts_match.group(2)
        driver_match = re.search(r"([A-Za-z0-9_.\-]+\.sys)", rest, re.IGNORECASE)
        code_match = re.search(r"0x[0-9A-Fa-f]+", rest)
        violations.append({
            "timestamp": timestamp,
            "driver": driver_match.group(1) if driver_match else None,
            "bugcheck_code": code_match.group(0).lower() if code_match else "0xc4",
            "bugcheck_name": "DRIVER_VERIFIER_DETECTED_VIOLATION",
            "message": rest,
        })
    return {
        "violations": violations,
        "violation_count": len(violations),
    }


def parse_system_crash_events(text: str) -> dict[str, Any]:
    """Lista eventos de crash e desligamento inesperado.

    Interpreta linhas de eventos do sistema (EVTX exportado como
    texto) com os IDs 1001 (bugcheck/WER), 41 (Kernel-Power,
    desligamento inesperado), 6008 (desligamento inesperado),
    1074 (reinício/desligamento solicitado) e 6005/6006 (log de
    eventos iniciado/parado). Aceita o formato
    ``data hora ID origem mensagem`` ou CSV
    ``data,ID,origem,mensagem``. Devolve os eventos classificados
    e a contagem por tipo.
    """
    text = _require_text(text, "os eventos de crash do sistema")
    kinds = {
        1001: "bugcheck",
        41: "unexpected_shutdown",
        6008: "unexpected_shutdown",
        1074: "shutdown_restart",
        6005: "event_log_started",
        6006: "event_log_stopped",
    }
    events: list[dict[str, Any]] = []
    for line in _lines(text):
        stripped = line.strip()
        if not stripped:
            continue
        parts = [p.strip() for p in stripped.split(",")]
        event_id: int | None = None
        timestamp: str | None = None
        source: str | None = None
        message: str | None = None
        if len(parts) >= 2 and parts[1].isdigit():
            timestamp = parts[0] or None
            event_id = int(parts[1])
            source = parts[2] if len(parts) > 2 else None
            message = ",".join(parts[3:]) if len(parts) > 3 else None
        else:
            match = re.match(
                r"^(?:(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(?::\d{2})?)\s+)?"
                r"(\d+)\s+(\S+)(?:\s+(.*))?$",
                stripped,
            )
            if not match:
                continue
            timestamp = match.group(1)
            event_id = int(match.group(2))
            source = match.group(3)
            message = match.group(4)
        if event_id not in kinds:
            continue
        events.append({
            "timestamp": timestamp,
            "event_id": event_id,
            "kind": kinds[event_id],
            "source": source,
            "message": message,
        })
    by_kind: dict[str, int] = {}
    for event in events:
        by_kind[event["kind"]] = by_kind.get(event["kind"], 0) + 1
    return {
        "events": events,
        "event_count": len(events),
        "by_kind": by_kind,
        "crash_count": by_kind.get("bugcheck", 0) + by_kind.get("unexpected_shutdown", 0),
    }


__all__ = [
    "parse_minidump_header",
    "parse_minidump_modules",
    "parse_minidump_threads",
    "parse_minidump_memory_ranges",
    "parse_hiberfil_header",
    "parse_hiberfil_memory_map",
    "parse_pagefile_strings",
    "parse_crash_dump_summary",
    "parse_wer_queue",
    "parse_memory_diagnostics",
    "parse_kernel_dump_info",
    "parse_live_dump_info",
    "parse_heap_spray_indicators",
    "parse_driver_verifier_logs",
    "parse_system_crash_events",
]
