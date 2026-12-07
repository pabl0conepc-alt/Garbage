"""Diagnósticos móveis — lote D02, grupo D (candidatas).

Parsers offline e somente leitura de panic logs e logs jetsam
de iOS.

Tudo aqui trabalha sobre texto já extraído e fornecido pelo
próprio operador (logs de diagnóstico do próprio aparelho ou de
uma imagem forense autorizada). Nenhuma função acessa o aparelho,
a rede ou dado restrito por conta própria, nada burla
autenticação e nenhum dado pessoal é coletado.

Limitação LGPD: logs de diagnóstico podem conter nomes de
processos, identificadores de aparelho e caminhos. As funções
tratam apenas o material que o operador forneceu no âmbito de
uma investigação legítima; nada aqui faz doxxing e nenhum dado
restrito é acessado. Os testes usam apenas fixtures sintéticas
inventadas.
"""

from __future__ import annotations

import re
from typing import Any

from ..errors import ValidationError

__all__ = [
    "parse_ios_panic_logs",
    "parse_ios_jetsam_logs",
]

_PANIC_CAUSES = (
    "watchdog",
    "thermal",
    "panic",
    "kernel",
    "memory",
    "wdt",
)


def _require_text(value: Any, name: str) -> str:
    """Valida um texto não vazio."""
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"{name} deve ser uma string não vazia")
    return value


def parse_ios_panic_logs(text: str) -> dict[str, Any]:
    """Analisa panic logs iOS com causa.

    Extrai do texto: tipo do bug (``panicString``/``bug_type``),
    versão do kernel, processo, tempo de atividade (``uptime``)
    e os últimos kexts carregados, quando presentes. Classifica
    a causa provável (watchdog, térmica, kernel, memória).
    """
    raw = _require_text(text, "text")
    fields: dict[str, Any] = {}
    panic_string = None
    bug_type = None
    kernel_version = None
    process = None
    uptime = None
    kexts: list[str] = []
    in_kexts = False
    for line in raw.splitlines():
        stripped = line.strip()
        if not stripped:
            in_kexts = False
            continue
        match = re.match(r"^panicString\s*:\s*(.+)$", stripped)
        if match:
            panic_string = match.group(1).strip().strip('"')
            continue
        match = re.match(r"^\"bug_type\"\s*:\s*\"([^\"]+)\"", stripped)
        if match:
            bug_type = match.group(1)
            continue
        match = re.match(r"^\"os_version\"\s*:\s*\"([^\"]+)\"", stripped)
        if match:
            fields["os_version"] = match.group(1)
            continue
        match = re.match(r"^Kernel version\s*:\s*(.+)$", stripped)
        if match:
            kernel_version = match.group(1).strip()
            continue
        match = re.match(r"^Process\s*:\s*(.+)$", stripped)
        if match:
            process = match.group(1).strip()
            continue
        match = re.match(r"^Uptime\s*:\s*(\d+)", stripped)
        if match:
            uptime = int(match.group(1))
            continue
        if stripped.startswith("last loaded kext"):
            in_kexts = True
            continue
        if in_kexts and re.match(r"^0x[0-9a-fA-F]+\s+\S+", stripped):
            kexts.append(stripped.split(None, 1)[1].strip())
    if panic_string is None and bug_type is None and kernel_version is None:
        raise ValidationError("log sem campos de panic reconhecíveis (panicString, bug_type ou Kernel version)")
    cause_text = f"{panic_string or ''} {bug_type or ''}".lower()
    cause = "unknown"
    if "watchdog" in cause_text or "wdt" in cause_text:
        cause = "watchdog"
    elif "thermal" in cause_text:
        cause = "thermal"
    elif "memory" in cause_text or "jetsam" in cause_text:
        cause = "memory"
    elif "kernel" in cause_text or "panic" in cause_text:
        cause = "kernel"
    return {
        "panic_string": panic_string,
        "bug_type": bug_type,
        "kernel_version": kernel_version,
        "process": process,
        "uptime_seconds": uptime,
        "os_version": fields.get("os_version"),
        "last_loaded_kexts": kexts,
        "cause": cause,
    }


def parse_ios_jetsam_logs(text: str) -> dict[str, Any]:
    """Analisa logs jetsam (memória) iOS.

    Extrai do texto: processo encerrado, motivo (``reason``),
    páginas residentes (``rpages``), tamanho em KB e a lista de
    processos com maior uso de memória (``largest processes``),
    quando presente.
    """
    raw = _require_text(text, "text")
    process = None
    reason = None
    rpages = None
    pages_kb = None
    largest: list[dict[str, Any]] = []
    in_largest = False
    for line in raw.splitlines():
        stripped = line.strip()
        if not stripped:
            in_largest = False
            continue
        match = re.match(r"^Process\s*:\s*(.+)$", stripped)
        if match:
            process = match.group(1).strip()
            continue
        match = re.match(r"^Reason\s*:\s*(.+)$", stripped)
        if match:
            reason = match.group(1).strip()
            continue
        match = re.match(r"^rpages\s*:\s*(\d+)", stripped)
        if match:
            rpages = int(match.group(1))
            continue
        match = re.match(r"^.*\b(\d+)\s*KB\b.*$", stripped)
        if match and "pages" in stripped.lower():
            pages_kb = int(match.group(1))
            continue
        if stripped.lower().startswith("largest process"):
            in_largest = True
            continue
        if in_largest:
            match = re.match(r"^(.+?)\s+(\d+)\s*$", stripped)
            if match:
                largest.append({"process": match.group(1).strip(), "rpages": int(match.group(2))})
    if process is None and reason is None and rpages is None:
        raise ValidationError("log sem campos jetsam reconhecíveis (Process, Reason ou rpages)")
    return {
        "process": process,
        "reason": reason,
        "rpages": rpages,
        "pages_kb": pages_kb,
        "memory_mb": round(rpages * 16 / 1024, 2) if rpages is not None else None,
        "largest_processes": largest,
        "largest_count": len(largest),
    }
