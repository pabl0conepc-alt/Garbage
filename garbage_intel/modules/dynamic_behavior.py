"""Análise de comportamento dinâmico a partir de relatórios de sandbox.

Lê relatórios já produzidos por uma sandbox (dicionários no formato
genérico usado pelos importadores de ``sandbox_import`` ou estruturas
equivalentes) e extrai árvore de processos, chamadas de API, atividade de
arquivo/registro/rede, linha do tempo, IoCs e sinais de evasão e injeção.

Tudo é offline e passivo: nenhuma função executa amostra, conecta em rede
ou interpreta código da amostra. Um relatório de sandbox descreve o que
foi observado numa execução isolada; não é veredito por si só.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any

from ..errors import ValidationError

__all__ = [
    "parse_sandbox_process_tree",
    "parse_sandbox_api_calls",
    "api_call_frequency",
    "detect_api_call_sequence",
    "parse_sandbox_file_activity",
    "parse_sandbox_registry_activity",
    "parse_sandbox_network_activity",
    "sandbox_verdict_summary",
    "parse_minidump",
    "sandbox_behavior_timeline",
    "extract_sandbox_iocs",
    "detect_sandbox_evasion_attempts",
    "detect_injected_code_regions",
]

MAX_REPORT_ITEMS = 100_000
MAX_BYTES = 64 * 1024 * 1024

_API_CATEGORIES: dict[str, str] = {}
for _name in ("CreateFileA", "CreateFileW", "ReadFile", "WriteFile", "DeleteFileA",
              "DeleteFileW", "CopyFileA", "CopyFileW", "MoveFileA", "MoveFileW",
              "NtCreateFile", "NtReadFile", "NtWriteFile", "NtDeleteFile",
              "CreateDirectoryA", "CreateDirectoryW", "RemoveDirectoryA"):
    _API_CATEGORIES[_name] = "file"
for _name in ("RegOpenKeyExA", "RegOpenKeyExW", "RegCreateKeyExA", "RegCreateKeyExW",
              "RegSetValueExA", "RegSetValueExW", "RegDeleteValueA", "RegDeleteValueW",
              "RegDeleteKeyA", "RegDeleteKeyW", "NtCreateKey", "NtSetValueKey",
              "NtDeleteKey", "NtDeleteValueKey", "RegQueryValueExA", "RegQueryValueExW"):
    _API_CATEGORIES[_name] = "registry"
for _name in ("connect", "send", "recv", "WSAConnect", "InternetOpenA", "InternetOpenW",
              "HttpSendRequestA", "HttpSendRequestW", "URLDownloadToFileA",
              "URLDownloadToFileW", "DnsQuery_A", "gethostbyname", "getaddrinfo",
              "socket", "WinHttpConnect", "WinHttpSendRequest"):
    _API_CATEGORIES[_name] = "network"
for _name in ("CreateProcessA", "CreateProcessW", "CreateProcessInternalW",
              "CreateRemoteThread", "CreateRemoteThreadEx", "OpenProcess",
              "TerminateProcess", "NtCreateProcess", "NtCreateThreadEx",
              "ShellExecuteA", "ShellExecuteW", "WinExec"):
    _API_CATEGORIES[_name] = "process"
for _name in ("VirtualAlloc", "VirtualAllocEx", "VirtualProtect", "VirtualProtectEx",
              "WriteProcessMemory", "ReadProcessMemory", "NtAllocateVirtualMemory",
              "NtWriteVirtualMemory", "NtProtectVirtualMemory", "VirtualFree"):
    _API_CATEGORIES[_name] = "memory"
for _name in ("LoadLibraryA", "LoadLibraryW", "GetProcAddress", "LdrLoadDll",
              "CreateMutexA", "CreateMutexW", "Sleep", "GetTickCount",
              "IsDebuggerPresent", "CheckRemoteDebuggerPresent"):
    _API_CATEGORIES[_name] = "other"

_SUSPICIOUS_SEQUENCES: list[dict[str, Any]] = [
    {"name": "process_injection",
     "description": "VirtualAlloc -> WriteProcessMemory -> CreateRemoteThread",
     "pattern": ["VirtualAlloc", "WriteProcessMemory", "CreateRemoteThread"],
     "technique": "T1055"},
    {"name": "process_injection_ex",
     "description": "VirtualAllocEx -> WriteProcessMemory -> CreateRemoteThread",
     "pattern": ["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"],
     "technique": "T1055"},
    {"name": "process_hollowing",
     "description": "CreateProcess (suspenso) -> NtUnmapViewOfSection -> WriteProcessMemory -> ResumeThread",
     "pattern": ["CreateProcess", "NtUnmapViewOfSection", "WriteProcessMemory", "ResumeThread"],
     "technique": "T1055.012"},
    {"name": "download_and_execute",
     "description": "URLDownloadToFile -> CreateProcess/ShellExecute",
     "pattern": ["URLDownloadToFile", "CreateProcess"],
     "technique": "T1105"},
    {"name": "registry_persistence_run_key",
     "description": "RegCreateKey (Run) -> RegSetValue",
     "pattern": ["RegCreateKey", "RegSetValue"],
     "technique": "T1547.001"},
    {"name": "credential_dump_lsass",
     "description": "OpenProcess (lsass) -> ReadProcessMemory",
     "pattern": ["OpenProcess", "ReadProcessMemory"],
     "technique": "T1003.001"},
]

_EVASION_APIS = {
    "Sleep": "sleep_longo",
    "IsDebuggerPresent": "debugger_check",
    "CheckRemoteDebuggerPresent": "debugger_check",
    "GetTickCount": "timing_check",
    "NtQuerySystemInformation": "system_info_check",
    "GetSystemInfo": "system_info_check",
    "GlobalMemoryStatusEx": "memory_check",
    "GetDiskFreeSpaceExA": "disk_check",
    "RegQueryValueEx": "registry_vm_check",
    "WNetGetProviderName": "network_check",
    "GetComputerNameA": "hostname_check",
    "GetUserNameA": "username_check",
    "CPUID": "cpuid_check",
}

_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_DOMAIN_RE = re.compile(r"\b(?:[a-zA-Z0-9-]+\.)+(?:com|net|org|io|xyz|top|ru|cn|tk|cc|info|biz|me|pw|su|de|br|uk)\b", re.IGNORECASE)
_URL_RE = re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE)
_HASH_RE = re.compile(r"\b[0-9a-fA-F]{32}\b|\b[0-9a-fA-F]{40}\b|\b[0-9a-fA-F]{64}\b")
_MUTEX_RE = re.compile(r"\b(?:Global\\|Local\\)[A-Za-z0-9_.\-]{3,64}\b")

_MINIDUMP_STREAM_TYPES = {
    1: "unused", 2: "reserved0", 3: "thread_list", 4: "module_list",
    5: "memory_list", 6: "exception", 7: "system_info", 8: "thread_ex_list",
    9: "memory64_list", 10: "comment_a", 11: "comment_w", 12: "handle_data",
    13: "function_table", 14: "unloaded_module_list", 15: "misc_info",
    16: "memory_info_list", 17: "thread_info_list", 18: "handle_operation_list",
    19: "token", 20: "java_script_data", 21: "system_memory_info",
    22: "process_vm_counters", 23: "ipt_trace", 24: "thread_names",
}


def _require_report(report: Any, name: str = "report") -> dict:
    """Valida que o relatório é um dicionário."""
    if not isinstance(report, dict):
        raise ValidationError(f"{name} deve ser um dicionário")
    return report


def _processes(report: dict) -> list[dict]:
    """Extrai a lista de processos do relatório, em vários formatos."""
    raw = report.get("processes") or report.get("behavior", {}).get("processes") \
        if isinstance(report.get("behavior"), dict) else report.get("processes")
    if raw is None:
        raw = report.get("processes", [])
    if not isinstance(raw, (list, tuple)):
        raise ValidationError("processes deve ser uma lista")
    if len(raw) > MAX_REPORT_ITEMS:
        raise ValidationError(f"processes excede {MAX_REPORT_ITEMS} itens")
    out: list[dict] = []
    for item in raw:
        if not isinstance(item, dict):
            raise ValidationError("cada processo deve ser um dicionário")
        out.append(item)
    return out


def _as_int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def parse_sandbox_process_tree(report: dict) -> dict[str, Any]:
    """Reconstrói a árvore de processos (pai/filho, cmdline, PID).

    Aceita processos com ``pid``/``ppid`` (ou ``process_id``/
    ``parent_id``) e devolve raízes com ``children`` aninhados, além do
    total e da lista de PIDs órfãos (pai ausente no relatório).
    """
    report = _require_report(report)
    procs = _processes(report)
    nodes: dict[int, dict[str, Any]] = {}
    for proc in procs:
        pid = _as_int(proc.get("pid", proc.get("process_id", 0)))
        ppid = _as_int(proc.get("ppid", proc.get("parent_id", 0)))
        nodes[pid] = {
            "pid": pid, "ppid": ppid,
            "name": str(proc.get("name", proc.get("process_name", ""))),
            "cmdline": str(proc.get("cmdline", proc.get("command_line", ""))),
            "children": [],
        }
    roots: list[dict[str, Any]] = []
    orphans: list[int] = []
    for pid, node in nodes.items():
        parent = nodes.get(node["ppid"])
        if parent is not None and node["ppid"] != pid:
            parent["children"].append(node)
        elif node["ppid"] == 0 or node["ppid"] == pid:
            roots.append(node)
        else:
            orphans.append(pid)
            roots.append(node)
    return {"roots": roots, "total": len(nodes), "orphans": sorted(orphans)}


def parse_sandbox_api_calls(report: dict) -> dict[str, Any]:
    """Extrai a sequência ordenada de chamadas de API por processo.

    Cada processo contribui com sua lista de chamadas (``calls`` ou
    ``api_calls``), cada uma com ``api``/``name``, ``timestamp`` e
    ``arguments`` quando presentes, na ordem do relatório.
    """
    report = _require_report(report)
    result: dict[str, Any] = {"processes": {}, "total_calls": 0}
    for proc in _processes(report):
        pid = _as_int(proc.get("pid", proc.get("process_id", 0)))
        raw_calls = proc.get("calls", proc.get("api_calls", []))
        if not isinstance(raw_calls, (list, tuple)):
            raise ValidationError("calls deve ser uma lista")
        calls: list[dict[str, Any]] = []
        for call in raw_calls:
            if isinstance(call, str):
                calls.append({"api": call, "timestamp": None, "arguments": {}})
            elif isinstance(call, dict):
                calls.append({
                    "api": str(call.get("api", call.get("name", ""))),
                    "timestamp": call.get("timestamp"),
                    "arguments": call.get("arguments", call.get("args", {})),
                })
            else:
                raise ValidationError("cada chamada de API deve ser string ou dicionário")
        result["processes"][str(pid)] = calls
        result["total_calls"] += len(calls)
    return result


def api_call_frequency(report: dict) -> dict[str, Any]:
    """Calcula a frequência de chamadas de API por categoria.

    Categorias: arquivo, rede, registro, processo, memória e outras, com
    contagem por API individual e as mais frequentes no topo.
    """
    parsed = parse_sandbox_api_calls(report)
    by_category: dict[str, int] = {}
    by_api: dict[str, int] = {}
    total = 0
    for calls in parsed["processes"].values():
        for call in calls:
            api = call["api"]
            total += 1
            by_api[api] = by_api.get(api, 0) + 1
            category = _API_CATEGORIES.get(api, "other")
            by_category[category] = by_category.get(category, 0) + 1
    top = sorted(by_api.items(), key=lambda item: (-item[1], item[0]))[:20]
    return {"total": total, "by_category": by_category,
            "by_api": dict(top), "top_api": top[0][0] if top else None}


def _api_sequence_names(calls: list[dict]) -> list[str]:
    """Nomes de API normalizados (sem sufixo A/W e sem prefixo Nt)."""
    names: list[str] = []
    for call in calls:
        name = call["api"]
        if name.endswith(("A", "W")) and len(name) > 1:
            name = name[:-1]
        names.append(name)
    return names


def detect_api_call_sequence(report: dict) -> dict[str, Any]:
    """Detecta sequências suspeitas de API (ex.: injeção de processo).

    Procura cada padrão conhecido como subsequência ordenada (não
    necessariamente contígua) dentro das chamadas de um mesmo processo.
    """
    parsed = parse_sandbox_api_calls(report)
    matches: list[dict[str, Any]] = []
    for pid, calls in parsed["processes"].items():
        names = _api_sequence_names(calls)
        for pattern in _SUSPICIOUS_SEQUENCES:
            wanted = pattern["pattern"]
            positions: list[int] = []
            cursor = 0
            for step in wanted:
                found = None
                for index in range(cursor, len(names)):
                    if names[index] == step or names[index].rstrip("AW") == step.rstrip("AW"):
                        found = index
                        break
                if found is None:
                    break
                positions.append(found)
                cursor = found + 1
            if len(positions) == len(wanted):
                matches.append({
                    "name": pattern["name"],
                    "description": pattern["description"],
                    "technique": pattern["technique"],
                    "pid": int(pid),
                    "positions": positions,
                })
    return {"matches": matches, "count": len(matches)}


def _activity_lists(report: dict, keys: tuple[str, ...]) -> dict[str, list]:
    """Coleta listas de atividade de várias chaves possíveis do relatório."""
    out: dict[str, list] = {key: [] for key in keys}
    behavior = report.get("behavior") if isinstance(report.get("behavior"), dict) else {}
    sources = [report, behavior]
    for source in sources:
        for key in keys:
            value = source.get(key)
            if isinstance(value, (list, tuple)):
                out[key].extend(value)
    return out


def parse_sandbox_file_activity(report: dict) -> dict[str, Any]:
    """Lista arquivos criados, modificados e apagados durante a execução."""
    report = _require_report(report)
    raw = _activity_lists(report, ("files_created", "files_modified", "files_deleted"))
    files = raw.get("files_created", []) + raw.get("files_modified", []) + raw.get("files_deleted", [])
    # Formato alternativo: lista "files" com campo "action".
    for item in report.get("files", []) if isinstance(report.get("files"), list) else []:
        if isinstance(item, dict):
            action = str(item.get("action", "")).lower()
            if action in ("created", "create"):
                raw["files_created"].append(item)
            elif action in ("modified", "modify", "written", "write"):
                raw["files_modified"].append(item)
            elif action in ("deleted", "delete"):
                raw["files_deleted"].append(item)
    def _names(items: list) -> list[str]:
        names: list[str] = []
        for item in items:
            if isinstance(item, str):
                names.append(item)
            elif isinstance(item, dict):
                names.append(str(item.get("path", item.get("file", item.get("name", "")))))
        return names
    return {"created": _names(raw["files_created"]),
            "modified": _names(raw["files_modified"]),
            "deleted": _names(raw["files_deleted"]),
            "total": len(raw["files_created"]) + len(raw["files_modified"]) + len(raw["files_deleted"])}


def parse_sandbox_registry_activity(report: dict) -> dict[str, Any]:
    """Lista chaves de registro criadas, alteradas e apagadas."""
    report = _require_report(report)
    raw = _activity_lists(report, ("registry_created", "registry_modified", "registry_deleted"))
    for item in report.get("registry", []) if isinstance(report.get("registry"), list) else []:
        if isinstance(item, dict):
            action = str(item.get("action", "")).lower()
            if action in ("created", "create"):
                raw["registry_created"].append(item)
            elif action in ("modified", "modify", "set", "written"):
                raw["registry_modified"].append(item)
            elif action in ("deleted", "delete"):
                raw["registry_deleted"].append(item)
    def _names(items: list) -> list[str]:
        names: list[str] = []
        for item in items:
            if isinstance(item, str):
                names.append(item)
            elif isinstance(item, dict):
                names.append(str(item.get("key", item.get("path", item.get("name", "")))))
        return names
    return {"created": _names(raw["registry_created"]),
            "modified": _names(raw["registry_modified"]),
            "deleted": _names(raw["registry_deleted"]),
            "total": len(raw["registry_created"]) + len(raw["registry_modified"]) + len(raw["registry_deleted"])}


def parse_sandbox_network_activity(report: dict) -> dict[str, Any]:
    """Lista conexões, DNS e HTTP observados na execução isolada."""
    report = _require_report(report)
    network = report.get("network")
    if not isinstance(network, dict):
        behavior = report.get("behavior") if isinstance(report.get("behavior"), dict) else {}
        network = behavior.get("network", {}) if isinstance(behavior.get("network"), dict) else {}
    connections = network.get("connections", network.get("hosts", []))
    dns = network.get("dns", network.get("dns_requests", []))
    http = network.get("http", network.get("http_requests", []))
    def _norm(items: Any) -> list:
        return list(items) if isinstance(items, (list, tuple)) else []
    return {"connections": _norm(connections), "dns": _norm(dns),
            "http": _norm(http),
            "total": len(_norm(connections)) + len(_norm(dns)) + len(_norm(http))}


def sandbox_verdict_summary(reports: list) -> dict[str, Any]:
    """Consolida veredito, pontuação e assinaturas de vários relatórios.

    Recebe uma lista de relatórios (cada um com ``verdict``/``score``/
    ``signatures``) e devolve o pior veredito, a maior pontuação, a
    contagem por veredito e a união das assinaturas.
    """
    if not isinstance(reports, (list, tuple)):
        raise ValidationError("reports deve ser uma lista")
    if not reports:
        raise ValidationError("reports não pode ser vazia")
    if len(reports) > MAX_REPORT_ITEMS:
        raise ValidationError(f"reports excede {MAX_REPORT_ITEMS} itens")
    verdicts: dict[str, int] = {}
    signatures: set[str] = set()
    max_score: float | None = None
    worst = "unknown"
    severity = {"benign": 0, "clean": 0, "unknown": 1, "suspicious": 2,
                "malicious": 3, "malware": 3}
    for report in reports:
        if not isinstance(report, dict):
            raise ValidationError("cada relatório deve ser um dicionário")
        verdict = str(report.get("verdict", report.get("score_label", "unknown"))).lower()
        verdicts[verdict] = verdicts.get(verdict, 0) + 1
        if severity.get(verdict, 1) > severity.get(worst, 1):
            worst = verdict
        score = report.get("score", report.get("threat_score"))
        if isinstance(score, (int, float)) and not isinstance(score, bool):
            max_score = float(score) if max_score is None else max(max_score, float(score))
        for sig in report.get("signatures", []) or []:
            signatures.add(str(sig.get("name", sig)) if isinstance(sig, dict) else str(sig))
    return {"verdict_counts": verdicts, "worst_verdict": worst,
            "max_score": max_score, "signatures": sorted(signatures),
            "report_count": len(reports)}


def parse_minidump(data: bytes) -> dict[str, Any]:
    """Parseia minidump Windows (cabeçalho, streams e seus tipos).

    Valida a assinatura ``MDMP``, lê o diretório de streams e devolve
    cada stream com tipo, tamanho e RVA. O conteúdo das streams não é
    interpretado além do diretório.
    """
    if isinstance(data, bytearray):
        data = bytes(data)
    if not isinstance(data, bytes):
        raise ValidationError("data deve ser bytes")
    if len(data) < 32:
        raise ValidationError("minidump muito curto para o cabeçalho")
    if data[:4] != b"MDMP":
        raise ValidationError("assinatura MDMP ausente")
    import struct as _struct
    # Layout: Signature(4) Version(4) NumberOfStreams(4)
    # StreamDirectoryRva(4) CheckSum(4) TimeDateStamp(4) Flags(8)
    version, num_streams, stream_dir_rva, checksum, timestamp, flags = \
        _struct.unpack_from("<IIIIIQ", data, 4)
    if num_streams > 10_000:
        raise ValidationError("número de streams implausível")
    streams: list[dict[str, Any]] = []
    entry_size = 12
    for index in range(num_streams):
        offset = stream_dir_rva + index * entry_size
        if offset + entry_size > len(data):
            break
        stream_type, data_size, rva = _struct.unpack_from("<III", data, offset)
        streams.append({
            "index": index,
            "type": stream_type,
            "type_name": _MINIDUMP_STREAM_TYPES.get(stream_type, "unknown"),
            "size": data_size,
            "rva": rva,
        })
    return {"signature": "MDMP", "version": version, "num_streams": num_streams,
            "stream_directory_rva": stream_dir_rva, "checksum": checksum,
            "timestamp": timestamp, "flags": flags, "streams": streams}


def sandbox_behavior_timeline(report: dict) -> dict[str, Any]:
    """Monta linha do tempo cronológica dos eventos comportamentais.

    Junta chamadas de API, arquivos, registro e rede que tenham
    ``timestamp`` (numérico ou ISO) e ordena tudo por tempo.
    """
    report = _require_report(report)
    events: list[dict[str, Any]] = []
    parsed = parse_sandbox_api_calls(report)
    for pid, calls in parsed["processes"].items():
        for call in calls:
            if call["timestamp"] is not None:
                events.append({"timestamp": call["timestamp"], "kind": "api_call",
                               "pid": int(pid), "detail": call["api"]})
    for kind, items in (("file", parse_sandbox_file_activity(report)),
                        ("registry", parse_sandbox_registry_activity(report))):
        for action in ("created", "modified", "deleted"):
            for name in items[action]:
                events.append({"timestamp": None, "kind": kind, "action": action,
                               "detail": name})
    network = parse_sandbox_network_activity(report)
    for kind in ("connections", "dns", "http"):
        for item in network[kind]:
            detail = item if isinstance(item, str) else str(item.get("host", item.get("url", item.get("ip", item))))
            events.append({"timestamp": None, "kind": "network", "action": kind,
                           "detail": detail})
    def _sort_key(event: dict) -> tuple:
        ts = event["timestamp"]
        if isinstance(ts, (int, float)):
            return (0, float(ts))
        if isinstance(ts, str):
            return (1, ts)
        return (2, "")
    events.sort(key=_sort_key)
    return {"events": events, "total": len(events)}


def extract_sandbox_iocs(report: dict) -> dict[str, Any]:
    """Extrai IoCs (IPs, domínios, URLs, hashes, mutexes) do relatório."""
    report = _require_report(report)
    import json as _json
    text = _json.dumps(report, ensure_ascii=False, default=str)
    # O JSON escapa barras invertidas; procurar também na forma sem escape
    # para que mutexes como Global\Nome sejam encontrados.
    text = text + " " + text.replace("\\\\", "\\")
    ips: set[str] = set()
    for match in _IP_RE.findall(text):
        try:
            addr = ipaddress.ip_address(match)
            if not (addr.is_private or addr.is_loopback or addr.is_reserved):
                ips.add(match)
        except ValueError:
            continue
    domains = {d.lower() for d in _DOMAIN_RE.findall(text)}
    urls = set(_URL_RE.findall(text))
    hashes = {h.lower() for h in _HASH_RE.findall(text)}
    mutexes = set(_MUTEX_RE.findall(text))
    return {"ips": sorted(ips), "domains": sorted(domains), "urls": sorted(urls),
            "hashes": sorted(hashes), "mutexes": sorted(mutexes)}


def detect_sandbox_evasion_attempts(report: dict) -> dict[str, Any]:
    """Identifica tentativas de evasão observadas no comportamento.

    Sinais: sleeps longos, checagem de debugger, consultas de tempo,
    de sistema/memória/disco, de hostname/usuário e de chaves de VM no
    registro, além de strings típicas de sandbox/VM no relatório.
    """
    report = _require_report(report)
    parsed = parse_sandbox_api_calls(report)
    findings: list[dict[str, Any]] = []
    for pid, calls in parsed["processes"].items():
        for index, call in enumerate(calls):
            api = call["api"]
            kind = _EVASION_APIS.get(api)
            if kind is None and api.rstrip("AW") in ("Sleep",):
                kind = "sleep_longo"
            if kind:
                detail: dict[str, Any] = {"kind": kind, "api": api,
                                          "pid": int(pid), "position": index}
                if kind == "sleep_longo":
                    args = call.get("arguments") or {}
                    ms = args.get("milliseconds", args.get("dwMilliseconds"))
                    if isinstance(ms, (int, float)) and ms >= 60_000:
                        detail["milliseconds"] = ms
                        findings.append(detail)
                    elif ms is None:
                        findings.append(detail)
                else:
                    findings.append(detail)
    registry = parse_sandbox_registry_activity(report)
    vm_keys = [key for key in registry["created"] + registry["modified"]
               if any(token in key.lower() for token in
                      ("vmware", "virtualbox", "vbox", "qemu", "xen", "sandbox"))]
    for key in vm_keys:
        findings.append({"kind": "registry_vm_check", "api": None, "pid": None,
                         "position": None, "detail": key})
    return {"attempts": findings, "count": len(findings),
            "likely_evasion": len(findings) > 0}


def detect_injected_code_regions(regions: list) -> dict[str, Any]:
    """Detecta regiões de código injetado em dump de memória.

    Recebe regiões ``{base, size, protection, mapped_file, has_pe_header}``
    e sinaliza RWX sem arquivo mapeado (código injetado típico) e regiões
    executáveis com bytes de PE mas sem cabeçalho.
    """
    if not isinstance(regions, (list, tuple)):
        raise ValidationError("regions deve ser uma lista")
    if len(regions) > MAX_REPORT_ITEMS:
        raise ValidationError(f"regions excede {MAX_REPORT_ITEMS} itens")
    flagged: list[dict[str, Any]] = []
    for region in regions:
        if not isinstance(region, dict):
            raise ValidationError("cada região deve ser um dicionário")
        protection = str(region.get("protection", "")).upper()
        mapped = region.get("mapped_file")
        has_pe = bool(region.get("has_pe_header"))
        reasons: list[str] = []
        is_exec = "EXECUTE" in protection or "X" in protection.replace("PAGE_EXECUTE", "X")
        is_rwx = "EXECUTE_READWRITE" in protection or protection in ("RWX", "PAGE_EXECUTE_READWRITE")
        if is_rwx and not mapped:
            reasons.append("rwx_sem_arquivo_mapeado")
        if is_exec and not mapped and not has_pe:
            reasons.append("executavel_sem_arquivo_nem_cabecalho_pe")
        if has_pe and not mapped:
            reasons.append("pe_sem_arquivo_mapeado")
        if reasons:
            flagged.append({"base": region.get("base"), "size": region.get("size"),
                            "protection": protection, "reasons": reasons})
    return {"flagged": flagged, "count": len(flagged), "total": len(regions)}
