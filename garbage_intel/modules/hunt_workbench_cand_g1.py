"""Bancada de hunting — lote G01 (grupo G).

Pivôs por entidade e indicador (IP, hash, usuário, domínio), análise de
processos (ancestralidade, filhos, raridade, first-seen), busca de
persistência (serviços, tarefas agendadas, registro, startup, WMI),
sinais ATT&CK (movimentação lateral, dump de credenciais, staging,
exfiltração, tunelamento DNS, escalonamento, evasão, LOLBins) e
anomalias de logon (fora de horário, viagem impossível, executáveis
sem assinatura).

Tudo é offline e só biblioteca padrão: as entradas são eventos, fluxos
e observações já fornecidos pelo operador, coletados em hosts sob sua
responsabilidade. Nenhuma função faz requisição de rede, executa
conteúdo ou escreve em disco, e as entradas nunca são mutadas.

Limitação LGPD: este módulo só processa telemetria já coletada pelo
próprio operador. Nada aqui busca dados pessoais de terceiros, nada
sai do host e nada serve para doxxing.
"""

from __future__ import annotations

import copy
import math
import re
from collections import Counter, defaultdict
from datetime import datetime, timezone
from typing import Any

from ..errors import ValidationError

__all__ = [
    "search_process_tree_ancestry",
    "search_child_processes_of",
    "pivot_ip_to_sessions",
    "pivot_hash_to_hosts",
    "pivot_user_to_assets",
    "pivot_domain_to_resolutions",
    "search_rare_process_names",
    "search_rare_command_lines",
    "search_first_seen_binaries",
    "search_new_service_installs",
    "search_scheduled_task_creations",
    "search_registry_persistence_keys",
    "search_startup_folder_entries",
    "search_wmi_persistence",
    "search_lateral_movement_signs",
    "search_credential_dumping_signs",
    "search_data_staging_paths",
    "search_large_outbound_transfers",
    "search_dns_tunneling_patterns",
    "search_off_hours_logons",
    "search_impossible_travel_logons",
    "search_privilege_escalation_events",
    "search_defense_evasion_events",
    "search_living_off_land_binaries",
    "search_unsigned_executables",
]

_MAX_ITEMS = 10000
_MAX_DEPTH = 64

_PERSISTENCE_KEYS = (
    "run", "runonce", "runservices", "winlogon", "image file execution options",
    "appinit_dlls", "services\\", "startupapproved", "policies\\microsoft\\windows\\system\\scripts",
    "currentversion\\explorer\\shell folders", "session manager\\subsystems",
    "control\\terminal server\\winstations", "lsa\\authentication packages",
)
_STARTUP_MARKERS = ("startup", "start menu\\programs\\startup", "startmenu\\programs\\startup")
_WMI_MARKERS = ("__eventfilter", "__eventconsumer", "__eventfilter", "wmi", "subscription",
                "mofcomp", "active script event consumer", "commandlineeventconsumer")
_LATERAL_MARKERS = ("psexec", "winrm", "remote service", "remote desktop", "rdp",
                    "sc.exe", "wmic /node", "logon type 3", "logon type 10",
                    "remote logon", "smb", "admin$", "ipc$")
_LATERAL_LOGON_TYPES = {3, 10}
_CRED_MARKERS = ("lsass", "sam", "ntds.dit", "mimikatz", "sekurlsa", "credential",
                 "dpapi", "vault", "ntdsutil", "vssadmin", "shadow copy", "lsasrv")
_PRIVESC_MARKERS = ("sudo", "su -", "runas", "elevat", "sedebugprivilege",
                    "seimpersonateprivilege", "setcbprivilege", "token", "4672",
                    "4673", "uac bypass", "bypassuac", "getsystem")
_EVASION_MARKERS = ("clear log", "1102", "wevtutil", "defender disable",
                    "tamper protection", "timestomp", "process hollowing", "amsi",
                    "etw", "unhook", "delete shadow", "vssadmin delete", "auditpol",
                    "disable-mmalware", "stop-service windefend", "set-mppreference")
_LOLBINS = {
    "powershell.exe", "powershell", "pwsh.exe", "pwsh", "rundll32.exe", "rundll32",
    "mshta.exe", "mshta", "regsvr32.exe", "regsvr32", "certutil.exe", "certutil",
    "bitsadmin.exe", "bitsadmin", "wmic.exe", "wmic", "cmd.exe", "cmd",
    "cscript.exe", "cscript", "wscript.exe", "wscript", "msbuild.exe", "msbuild",
    "installutil.exe", "installutil", "regasm.exe", "regasm", "control.exe",
    "forfiles.exe", "forfiles", "schtasks.exe", "schtasks", "sc.exe",
    "reg.exe", "reg", "net.exe", "netsh.exe", "netsh", "whoami.exe",
    "esentutl.exe", "expand.exe", "makecab.exe", "hh.exe", "odbcconf.exe",
}
_SUSPICIOUS_ARG_PATTERNS = (
    r"-e(?:ncodedcommand)?\b", r"-enc\b", r"downloadstring", r"downloadfile",
    r"invoke-expression", r"iex\b", r"frombase64string", r"bypass", r"hidden",
    r"-w\s+hidden", r"certutil.*-urlcache", r"bitsadmin.*transfer",
    r"rundll32.*javascript:", r"mshta.*http", r"regsvr32.*scrobj",
    r"http[s]?://", r"invoke-webrequest", r"curl\b", r"wget\b",
)
_SUSPICIOUS_PARENTS = {"outlook.exe", "winword.exe", "excel.exe", "powerpnt.exe",
                       "acrord32.exe", "acrobat.exe", "iexplore.exe", "chrome.exe",
                       "firefox.exe", "msedge.exe", "wscript.exe", "cscript.exe"}
_ARCHIVE_EXTS = {".zip", ".rar", ".7z", ".tar", ".gz", ".cab"}
_STAGING_DIRS = ("\\temp\\", "\\tmp\\", "\\public\\", "\\recycle", "$recycle.bin",
                 "\\appdata\\local\\temp\\", "\\users\\public\\", "/tmp/", "/var/tmp/")


def _require_str(value: Any, field: str) -> str:
    """Valida que o valor é uma string não vazia e devolve sem espaços nas bordas."""
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"{field} precisa ser uma string não vazia")
    return value.strip()


def _require_list(value: Any, field: str) -> list[Any]:
    """Valida que o valor é uma lista dentro do limite de tamanho."""
    if not isinstance(value, list):
        raise ValidationError(f"{field} precisa ser uma lista")
    if len(value) > _MAX_ITEMS:
        raise ValidationError(f"{field} excede o limite de {_MAX_ITEMS} itens")
    return value


def _parse_ts(value: Any, field: str) -> datetime:
    """Converte string ISO 8601 (com ou sem 'Z') ou datetime em datetime com tz."""
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, str) and value.strip():
        try:
            parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
        except ValueError:
            raise ValidationError(f"{field} não é um timestamp ISO 8601 válido: {value!r}") from None
    else:
        raise ValidationError(f"{field} precisa ser um timestamp ISO 8601")
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def _event_ts(event: dict[str, Any]) -> datetime | None:
    """Extrai o timestamp de um evento, ou None se ausente/inválido."""
    for field in ("timestamp", "time", "seen_at", "created_at", "started_at", "first_seen"):
        if event.get(field):
            try:
                return _parse_ts(event[field], field)
            except ValidationError:
                return None
    return None


def _in_window(event: dict[str, Any], start: datetime | None, end: datetime | None) -> bool:
    """Diz se o evento está dentro da janela; sem timestamp, não filtra."""
    stamp = _event_ts(event)
    if stamp is None:
        return True
    if start and stamp < start:
        return False
    if end and stamp > end:
        return False
    return True


def _window(start: str | datetime | None, end: str | datetime | None) -> tuple[datetime | None, datetime | None]:
    """Valida e converte os limites de uma janela de tempo."""
    start_dt = _parse_ts(start, "start") if start is not None else None
    end_dt = _parse_ts(end, "end") if end is not None else None
    if start_dt and end_dt and end_dt < start_dt:
        raise ValidationError("end precisa ser posterior a start")
    return start_dt, end_dt


def _haystack(event: dict[str, Any]) -> str:
    """Concatena os campos textuais de um evento em minúsculas para busca."""
    parts = []
    for key in ("type", "event_type", "category", "name", "description", "message",
                "process_name", "command_line", "cmdline", "path", "key", "registry_key",
                "service", "task", "target", "object", "source", "action"):
        value = event.get(key)
        if value is not None:
            parts.append(str(value))
    return " ".join(parts).lower()


def _keyword_search(
    events: list[dict[str, Any]],
    markers: tuple[str, ...],
    *,
    start: str | datetime | None = None,
    end: str | datetime | None = None,
    signal_field: str = "signal",
) -> list[dict[str, Any]]:
    """Busca eventos cujo texto contenha algum dos marcadores, dentro da janela."""
    start_dt, end_dt = _window(start, end)
    matches: list[dict[str, Any]] = []
    for event in _require_list(events, "events"):
        if not isinstance(event, dict):
            raise ValidationError("cada evento precisa ser um dict")
        if not _in_window(event, start_dt, end_dt):
            continue
        text = _haystack(event)
        hit = next((m for m in markers if m in text), None)
        if hit is None:
            continue
        item = copy.deepcopy(event)
        item[signal_field] = hit
        matches.append(item)
    return matches


def _sorted_unique(values: list[Any]) -> list[Any]:
    """Devolve os valores únicos ordenados como string."""
    return sorted({str(v) for v in values if v is not None})


# ---------------------------------------------------------------------------
# Processos e pivôs
# ---------------------------------------------------------------------------


def search_process_tree_ancestry(processes: list[dict[str, Any]], pid: int, *, max_depth: int = _MAX_DEPTH) -> dict[str, Any]:
    """Mostra a cadeia de processos ancestrais de um processo suspeito.

    Percorre ``ppid`` a partir de ``pid`` até a raiz. A cadeia vem do
    processo alvo até a raiz; ``cycle_detected`` sinaliza loop de
    ancestralidade e ``truncated`` indica corte por ``max_depth``.
    """
    if isinstance(pid, bool) or not isinstance(pid, int):
        raise ValidationError("pid precisa ser um inteiro")
    if isinstance(max_depth, bool) or not isinstance(max_depth, int) or max_depth < 1:
        raise ValidationError("max_depth precisa ser um inteiro maior que zero")
    by_pid: dict[int, dict[str, Any]] = {}
    for proc in _require_list(processes, "processes"):
        if not isinstance(proc, dict) or "pid" not in proc:
            raise ValidationError("cada processo precisa ser um dict com 'pid'")
        by_pid[proc["pid"]] = proc
    if pid not in by_pid:
        raise ValidationError(f"pid {pid} não encontrado na lista de processos")
    chain: list[dict[str, Any]] = []
    seen: set[int] = set()
    current: int | None = pid
    cycle = False
    truncated = False
    while current is not None and len(chain) < max_depth:
        if current in seen:
            cycle = True
            break
        seen.add(current)
        proc = by_pid.get(current)
        if proc is None:
            break
        chain.append(copy.deepcopy(proc))
        parent = proc.get("ppid")
        current = parent if isinstance(parent, int) and not isinstance(parent, bool) else None
    else:
        if current is not None:
            truncated = True
    return {"pid": pid, "chain": chain, "depth": len(chain),
            "root_pid": chain[-1]["pid"] if chain else None,
            "cycle_detected": cycle, "truncated": truncated}


def search_child_processes_of(
    processes: list[dict[str, Any]],
    ppid: int,
    *,
    start: str | datetime | None = None,
    end: str | datetime | None = None,
) -> list[dict[str, Any]]:
    """Lista processos filhos de um processo pai em janela de tempo.

    Filhos são os processos com ``ppid`` igual ao informado; quando há
    ``start``/``end``, só entram os criados dentro da janela.
    """
    if isinstance(ppid, bool) or not isinstance(ppid, int):
        raise ValidationError("ppid precisa ser um inteiro")
    start_dt, end_dt = _window(start, end)
    children = []
    for proc in _require_list(processes, "processes"):
        if not isinstance(proc, dict) or "pid" not in proc:
            raise ValidationError("cada processo precisa ser um dict com 'pid'")
        if proc.get("ppid") != ppid:
            continue
        if not _in_window(proc, start_dt, end_dt):
            continue
        children.append(copy.deepcopy(proc))
    children.sort(key=lambda p: (str(p.get("timestamp") or p.get("created_at") or ""), p["pid"]))
    return children


def pivot_ip_to_sessions(sessions: list[dict[str, Any]], ip: str) -> dict[str, Any]:
    """Pivota de um IP para todas as sessões e logons associados.

    Procura o IP nos campos ``ip``, ``src_ip``, ``source_ip`` e
    ``client_ip`` e resume usuários, hosts e janela de tempo.
    """
    target = _require_str(ip, "ip")
    matched = []
    for session in _require_list(sessions, "sessions"):
        if not isinstance(session, dict):
            raise ValidationError("cada sessão precisa ser um dict")
        values = [session.get(f) for f in ("ip", "src_ip", "source_ip", "client_ip")]
        if target in [str(v) for v in values if v is not None]:
            matched.append(copy.deepcopy(session))
    stamps = sorted(str(s.get("started_at") or s.get("timestamp") or s.get("created_at") or "")
                    for s in matched if s.get("started_at") or s.get("timestamp") or s.get("created_at"))
    return {"ip": target, "count": len(matched), "sessions": matched,
            "users": _sorted_unique([s.get("user") or s.get("username") for s in matched]),
            "hosts": _sorted_unique([s.get("host") or s.get("hostname") for s in matched]),
            "first_seen": stamps[0] if stamps else None,
            "last_seen": stamps[-1] if stamps else None}


def pivot_hash_to_hosts(observations: list[dict[str, Any]], file_hash: str) -> dict[str, Any]:
    """Pivota de um hash de arquivo para todos os hosts onde apareceu.

    Compara o hash (sem diferenciar maiúsculas) com os campos ``sha256``,
    ``sha1``, ``md5`` e ``hash`` das observações.
    """
    target = _require_str(file_hash, "file_hash").lower()
    matched = []
    for obs in _require_list(observations, "observations"):
        if not isinstance(obs, dict):
            raise ValidationError("cada observação precisa ser um dict")
        values = [obs.get(f) for f in ("sha256", "sha1", "md5", "hash")]
        if target in [str(v).lower() for v in values if v is not None]:
            matched.append(copy.deepcopy(obs))
    stamps = sorted(str(o.get("first_seen") or o.get("seen_at") or o.get("timestamp") or "")
                    for o in matched if o.get("first_seen") or o.get("seen_at") or o.get("timestamp"))
    return {"hash": target, "count": len(matched),
            "hosts": _sorted_unique([o.get("host") or o.get("hostname") for o in matched]),
            "paths": _sorted_unique([o.get("path") for o in matched]),
            "first_seen": stamps[0] if stamps else None,
            "last_seen": stamps[-1] if stamps else None,
            "observations": matched}


def pivot_user_to_assets(events: list[dict[str, Any]], user: str) -> dict[str, Any]:
    """Pivota de um usuário para todos os ativos que ele acessou.

    Procura o usuário nos campos ``user``/``username`` e resume hosts,
    ativos e tipos de evento.
    """
    target = _require_str(user, "user")
    matched = []
    for event in _require_list(events, "events"):
        if not isinstance(event, dict):
            raise ValidationError("cada evento precisa ser um dict")
        if target in [str(event.get(f)) for f in ("user", "username") if event.get(f) is not None]:
            matched.append(copy.deepcopy(event))
    return {"user": target, "count": len(matched),
            "assets": _sorted_unique([e.get("asset") or e.get("host") or e.get("hostname") for e in matched]),
            "hosts": _sorted_unique([e.get("host") or e.get("hostname") for e in matched]),
            "event_types": _sorted_unique([e.get("type") or e.get("event_type") for e in matched]),
            "events": matched}


def pivot_domain_to_resolutions(resolutions: list[dict[str, Any]], domain: str) -> dict[str, Any]:
    """Pivota de um domínio para suas resoluções DNS e IPs observados.

    Compara o domínio sem diferenciar maiúsculas e resume os IPs
    resolvidos e a janela de observação.
    """
    target = _require_str(domain, "domain").lower()
    matched = []
    for entry in _require_list(resolutions, "resolutions"):
        if not isinstance(entry, dict):
            raise ValidationError("cada resolução precisa ser um dict")
        if str(entry.get("domain") or "").lower() == target:
            matched.append(copy.deepcopy(entry))
    stamps = sorted(str(r.get("seen_at") or r.get("timestamp") or "")
                    for r in matched if r.get("seen_at") or r.get("timestamp"))
    ips: set[str] = set()
    for entry in matched:
        values = entry.get("ips") or entry.get("ip") or entry.get("addresses") or []
        if isinstance(values, str):
            values = [values]
        ips.update(str(v) for v in values)
    return {"domain": target, "count": len(matched), "ips": sorted(ips),
            "resolutions": matched,
            "first_seen": stamps[0] if stamps else None,
            "last_seen": stamps[-1] if stamps else None}


# ---------------------------------------------------------------------------
# Raridade e first-seen
# ---------------------------------------------------------------------------


def _rare_values(
    items: list[dict[str, Any]],
    field: str,
    max_occurrences: int,
    label: str,
) -> list[dict[str, Any]]:
    """Lista valores raros de um campo, com contagem, hosts e exemplos."""
    if isinstance(max_occurrences, bool) or not isinstance(max_occurrences, int) or max_occurrences < 1:
        raise ValidationError("max_occurrences precisa ser um inteiro maior que zero")
    counts: Counter[str] = Counter()
    hosts: dict[str, set[str]] = defaultdict(set)
    examples: dict[str, dict[str, Any]] = {}
    for item in _require_list(items, label):
        if not isinstance(item, dict):
            raise ValidationError(f"cada item de {label} precisa ser um dict")
        value = item.get(field)
        if value is None or (isinstance(value, str) and not value.strip()):
            continue
        key = str(value)
        counts[key] += 1
        host = item.get("host") or item.get("hostname")
        if host:
            hosts[key].add(str(host))
        examples.setdefault(key, copy.deepcopy(item))
    result = [{"value": value, "count": count,
               "hosts": sorted(hosts[value]), "example": examples[value]}
              for value, count in counts.items() if count <= max_occurrences]
    result.sort(key=lambda r: (r["count"], r["value"]))
    return result


def search_rare_process_names(processes: list[dict[str, Any]], *, max_occurrences: int = 2) -> list[dict[str, Any]]:
    """Lista nomes de processo raros no ambiente em período dado.

    Conta ocorrências por ``name`` (ou ``process_name``) e devolve os
    nomes com até ``max_occurrences`` aparições, do mais raro ao menos.
    """
    normalized = []
    for proc in _require_list(processes, "processes"):
        if not isinstance(proc, dict):
            raise ValidationError("cada processo precisa ser um dict")
        item = dict(proc)
        item["name"] = proc.get("name") or proc.get("process_name")
        normalized.append(item)
    return _rare_values(normalized, "name", max_occurrences, "processes")


def search_rare_command_lines(processes: list[dict[str, Any]], *, max_occurrences: int = 1) -> list[dict[str, Any]]:
    """Lista linhas de comando raras ou nunca vistas antes.

    Conta ocorrências por ``command_line`` (ou ``cmdline``) e devolve as
    linhas com até ``max_occurrences`` aparições.
    """
    normalized = []
    for proc in _require_list(processes, "processes"):
        if not isinstance(proc, dict):
            raise ValidationError("cada processo precisa ser um dict")
        item = dict(proc)
        item["command_line"] = proc.get("command_line") or proc.get("cmdline")
        normalized.append(item)
    return _rare_values(normalized, "command_line", max_occurrences, "processes")


def search_first_seen_binaries(
    executions: list[dict[str, Any]],
    *,
    known_hashes: list[str] | None = None,
    known_paths: list[str] | None = None,
) -> list[dict[str, Any]]:
    """Lista binários executados pela primeira vez no ambiente.

    Um binário é novo quando seu hash não está em ``known_hashes`` ou seu
    caminho não está em ``known_paths``. Só é verificada a dimensão
    informada: sem ``known_hashes`` não há checagem de hash, sem
    ``known_paths`` não há checagem de caminho. Cada achado traz o motivo.
    """
    known_h = {str(h).lower() for h in _require_list(known_hashes, "known_hashes")} if known_hashes is not None else None
    known_p = {str(p) for p in _require_list(known_paths, "known_paths")} if known_paths is not None else None
    fresh: list[dict[str, Any]] = []
    for execution in _require_list(executions, "executions"):
        if not isinstance(execution, dict):
            raise ValidationError("cada execução precisa ser um dict")
        file_hash = execution.get("sha256") or execution.get("hash")
        path = execution.get("path")
        reasons = []
        if known_h is not None and file_hash and str(file_hash).lower() not in known_h:
            reasons.append("hash desconhecido")
        if known_p is not None and path and str(path) not in known_p:
            reasons.append("caminho desconhecido")
        if not reasons:
            continue
        item = copy.deepcopy(execution)
        item["reason"] = "; ".join(reasons)
        fresh.append(item)
    return fresh


# ---------------------------------------------------------------------------
# Persistência
# ---------------------------------------------------------------------------


def search_new_service_installs(events: list[dict[str, Any]], *, start: str | datetime | None = None, end: str | datetime | None = None) -> list[dict[str, Any]]:
    """Lista serviços instalados recentemente em hosts monitorados.

    Reconhece tipos ``service_install``/``service_created`` e descrições
    de criação/instalação de serviço, dentro da janela informada.
    """
    start_dt, end_dt = _window(start, end)
    matches: list[dict[str, Any]] = []
    for event in _require_list(events, "events"):
        if not isinstance(event, dict):
            raise ValidationError("cada evento precisa ser um dict")
        if not _in_window(event, start_dt, end_dt):
            continue
        event_type = str(event.get("type") or event.get("event_type") or "").lower()
        text = _haystack(event)
        if event_type in {"service_install", "service_created", "service install", "7045"}:
            signal = event_type
        elif "service" in text and ("install" in text or "creat" in text or "7045" in text):
            signal = "service install"
        else:
            continue
        item = copy.deepcopy(event)
        item["signal"] = signal
        matches.append(item)
    return matches


def search_scheduled_task_creations(events: list[dict[str, Any]], *, start: str | datetime | None = None, end: str | datetime | None = None) -> list[dict[str, Any]]:
    """Lista tarefas agendadas criadas em janela de tempo.

    Reconhece tipos ``scheduled_task_created``/``task_created`` e
    descrições de criação de tarefa agendada (incluindo o evento 4698).
    """
    start_dt, end_dt = _window(start, end)
    matches: list[dict[str, Any]] = []
    for event in _require_list(events, "events"):
        if not isinstance(event, dict):
            raise ValidationError("cada evento precisa ser um dict")
        if not _in_window(event, start_dt, end_dt):
            continue
        event_type = str(event.get("type") or event.get("event_type") or "").lower()
        text = _haystack(event)
        if event_type in {"scheduled_task_created", "task_created", "scheduled task created", "4698"}:
            signal = event_type
        elif "scheduled task" in text and ("creat" in text or "4698" in text):
            signal = "scheduled task created"
        elif "schtasks" in text and "creat" in text:
            signal = "schtasks create"
        else:
            continue
        item = copy.deepcopy(event)
        item["signal"] = signal
        matches.append(item)
    return matches


def search_registry_persistence_keys(events: list[dict[str, Any]], *, start: str | datetime | None = None, end: str | datetime | None = None) -> list[dict[str, Any]]:
    """Lista alterações em chaves de registro usadas para persistência.

    Sinaliza chaves Run/RunOnce, Winlogon, IFEO, AppInit_DLLs, serviços e
    outras chaves conhecidas de persistência no Windows.
    """
    start_dt, end_dt = _window(start, end)
    matches: list[dict[str, Any]] = []
    for event in _require_list(events, "events"):
        if not isinstance(event, dict):
            raise ValidationError("cada evento precisa ser um dict")
        if not _in_window(event, start_dt, end_dt):
            continue
        key = str(event.get("key") or event.get("registry_key") or event.get("path") or "").lower()
        hit = next((m for m in _PERSISTENCE_KEYS if m in key), None)
        if hit is None:
            continue
        item = copy.deepcopy(event)
        item["signal"] = f"persistence key: {hit}"
        matches.append(item)
    return matches


def search_startup_folder_entries(events: list[dict[str, Any]], *, start: str | datetime | None = None, end: str | datetime | None = None) -> list[dict[str, Any]]:
    """Lista entradas novas em pastas de inicialização.

    Sinaliza eventos cujo caminho menciona a pasta Startup do menu
    Iniciar ou equivalentes.
    """
    start_dt, end_dt = _window(start, end)
    matches: list[dict[str, Any]] = []
    for event in _require_list(events, "events"):
        if not isinstance(event, dict):
            raise ValidationError("cada evento precisa ser um dict")
        if not _in_window(event, start_dt, end_dt):
            continue
        path = str(event.get("path") or event.get("target") or event.get("file") or "").lower()
        hit = next((m for m in _STARTUP_MARKERS if m in path), None)
        if hit is None:
            continue
        item = copy.deepcopy(event)
        item["signal"] = f"startup folder: {hit}"
        matches.append(item)
    return matches


def search_wmi_persistence(events: list[dict[str, Any]], *, start: str | datetime | None = None, end: str | datetime | None = None) -> list[dict[str, Any]]:
    """Lista assinaturas de persistência via WMI nos eventos.

    Sinaliza filtros e consumidores de eventos WMI (``__EventFilter``,
    ``__EventConsumer``), compilação MOF e menções a assinatura WMI.
    """
    return _keyword_search(events, _WMI_MARKERS, start=start, end=end)


# ---------------------------------------------------------------------------
# Sinais ATT&CK e exfiltração
# ---------------------------------------------------------------------------


def search_lateral_movement_signs(events: list[dict[str, Any]], *, start: str | datetime | None = None, end: str | datetime | None = None) -> list[dict[str, Any]]:
    """Busca sinais de movimentação lateral (logons remotos, PsExec, WinRM).

    Sinaliza logons de rede (tipo 3) ou remotos interativos (tipo 10),
    ferramentas de administração remota e acessos a compartilhamentos
    administrativos.
    """
    start_dt, end_dt = _window(start, end)
    matches: list[dict[str, Any]] = []
    for event in _require_list(events, "events"):
        if not isinstance(event, dict):
            raise ValidationError("cada evento precisa ser um dict")
        if not _in_window(event, start_dt, end_dt):
            continue
        logon_type = event.get("logon_type")
        signal = None
        if isinstance(logon_type, int) and logon_type in _LATERAL_LOGON_TYPES:
            signal = f"logon type {logon_type}"
        else:
            text = _haystack(event)
            signal = next((m for m in _LATERAL_MARKERS if m in text), None)
        if signal is None:
            continue
        item = copy.deepcopy(event)
        item["signal"] = signal
        matches.append(item)
    return matches


def search_credential_dumping_signs(events: list[dict[str, Any]], *, start: str | datetime | None = None, end: str | datetime | None = None) -> list[dict[str, Any]]:
    """Busca sinais de dump de credenciais (acesso a LSASS, SAM, ntds).

    Sinaliza acessos a LSASS, SAM, ntds.dit, cópias de sombra e
    ferramentas conhecidas de extração de credenciais.
    """
    return _keyword_search(events, _CRED_MARKERS, start=start, end=end)


def search_data_staging_paths(events: list[dict[str, Any]], *, min_files: int = 3) -> list[dict[str, Any]]:
    """Busca arquivos reunidos em pastas de staging antes de exfiltração.

    Agrupa escritas de arquivo por diretório e sinaliza diretórios de
    staging típicos (temp, public, lixeira) com pelo menos ``min_files``
    arquivos ou com arquivos compactados.
    """
    if isinstance(min_files, bool) or not isinstance(min_files, int) or min_files < 1:
        raise ValidationError("min_files precisa ser um inteiro maior que zero")
    by_dir: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for event in _require_list(events, "events"):
        if not isinstance(event, dict):
            raise ValidationError("cada evento precisa ser um dict")
        path = str(event.get("path") or event.get("file") or event.get("target") or "")
        if not path:
            continue
        directory = path.rsplit("\\", 1)[0].rsplit("/", 1)[0] if ("\\" in path or "/" in path) else path
        by_dir[directory].append(event)
    findings: list[dict[str, Any]] = []
    for directory, files in by_dir.items():
        lowered = directory.lower()
        probe = lowered + "\\"
        is_staging = any(marker in probe for marker in _STAGING_DIRS)
        archive_count = sum(1 for f in files
                            if any(str(f.get("path") or f.get("file") or "").lower().endswith(ext) for ext in _ARCHIVE_EXTS))
        if not is_staging and archive_count == 0:
            continue
        if len(files) < min_files and archive_count == 0:
            continue
        reasons = []
        if is_staging:
            reasons.append("diretório de staging")
        if archive_count:
            reasons.append(f"{archive_count} arquivo(s) compactado(s)")
        findings.append({"directory": directory, "file_count": len(files),
                         "archive_count": archive_count,
                         "files": [str(f.get("path") or f.get("file") or "") for f in files],
                         "reason": "; ".join(reasons)})
    findings.sort(key=lambda f: (-f["file_count"], f["directory"]))
    return findings


def search_large_outbound_transfers(flows: list[dict[str, Any]], *, min_bytes: int = 100 * 1024 * 1024) -> list[dict[str, Any]]:
    """Lista transferências de saída volumosas por host e destino.

    Considera ``bytes_out``/``bytes_sent`` maior ou igual a ``min_bytes``
    (padrão 100 MiB) e ordena da maior para a menor.
    """
    if isinstance(min_bytes, bool) or not isinstance(min_bytes, int) or min_bytes < 1:
        raise ValidationError("min_bytes precisa ser um inteiro maior que zero")
    matches: list[dict[str, Any]] = []
    for flow in _require_list(flows, "flows"):
        if not isinstance(flow, dict):
            raise ValidationError("cada fluxo precisa ser um dict")
        sent = flow.get("bytes_out", flow.get("bytes_sent"))
        if isinstance(sent, bool) or not isinstance(sent, (int, float)):
            continue
        if sent < min_bytes:
            continue
        item = copy.deepcopy(flow)
        item["bytes_out"] = sent
        item["mb_out"] = round(sent / (1024 * 1024), 2)
        matches.append(item)
    matches.sort(key=lambda f: -f["bytes_out"])
    return matches


def _base_domain(domain: str) -> str:
    """Devolve os dois últimos rótulos de um domínio."""
    labels = domain.lower().split(".")
    return ".".join(labels[-2:]) if len(labels) >= 2 else domain.lower()


def search_dns_tunneling_patterns(
    queries: list[dict[str, Any]],
    *,
    min_label_length: int = 30,
    min_queries_per_domain: int = 20,
) -> list[dict[str, Any]]:
    """Busca padrões de tunelamento em consultas DNS (subdomínios longos).

    Agrupa consultas por domínio base e sinaliza domínios com rótulos
    muito longos (acima de ``min_label_length``) ou com muitas consultas
    de rótulos longos (acima de ``min_queries_per_domain``).
    """
    if isinstance(min_label_length, bool) or not isinstance(min_label_length, int) or min_label_length < 1:
        raise ValidationError("min_label_length precisa ser um inteiro maior que zero")
    if isinstance(min_queries_per_domain, bool) or not isinstance(min_queries_per_domain, int) or min_queries_per_domain < 1:
        raise ValidationError("min_queries_per_domain precisa ser um inteiro maior que zero")
    by_domain: dict[str, list[str]] = defaultdict(list)
    for query in _require_list(queries, "queries"):
        if not isinstance(query, dict):
            raise ValidationError("cada consulta precisa ser um dict")
        domain = str(query.get("domain") or query.get("query") or "").strip()
        if not domain:
            continue
        by_domain[_base_domain(domain)].append(domain)
    findings: list[dict[str, Any]] = []
    for domain, names in by_domain.items():
        label_lengths = [len(label) for name in names for label in name.split(".")]
        max_label = max(label_lengths) if label_lengths else 0
        avg_label = sum(label_lengths) / len(label_lengths) if label_lengths else 0.0
        long_count = sum(1 for length in label_lengths if length >= min_label_length)
        reasons = []
        if max_label >= min_label_length:
            reasons.append(f"rótulo com {max_label} caracteres")
        if len(names) >= min_queries_per_domain and avg_label >= min_label_length / 2:
            reasons.append(f"{len(names)} consultas com rótulos longos em média")
        if not reasons:
            continue
        findings.append({"domain": domain, "query_count": len(names),
                         "max_label_length": max_label,
                         "avg_label_length": round(avg_label, 2),
                         "long_label_queries": long_count,
                         "reason": "; ".join(reasons),
                         "sample_queries": sorted(set(names))[:5]})
    findings.sort(key=lambda f: (-f["max_label_length"], -f["query_count"]))
    return findings


# ---------------------------------------------------------------------------
# Anomalias de logon e execução
# ---------------------------------------------------------------------------


def search_off_hours_logons(
    logons: list[dict[str, Any]],
    *,
    work_start: int = 8,
    work_end: int = 18,
    weekend_off: bool = True,
    user_hours: dict[str, tuple[int, int]] | None = None,
) -> list[dict[str, Any]]:
    """Lista logons fora do horário habitual do usuário.

    Por padrão considera expediente das ``work_start`` às ``work_end``
    horas e, com ``weekend_off``, o fim de semana como fora de horário.
    ``user_hours`` permite expediente próprio por usuário.
    """
    for value, field in ((work_start, "work_start"), (work_end, "work_end")):
        if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 23:
            raise ValidationError(f"{field} precisa ser uma hora entre 0 e 23")
    if work_end <= work_start:
        raise ValidationError("work_end precisa ser maior que work_start")
    matches: list[dict[str, Any]] = []
    for logon in _require_list(logons, "logons"):
        if not isinstance(logon, dict):
            raise ValidationError("cada logon precisa ser um dict")
        stamp = _event_ts(logon)
        if stamp is None:
            continue
        user = str(logon.get("user") or logon.get("username") or "")
        start_h, end_h = (user_hours or {}).get(user, (work_start, work_end))
        reasons = []
        if not (start_h <= stamp.hour < end_h):
            reasons.append(f"hora {stamp.hour:02d} fora do expediente {start_h:02d}-{end_h:02d}")
        if weekend_off and stamp.weekday() >= 5:
            reasons.append("fim de semana")
        if not reasons:
            continue
        item = copy.deepcopy(logon)
        item["reason"] = "; ".join(reasons)
        matches.append(item)
    return matches


def _haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    """Distância em km entre dois pontos (fórmula de Haversine)."""
    radius = 6371.0
    phi1, phi2 = math.radians(lat1), math.radians(lat2)
    dphi = math.radians(lat2 - lat1)
    dlambda = math.radians(lon2 - lon1)
    a = math.sin(dphi / 2) ** 2 + math.cos(phi1) * math.cos(phi2) * math.sin(dlambda / 2) ** 2
    return 2 * radius * math.asin(min(1.0, math.sqrt(a)))


def search_impossible_travel_logons(logons: list[dict[str, Any]], *, max_speed_kmh: float = 900.0) -> list[dict[str, Any]]:
    """Sinaliza logons do mesmo usuário em locais incompatíveis no tempo.

    Ordena os logons de cada usuário por tempo e calcula a velocidade
    implícita entre logons consecutivos com latitude/longitude; acima de
    ``max_speed_kmh`` o deslocamento é fisicamente improvável.
    """
    if isinstance(max_speed_kmh, bool) or not isinstance(max_speed_kmh, (int, float)) or max_speed_kmh <= 0:
        raise ValidationError("max_speed_kmh precisa ser maior que zero")
    by_user: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for logon in _require_list(logons, "logons"):
        if not isinstance(logon, dict):
            raise ValidationError("cada logon precisa ser um dict")
        lat, lon = logon.get("lat"), logon.get("lon")
        if lat is None:
            lat = logon.get("latitude")
        if lon is None:
            lon = logon.get("longitude")
        stamp = _event_ts(logon)
        if stamp is None or lat is None or lon is None:
            continue
        try:
            lat_f, lon_f = float(lat), float(lon)
        except (TypeError, ValueError):
            continue
        item = copy.deepcopy(logon)
        item["_stamp"] = stamp
        item["_lat"] = lat_f
        item["_lon"] = lon_f
        by_user[str(logon.get("user") or logon.get("username") or "")].append(item)
    findings: list[dict[str, Any]] = []
    for user, entries in by_user.items():
        entries.sort(key=lambda e: e["_stamp"])
        for first, second in zip(entries, entries[1:]):
            hours = (second["_stamp"] - first["_stamp"]).total_seconds() / 3600
            if hours <= 0:
                continue
            distance = _haversine_km(first["_lat"], first["_lon"], second["_lat"], second["_lon"])
            speed = distance / hours
            if speed <= max_speed_kmh:
                continue
            findings.append({
                "user": user,
                "from": {"location": first.get("location") or first.get("city"),
                         "lat": first["_lat"], "lon": first["_lon"],
                         "timestamp": first["_stamp"].isoformat().replace("+00:00", "Z")},
                "to": {"location": second.get("location") or second.get("city"),
                       "lat": second["_lat"], "lon": second["_lon"],
                       "timestamp": second["_stamp"].isoformat().replace("+00:00", "Z")},
                "distance_km": round(distance, 1),
                "hours": round(hours, 2),
                "speed_kmh": round(speed, 1),
                "reason": f"velocidade implícita de {speed:.0f} km/h acima do limite de {max_speed_kmh:.0f} km/h",
            })
    findings.sort(key=lambda f: -f["speed_kmh"])
    return findings


def search_privilege_escalation_events(events: list[dict[str, Any]], *, start: str | datetime | None = None, end: str | datetime | None = None) -> list[dict[str, Any]]:
    """Busca eventos de elevação de privilégio suspeitos.

    Sinaliza sudo/su/runas, atribuição de privilégios sensíveis
    (SeDebugPrivilege, SeImpersonatePrivilege), eventos 4672/4673 e
    menções a bypass de UAC.
    """
    return _keyword_search(events, _PRIVESC_MARKERS, start=start, end=end)


def search_defense_evasion_events(events: list[dict[str, Any]], *, start: str | datetime | None = None, end: str | datetime | None = None) -> list[dict[str, Any]]:
    """Busca sinais de evasão (limpeza de logs, desativação de defesa).

    Sinaliza limpeza de log de segurança (evento 1102, wevtutil),
    desativação do antimalware, timestomping, AMSI/ETW e exclusão de
    cópias de sombra.
    """
    return _keyword_search(events, _EVASION_MARKERS, start=start, end=end)


def search_living_off_land_binaries(
    events: list[dict[str, Any]],
    *,
    lolbins: list[str] | None = None,
    start: str | datetime | None = None,
    end: str | datetime | None = None,
) -> list[dict[str, Any]]:
    """Lista uso de binários legítimos do sistema para fins suspeitos.

    Sinaliza LOLBins conhecidos (PowerShell, rundll32, mshta, certutil...)
    quando a linha de comando traz argumentos suspeitos (codificação,
    download, bypass) ou o processo pai é um aplicativo de escritório ou
    navegador. ``lolbins`` permite uma lista própria de binários.
    """
    start_dt, end_dt = _window(start, end)
    wanted = {str(b).lower() for b in _require_list(lolbins, "lolbins")} if lolbins is not None else _LOLBINS
    patterns = [re.compile(p, re.IGNORECASE) for p in _SUSPICIOUS_ARG_PATTERNS]
    matches: list[dict[str, Any]] = []
    for event in _require_list(events, "events"):
        if not isinstance(event, dict):
            raise ValidationError("cada evento precisa ser um dict")
        if not _in_window(event, start_dt, end_dt):
            continue
        binary = str(event.get("process_name") or event.get("name") or event.get("image") or "").lower()
        binary = binary.rsplit("\\", 1)[-1].rsplit("/", 1)[-1]
        if binary not in wanted:
            continue
        cmdline = str(event.get("command_line") or event.get("cmdline") or "")
        parent = str(event.get("parent_name") or event.get("parent_process") or "").lower()
        parent = parent.rsplit("\\", 1)[-1].rsplit("/", 1)[-1]
        reasons = []
        hit = next((p.pattern for p in patterns if p.search(cmdline)), None)
        if hit:
            reasons.append(f"argumento suspeito ({hit})")
        if parent in _SUSPICIOUS_PARENTS:
            reasons.append(f"processo pai suspeito ({parent})")
        if not reasons:
            continue
        item = copy.deepcopy(event)
        item["signal"] = "; ".join(reasons)
        matches.append(item)
    return matches


def search_unsigned_executables(processes: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Lista executáveis sem assinatura rodando em hosts.

    Considera sem assinatura os processos com ``signed`` False, com
    ``signature_status`` em ``unsigned``/``invalid``/``missing`` ou com
    ``signature`` igual a ``unsigned``.
    """
    matches: list[dict[str, Any]] = []
    for proc in _require_list(processes, "processes"):
        if not isinstance(proc, dict):
            raise ValidationError("cada processo precisa ser um dict")
        signed = proc.get("signed")
        status = str(proc.get("signature_status") or proc.get("signature") or "").lower()
        if signed is False or status in {"unsigned", "invalid", "missing"}:
            item = copy.deepcopy(proc)
            item["reason"] = "executável sem assinatura válida"
            matches.append(item)
    return matches
