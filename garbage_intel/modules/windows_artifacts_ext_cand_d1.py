"""Artefatos Windows estendidos — lote D02, grupo D (candidatas).

Parsers offline e somente leitura de eventos PowerShell/WMI/DNS,
pasta Inicialização, tarefas agendadas, serviços, persistência WMI,
hijacking COM/IFEO/AppInit, Winlogon, LSA, provedores de credencial,
monitores de impressão e BootExecute.

Tudo aqui trabalha sobre registros já extraídos (EVTX parseado,
XML de tarefa, export do registro) fornecidos pelo próprio
operador. Nenhuma função acessa o sistema, a rede ou dado restrito
por conta própria, nada burla autenticação e nenhum dado pessoal é
coletado.

Limitação LGPD: nomes de usuário, caminhos de perfil e comandos
podem ser dados pessoais. As funções tratam apenas o material que
o operador forneceu no âmbito de uma investigação legítima; nada
aqui faz doxxing e nenhum dado restrito é acessado. Os testes usam
apenas fixtures sintéticas inventadas.
"""

from __future__ import annotations

import hashlib
import re
import xml.etree.ElementTree as ET
from typing import Any

from ..errors import ValidationError

__all__ = [
    "parse_powershell_script_blocks",
    "parse_powershell_module_logging",
    "parse_wmi_activity_events",
    "parse_dns_client_events",
    "parse_startup_folder_entries",
    "parse_scheduled_task_triggers",
    "parse_hidden_scheduled_tasks",
    "parse_service_dlls",
    "parse_service_recovery_actions",
    "parse_wmi_event_consumers",
    "parse_wmi_filters_bindings",
    "parse_com_hijack_indicators",
    "parse_ifeo_entries",
    "parse_appinit_dlls",
    "parse_winlogon_entries",
    "parse_lsa_providers",
    "parse_credential_providers",
    "parse_print_monitors",
    "parse_boot_execute",
]

_B64_RE = re.compile(r"[A-Za-z0-9+/]{40,}={0,2}")
_SUSPICIOUS_PS = (
    "frombase64string",
    "iex",
    "invoke-expression",
    "-enc",
    "-encodedcommand",
    "downloadstring",
    "downloadfile",
    "bypass",
    "hidden",
    "unrestricted",
    "net.webclient",
    "invoke-webrequest",
    "start-process",
    "reflection.assembly",
    "virtualalloc",
    "char(",
    "join(",
    "-join",
    "replace(",
)
_SYSTEM_PATHS = (
    "c:\\windows\\system32",
    "c:\\windows\\syswow64",
    "c:\\windows\\",
    "c:\\program files",
    "c:\\program files (x86)",
)
_SUSPICIOUS_DIRS = (
    "\\temp\\",
    "\\tmp\\",
    "\\appdata\\",
    "\\public\\",
    "\\perflogs\\",
    "\\programdata\\",
    "\\users\\public\\",
)


def _require_events(value: Any, name: str = "events") -> list[dict[str, Any]]:
    """Valida uma lista de eventos/registros (dicionários)."""
    if not isinstance(value, (list, tuple)):
        raise ValidationError(f"{name} deve ser uma lista de registros")
    records: list[dict[str, Any]] = []
    for item in value:
        if not isinstance(item, dict):
            raise ValidationError(f"{name} deve conter só dicionários")
        records.append(dict(item))
    return records


def _event_id(event: dict[str, Any]) -> int | None:
    """Extrai o EventID de um evento (int ou string numérica)."""
    raw = event.get("event_id", event.get("EventID", event.get("id")))
    if isinstance(raw, int) and not isinstance(raw, bool):
        return raw
    if isinstance(raw, str) and raw.strip().isdigit():
        return int(raw.strip())
    return None


def _text_field(event: dict[str, Any], *names: str) -> str:
    """Primeiro campo de texto não vazio entre os nomes dados."""
    for name in names:
        value = event.get(name)
        if isinstance(value, str) and value.strip():
            return value
    return ""


def _is_system_path(path: str) -> bool:
    """Diz se um caminho está sob diretórios padrão do Windows."""
    lowered = path.lower().replace("/", "\\")
    return any(lowered.startswith(prefix) for prefix in _SYSTEM_PATHS)


def _is_suspicious_path(path: str) -> bool:
    """Diz se um caminho está num diretório típico de abuso."""
    lowered = path.lower().replace("/", "\\")
    return any(fragment in lowered for fragment in _SUSPICIOUS_DIRS)


def _obfuscation_signals(script: str) -> list[str]:
    """Marca sinais leves de ofuscação num bloco PowerShell."""
    lowered = script.lower()
    signals: list[str] = []
    for marker in _SUSPICIOUS_PS:
        if marker in lowered:
            signals.append(marker)
    for match in _B64_RE.finditer(script):
        if len(match.group(0)) >= 100:
            signals.append("long_base64")
            break
    if script.count("+") > 20 or script.count("`") > 10:
        signals.append("heavy_concatenation")
    if re.search(r"\$\w+\s*=\s*['\"]\s*\+", script):
        signals.append("string_building")
    return sorted(set(signals))


def parse_powershell_script_blocks(events: list[dict[str, Any]]) -> dict[str, Any]:
    """Extrai blocos de script PowerShell com marcação de ofuscação leve.

    Filtra eventos 4104 (Microsoft-Windows-PowerShell/Operational),
    devolve o texto do bloco, seu tamanho, hash de referência e os
    sinais de ofuscação encontrados (base64 longo, IEX, -enc etc.).
    """
    items = _require_events(events)
    blocks: list[dict[str, Any]] = []
    for event in items:
        if _event_id(event) != 4104:
            continue
        script = _text_field(event, "script_block_text", "ScriptBlockText", "message", "script")
        blocks.append({
            "event_id": 4104,
            "timestamp": event.get("timestamp", event.get("time_created")),
            "user": event.get("user"),
            "script": script,
            "script_length": len(script),
            "script_sha256": hashlib.sha256(script.encode("utf-8", errors="replace")).hexdigest(),
            "obfuscation_signals": _obfuscation_signals(script),
            "suspicious": bool(_obfuscation_signals(script)),
        })
    return {
        "script_blocks": blocks,
        "count": len(blocks),
        "suspicious_count": sum(1 for b in blocks if b["suspicious"]),
    }


def parse_powershell_module_logging(events: list[dict[str, Any]]) -> dict[str, Any]:
    """Lista módulos PowerShell carregados e comandos (4103).

    Filtra eventos 4103 e devolve, por evento, o módulo, os comandos
    invocados e o usuário. Comandos com sinais de ofuscação são
    sinalizados.
    """
    items = _require_events(events)
    logged: list[dict[str, Any]] = []
    for event in items:
        if _event_id(event) != 4103:
            continue
        commands = event.get("commands") or event.get("command_invocation")
        if isinstance(commands, str):
            commands = [commands]
        elif not isinstance(commands, list):
            commands = []
        commands = [str(c) for c in commands]
        signals: list[str] = []
        for command in commands:
            signals.extend(_obfuscation_signals(command))
        logged.append({
            "event_id": 4103,
            "timestamp": event.get("timestamp", event.get("time_created")),
            "user": event.get("user"),
            "module": event.get("module", event.get("module_name")),
            "commands": commands,
            "obfuscation_signals": sorted(set(signals)),
            "suspicious": bool(signals),
        })
    return {
        "module_logging": logged,
        "count": len(logged),
        "suspicious_count": sum(1 for entry in logged if entry["suspicious"]),
    }


def parse_wmi_activity_events(events: list[dict[str, Any]]) -> dict[str, Any]:
    """Lista atividade WMI suspeita (operações e consumidores).

    Filtra eventos 5857/5858 (erros de provedor), 5860 (registro de
    consumidor) e 5861 (remoção). Classifica cada evento e sinaliza
    erros e operações sobre consumidores permanentes.
    """
    items = _require_events(events)
    kinds = {
        5857: "provider_error",
        5858: "provider_error",
        5860: "consumer_registered",
        5861: "consumer_removed",
    }
    parsed: list[dict[str, Any]] = []
    for event in items:
        event_id = _event_id(event)
        if event_id not in kinds:
            continue
        message = _text_field(event, "message", "description", "operation")
        suspicious = event_id in (5857, 5858) or kinds[event_id] == "consumer_registered" or "consumer" in message.lower()
        parsed.append({
            "event_id": event_id,
            "kind": kinds[event_id],
            "timestamp": event.get("timestamp", event.get("time_created")),
            "user": event.get("user"),
            "namespace": event.get("namespace"),
            "operation": event.get("operation"),
            "consumer": event.get("consumer"),
            "message": message,
            "suspicious": suspicious,
        })
    return {
        "wmi_activity": parsed,
        "count": len(parsed),
        "suspicious_count": sum(1 for entry in parsed if entry["suspicious"]),
    }


def parse_dns_client_events(events: list[dict[str, Any]]) -> dict[str, Any]:
    """Lista consultas e falhas do cliente DNS.

    Filtra eventos 3008 (consulta), 3010 (falha de resolução) e
    3020 (falha de servidor). Devolve nome consultado, tipo de
    registro e resultado.
    """
    items = _require_events(events)
    kinds = {3008: "query", 3010: "resolution_failure", 3020: "server_failure"}
    parsed: list[dict[str, Any]] = []
    for event in items:
        event_id = _event_id(event)
        if event_id not in kinds:
            continue
        parsed.append({
            "event_id": event_id,
            "kind": kinds[event_id],
            "timestamp": event.get("timestamp", event.get("time_created")),
            "query_name": event.get("query_name") or event.get("name"),
            "query_type": event.get("query_type") or event.get("type"),
            "result": event.get("result") or event.get("status"),
            "suspicious": event_id in (3010, 3020),
        })
    return {
        "dns_events": parsed,
        "count": len(parsed),
        "failure_count": sum(1 for entry in parsed if entry["kind"] != "query"),
    }


def parse_startup_folder_entries(entries: list[dict[str, Any]]) -> dict[str, Any]:
    """Lista itens da pasta Inicialização por usuário.

    Cada entrada traz ``user``, ``path`` e ``target``. Sinaliza
    alvos em diretórios temporários/perfil ou com extensão de
    script, típicos de persistência.
    """
    items = _require_events(entries, "entries")
    parsed: list[dict[str, Any]] = []
    for item in items:
        user = item.get("user")
        path = item.get("path")
        target = item.get("target") or item.get("shortcut_target") or ""
        if not user or not path:
            raise ValidationError("cada entrada da Inicialização precisa de user e path")
        reasons: list[str] = []
        lowered = str(target).lower()
        if _is_suspicious_path(str(target)):
            reasons.append("suspicious_location")
        if lowered.endswith((".ps1", ".bat", ".cmd", ".vbs", ".js", ".hta", ".lnk")):
            reasons.append("script_target")
        if lowered.endswith((".exe", ".dll")) and not _is_system_path(str(target)):
            reasons.append("binary_outside_system_dirs")
        parsed.append({
            "user": str(user),
            "path": str(path),
            "target": str(target),
            "reasons": reasons,
            "suspicious": bool(reasons),
        })
    return {
        "entries": parsed,
        "count": len(parsed),
        "suspicious_count": sum(1 for entry in parsed if entry["suspicious"]),
    }


def _local_name(tag: str) -> str:
    """Nome local de uma tag XML, sem namespace."""
    return tag.rsplit("}", 1)[-1]


def _task_triggers_from_xml(root: ET.Element) -> list[dict[str, Any]]:
    """Extrai gatilhos de um XML de tarefa agendada."""
    triggers: list[dict[str, Any]] = []
    for parent in root.iter():
        if _local_name(parent.tag) != "Triggers":
            continue
        for child in parent:
            kind = _local_name(child.tag)
            trigger: dict[str, Any] = {"type": kind, "enabled": True, "details": {}}
            for node in child.iter():
                name = _local_name(node.tag)
                text = (node.text or "").strip()
                if name == "Enabled" and text.lower() == "false":
                    trigger["enabled"] = False
                elif name in ("StartBoundary", "EndBoundary", "RandomDelay", "Repetition", "Interval", "Duration", "DaysInterval", "WeeksInterval", "DaysOfWeek", "Months", "DaysOfMonth", "ScheduleByDay", "ScheduleByWeek", "ScheduleByMonth", "Query", "Subscription", "ValueQueries", "UserId", "Delay", "ExecutionTimeLimit"):
                    trigger["details"][name] = text
            triggers.append(trigger)
    return triggers


def parse_scheduled_task_triggers(task_xml: Any) -> dict[str, Any]:
    """Extrai gatilhos de tarefas agendadas (horário, logon, evento).

    Aceita o XML da tarefa (string) ou um dicionário já parseado
    com ``triggers``. Devolve cada gatilho com tipo, habilitado e
    detalhes (início, repetição, usuário, consulta de evento).
    """
    if isinstance(task_xml, dict):
        raw = task_xml.get("triggers")
        if not isinstance(raw, list):
            raise ValidationError("dicionário de tarefa precisa de triggers como lista")
        triggers = []
        for item in raw:
            if not isinstance(item, dict) or not item.get("type"):
                raise ValidationError("cada gatilho precisa de type")
            triggers.append({
                "type": str(item["type"]),
                "enabled": bool(item.get("enabled", True)),
                "details": dict(item.get("details") or {}),
            })
        return {"task_name": task_xml.get("name"), "triggers": triggers, "count": len(triggers)}
    if not isinstance(task_xml, str) or not task_xml.strip():
        raise ValidationError("task_xml deve ser uma string XML não vazia")
    try:
        root = ET.fromstring(task_xml)
    except ET.ParseError:
        raise ValidationError("XML de tarefa inválido") from None
    name = None
    for node in root.iter():
        if _local_name(node.tag) == "URI" and node.text:
            name = node.text.strip()
            break
    triggers = _task_triggers_from_xml(root)
    return {"task_name": name, "triggers": triggers, "count": len(triggers)}


def parse_hidden_scheduled_tasks(tasks: list[dict[str, Any]]) -> dict[str, Any]:
    """Identifica tarefas ocultas ou desabilitadas.

    Cada tarefa traz ``name``, ``hidden`` e ``enabled`` (ou o XML).
    Sinaliza tarefas marcadas como ocultas nas configurações e
    tarefas desabilitadas que ainda existem no agendador.
    """
    items = _require_events(tasks, "tasks")
    parsed: list[dict[str, Any]] = []
    for item in items:
        name = item.get("name") or item.get("task_name")
        if not name:
            raise ValidationError("cada tarefa precisa de name")
        hidden = bool(item.get("hidden", False))
        enabled = bool(item.get("enabled", True))
        if isinstance(item.get("xml"), str):
            try:
                root = ET.fromstring(item["xml"])
                for node in root.iter():
                    if _local_name(node.tag) == "Hidden" and (node.text or "").strip().lower() == "true":
                        hidden = True
            except ET.ParseError:
                raise ValidationError(f"XML inválido na tarefa {name!r}") from None
        reasons: list[str] = []
        if hidden:
            reasons.append("hidden")
        if not enabled:
            reasons.append("disabled")
        parsed.append({
            "name": str(name),
            "path": item.get("path"),
            "hidden": hidden,
            "enabled": enabled,
            "reasons": reasons,
            "flagged": bool(reasons),
        })
    return {
        "tasks": parsed,
        "count": len(parsed),
        "flagged_count": sum(1 for entry in parsed if entry["flagged"]),
    }


def parse_service_dlls(services: list[dict[str, Any]]) -> dict[str, Any]:
    """Lista DLLs que implementam serviços (ServiceDll).

    Cada serviço traz ``service_name`` e ``service_dll`` (ou
    ``image_path``). Sinaliza DLLs fora dos diretórios do sistema
    ou com extensão inesperada.
    """
    items = _require_events(services, "services")
    parsed: list[dict[str, Any]] = []
    for item in items:
        name = item.get("service_name") or item.get("name")
        dll = item.get("service_dll") or item.get("dll")
        if not name:
            raise ValidationError("cada serviço precisa de service_name")
        reasons: list[str] = []
        if dll:
            lowered = str(dll).lower()
            if not lowered.endswith(".dll"):
                reasons.append("not_a_dll")
            if _is_suspicious_path(str(dll)):
                reasons.append("suspicious_location")
            elif not _is_system_path(str(dll)):
                reasons.append("outside_system_dirs")
        else:
            reasons.append("no_service_dll")
        parsed.append({
            "service_name": str(name),
            "service_dll": str(dll) if dll else None,
            "image_path": item.get("image_path"),
            "start_type": item.get("start_type"),
            "reasons": reasons,
            "suspicious": bool(reasons),
        })
    return {
        "services": parsed,
        "count": len(parsed),
        "suspicious_count": sum(1 for entry in parsed if entry["suspicious"]),
    }


def parse_service_recovery_actions(services: list[dict[str, Any]]) -> dict[str, Any]:
    """Lista ações de recuperação configuradas por serviço.

    Cada serviço traz ``service_name`` e ``actions`` (lista de
    ``{action, delay_ms}`` ou strings como ``"Restart the Service
    (60000 ms)"``). Normaliza ação e atraso.
    """
    items = _require_events(services, "services")
    parsed: list[dict[str, Any]] = []
    for item in items:
        name = item.get("service_name") or item.get("name")
        if not name:
            raise ValidationError("cada serviço precisa de service_name")
        raw_actions = item.get("actions") or item.get("recovery_actions") or []
        if isinstance(raw_actions, str):
            raw_actions = [raw_actions]
        if not isinstance(raw_actions, list):
            raise ValidationError("actions deve ser lista ou string")
        actions: list[dict[str, Any]] = []
        for raw in raw_actions:
            if isinstance(raw, dict):
                action = str(raw.get("action", ""))
                delay = raw.get("delay_ms", raw.get("delay"))
            elif isinstance(raw, str):
                match = re.search(r"\((\d+)\s*ms\)", raw)
                delay = int(match.group(1)) if match else None
                action = re.sub(r"\s*\(\d+\s*ms\)\s*$", "", raw).strip()
            else:
                raise ValidationError("cada ação deve ser dicionário ou string")
            if not action:
                raise ValidationError("cada ação de recuperação precisa de action")
            actions.append({"action": action, "delay_ms": delay})
        parsed.append({
            "service_name": str(name),
            "actions": actions,
            "action_count": len(actions),
            "reset_period_days": item.get("reset_period_days", item.get("reset_period")),
        })
    return {"services": parsed, "count": len(parsed)}


def parse_wmi_event_consumers(consumers: list[dict[str, Any]]) -> dict[str, Any]:
    """Lista consumidores de eventos WMI (persistência).

    Cada consumidor traz ``name``, ``class`` (ex.:
    ``CommandLineEventConsumer`` ou ``ActiveScriptEventConsumer``)
    e ``command_line``/``script``. Sinaliza comandos em locais
    suspeitos ou com sinais de ofuscação.
    """
    items = _require_events(consumers, "consumers")
    parsed: list[dict[str, Any]] = []
    for item in items:
        name = item.get("name")
        cls = item.get("class") or item.get("consumer_class")
        if not name or not cls:
            raise ValidationError("cada consumidor WMI precisa de name e class")
        command = item.get("command_line") or item.get("script_text") or item.get("script") or ""
        reasons: list[str] = []
        if _is_suspicious_path(str(command)):
            reasons.append("suspicious_location")
        signals = _obfuscation_signals(str(command))
        reasons.extend(f"obfuscation:{s}" for s in signals)
        parsed.append({
            "name": str(name),
            "class": str(cls),
            "command_line": str(command) if command else None,
            "namespace": item.get("namespace"),
            "reasons": sorted(set(reasons)),
            "suspicious": bool(reasons),
        })
    return {
        "consumers": parsed,
        "count": len(parsed),
        "suspicious_count": sum(1 for entry in parsed if entry["suspicious"]),
    }


def parse_wmi_filters_bindings(entries: list[dict[str, Any]]) -> dict[str, Any]:
    """Lista filtros e bindings WMI.

    Cada entrada é um filtro (``{name, query}``) ou um binding
    (``{filter, consumer}``), distinguido pelo campo ``kind`` ou
    pela presença de ``query``/``consumer``. Devolve os dois
    grupos separados e os bindings sem filtro conhecido.
    """
    items = _require_events(entries, "entries")
    filters: list[dict[str, Any]] = []
    bindings: list[dict[str, Any]] = []
    for item in items:
        kind = str(item.get("kind", "")).lower()
        if kind == "binding" or ("consumer" in item and "query" not in item):
            consumer = item.get("consumer")
            filt = item.get("filter")
            if not consumer or not filt:
                raise ValidationError("cada binding WMI precisa de filter e consumer")
            bindings.append({"filter": str(filt), "consumer": str(consumer), "namespace": item.get("namespace")})
        elif kind == "filter" or "query" in item:
            name = item.get("name")
            query = item.get("query")
            if not name or not query:
                raise ValidationError("cada filtro WMI precisa de name e query")
            filters.append({"name": str(name), "query": str(query), "namespace": item.get("namespace")})
        else:
            raise ValidationError("entrada WMI sem kind/query/consumer reconhecível")
    known_filters = {f["name"] for f in filters}
    orphan = [b for b in bindings if b["filter"] not in known_filters]
    return {
        "filters": filters,
        "bindings": bindings,
        "filter_count": len(filters),
        "binding_count": len(bindings),
        "orphan_binding_count": len(orphan),
    }


def parse_com_hijack_indicators(entries: list[dict[str, Any]]) -> dict[str, Any]:
    """Sinaliza CLSIDs COM com caminhos suspeitos (hijacking).

    Cada entrada traz ``clsid``, ``inproc_server32`` (DLL) e,
    opcionalmente, ``threading_model``. Sinaliza DLLs fora dos
    diretórios do sistema, em locais temporários ou ausentes.
    """
    items = _require_events(entries, "entries")
    parsed: list[dict[str, Any]] = []
    for item in items:
        clsid = item.get("clsid")
        dll = item.get("inproc_server32") or item.get("dll") or item.get("server")
        if not clsid:
            raise ValidationError("cada entrada COM precisa de clsid")
        reasons: list[str] = []
        if not dll:
            reasons.append("no_server_dll")
        else:
            lowered = str(dll).lower()
            if _is_suspicious_path(str(dll)):
                reasons.append("suspicious_location")
            elif not _is_system_path(str(dll)):
                reasons.append("outside_system_dirs")
            if not lowered.endswith(".dll"):
                reasons.append("not_a_dll")
        parsed.append({
            "clsid": str(clsid),
            "name": item.get("name"),
            "inproc_server32": str(dll) if dll else None,
            "threading_model": item.get("threading_model"),
            "reasons": reasons,
            "suspicious": bool(reasons),
        })
    return {
        "entries": parsed,
        "count": len(parsed),
        "suspicious_count": sum(1 for entry in parsed if entry["suspicious"]),
    }


def parse_ifeo_entries(entries: list[dict[str, Any]]) -> dict[str, Any]:
    """Lista Image File Execution Options (debugger hijack).

    Cada entrada traz ``image_name`` e, opcionalmente,
    ``debugger`` e ``global_flag``. Qualquer ``debugger``
    configurado é sinalizado, pois redireciona a execução do
    binário original.
    """
    items = _require_events(entries, "entries")
    parsed: list[dict[str, Any]] = []
    for item in items:
        image = item.get("image_name") or item.get("image")
        if not image:
            raise ValidationError("cada entrada IFEO precisa de image_name")
        debugger = item.get("debugger")
        reasons: list[str] = []
        if debugger:
            reasons.append("debugger_set")
            if _is_suspicious_path(str(debugger)):
                reasons.append("debugger_suspicious_location")
        parsed.append({
            "image_name": str(image),
            "debugger": str(debugger) if debugger else None,
            "global_flag": item.get("global_flag"),
            "reasons": reasons,
            "suspicious": bool(reasons),
        })
    return {
        "entries": parsed,
        "count": len(parsed),
        "suspicious_count": sum(1 for entry in parsed if entry["suspicious"]),
    }


def parse_appinit_dlls(entries: list[dict[str, Any]]) -> dict[str, Any]:
    """Lista DLLs carregadas via AppInit_DLLs.

    Cada entrada traz ``dll`` e, opcionalmente,
    ``load_appinit_dlls`` e ``require_signed``. Sinaliza DLLs fora
    dos diretórios do sistema e carregamento ativo sem exigência
    de assinatura.
    """
    items = _require_events(entries, "entries")
    parsed: list[dict[str, Any]] = []
    load_active = False
    for item in items:
        dll = item.get("dll") or item.get("path")
        if not dll:
            raise ValidationError("cada entrada AppInit precisa de dll")
        load = bool(item.get("load_appinit_dlls", item.get("load", False)))
        signed = bool(item.get("require_signed", item.get("require_signed_dlls", False)))
        if load:
            load_active = True
        reasons: list[str] = []
        if _is_suspicious_path(str(dll)):
            reasons.append("suspicious_location")
        elif not _is_system_path(str(dll)):
            reasons.append("outside_system_dirs")
        if load and not signed:
            reasons.append("unsigned_load_active")
        parsed.append({
            "dll": str(dll),
            "load_appinit_dlls": load,
            "require_signed": signed,
            "reasons": reasons,
            "suspicious": bool(reasons),
        })
    return {
        "dlls": parsed,
        "count": len(parsed),
        "load_active": load_active,
        "suspicious_count": sum(1 for entry in parsed if entry["suspicious"]),
    }


def parse_winlogon_entries(entries: list[dict[str, Any]]) -> dict[str, Any]:
    """Lista entradas Winlogon (Shell, Userinit).

    Cada entrada traz ``key`` (``Shell``, ``Userinit`` etc.) e
    ``value``. Valores diferentes dos padrões
    (``explorer.exe`` / ``userinit.exe``) são sinalizados.
    """
    items = _require_events(entries, "entries")
    defaults = {"shell": "explorer.exe", "userinit": "userinit.exe"}
    parsed: list[dict[str, Any]] = []
    for item in items:
        key = item.get("key") or item.get("name")
        value = item.get("value")
        if not key or value is None:
            raise ValidationError("cada entrada Winlogon precisa de key e value")
        lowered_key = str(key).lower()
        lowered_value = str(value).lower().replace(",", " ").strip()
        reasons: list[str] = []
        expected = defaults.get(lowered_key)
        if expected and expected not in lowered_value:
            reasons.append("non_default_value")
        if _is_suspicious_path(str(value)):
            reasons.append("suspicious_location")
        parsed.append({
            "key": str(key),
            "value": str(value),
            "reasons": reasons,
            "suspicious": bool(reasons),
        })
    return {
        "entries": parsed,
        "count": len(parsed),
        "suspicious_count": sum(1 for entry in parsed if entry["suspicious"]),
    }


def parse_lsa_providers(entries: list[dict[str, Any]]) -> dict[str, Any]:
    """Lista pacotes de autenticação LSA e SSP.

    Cada entrada traz ``name``, ``dll`` e ``type``
    (``authentication_package`` ou ``security_package``).
    Sinaliza DLLs fora dos diretórios do sistema.
    """
    items = _require_events(entries, "entries")
    parsed: list[dict[str, Any]] = []
    for item in items:
        name = item.get("name")
        dll = item.get("dll") or item.get("path")
        if not name or not dll:
            raise ValidationError("cada provedor LSA precisa de name e dll")
        reasons: list[str] = []
        if _is_suspicious_path(str(dll)):
            reasons.append("suspicious_location")
        elif not _is_system_path(str(dll)):
            reasons.append("outside_system_dirs")
        parsed.append({
            "name": str(name),
            "dll": str(dll),
            "type": item.get("type"),
            "reasons": reasons,
            "suspicious": bool(reasons),
        })
    return {
        "providers": parsed,
        "count": len(parsed),
        "suspicious_count": sum(1 for entry in parsed if entry["suspicious"]),
    }


def parse_credential_providers(entries: list[dict[str, Any]]) -> dict[str, Any]:
    """Lista provedores de credencial registrados.

    Cada entrada traz ``clsid``, ``name`` e ``dll``. Sinaliza
    DLLs fora dos diretórios do sistema ou em locais suspeitos.
    """
    items = _require_events(entries, "entries")
    parsed: list[dict[str, Any]] = []
    for item in items:
        clsid = item.get("clsid")
        dll = item.get("dll") or item.get("path")
        if not clsid or not dll:
            raise ValidationError("cada provedor de credencial precisa de clsid e dll")
        reasons: list[str] = []
        if _is_suspicious_path(str(dll)):
            reasons.append("suspicious_location")
        elif not _is_system_path(str(dll)):
            reasons.append("outside_system_dirs")
        parsed.append({
            "clsid": str(clsid),
            "name": item.get("name"),
            "dll": str(dll),
            "reasons": reasons,
            "suspicious": bool(reasons),
        })
    return {
        "providers": parsed,
        "count": len(parsed),
        "suspicious_count": sum(1 for entry in parsed if entry["suspicious"]),
    }


def parse_print_monitors(entries: list[dict[str, Any]]) -> dict[str, Any]:
    """Lista monitores de impressão (vetor de persistência).

    Cada entrada traz ``name`` e ``driver``/``dll``. Sinaliza
    drivers fora dos diretórios do sistema, pois monitores de
    impressão carregam DLLs com privilégios elevados.
    """
    items = _require_events(entries, "entries")
    parsed: list[dict[str, Any]] = []
    for item in items:
        name = item.get("name")
        driver = item.get("driver") or item.get("dll") or item.get("path")
        if not name or not driver:
            raise ValidationError("cada monitor de impressão precisa de name e driver")
        reasons: list[str] = []
        if _is_suspicious_path(str(driver)):
            reasons.append("suspicious_location")
        elif not _is_system_path(str(driver)):
            reasons.append("outside_system_dirs")
        parsed.append({
            "name": str(name),
            "driver": str(driver),
            "reasons": reasons,
            "suspicious": bool(reasons),
        })
    return {
        "monitors": parsed,
        "count": len(parsed),
        "suspicious_count": sum(1 for entry in parsed if entry["suspicious"]),
    }


def parse_boot_execute(entries: list[dict[str, Any]]) -> dict[str, Any]:
    """Lista programas de BootExecute e Session Manager.

    Cada entrada traz ``value`` (ex.: ``BootExecute``) e
    ``programs`` (lista de strings, como ``autocheck autochk *``).
    Sinaliza programas diferentes dos padrões do Windows.
    """
    items = _require_events(entries, "entries")
    known = ("autocheck autochk", "autocheck smss", "autochk")
    parsed: list[dict[str, Any]] = []
    for item in items:
        value = item.get("value") or item.get("name")
        programs = item.get("programs") or item.get("entries") or []
        if not value or not isinstance(programs, list):
            raise ValidationError("cada entrada BootExecute precisa de value e programs como lista")
        programs = [str(p) for p in programs]
        unknown = [p for p in programs if not any(k in p.lower() for k in known)]
        parsed.append({
            "value": str(value),
            "programs": programs,
            "unknown_programs": unknown,
            "suspicious": bool(unknown),
        })
    return {
        "entries": parsed,
        "count": len(parsed),
        "suspicious_count": sum(1 for entry in parsed if entry["suspicious"]),
    }
