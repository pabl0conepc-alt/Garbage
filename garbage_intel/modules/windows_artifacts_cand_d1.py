"""Artefatos Windows — lote D01 (grupo D).

Parsers offline e somente leitura de exports Windows fornecidos pelo
operador: configuração de canais EVTX, eventos de segurança (logon,
falhas, privilégios, criação de processo, tarefas agendadas, serviços,
Defender, Windows Update, USB, RDP), hosts, cache DNS/ARP, netstat,
rotas, firewall, compartilhamentos SMB, unidades mapeadas, proxy,
Wi-Fi, Bluetooth, dispositivos PnP e drivers.

Os eventos EVTX chegam como JSON — um array JSON ou JSON Lines, no
formato de exportação do ``wevtutil``/``evtx`` (``{"Event": {"System":
{...}, "EventData": {...}}}``) ou achatado (``{"EventID": 4624,
"EventData": {...}}``). Nada aqui lê o disco nem a rede: o operador
exporta os artefatos e entrega o texto.

Limitação LGPD: este módulo só normaliza artefatos já coletados pelo
próprio operador em hosts sob sua responsabilidade. Os artefatos
podem conter nomes de conta e endereços IP internos; nada aqui busca
dados de terceiros, nada sai do host e nada serve para doxxing.
"""

from __future__ import annotations

import json
import re
from typing import Any

from ..errors import ValidationError
from ..offline_common import OfflineError, load_json

_MAX_TEXT = 50_000_000
_MAX_EVENTS = 100_000

_LOGON_TYPES = {
    2: "interativo",
    3: "rede",
    4: "batch",
    5: "serviço",
    7: "desbloqueio",
    8: "rede (texto claro)",
    9: "novas credenciais",
    10: "interativo remoto (RDP)",
    11: "interativo em cache",
    12: "remoto em cache",
    13: "desbloqueio em cache",
}

_SUBSTATUS = {
    "0xc0000064": "usuário inexistente",
    "0xc000006a": "senha incorreta",
    "0xc000006d": "falha de logon (bad username/password)",
    "0xc000006f": "logon fora do horário permitido",
    "0xc0000070": "restrição de estação de trabalho",
    "0xc0000071": "senha expirada",
    "0xc0000072": "conta desabilitada",
    "0xc0000193": "conta expirada",
    "0xc0000224": "senha precisa ser alterada",
    "0xc0000234": "conta bloqueada",
    "0xc000015b": "tipo de logon não concedido",
    "0xc000005e": "sem servidor de logon disponível",
    "0xc00000dc": "estágio SAM indisponível",
    "0xc00002ee": "falha de autenticação (genérica)",
}

_DEFENDER_SEVERITY = {
    "1": "baixa",
    "2": "média",
    "3": "alta",
    "4": "grave",
    "5": "grave",
}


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
    """Divide o texto em linhas."""
    return text.splitlines()


def _load_events(source: Any, what: str) -> list[dict[str, Any]]:
    """Normaliza eventos EVTX a partir de JSON, JSONL ou lista.

    Aceita texto JSON (array ou JSON Lines), lista de dicts ou um
    único dict. Cada evento vira um dict achatado com ``event_id``,
    ``time_created``, ``channel``, ``computer`` e ``data``.
    """
    if isinstance(source, str):
        try:
            data = load_json(source, _MAX_TEXT)
        except OfflineError as exc:
            raise ValidationError(f"{what} não é JSON válido: {exc}") from exc
    elif isinstance(source, (list, dict)):
        data = source
    else:
        raise ValidationError(f"{what} precisa ser JSON, lista ou dicionário")
    if isinstance(data, dict):
        raw_events = [data]
    elif isinstance(data, list):
        raw_events = data
    else:
        raise ValidationError(f"{what} precisa ser um objeto ou uma lista de eventos")
    if len(raw_events) > _MAX_EVENTS:
        raise ValidationError(f"{what} excede o limite de {_MAX_EVENTS} eventos")
    events: list[dict[str, Any]] = []
    for item in raw_events:
        if not isinstance(item, dict):
            continue
        events.append(_flatten_event(item))
    return events


def _flatten_event(item: dict[str, Any]) -> dict[str, Any]:
    """Achata um evento EVTX (aninhado ou plano) num dict canônico."""
    system: dict[str, Any] = {}
    data: dict[str, Any] = {}
    event = item.get("Event")
    if isinstance(event, dict):
        if isinstance(event.get("System"), dict):
            system = event["System"]
        if isinstance(event.get("EventData"), dict):
            data = event["EventData"]
        elif isinstance(event.get("UserData"), dict):
            data = event["UserData"]
    else:
        system = item
        if isinstance(item.get("EventData"), dict):
            data = item["EventData"]
    event_id = system.get("EventID")
    if isinstance(event_id, dict):
        event_id = event_id.get("#text", event_id.get("Value"))
    time_created = system.get("TimeCreated")
    if isinstance(time_created, dict):
        time_created = time_created.get("SystemTime")
    return {
        "event_id": int(event_id) if event_id is not None and str(event_id).isdigit() else event_id,
        "time_created": time_created,
        "channel": system.get("Channel"),
        "computer": system.get("Computer"),
        "level": system.get("Level"),
        "task": system.get("Task"),
        "data": data,
        "raw": item,
    }


def _filter(events: list[dict[str, Any]], ids: set[int]) -> list[dict[str, Any]]:
    """Filtra eventos pelos IDs informados."""
    return [e for e in events if e["event_id"] in ids]


def _data_str(event: dict[str, Any], *keys: str) -> str | None:
    """Primeiro valor não vazio de ``data`` entre as chaves dadas."""
    data = event["data"]
    for key in keys:
        value = data.get(key)
        if value is not None and str(value) != "":
            return str(value)
    return None


# ---------------------------------------------------------------------------
# Canais EVTX e eventos de segurança


def parse_evtx_channel_config(text: str) -> dict[str, Any]:
    """Lê configuração de canais EVTX (tamanho, retenção, habilitado).

    Interpreta a saída de ``wevtutil gl <canal>`` (blocos
    ``chave: valor``): nome, habilitado, tipo, dono, retenção,
    tamanho máximo, nível e o caminho do arquivo de log.
    """
    text = _require_text(text, "a configuração do canal EVTX")
    channels: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    for line in _lines(text):
        stripped = line.strip()
        if not stripped:
            if current is not None:
                channels.append(current)
                current = None
            continue
        match = re.match(r"^([^:]+):\s*(.*)$", stripped)
        if not match:
            continue
        key = match.group(1).strip().lower()
        value = match.group(2).strip()
        if key == "name":
            if current is not None:
                channels.append(current)
            current = {"name": value}
            continue
        if current is None:
            current = {}
        if key == "enabled":
            current["enabled"] = value.lower() == "true"
        elif key in ("maxsize", "buffersize"):
            current[key] = int(value) if value.isdigit() else value
        elif key == "retention":
            current["retention"] = value.lower() == "true"
        elif key == "type":
            current["type"] = value
        elif key == "owningpublisher":
            current["publisher"] = value
        elif key == "level":
            current["level"] = int(value) if value.isdigit() else value
        elif key == "file":
            current["file"] = value
        else:
            current[key.replace(" ", "_")] = value
    if current is not None:
        channels.append(current)
    return {"channels": channels, "channel_count": len(channels)}


def parse_security_logon_types(events: Any) -> dict[str, Any]:
    """Agrupa logons por tipo (2, 3, 10, 11) com origem e conta.

    Filtra eventos 4624 (logon bem-sucedido) e agrupa por
    ``LogonType``: interativo (2), rede (3), RDP (10), cache (11)
    e demais. Devolve a contagem por tipo e os logons com conta,
    origem e estação.
    """
    loaded = _load_events(events, "os eventos de segurança")
    logons: list[dict[str, Any]] = []
    by_type: dict[str, int] = {}
    for event in _filter(loaded, {4624}):
        logon_type = event["data"].get("LogonType")
        try:
            logon_type_int = int(logon_type)
        except (TypeError, ValueError):
            logon_type_int = None
        label = _LOGON_TYPES.get(logon_type_int, f"tipo {logon_type}") if logon_type_int is not None else "desconhecido"
        by_type[label] = by_type.get(label, 0) + 1
        logons.append({
            "time_created": event["time_created"],
            "computer": event["computer"],
            "account": _data_str(event, "TargetUserName"),
            "domain": _data_str(event, "TargetDomainName"),
            "logon_type": logon_type_int,
            "logon_type_label": label,
            "logon_id": _data_str(event, "TargetLogonId"),
            "source_ip": _data_str(event, "IpAddress"),
            "workstation": _data_str(event, "WorkstationName"),
            "process": _data_str(event, "ProcessName"),
            "auth_package": _data_str(event, "AuthenticationPackageName"),
        })
    return {"logons": logons, "logon_count": len(logons), "by_type": by_type}


def parse_logon_failure_reasons(events: Any) -> dict[str, Any]:
    """Classifica falhas de logon por código de substatus (4625).

    Filtra eventos 4625 e classifica cada falha pelo ``SubStatus``
    (senha incorreta, usuário inexistente, conta bloqueada,
    desabilitada, expirada...). Devolve a contagem por motivo e as
    falhas com conta, origem e código.
    """
    loaded = _load_events(events, "os eventos de segurança")
    failures: list[dict[str, Any]] = []
    by_reason: dict[str, int] = {}
    for event in _filter(loaded, {4625}):
        substatus = _data_str(event, "SubStatus") or ""
        reason = _SUBSTATUS.get(substatus.lower(), f"substatus {substatus}" if substatus else "desconhecido")
        by_reason[reason] = by_reason.get(reason, 0) + 1
        failures.append({
            "time_created": event["time_created"],
            "computer": event["computer"],
            "account": _data_str(event, "TargetUserName"),
            "domain": _data_str(event, "TargetDomainName"),
            "logon_type": _data_str(event, "LogonType"),
            "status": _data_str(event, "Status"),
            "substatus": substatus,
            "reason": reason,
            "source_ip": _data_str(event, "IpAddress"),
            "workstation": _data_str(event, "WorkstationName"),
            "auth_package": _data_str(event, "AuthenticationPackageName"),
        })
    return {
        "failures": failures,
        "failure_count": len(failures),
        "by_reason": by_reason,
    }


def parse_privilege_use_events(events: Any) -> dict[str, Any]:
    """Lista uso de privilégios sensíveis (4672, 4673, 4674).

    4672 marca logon com privilégios especiais (admin), 4673 é
    chamada a serviço privilegiado e 4674 é operação sobre objeto
    privilegiado. Devolve os eventos com conta, privilégios e
    processo.
    """
    loaded = _load_events(events, "os eventos de segurança")
    found: list[dict[str, Any]] = []
    by_event: dict[str, int] = {}
    for event in _filter(loaded, {4672, 4673, 4674}):
        label = {4672: "privilégios especiais", 4673: "serviço privilegiado",
                 4674: "operação privilegiada"}.get(event["event_id"], str(event["event_id"]))
        by_event[label] = by_event.get(label, 0) + 1
        privileges = _data_str(event, "PrivilegeList")
        found.append({
            "event_id": event["event_id"],
            "kind": label,
            "time_created": event["time_created"],
            "computer": event["computer"],
            "account": _data_str(event, "SubjectUserName"),
            "domain": _data_str(event, "SubjectDomainName"),
            "privileges": [p.strip() for p in privileges.split()] if privileges else [],
            "process": _data_str(event, "ProcessName"),
            "service": _data_str(event, "Service"),
            "object": _data_str(event, "ObjectName", "ObjectServer"),
        })
    return {"events": found, "event_count": len(found), "by_event": by_event}


def parse_process_creation_events(events: Any) -> dict[str, Any]:
    """Lista criações de processo com linha de comando e pai (4688).

    Filtra eventos 4688 e devolve processo criado, linha de comando,
    processo pai, conta e caminho do executável. A linha de comando
    pode conter dados sensíveis do próprio host — o módulo só a
    normaliza, sem transmiti-la.
    """
    loaded = _load_events(events, "os eventos de segurança")
    processes: list[dict[str, Any]] = []
    for event in _filter(loaded, {4688}):
        processes.append({
            "time_created": event["time_created"],
            "computer": event["computer"],
            "account": _data_str(event, "SubjectUserName"),
            "domain": _data_str(event, "SubjectDomainName"),
            "new_process_name": _data_str(event, "NewProcessName"),
            "new_process_id": _data_str(event, "NewProcessId"),
            "command_line": _data_str(event, "CommandLine"),
            "parent_process_name": _data_str(event, "ParentProcessName"),
            "creator_process_id": _data_str(event, "CreatorProcessId"),
            "token_elevation": _data_str(event, "TokenElevationType"),
            "mandatory_label": _data_str(event, "MandatoryLabel"),
        })
    return {"processes": processes, "process_count": len(processes)}


def parse_scheduled_task_history(events: Any) -> dict[str, Any]:
    """Reconstrói histórico de execução de tarefas agendadas.

    Filtra eventos do TaskScheduler: 106 (registrada), 129 (criada),
    140 (atualizada), 141 (deletada), 200 (ação executada) e 201
    (ação concluída). Devolve as tarefas com nome, ação e resultado.
    """
    loaded = _load_events(events, "os eventos do agendador")
    labels = {
        106: "registrada", 129: "criada", 140: "atualizada",
        141: "deletada", 200: "ação executada", 201: "ação concluída",
    }
    history: list[dict[str, Any]] = []
    by_action: dict[str, int] = {}
    for event in _filter(loaded, set(labels)):
        label = labels[event["event_id"]]
        by_action[label] = by_action.get(label, 0) + 1
        history.append({
            "event_id": event["event_id"],
            "action": label,
            "time_created": event["time_created"],
            "computer": event["computer"],
            "task_name": _data_str(event, "TaskName"),
            "task_path": _data_str(event, "TaskPath"),
            "action_name": _data_str(event, "ActionName"),
            "result_code": _data_str(event, "ResultCode"),
            "user": _data_str(event, "User"),
        })
    return {"history": history, "event_count": len(history), "by_action": by_action}


def parse_service_state_events(events: Any) -> dict[str, Any]:
    """Lista mudanças de estado de serviços.

    Filtra eventos do System: 7036 (mudança de estado), 7040 (tipo
    de inicialização alterado) e 7045 (serviço instalado). Devolve
    serviço, estado anterior/novo e conta de serviço.
    """
    loaded = _load_events(events, "os eventos do sistema")
    labels = {7036: "mudança de estado", 7040: "inicialização alterada",
              7045: "serviço instalado"}
    found: list[dict[str, Any]] = []
    by_event: dict[str, int] = {}
    for event in _filter(loaded, set(labels)):
        label = labels[event["event_id"]]
        by_event[label] = by_event.get(label, 0) + 1
        found.append({
            "event_id": event["event_id"],
            "kind": label,
            "time_created": event["time_created"],
            "computer": event["computer"],
            "service_name": _data_str(event, "param1", "ServiceName"),
            "state": _data_str(event, "param2", "State"),
            "start_type": _data_str(event, "StartType"),
            "service_file": _data_str(event, "ServiceFileName", "ImagePath"),
            "account": _data_str(event, "AccountName"),
        })
    return {"events": found, "event_count": len(found), "by_event": by_event}


def parse_defender_detections(events: Any) -> dict[str, Any]:
    """Extrai detecções do Defender com nome da ameaça, severidade e ação.

    Filtra eventos do Defender: 1006/1116 (malware detectado) e
    1007/1117 (ação executada). Devolve ameaça, severidade (1–5),
    ação, caminho e usuário.
    """
    loaded = _load_events(events, "os eventos do Defender")
    labels = {1006: "malware detectado", 1007: "ação executada",
              1116: "malware detectado", 1117: "ação executada"}
    detections: list[dict[str, Any]] = []
    by_severity: dict[str, int] = {}
    for event in _filter(loaded, set(labels)):
        severity_raw = _data_str(event, "SeverityID", "Severity")
        severity = _DEFENDER_SEVERITY.get(severity_raw, severity_raw) if severity_raw else None
        if severity:
            by_severity[str(severity)] = by_severity.get(str(severity), 0) + 1
        detections.append({
            "event_id": event["event_id"],
            "kind": labels[event["event_id"]],
            "time_created": event["time_created"],
            "computer": event["computer"],
            "threat_name": _data_str(event, "ThreatName"),
            "threat_id": _data_str(event, "ThreatID"),
            "severity": severity,
            "action": _data_str(event, "ActionName", "Action"),
            "path": _data_str(event, "Path"),
            "user": _data_str(event, "User"),
            "detection_id": _data_str(event, "DetectionID"),
        })
    return {
        "detections": detections,
        "detection_count": len(detections),
        "by_severity": by_severity,
    }


def parse_windows_update_events(events: Any) -> dict[str, Any]:
    """Lista eventos de instalação de atualização do Windows.

    Filtra eventos do canal Setup: 19 (instalação iniciada), 20
    (instalação concluída), 21 (instalação falhou) e 43 (pacote
    instalado). Devolve o pacote, o resultado e o erro, quando há.
    """
    loaded = _load_events(events, "os eventos do Windows Update")
    labels = {19: "instalação iniciada", 20: "instalação concluída",
              21: "instalação falhou", 43: "pacote instalado"}
    found: list[dict[str, Any]] = []
    by_event: dict[str, int] = {}
    for event in _filter(loaded, set(labels)):
        # O ID 21 também existe no Terminal Services; só vale o canal Setup.
        channel = (event["channel"] or "").lower()
        if channel and "setup" not in channel:
            continue
        label = labels[event["event_id"]]
        by_event[label] = by_event.get(label, 0) + 1
        found.append({
            "event_id": event["event_id"],
            "kind": label,
            "time_created": event["time_created"],
            "computer": event["computer"],
            "package": _data_str(event, "PackageName", "UpdateTitle"),
            "result": _data_str(event, "Result"),
            "error": _data_str(event, "ErrorCode", "Error"),
        })
    return {"events": found, "event_count": len(found), "by_event": by_event}


def parse_usb_plug_events(events: Any) -> dict[str, Any]:
    """Lista conexões/desconexões USB com dispositivo.

    Filtra eventos de PnP: 20001 (dispositivo instalado), 20003
    (driver instalado) e 2100 (dispositivo conectado/desconectado).
    Devolve o dispositivo, a classe e a ação.
    """
    loaded = _load_events(events, "os eventos USB")
    labels = {20001: "dispositivo instalado", 20003: "driver instalado",
              2100: "dispositivo conectado/desconectado"}
    found: list[dict[str, Any]] = []
    by_event: dict[str, int] = {}
    for event in _filter(loaded, set(labels)):
        label = labels[event["event_id"]]
        by_event[label] = by_event.get(label, 0) + 1
        found.append({
            "event_id": event["event_id"],
            "kind": label,
            "time_created": event["time_created"],
            "computer": event["computer"],
            "device": _data_str(event, "DeviceInstanceId", "DeviceId", "DeviceDescription"),
            "description": _data_str(event, "DeviceDescription"),
            "class": _data_str(event, "ClassGuid", "DeviceClass"),
            "driver": _data_str(event, "DriverName"),
        })
    return {"events": found, "event_count": len(found), "by_event": by_event}


def parse_rdp_connection_events(events: Any) -> dict[str, Any]:
    """Lista eventos de conexão RDP com usuário e IP de origem.

    Filtra eventos de Terminal Services: 1149 (autenticação RDP),
    21 (logon), 22 (shell iniciado), 23 (desconexão), 24 (sessão
    desconectada) e 25 (reconexão). Devolve usuário, IP de origem e
    estado da sessão.
    """
    loaded = _load_events(events, "os eventos RDP")
    labels = {
        1149: "autenticação RDP", 21: "logon de sessão",
        22: "shell iniciado", 23: "desconexão",
        24: "sessão desconectada", 25: "reconexão",
    }
    found: list[dict[str, Any]] = []
    by_event: dict[str, int] = {}
    for event in _filter(loaded, set(labels)):
        label = labels[event["event_id"]]
        by_event[label] = by_event.get(label, 0) + 1
        found.append({
            "event_id": event["event_id"],
            "kind": label,
            "time_created": event["time_created"],
            "computer": event["computer"],
            "user": _data_str(event, "User", "TargetUserName"),
            "domain": _data_str(event, "Domain"),
            "source_ip": _data_str(event, "Address", "IpAddress"),
            "session_id": _data_str(event, "SessionID"),
            "session_name": _data_str(event, "SessionName"),
        })
    return {"events": found, "event_count": len(found), "by_event": by_event}


# ---------------------------------------------------------------------------
# Rede local e arquivos de configuração


def parse_hosts_file(text: str) -> dict[str, Any]:
    """Lista entradas do arquivo hosts com comentários.

    Interpreta o ``hosts`` do Windows (``IP nome [apelidos] [# comentário]``).
    Comentários de linha inteira e linhas vazias são ignorados; o
    comentário no fim da linha fica em ``comment``.
    """
    text = _require_text(text, "o arquivo hosts")
    entries: list[dict[str, Any]] = []
    for line in _lines(text):
        if "#" in line:
            body, comment = line.split("#", 1)
            comment = comment.strip()
        else:
            body, comment = line, ""
        parts = body.split()
        if len(parts) < 2:
            continue
        entries.append({
            "ip": parts[0],
            "hostnames": parts[1:],
            "comment": comment or None,
        })
    return {"entries": entries, "entry_count": len(entries)}


def parse_dns_cache(text: str) -> dict[str, Any]:
    """Lista entradas do cache DNS do cliente.

    Interpreta a saída de ``ipconfig /displaydns``: blocos com
    ``Record Name``, ``Record Type``, ``Time To Live`` e o registro
    (``A (Host) Record``, ``AAAA``, ``CNAME``...). Devolve nome,
    tipo, TTL e dados.
    """
    text = _require_text(text, "o cache DNS")
    entries: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    record_re = re.compile(r"^(A \(Host\) Record|AAAA.*Record|CNAME Record|MX Record|PTR Record|SRV Record|TXT Record)[\s.]*:\s*(.*)$")
    for line in _lines(text):
        stripped = line.strip()
        if not stripped:
            continue
        match = re.match(r"^Record Name[\s.]*:\s*(.+)$", stripped)
        if match:
            if current is not None:
                entries.append(current)
            current = {"name": match.group(1).strip(), "type": None,
                       "ttl": None, "data": None, "section": None}
            continue
        if current is None:
            continue
        match = re.match(r"^Record Type[\s.]*:\s*(\d+)", stripped)
        if match:
            current["type"] = int(match.group(1))
            continue
        match = re.match(r"^Time To Live[\s.]*:\s*(\d+)", stripped)
        if match:
            current["ttl"] = int(match.group(1))
            continue
        match = re.match(r"^Section[\s.]*:\s*(.+)$", stripped)
        if match:
            current["section"] = match.group(1).strip()
            continue
        match = record_re.match(stripped)
        if match:
            current["data"] = match.group(2).strip()
            current["record_kind"] = match.group(1).strip()
    if current is not None:
        entries.append(current)
    return {"entries": entries, "entry_count": len(entries)}


def parse_arp_cache(text: str) -> dict[str, Any]:
    """Lista entradas do cache ARP exportado.

    Interpreta a saída de ``arp -a``: blocos por interface
    (``Interface: IP --- 0xN``) seguidos de linhas ``IP MAC tipo``.
    Devolve interface, endereço IP, endereço físico e tipo.
    """
    text = _require_text(text, "o cache ARP")
    entries: list[dict[str, Any]] = []
    interface: str | None = None
    for line in _lines(text):
        stripped = line.strip()
        if not stripped:
            continue
        match = re.match(r"^Interface:\s*(\S+)", stripped)
        if match:
            interface = match.group(1)
            continue
        if stripped.startswith("Internet Address"):
            continue
        match = re.match(
            r"^(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-fA-F]{2}(?:-[0-9a-fA-F]{2}){5})\s+(\S+)",
            stripped,
        )
        if match:
            entries.append({
                "interface": interface,
                "ip": match.group(1),
                "mac": match.group(2).lower(),
                "type": match.group(3),
            })
    return {"entries": entries, "entry_count": len(entries)}


def parse_netstat_export(text: str) -> dict[str, Any]:
    """Lista conexões e portas de netstat exportado.

    Interpreta a saída de ``netstat -ano``: linhas ``TCP/UDP
    endereço_local endereço_remoto estado PID`` (UDP não tem
    estado). Devolve protocolo, endereços, estado e PID.
    """
    text = _require_text(text, "o export do netstat")
    connections: list[dict[str, Any]] = []
    for line in _lines(text):
        stripped = line.strip()
        if not stripped or stripped.startswith(("Proto", "Active")):
            continue
        parts = stripped.split()
        if len(parts) < 4 or parts[0] not in ("TCP", "UDP", "TCPv6", "UDPv6"):
            continue
        proto = parts[0]
        if proto.startswith("TCP"):
            if len(parts) < 5:
                continue
            connections.append({
                "protocol": proto,
                "local": parts[1],
                "remote": parts[2],
                "state": parts[3],
                "pid": int(parts[4]) if parts[4].isdigit() else None,
            })
        else:
            connections.append({
                "protocol": proto,
                "local": parts[1],
                "remote": parts[2],
                "state": None,
                "pid": int(parts[3]) if parts[3].isdigit() else None,
            })
    listening = [c for c in connections if c["state"] == "LISTENING"]
    return {
        "connections": connections,
        "connection_count": len(connections),
        "listening_count": len(listening),
    }


def parse_route_table(text: str) -> dict[str, Any]:
    """Lista tabela de rotas exportada.

    Interpreta a saída de ``route print``: seção ``Active Routes``
    com linhas ``destino máscara gateway interface métrica``.
    Devolve as rotas ativas e a rota padrão, quando houver.
    """
    text = _require_text(text, "a tabela de rotas")
    routes: list[dict[str, Any]] = []
    in_routes = False
    for line in _lines(text):
        stripped = line.strip()
        if stripped.startswith("Active Routes"):
            in_routes = True
            continue
        if stripped.startswith(("Persistent Routes", "IPv6 Route Table")):
            in_routes = False
        if not in_routes or not stripped:
            continue
        if stripped.startswith("Network Destination"):
            continue
        parts = stripped.split()
        if len(parts) != 5:
            continue
        try:
            metric = int(parts[4])
        except ValueError:
            continue
        routes.append({
            "destination": parts[0],
            "netmask": parts[1],
            "gateway": parts[2],
            "interface": parts[3],
            "metric": metric,
            "is_default": parts[0] == "0.0.0.0" and parts[1] == "0.0.0.0",
        })
    return {
        "routes": routes,
        "route_count": len(routes),
        "default_gateway": next(
            (r["gateway"] for r in routes if r["is_default"]), None
        ),
    }


def parse_firewall_rules(text: str) -> dict[str, Any]:
    """Lista regras de firewall com ação, perfil e programa.

    Interpreta a saída de ``netsh advfirewall firewall show rule
    name=all``: blocos ``chave: valor`` separados por linhas em
    branco, com ``Rule Name``, ``Enabled``, ``Direction``,
    ``Profiles``, ``Action``, ``Program`` e ``LocalPort``.
    """
    text = _require_text(text, "as regras de firewall")
    rules: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    for line in _lines(text):
        stripped = line.strip()
        if not stripped:
            if current is not None:
                rules.append(current)
                current = None
            continue
        match = re.match(r"^([^:]+):\s*(.*)$", stripped)
        if not match:
            continue
        key = match.group(1).strip().lower()
        value = match.group(2).strip()
        if key == "rule name":
            if current is not None:
                rules.append(current)
            current = {"name": value}
            continue
        if current is None:
            current = {}
        if key == "enabled":
            current["enabled"] = value.lower() == "yes"
        elif key == "direction":
            current["direction"] = value
        elif key == "profiles":
            current["profiles"] = [p.strip() for p in value.split(",") if p.strip()]
        elif key == "action":
            current["action"] = value
        elif key == "program":
            current["program"] = value
        elif key == "localport":
            current["local_port"] = value
        elif key == "remoteport":
            current["remote_port"] = value
        elif key == "protocol":
            current["protocol"] = value
        elif key == "localip":
            current["local_ip"] = value
        elif key == "remoteip":
            current["remote_ip"] = value
        else:
            current[key.replace(" ", "_")] = value
    if current is not None:
        rules.append(current)
    return {"rules": rules, "rule_count": len(rules)}


def parse_smb_shares(text: str) -> dict[str, Any]:
    """Lista compartilhamentos SMB com caminho e permissões.

    Interpreta a saída de ``net share``: tabela com ``Share name``,
    ``Resource`` e ``Remark``. O total final (``The command completed
    successfully.``) é ignorado.
    """
    text = _require_text(text, "os compartilhamentos SMB")
    shares: list[dict[str, Any]] = []
    for line in _lines(text):
        stripped = line.rstrip()
        if not stripped.strip():
            continue
        if stripped.strip().startswith(("Share name", "---", "The command")):
            continue
        match = re.match(r"^(\S+)\s+(\S+)\s*(.*)$", stripped)
        if not match:
            continue
        shares.append({
            "name": match.group(1),
            "resource": match.group(2),
            "remark": match.group(3).strip() or None,
        })
    return {"shares": shares, "share_count": len(shares)}


def parse_mapped_drives(text: str) -> dict[str, Any]:
    """Lista unidades de rede mapeadas por usuário.

    Aceita a saída de ``net use`` (tabela ``Status Local Remote
    Network``) e exports de registro da chave ``Network`` (linhas
    ``Letra: \\\\servidor\\compartilhamento``). Devolve letra,
    caminho remoto e status.
    """
    text = _require_text(text, "as unidades mapeadas")
    drives: list[dict[str, Any]] = []
    for line in _lines(text):
        stripped = line.strip()
        if not stripped or stripped.startswith(("Status", "---", "The command")):
            continue
        match = re.match(
            r"^(OK|Disconnected|Unavailable|Paused)?\s*([A-Z]:)\s+(\\\\\S+)\s*(.*)$",
            stripped,
        )
        if match:
            drives.append({
                "letter": match.group(2),
                "remote": match.group(3),
                "status": (match.group(1) or "OK").strip(),
                "network": (match.group(4) or "").strip() or None,
            })
            continue
        match = re.match(r"^([A-Z]):\s+(\\\\\S+)\s*$", stripped)
        if match:
            drives.append({
                "letter": match.group(1) + ":",
                "remote": match.group(2),
                "status": None,
                "network": None,
            })
    return {"drives": drives, "drive_count": len(drives)}


def parse_proxy_pac(text: str) -> dict[str, Any]:
    """Lista configuração de proxy e PAC.

    Interpreta um export de registro (``.reg``) da chave
    ``Internet Settings``: ``ProxyEnable``, ``ProxyServer``,
    ``ProxyOverride``, ``AutoConfigURL`` e ``AutoDetect``. Também
    aceita linhas simples ``chave=valor``.
    """
    text = _require_text(text, "a configuração de proxy")
    settings: dict[str, Any] = {}
    for line in _lines(text):
        stripped = line.strip()
        if not stripped or stripped.startswith(("[", ";")):
            continue
        match = re.match(r'^"([^"]+)"\s*=\s*(.+)$', stripped)
        if match:
            key, raw = match.group(1), match.group(2).strip()
            dword = re.match(r"^dword:([0-9a-fA-F]+)$", raw)
            if dword:
                settings[key] = int(dword.group(1), 16)
            elif raw.startswith('"') and raw.endswith('"'):
                settings[key] = raw[1:-1]
            else:
                settings[key] = raw
            continue
        if "=" in stripped:
            key, value = stripped.split("=", 1)
            settings[key.strip()] = value.strip()
    enabled = settings.get("ProxyEnable")
    return {
        "proxy_enabled": bool(enabled) if isinstance(enabled, int) else None,
        "proxy_server": settings.get("ProxyServer"),
        "proxy_override": settings.get("ProxyOverride"),
        "auto_config_url": settings.get("AutoConfigURL"),
        "auto_detect": settings.get("AutoDetect"),
        "settings": settings,
    }


def parse_winhttp_proxy(text: str) -> dict[str, Any]:
    """Lista configuração de proxy WinHTTP.

    Interpreta a saída de ``netsh winhttp show proxy``: servidor(es)
    de proxy, lista de bypass e se o acesso é direto. Também aceita
    o formato ``Proxy Server(s) : ...`` em texto simples.
    """
    text = _require_text(text, "a configuração do proxy WinHTTP")
    result: dict[str, Any] = {
        "proxy_server": None,
        "bypass_list": [],
        "direct_access": False,
        "auto_config_url": None,
    }
    for line in _lines(text):
        stripped = line.strip()
        lowered = stripped.lower()
        if "direct access" in lowered and "no proxy" in lowered:
            result["direct_access"] = True
            continue
        match = re.match(r"^Proxy Server\(s\)\s*:\s*(.+)$", stripped, re.IGNORECASE)
        if match:
            result["proxy_server"] = match.group(1).strip()
            continue
        match = re.match(r"^Bypass List\s*:\s*(.+)$", stripped, re.IGNORECASE)
        if match:
            raw = match.group(1).strip()
            result["bypass_list"] = [b.strip() for b in raw.split(";") if b.strip()]
            continue
        match = re.match(r"^AutoConfigURL\s*:\s*(.+)$", stripped, re.IGNORECASE)
        if match:
            result["auto_config_url"] = match.group(1).strip()
    return result


def parse_wifi_known_networks(text: str) -> dict[str, Any]:
    """Lista redes Wi-Fi conhecidas com perfil e segurança.

    Interpreta a saída de ``netsh wlan show profiles`` (lista de
    ``All User Profile : SSID``) e, quando presentes, blocos de
    detalhe do perfil (``Authentication``, ``Cipher``, ``Security
    key``). Devolve SSID, autenticação e cifra, quando informados.
    """
    text = _require_text(text, "as redes Wi-Fi conhecidas")
    networks: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None

    def flush() -> None:
        nonlocal current
        if current is not None and not any(n is current for n in networks):
            networks.append(current)
        current = None

    for line in _lines(text):
        stripped = line.strip()
        if not stripped:
            continue
        match = re.match(r"^All User Profile\s*:\s*(.+)$", stripped)
        if match:
            flush()
            current = {"ssid": match.group(1).strip(), "authentication": None,
                       "cipher": None, "security_key": None}
            continue
        match = re.match(r'^Profile\s+"([^"]+)"', stripped)
        if match:
            ssid = match.group(1).strip()
            existing = next((n for n in networks if n["ssid"] == ssid), None)
            if existing is not None:
                flush()
                current = existing
            elif current is None or current.get("ssid") != ssid:
                flush()
                current = {"ssid": ssid, "authentication": None,
                           "cipher": None, "security_key": None}
            continue
        if current is None:
            continue
        match = re.match(r"^Authentication\s*:\s*(.+)$", stripped)
        if match:
            current["authentication"] = match.group(1).strip()
            continue
        match = re.match(r"^Cipher\s*:\s*(.+)$", stripped)
        if match:
            current["cipher"] = match.group(1).strip()
            continue
        match = re.match(r"^Security key\s*:\s*(.+)$", stripped)
        if match:
            current["security_key"] = match.group(1).strip()
    flush()
    return {"networks": networks, "network_count": len(networks)}


def parse_bluetooth_paired_devices(text: str) -> dict[str, Any]:
    """Lista dispositivos Bluetooth pareados.

    Interpreta um export de registro (``.reg``) da chave
    ``BTHPORT\\Parameters\\Devices``: cada subchave é um endereço
    MAC e os valores ``Name`` e ``Class`` descrevem o dispositivo.
    Também aceita linhas simples ``MAC nome``.
    """
    text = _require_text(text, "os dispositivos Bluetooth pareados")
    devices: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    mac_re = re.compile(r"([0-9A-Fa-f]{12})$")
    for line in _lines(text):
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.startswith("["):
            match = mac_re.search(stripped.rstrip("]"))
            if match:
                if current is not None:
                    devices.append(current)
                mac = match.group(1).upper()
                current = {
                    "address": ":".join(mac[i:i + 2] for i in range(0, 12, 2)),
                    "name": None,
                    "class": None,
                }
            else:
                current = None
            continue
        if current is None:
            match = re.match(
                r"^([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5})\s+(.+)$", stripped
            )
            if match:
                devices.append({
                    "address": match.group(1).upper(),
                    "name": match.group(2).strip(),
                    "class": None,
                })
            continue
        match = re.match(r'^"Name"\s*=\s*"([^"]*)"', stripped)
        if match:
            current["name"] = match.group(1)
            continue
        match = re.match(r'^"Class"\s*=\s*dword:([0-9a-fA-F]+)', stripped)
        if match:
            current["class"] = match.group(1)
    if current is not None:
        devices.append(current)
    return {"devices": devices, "device_count": len(devices)}


def parse_pnp_device_inventory(text: str) -> dict[str, Any]:
    """Inventaria dispositivos Plug and Play com IDs.

    Aceita a saída de ``pnputil /enum-devices`` (blocos ``Instance
    ID``, ``Device Description``, ``Class Name``, ``Status``) e
    exports de registro da chave ``Enum`` (subchaves com o ID da
    instância). Devolve ID, descrição, classe e status.
    """
    text = _require_text(text, "o inventário PnP")
    devices: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    for line in _lines(text):
        stripped = line.strip()
        if not stripped:
            if current is not None:
                devices.append(current)
                current = None
            continue
        match = re.match(r"^Instance ID:\s*(.+)$", stripped)
        if match:
            if current is not None:
                devices.append(current)
            current = {"instance_id": match.group(1).strip(), "description": None,
                       "class": None, "status": None}
            continue
        if stripped.startswith("[") and "\\Enum\\" in stripped:
            instance = stripped.rstrip("]").rsplit("\\", 1)[-1]
            if current is not None:
                devices.append(current)
            current = {"instance_id": instance, "description": None,
                       "class": None, "status": None}
            continue
        if current is None:
            continue
        match = re.match(r"^Device Description:\s*(.+)$", stripped)
        if match:
            current["description"] = match.group(1).strip()
            continue
        match = re.match(r"^Class Name:\s*(.+)$", stripped)
        if match:
            current["class"] = match.group(1).strip()
            continue
        match = re.match(r"^Status:\s*(.+)$", stripped)
        if match:
            current["status"] = match.group(1).strip()
            continue
        match = re.match(r'^"DeviceDesc"\s*=\s*"([^"]*)"', stripped)
        if match:
            current["description"] = match.group(1)
            continue
        match = re.match(r'^"Class"\s*=\s*"([^"]*)"', stripped)
        if match:
            current["class"] = match.group(1)
    if current is not None:
        devices.append(current)
    return {"devices": devices, "device_count": len(devices)}


def _parse_driver_blocks(text: str) -> list[dict[str, Any]]:
    """Interpreta blocos de ``pnputil /enum-drivers`` ou tabela ``driverquery``."""
    drivers: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    for line in _lines(text):
        stripped = line.strip()
        if not stripped:
            if current is not None:
                drivers.append(current)
                current = None
            continue
        match = re.match(r"^Published Name:\s*(.+)$", stripped)
        if match:
            if current is not None:
                drivers.append(current)
            current = {"published_name": match.group(1).strip(), "provider": None,
                       "class": None, "version": None, "date": None,
                       "signer": None, "module": None, "display_name": None}
            continue
        if current is None:
            if stripped.startswith(("Module Name", "===", "Published Name")):
                continue
            parts = re.split(r"\s{2,}", stripped)
            if len(parts) >= 3:
                drivers.append({
                    "published_name": None, "provider": None, "class": None,
                    "version": None, "date": parts[-1] if parts else None,
                    "signer": None, "module": parts[0],
                    "display_name": parts[1] if len(parts) > 1 else None,
                })
            continue
        match = re.match(r"^Driver Package Provider:\s*(.+)$", stripped)
        if match:
            current["provider"] = match.group(1).strip()
            continue
        match = re.match(r"^Class:\s*(.+)$", stripped)
        if match:
            current["class"] = match.group(1).strip()
            continue
        match = re.match(r"^Driver Version:\s*(.+)$", stripped)
        if match:
            current["version"] = match.group(1).strip()
            continue
        match = re.match(r"^Driver Date:\s*(.+)$", stripped)
        if match:
            current["date"] = match.group(1).strip()
            continue
        match = re.match(r"^Signer Name:\s*(.+)$", stripped)
        if match:
            current["signer"] = match.group(1).strip()
    if current is not None:
        drivers.append(current)
    return drivers


def parse_driver_inventory(text: str) -> dict[str, Any]:
    """Inventaria drivers instalados com versão e data.

    Aceita a saída de ``pnputil /enum-drivers`` (blocos com
    ``Published Name``, ``Provider``, ``Class``, ``Driver Version``,
    ``Driver Date``) e a tabela de ``driverquery /v``. Devolve os
    drivers com provedor, classe, versão e data.
    """
    text = _require_text(text, "o inventário de drivers")
    drivers = _parse_driver_blocks(text)
    return {"drivers": drivers, "driver_count": len(drivers)}


def parse_driver_signing_status(text: str) -> dict[str, Any]:
    """Verifica assinatura de drivers (WHQL/assinado/não assinado).

    Usa o mesmo inventário de ``pnputil /enum-drivers``: o
    ``Signer Name`` classifica o driver como ``whql`` (assinante
    Microsoft Windows Hardware Compatibility), ``assinado`` (outro
    assinante) ou ``não assinado`` (sem assinante ou ``Not signed``).
    """
    text = _require_text(text, "o status de assinatura dos drivers")
    drivers = _parse_driver_blocks(text)
    results: list[dict[str, Any]] = []
    by_status: dict[str, int] = {}
    for driver in drivers:
        signer = driver.get("signer")
        if not signer or signer.lower() in ("not signed", "unsigned", "none"):
            status = "não assinado"
        elif "microsoft windows hardware compatibility" in signer.lower():
            status = "whql"
        else:
            status = "assinado"
        by_status[status] = by_status.get(status, 0) + 1
        results.append({
            "published_name": driver.get("published_name"),
            "module": driver.get("module"),
            "provider": driver.get("provider"),
            "version": driver.get("version"),
            "signer": signer,
            "signing_status": status,
        })
    return {
        "drivers": results,
        "driver_count": len(results),
        "by_status": by_status,
    }


__all__ = [
    "parse_evtx_channel_config",
    "parse_security_logon_types",
    "parse_logon_failure_reasons",
    "parse_privilege_use_events",
    "parse_process_creation_events",
    "parse_scheduled_task_history",
    "parse_service_state_events",
    "parse_defender_detections",
    "parse_windows_update_events",
    "parse_usb_plug_events",
    "parse_rdp_connection_events",
    "parse_hosts_file",
    "parse_dns_cache",
    "parse_arp_cache",
    "parse_netstat_export",
    "parse_route_table",
    "parse_firewall_rules",
    "parse_smb_shares",
    "parse_mapped_drives",
    "parse_proxy_pac",
    "parse_winhttp_proxy",
    "parse_wifi_known_networks",
    "parse_bluetooth_paired_devices",
    "parse_pnp_device_inventory",
    "parse_driver_inventory",
    "parse_driver_signing_status",
]
