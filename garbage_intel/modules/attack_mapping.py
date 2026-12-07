"""Mapeamento para MITRE ATT&CK — lote E01, grupo E (malware e engenharia reversa).

Funções offline e somente leitura que mapeiam APIs importadas,
strings, chaves de registro, caminhos e outros artefatos já
extraídos de um binário para técnicas e táticas do MITRE ATT&CK,
com foco em persistência, acesso a credenciais, movimento lateral,
exfiltração, descoberta, escalação de privilégio e evasão de defesa.

Nada aqui executa código, acessa o sistema ou a rede: todas as
funções trabalham sobre listas e registros fornecidos pelo
operador. Os resultados são indicadores — nunca provas definitivas
de comportamento malicioso: muitas dessas APIs e strings também
aparecem em software legítimo.

Limitação LGPD: caminhos, nomes de usuário e registros podem ser
dados pessoais. As funções tratam apenas o material que o
operador forneceu no âmbito de uma investigação legítima; nada
aqui faz doxxing e nenhum dado restrito é acessado. Os testes
usam apenas fixtures sintéticas inventadas.
"""

from __future__ import annotations

import re
from typing import Any

from ..errors import ValidationError

__all__ = [
    "map_apis_to_attack",
    "map_strings_to_attack",
    "detect_persistence_registry",
    "detect_persistence_scheduled_task",
    "detect_persistence_service",
    "detect_persistence_startup_folder",
    "detect_persistence_wmi",
    "detect_persistence_com_hijack",
    "detect_dll_hijacking_markers",
    "detect_appinit_dlls",
    "detect_credential_access_markers",
    "detect_browser_credential_theft",
    "detect_keylogging_markers",
    "detect_screenshot_markers",
    "detect_clipboard_theft_markers",
    "detect_lateral_movement_markers",
    "detect_data_exfiltration_markers",
    "detect_discovery_markers",
    "detect_privilege_escalation_markers",
    "detect_defense_evasion_summary",
]

# (técnica, nome, tática) por API importada (nomes em minúsculas).
_API_ATTACK: dict[str, tuple[str, str, str]] = {
    "virtualallocex": ("T1055", "Process Injection", "Defense Evasion"),
    "writeprocessmemory": ("T1055", "Process Injection", "Defense Evasion"),
    "createremotethread": ("T1055", "Process Injection", "Defense Evasion"),
    "createremotethreadex": ("T1055", "Process Injection", "Defense Evasion"),
    "ntcreateprocess": ("T1055", "Process Injection", "Defense Evasion"),
    "queueuserapc": ("T1055.004", "Asynchronous Procedure Call", "Defense Evasion"),
    "setwindowshookex": ("T1056.001", "Keylogging", "Collection"),
    "getasynckeystate": ("T1056.001", "Keylogging", "Collection"),
    "getkeystate": ("T1056.001", "Keylogging", "Collection"),
    "regsetvalueex": ("T1547.001", "Registry Run Keys / Startup Folder", "Persistence"),
    "regcreatekeyex": ("T1547.001", "Registry Run Keys / Startup Folder", "Persistence"),
    "createservice": ("T1543.003", "Windows Service", "Persistence"),
    "openscmanager": ("T1543.003", "Windows Service", "Persistence"),
    "startservice": ("T1543.003", "Windows Service", "Persistence"),
    "schtasks": ("T1053.005", "Scheduled Task", "Persistence"),
    "createtask": ("T1053.005", "Scheduled Task", "Persistence"),
    "openprocesstoken": ("T1134", "Access Token Manipulation", "Privilege Escalation"),
    "adjusttokenprivileges": ("T1134", "Access Token Manipulation", "Privilege Escalation"),
    "duplicatetokenex": ("T1134", "Access Token Manipulation", "Privilege Escalation"),
    "impersonateloggedonuser": ("T1134", "Access Token Manipulation", "Privilege Escalation"),
    "lsasetcsecret": ("T1003", "OS Credential Dumping", "Credential Access"),
    "samconnect": ("T1003.002", "Security Account Manager", "Credential Access"),
    "cryptunprotectdata": ("T1555", "Credentials from Password Stores", "Credential Access"),
    "cryptprotectdata": ("T1555", "Credentials from Password Stores", "Credential Access"),
    "getclipboarddata": ("T1115", "Clipboard Data", "Collection"),
    "openclipboard": ("T1115", "Clipboard Data", "Collection"),
    "bitblt": ("T1113", "Screen Capture", "Collection"),
    "getdc": ("T1113", "Screen Capture", "Collection"),
    "getforegroundwindow": ("T1113", "Screen Capture", "Collection"),
    "isdebuggerpresent": ("T1622", "Debugger Evasion", "Defense Evasion"),
    "checkremotedebuggerpresent": ("T1622", "Debugger Evasion", "Defense Evasion"),
    "ntqueryinformationprocess": ("T1622", "Debugger Evasion", "Defense Evasion"),
    "get tickcount": ("T1497", "Virtualization/Sandbox Evasion", "Defense Evasion"),
    "sleep": ("T1497", "Virtualization/Sandbox Evasion", "Defense Evasion"),
    "ntquerySysteminformation": ("T1497", "Virtualization/Sandbox Evasion", "Defense Evasion"),
    "createfilew": ("T1005", "Data from Local System", "Collection"),
    "findfirstfile": ("T1083", "File and Directory Discovery", "Discovery"),
    "netshareenum": ("T1135", "Network Share Discovery", "Discovery"),
    "netuserenum": ("T1087.001", "Local Account", "Discovery"),
    "netlocalgroupenum": ("T1069.001", "Local Groups", "Discovery"),
    "getadaptersinfo": ("T1016", "System Network Configuration Discovery", "Discovery"),
    "socket": ("T1071", "Application Layer Protocol", "Command and Control"),
    "connect": ("T1071", "Application Layer Protocol", "Command and Control"),
    "internetopen": ("T1105", "Ingress Tool Transfer", "Command and Control"),
    "urldownloadtofile": ("T1105", "Ingress Tool Transfer", "Command and Control"),
    "winexec": ("T1059.003", "Windows Command Shell", "Execution"),
    "createprocess": ("T1059.003", "Windows Command Shell", "Execution"),
    "shellexecute": ("T1059.003", "Windows Command Shell", "Execution"),
    "loadlibrary": ("T1574.002", "DLL Side-Loading", "Defense Evasion"),
    "getprocaddress": ("T1106", "Native API", "Execution"),
    "virtualprotect": ("T1055", "Process Injection", "Defense Evasion"),
    "ntunmapviewofsection": ("T1055.002", "Portable Executable Injection", "Defense Evasion"),
    "rtlcreateuserthread": ("T1055", "Process Injection", "Defense Evasion"),
    "setthreadcontext": ("T1055.003", "Thread Execution Hijacking", "Defense Evasion"),
    "wsastartup": ("T1071", "Application Layer Protocol", "Command and Control"),
    "dnsquery": ("T1071.004", "DNS", "Command and Control"),
    "cryptencrypt": ("T1027", "Obfuscated Files or Information", "Defense Evasion"),
    "cryptdecrypt": ("T1027", "Obfuscated Files or Information", "Defense Evasion"),
    "deletefile": ("T1070.004", "File Deletion", "Defense Evasion"),
    "cleareventlog": ("T1070.001", "Clear Windows Event Logs", "Defense Evasion"),
    "terminateservice": ("T1489", "Service Stop", "Impact"),
    "shutdownsystem": ("T1529", "System Shutdown/Reboot", "Impact"),
    "setuac": ("T1548.002", "Bypass User Account Control", "Privilege Escalation"),
    "cmstp": ("T1548.002", "Bypass User Account Control", "Privilege Escalation"),
}

# (técnica, nome, tática) por padrão de string (regex, case-insensitive).
_STRING_ATTACK: list[tuple[str, str, str, str]] = [
    (r"mimikatz|sekurlsa|lsass\.exe", "T1003.001", "LSASS Memory", "Credential Access"),
    (r"ntds\.dit|vssadmin.*shadow|ntdsutil", "T1003.003", "NTDS", "Credential Access"),
    (r"dpapi|masterkey|vaultcli", "T1555", "Credentials from Password Stores", "Credential Access"),
    (r"login data|key4\.db|logins\.json|web data", "T1555.003", "Credentials from Web Browsers", "Credential Access"),
    (r"psexec|psexesvc|wmic.*process call create", "T1021.002", "SMB/Windows Admin Shares", "Lateral Movement"),
    (r"\\admin\$|\\c\$|net use \\\\ ", "T1021.002", "SMB/Windows Admin Shares", "Lateral Movement"),
    (r"mstsc|remote desktop|rdp", "T1021.001", "Remote Desktop Protocol", "Lateral Movement"),
    (r"invoke-mimikatz|invoke-bloodhound|bloodhound", "T1003.001", "LSASS Memory", "Credential Access"),
    (r"runonce|\\run\\|currentversion\\run", "T1547.001", "Registry Run Keys / Startup Folder", "Persistence"),
    (r"winlogon.*shell|userinit", "T1547.004", "Winlogon Helper DLL", "Persistence"),
    (r"image file execution options|ifeo", "T1546.012", "Image File Execution Options Injection", "Persistence"),
    (r"appinit_dlls", "T1546.010", "AppInit DLLs", "Persistence"),
    (r"__eventfilter|__eventconsumer|wmi.*subscription", "T1546.003", "Windows Management Instrumentation Event Subscription", "Persistence"),
    (r"sc create|create service|sc\.exe.*create", "T1543.003", "Windows Service", "Persistence"),
    (r"schtasks.*create|scheduled task", "T1053.005", "Scheduled Task", "Persistence"),
    (r"startup.*\.lnk|\\start menu\\programs\\startup", "T1547.001", "Registry Run Keys / Startup Folder", "Persistence"),
    (r"clsid.*inprocserver32|treatas|com.*hijack", "T1546.015", "Component Object Model Hijacking", "Persistence"),
    (r"getasynckeystate|setwindowshookex", "T1056.001", "Keylogging", "Collection"),
    (r"bitblt|printwindow|getdc", "T1113", "Screen Capture", "Collection"),
    (r"getclipboarddata|openclipboard", "T1115", "Clipboard Data", "Collection"),
    (r"pastebin|hastebin|ghostbin|0x0\.st", "T1048.003", "Exfiltration Over Unencrypted Non-C2 Protocol", "Exfiltration"),
    (r"upload.*http|multipart/form-data", "T1048", "Exfiltration Over Alternative Protocol", "Exfiltration"),
    (r"whoami|net user|net group|net localgroup|qwinsta|query session", "T1033", "System Owner/User Discovery", "Discovery"),
    (r"ipconfig|arp -a|netstat|nbtstat|nltest", "T1016", "System Network Configuration Discovery", "Discovery"),
    (r"uac.*bypass|fodhelper|eventvwr|msconfig.*bypass", "T1548.002", "Bypass User Account Control", "Privilege Escalation"),
    (r"token.*impersonat|duplicatetoken|seDebugPrivilege", "T1134", "Access Token Manipulation", "Privilege Escalation"),
    (r"isdebuggerpresent|checkremotedebuggerpresent|ntglobalflag", "T1622", "Debugger Evasion", "Defense Evasion"),
    (r"sleep.*\d{4,}|gettickcount", "T1497", "Virtualization/Sandbox Evasion", "Defense Evasion"),
    (r"vmware|virtualbox|vbox|qemu|sandbox", "T1497", "Virtualization/Sandbox Evasion", "Defense Evasion"),
    (r"disable.*defender|set-mppreference|add-mppreference.*exclusion|amsi.*bypass", "T1562.001", "Impair Defenses: Disable or Modify Tools", "Defense Evasion"),
    (r"clear.*eventlog|wevtutil.*cl", "T1070.001", "Clear Windows Event Logs", "Defense Evasion"),
    (r"certutil.*-decode|bitsadmin|mshta|rundll32|regsvr32", "T1218", "System Binary Proxy Execution", "Defense Evasion"),
    (r"reflective.*load|manual.*map|process.*hollow", "T1055.012", "Process Hollowing", "Defense Evasion"),
    (r"sekurlsa::logonpasswords|vault::cred|lsadump", "T1003", "OS Credential Dumping", "Credential Access"),
]

_EVASION_TECHNIQUES = {
    "T1027", "T1027.001", "T1027.002", "T1027.003", "T1027.004", "T1027.005",
    "T1055", "T1055.001", "T1055.002", "T1055.003", "T1055.004", "T1055.012",
    "T1070", "T1070.001", "T1070.004", "T1070.006",
    "T1140", "T1218", "T1497", "T1497.001", "T1497.002", "T1497.003",
    "T1562", "T1562.001", "T1562.002", "T1562.004", "T1562.006",
    "T1564", "T1564.001", "T1564.003", "T1574.002", "T1622", "T1620",
    "T1036", "T1036.005", "T1112", "T1202", "T1553.002",
}


def _require_str_list(value: Any, name: str) -> list[str]:
    """Valida uma lista de strings não vazias."""
    if not isinstance(value, (list, tuple)):
        raise ValidationError(f"{name} deve ser uma lista de strings")
    out: list[str] = []
    for item in value:
        if not isinstance(item, str) or not item.strip():
            raise ValidationError(f"{name} deve conter só strings não vazias")
        out.append(item)
    return out


def _text_of(item: Any) -> str:
    """Extrai o texto pesquisável de uma string ou de um registro."""
    if isinstance(item, str):
        return item
    if isinstance(item, dict):
        parts = [str(v) for v in item.values() if v is not None]
        return " ".join(parts)
    raise ValidationError("itens devem ser strings ou dicionários")


def _require_items(value: Any, name: str) -> list[Any]:
    """Valida uma lista de itens (strings ou dicionários)."""
    if not isinstance(value, (list, tuple)):
        raise ValidationError(f"{name} deve ser uma lista")
    return list(value)


def _technique_entry(technique_id: str, name: str, tactic: str, evidence: list[str]) -> dict[str, Any]:
    """Monta um registro de técnica com as evidências encontradas."""
    return {
        "technique_id": technique_id,
        "technique": name,
        "tactic": tactic,
        "evidence": sorted(set(evidence)),
        "count": len(set(evidence)),
    }


def map_apis_to_attack(apis: list[str]) -> dict[str, Any]:
    """Mapeia APIs importadas para técnicas MITRE ATT&CK.

    Recebe nomes de APIs (ex.: ``VirtualAllocEx``, ``CreateRemoteThread``)
    e devolve as técnicas correspondentes, agrupadas por tática, com as
    APIs que serviram de evidência para cada uma.
    """
    names = _require_str_list(apis, "apis")
    by_tech: dict[str, dict[str, Any]] = {}
    unmatched: list[str] = []
    for api in names:
        key = api.strip().lower().rstrip("aw")
        hit = _API_ATTACK.get(key) or _API_ATTACK.get(api.strip().lower())
        if hit is None:
            unmatched.append(api)
            continue
        tech_id, name, tactic = hit
        entry = by_tech.setdefault(tech_id, _technique_entry(tech_id, name, tactic, []))
        entry["evidence"].append(api)
        entry["count"] = len(set(entry["evidence"]))
    techniques = sorted(by_tech.values(), key=lambda t: t["technique_id"])
    tactics = sorted({t["tactic"] for t in techniques})
    return {
        "techniques": techniques,
        "tactics": tactics,
        "total_apis": len(names),
        "matched_apis": len(names) - len(unmatched),
        "unmatched_apis": unmatched,
    }


def map_strings_to_attack(strings: list[str]) -> dict[str, Any]:
    """Mapeia strings do binário para técnicas MITRE ATT&CK.

    Recebe strings extraídas do binário e casa cada uma contra
    padrões conhecidos (nomes de ferramentas, caminhos, comandos e
    chaves de registro) associados a técnicas ATT&CK.
    """
    items = _require_str_list(strings, "strings")
    by_tech: dict[str, dict[str, Any]] = {}
    unmatched: list[str] = []
    compiled = [(re.compile(p, re.IGNORECASE), tid, name, tac) for p, tid, name, tac in _STRING_ATTACK]
    for text in items:
        found = False
        for pattern, tech_id, name, tactic in compiled:
            if pattern.search(text):
                found = True
                entry = by_tech.setdefault(tech_id, _technique_entry(tech_id, name, tactic, []))
                entry["evidence"].append(text)
                entry["count"] = len(set(entry["evidence"]))
        if not found:
            unmatched.append(text)
    techniques = sorted(by_tech.values(), key=lambda t: t["technique_id"])
    tactics = sorted({t["tactic"] for t in techniques})
    return {
        "techniques": techniques,
        "tactics": tactics,
        "total_strings": len(items),
        "matched_strings": len(items) - len(unmatched),
        "unmatched_strings": unmatched,
    }


def _scan_items(items: list[Any], rules: list[tuple[str, str, str]]) -> list[dict[str, Any]]:
    """Casa itens contra regras (regex, técnica, descrição) e devolve achados."""
    findings: list[dict[str, Any]] = []
    compiled = [(re.compile(p, re.IGNORECASE), tid, desc) for p, tid, desc in rules]
    for item in items:
        text = _text_of(item)
        for pattern, tech_id, desc in compiled:
            match = pattern.search(text)
            if match:
                findings.append({
                    "technique_id": tech_id,
                    "description": desc,
                    "evidence": text,
                    "matched": match.group(0),
                })
    return findings


def _detection(technique_id: str, technique: str, tactic: str, findings: list[dict[str, Any]]) -> dict[str, Any]:
    """Monta o resultado padrão de um detector."""
    severity = "alta" if len(findings) >= 3 else "média" if findings else "baixa"
    return {
        "technique_id": technique_id,
        "technique": technique,
        "tactic": tactic,
        "detected": bool(findings),
        "findings": findings,
        "count": len(findings),
        "severity": severity,
    }


def detect_persistence_registry(entries: list[Any]) -> dict[str, Any]:
    """Detecta persistência via registro (Run/RunOnce, Winlogon, IFEO, AppInit).

    Recebe chaves/valores de registro (strings como
    ``HKCU\\...\\Run`` ou dicionários com ``key``/``value``/``data``)
    e sinaliza as conhecidas por persistência (T1547.001, T1547.004,
    T1546.012, T1546.010).
    """
    items = _require_items(entries, "entries")
    rules = [
        (r"\\run\\?$|\\runonce\\?$|currentversion\\run", "T1547.001", "Chave Run/RunOnce"),
        (r"winlogon\\.*(shell|userinit|notify)", "T1547.004", "Winlogon Shell/Userinit"),
        (r"image file execution options", "T1546.012", "Image File Execution Options (IFEO)"),
        (r"appinit_dlls", "T1546.010", "AppInit_DLLs"),
        (r"\\policies\\explorer\\run", "T1547.001", "Chave Run de política Explorer"),
        (r"\\services\\.*\\parameters\\serviceDll", "T1543.003", "ServiceDll de serviço"),
        (r"\\control\\lsa\\.*(authentication packages|security packages)", "T1547.008", "Pacote de autenticação LSA"),
        (r"\\explorer\\shell folders\\startup|\\startup", "T1547.001", "Caminho de Startup no registro"),
    ]
    return _detection("T1547.001", "Boot or Logon Autostart Execution", "Persistence",
                      _scan_items(items, rules))


def detect_persistence_scheduled_task(entries: list[Any]) -> dict[str, Any]:
    """Detecta persistência via tarefa agendada (T1053.005).

    Recebe tarefas agendadas (strings ou dicionários com ``name``,
    ``action``/``command`` e ``trigger``) e sinaliza as que executam
    binários em caminhos suspeitos, em logon/boot ou com repetição.
    """
    items = _require_items(entries, "entries")
    findings: list[dict[str, Any]] = []
    for item in items:
        text = _text_of(item)
        reasons: list[str] = []
        if re.search(r"schtasks|taskschd|\\tasks\\|\.job$", text, re.IGNORECASE):
            reasons.append("referência a tarefa agendada")
        if isinstance(item, dict):
            trigger = str(item.get("trigger") or item.get("schedule") or "")
            if re.search(r"logon|boot|startup", trigger, re.IGNORECASE):
                reasons.append(f"gatilho de logon/boot: {trigger}")
            action = str(item.get("action") or item.get("command") or item.get("path") or "")
            if re.search(r"(temp|appdata|public|programdata|recycle|\.ps1|\.vbs|\.bat|\.exe)", action, re.IGNORECASE):
                reasons.append(f"ação suspeita: {action}")
        if re.search(r"(temp|appdata|public|programdata)", text, re.IGNORECASE):
            reasons.append("caminho temporário/oculto")
        if reasons:
            findings.append({"technique_id": "T1053.005", "description": "Tarefa agendada suspeita",
                             "evidence": text, "matched": "; ".join(reasons)})
    return _detection("T1053.005", "Scheduled Task/Job", "Persistence", findings)


def detect_persistence_service(entries: list[Any]) -> dict[str, Any]:
    """Detecta persistência via criação de serviço Windows (T1543.003).

    Recebe serviços (strings ou dicionários com ``name``,
    ``image_path``/``binary_path`` e ``start_type``) e sinaliza
    binários em caminhos temporários, sem assinatura aparente ou
    com início automático.
    """
    items = _require_items(entries, "entries")
    findings: list[dict[str, Any]] = []
    for item in items:
        text = _text_of(item)
        reasons: list[str] = []
        if re.search(r"sc (create|config)|createservice|openscmanager", text, re.IGNORECASE):
            reasons.append("criação/configuração de serviço")
        if re.search(r"(temp|appdata|public|programdata|recycle|users\\[^\\]+\\downloads)", text, re.IGNORECASE):
            reasons.append("binário do serviço em caminho temporário/usuário")
        if isinstance(item, dict):
            start = str(item.get("start_type") or item.get("start") or "")
            if start.lower() in ("auto", "automatic", "2", "boot", "system"):
                reasons.append(f"início automático: {start}")
            path = str(item.get("image_path") or item.get("binary_path") or "")
            if path and not re.search(r"^(c:\\windows\\(system32|syswow64)|c:\\program files)", path, re.IGNORECASE):
                reasons.append(f"binário fora de diretório de sistema: {path}")
        if reasons:
            findings.append({"technique_id": "T1543.003", "description": "Serviço Windows suspeito",
                             "evidence": text, "matched": "; ".join(reasons)})
    return _detection("T1543.003", "Windows Service", "Persistence", findings)


def detect_persistence_startup_folder(entries: list[Any]) -> dict[str, Any]:
    """Detecta persistência via pasta Startup (T1547.001).

    Recebe caminhos de arquivos/atalhos e sinaliza os que estão na
    pasta Startup do usuário ou de todos os usuários, com foco em
    atalhos (.lnk), scripts e executáveis.
    """
    items = _require_items(entries, "entries")
    rules = [
        (r"start menu\\programs\\startup", "T1547.001", "Pasta Startup do menu Iniciar"),
        (r"appdata\\roaming\\microsoft\\windows\\start menu\\programs\\startup", "T1547.001", "Startup do usuário"),
        (r"programdata\\microsoft\\windows\\start menu\\programs\\startup", "T1547.001", "Startup de todos os usuários"),
        (r"startup\\[^\\]+\.(lnk|exe|bat|vbs|ps1|scr)$", "T1547.001", "Arquivo executável na Startup"),
    ]
    return _detection("T1547.001", "Registry Run Keys / Startup Folder", "Persistence",
                      _scan_items(items, rules))


def detect_persistence_wmi(entries: list[Any]) -> dict[str, Any]:
    """Detecta persistência via assinatura de evento WMI (T1546.003).

    Recebe classes/objetos WMI (strings ou dicionários com
    ``class``/``name``) e sinaliza ``__EventFilter``,
    ``__EventConsumer`` e ``__FilterToConsumerBinding``, bem como
    consumidores de comando e scripts.
    """
    items = _require_items(entries, "entries")
    rules = [
        (r"__eventfilter", "T1546.003", "Filtro de evento WMI"),
        (r"__eventconsumer|commandlineeventconsumer|activeScripteventconsumer", "T1546.003", "Consumidor de evento WMI"),
        (r"__filtertoconsumerbinding", "T1546.003", "Ligação filtro-consumidor WMI"),
        (r"wmic.*(eventfilter|eventconsumer)|register-wmievent", "T1546.003", "Criação de assinatura WMI"),
    ]
    return _detection("T1546.003", "Windows Management Instrumentation Event Subscription",
                      "Persistence", _scan_items(items, rules))


def detect_persistence_com_hijack(entries: list[Any]) -> dict[str, Any]:
    """Detecta hijacking de COM para persistência (T1546.015).

    Recebe chaves de registro COM (strings ou dicionários) e
    sinaliza ``InprocServer32``/``TreatAs`` em ``HKCU\\Software\\
    Classes\\CLSID`` apontando para DLLs fora de diretórios de
    sistema, que sobrescrevem o registro de classe do sistema.
    """
    items = _require_items(entries, "entries")
    findings: list[dict[str, Any]] = []
    for item in items:
        text = _text_of(item)
        reasons: list[str] = []
        if re.search(r"hkcu\\software\\classes\\clsid", text, re.IGNORECASE):
            reasons.append("CLSID registrado em HKCU (sobrescreve HKCR)")
        if re.search(r"inprocserver32|localserver32|treatas", text, re.IGNORECASE):
            reasons.append("chave de servidor COM")
        if re.search(r"(temp|appdata|public|programdata|downloads)", text, re.IGNORECASE):
            reasons.append("DLL COM em caminho temporário/usuário")
        if reasons:
            findings.append({"technique_id": "T1546.015", "description": "Hijacking de COM",
                             "evidence": text, "matched": "; ".join(reasons)})
    return _detection("T1546.015", "Component Object Model Hijacking", "Persistence", findings)


def detect_dll_hijacking_markers(entries: list[Any]) -> dict[str, Any]:
    """Detecta DLL hijacking (T1574.001).

    Recebe DLLs carregadas ou procuradas (strings ou dicionários
    com ``dll`` e ``path``) e sinaliza DLLs de sistema carregadas
    de diretórios graváveis (aplicativo, TEMP, Downloads) ou nomes
    clássicos de plantio (``version.dll``, ``dwmapi.dll`` etc.).
    """
    items = _require_items(entries, "entries")
    plantable = {"version.dll", "dwmapi.dll", "winmm.dll", "msimg32.dll", "uxtheme.dll",
                 "d3d9.dll", "dxgi.dll", "propsys.dll", "cryptbase.dll", "ntshrui.dll",
                 "wininet.dll", "ws2_32.dll", "iphlpapi.dll", "secur32.dll", "ntdll.dll"}
    findings: list[dict[str, Any]] = []
    for item in items:
        text = _text_of(item)
        name = ""
        if isinstance(item, dict):
            name = str(item.get("dll") or item.get("name") or "")
        else:
            name = text.rsplit("\\", 1)[-1].rsplit("/", 1)[-1]
        reasons: list[str] = []
        if name.lower() in plantable:
            reasons.append(f"DLL plantável conhecida: {name}")
        if re.search(r"(temp|appdata|public|programdata|downloads|desktop)", text, re.IGNORECASE):
            reasons.append("DLL carregada de diretório gravável")
        if re.search(r"loadlibrary|dll.*search order|safe dll search", text, re.IGNORECASE):
            reasons.append("carregamento dinâmico de DLL")
        if reasons:
            findings.append({"technique_id": "T1574.001", "description": "DLL hijacking",
                             "evidence": text, "matched": "; ".join(reasons)})
    return _detection("T1574.001", "DLL Search Order Hijacking", "Defense Evasion", findings)


def detect_appinit_dlls(entries: list[Any]) -> dict[str, Any]:
    """Detecta uso de AppInit_DLLs para injeção em processos (T1546.010).

    Recebe valores de registro (strings ou dicionários com ``key``,
    ``value`` e ``data``) e sinaliza ``AppInit_DLLs`` com
    ``LoadAppInit_DLLs`` habilitado, listando as DLLs injetadas.
    """
    items = _require_items(entries, "entries")
    findings: list[dict[str, Any]] = []
    for item in items:
        text = _text_of(item)
        if not re.search(r"appinit_dlls", text, re.IGNORECASE):
            continue
        dlls: list[str] = []
        if isinstance(item, dict):
            data = str(item.get("data") or item.get("value") or "")
            dlls = [d for d in re.split(r"[;,\s]+", data) if d.lower().endswith(".dll")]
        else:
            dlls = re.findall(r"[\w\\.\-]+\.dll", text, re.IGNORECASE)
        findings.append({
            "technique_id": "T1546.010",
            "description": "AppInit_DLLs configurado",
            "evidence": text,
            "matched": "AppInit_DLLs",
            "dlls": dlls,
        })
    return _detection("T1546.010", "AppInit DLLs", "Persistence", findings)


def detect_credential_access_markers(items: list[Any]) -> dict[str, Any]:
    """Detecta marcadores de acesso a credenciais (T1003).

    Recebe strings/APIs/caminhos e sinaliza referências a LSASS,
    SAM, NTDS, DPAPI, Vault, tickets Kerberos e ferramentas de
    dumping conhecidas.
    """
    entries = _require_items(items, "items")
    rules = [
        (r"lsass\.exe|sekurlsa|lsadump|mimikatz", "T1003.001", "Dumping de memória do LSASS"),
        (r"sam\.|\\sam|hklm\\sam", "T1003.002", "Acesso ao banco SAM"),
        (r"ntds\.dit|ntdsutil|vssadmin.*shadow", "T1003.003", "Cópia do NTDS.dit"),
        (r"dpapi|masterkey|\.pvk|vaultcli|credential vault", "T1003", "Acesso a segredos DPAPI/Vault"),
        (r"kerberos|ticket|krbtgt|\.kirbi", "T1003", "Roubo de tickets Kerberos"),
        (r"openprocess.*lsass|readprocessmemory.*lsass|procdump.*lsass", "T1003.001", "Leitura da memória do LSASS"),
        (r"shadow copy|vssadmin create shadow", "T1003.003", "Cópia de sombra de volume"),
    ]
    return _detection("T1003", "OS Credential Dumping", "Credential Access",
                      _scan_items(entries, rules))


def detect_browser_credential_theft(items: list[Any]) -> dict[str, Any]:
    """Detecta roubo de credenciais de navegadores (T1555.003).

    Recebe caminhos/strings e sinaliza acesso aos bancos de
    credenciais de Chrome/Edge (``Login Data``, ``Web Data``),
    Firefox (``key4.db``, ``logins.json``) e Opera/Brave.
    """
    entries = _require_items(items, "items")
    rules = [
        (r"login data", "T1555.003", "Banco Login Data (Chromium)"),
        (r"web data", "T1555.003", "Banco Web Data (Chromium)"),
        (r"key4\.db|key3\.db", "T1555.003", "Banco de chaves do Firefox"),
        (r"logins\.json", "T1555.003", "Banco logins.json do Firefox"),
        (r"chrome\\.*\\(default|profile)|edge\\.*\\user data|brave.*user data", "T1555.003", "Perfil de navegador Chromium"),
        (r"cookies.*sqlite|history.*sqlite", "T1555.003", "Banco de cookies/histórico do navegador"),
    ]
    return _detection("T1555.003", "Credentials from Web Browsers", "Credential Access",
                      _scan_items(entries, rules))


def _marker_detection(items: list[Any], rules: list[tuple[str, str, str]],
                      technique_id: str, technique: str, tactic: str) -> dict[str, Any]:
    """Detector genérico por marcadores para um único padrão de técnica."""
    return _detection(technique_id, technique, tactic, _scan_items(_require_items(items, "items"), rules))


def detect_keylogging_markers(items: list[Any]) -> dict[str, Any]:
    """Detecta marcadores de keylogging (T1056.001).

    Recebe APIs/strings e sinaliza ``SetWindowsHookEx``,
    ``GetAsyncKeyState``, hooks de teclado de baixo nível e
    polling de teclas.
    """
    return _marker_detection(items, [
        (r"setwindowshookex.*(keyboard|wh_keyboard)", "T1056.001", "Hook de teclado via SetWindowsHookEx"),
        (r"getasynckeystate|getkeystate|getkeyboardstate", "T1056.001", "Polling de estado das teclas"),
        (r"wh_keyboard_ll|lowlevelkeyboardproc", "T1056.001", "Hook de teclado de baixo nível"),
        (r"registerrawinputdevices.*keyboard|raw input.*keyboard", "T1056.001", "Captura via Raw Input"),
    ], "T1056.001", "Input Capture: Keylogging", "Collection")


def detect_screenshot_markers(items: list[Any]) -> dict[str, Any]:
    """Detecta marcadores de captura de tela (T1113).

    Recebe APIs/strings e sinaliza ``BitBlt``, ``GetDC``,
    ``PrintWindow`` e cópia do framebuffer.
    """
    return _marker_detection(items, [
        (r"bitblt|stretchblt", "T1113", "Cópia de device context via BitBlt"),
        (r"getdc|getwindowdc|createdc", "T1113", "Obtenção de device context da tela"),
        (r"printwindow|capture.*screen|screenshot", "T1113", "Captura de janela/tela"),
        (r"dxgi.*duplicat|desktop duplication", "T1113", "Duplicação de desktop (DXGI)"),
    ], "T1113", "Screen Capture", "Collection")


def detect_clipboard_theft_markers(items: list[Any]) -> dict[str, Any]:
    """Detecta roubo de clipboard (T1115).

    Recebe APIs/strings e sinaliza ``OpenClipboard``,
    ``GetClipboardData`` e monitoramento de mudanças do clipboard.
    """
    return _marker_detection(items, [
        (r"openclipboard|getclipboarddata|emptyclipboard", "T1115", "Leitura do clipboard"),
        (r"addclipboardformatlistener|setclipboardviewer", "T1115", "Monitoramento do clipboard"),
        (r"cf_text|cf_unicode|clipboard.*(password|wallet|bitcoin)", "T1115", "Conteúdo de clipboard sensível"),
    ], "T1115", "Clipboard Data", "Collection")


def detect_lateral_movement_markers(items: list[Any]) -> dict[str, Any]:
    """Detecta marcadores de movimento lateral (TA0008).

    Recebe strings/APIs e sinaliza PsExec, WMI remota, SMB, RDP,
    WinRM, SSH e agendamento remoto.
    """
    return _marker_detection(items, [
        (r"psexec|psexesvc|paexec|remcom", "T1021.002", "Execução remota via PsExec"),
        (r"wmic.*(/node|process call create)|win32_process.*create", "T1047", "Execução remota via WMI"),
        (r"\\\\admin\$|\\\\c\$|net use \\\\ |smb.*share", "T1021.002", "Uso de shares administrativos SMB"),
        (r"mstsc|remote desktop|rdp.*connect|tscon", "T1021.001", "Uso de RDP"),
        (r"winrm|invoke-command|enter-pssession|wsman", "T1021.006", "Execução remota via WinRM"),
        (r"ssh.*-i|plink|scp.*remote|at \\\\.*\\schtasks", "T1021.004", "Acesso remoto via SSH/agendamento"),
    ], "TA0008", "Lateral Movement", "Lateral Movement")


def detect_data_exfiltration_markers(items: list[Any]) -> dict[str, Any]:
    """Detecta marcadores de exfiltração (TA0010).

    Recebe strings/URLs e sinaliza uploads HTTP, DNS, serviços de
    paste, FTP, e-mail e canais de C2 usados para exfiltrar dados.
    """
    return _marker_detection(items, [
        (r"pastebin|hastebin|ghostbin|0x0\.st|transfer\.sh", "T1048.003", "Exfiltração via serviço de paste"),
        (r"https?://.*(upload|exfil|leak|send)", "T1048", "Upload HTTP suspeito"),
        (r"dns.*(exfil|tunnel)|iodine|dnscat", "T1048.003", "Exfiltração via DNS"),
        (r"ftp.*put|sendmail|smtp.*send|multipart/form-data", "T1048", "Exfiltração via FTP/e-mail/formulário"),
        (r"mega\.nz|drive\.google|dropbox.*upload|anonfiles", "T1041", "Exfiltração para nuvem pública"),
    ], "TA0010", "Exfiltration", "Exfiltration")


def detect_discovery_markers(items: list[Any]) -> dict[str, Any]:
    """Detecta marcadores de descoberta (TA0007).

    Recebe comandos/strings e sinaliza enumeração de rede,
    usuários, grupos, shares, processos e software instalado.
    """
    return _marker_detection(items, [
        (r"net (user|group|localgroup|share|view|accounts)", "T1087", "Enumeração de contas/grupos/shares"),
        (r"whoami|quser|qwinsta|query session", "T1033", "Descoberta de usuário/sessão"),
        (r"ipconfig|arp -a|netstat|route print|nbtstat", "T1016", "Descoberta de configuração de rede"),
        (r"tasklist|ps |get-process|wmic.*process", "T1057", "Descoberta de processos"),
        (r"systeminfo|hostname|wmic.*(os|computersystem|diskdrive)", "T1082", "Descoberta de informações do sistema"),
        (r"dir .*\\|findstr|tree /f|reg query", "T1083", "Descoberta de arquivos/diretórios"),
    ], "TA0007", "Discovery", "Discovery")


def detect_privilege_escalation_markers(items: list[Any]) -> dict[str, Any]:
    """Detecta marcadores de escalação de privilégio (TA0004).

    Recebe strings/APIs e sinaliza bypass de UAC, manipulação de
    token, exploração de serviço vulnerável e abuso de privilégio.
    """
    return _marker_detection(items, [
        (r"fodhelper|eventvwr|sdclt|cmstp|msconfig.*bypass|uac.*bypass", "T1548.002", "Bypass de UAC"),
        (r"duplicatetoken|impersonate.*token|seDebugPrivilege|adjusttokenprivileges", "T1134", "Manipulação de token de acesso"),
        (r"sc (config|failure)|unquoted.*service path|service.*path.*space", "T1574.009", "Caminho de serviço sem aspas"),
        (r"alwaysinstallelevated|msiexec.*elevated", "T1548", "Abuso de AlwaysInstallElevated"),
        (r"named pipe.*impersonat|potato|juicypotato|roguepotato", "T1134", "Abuso de impersonation (Potato)"),
    ], "TA0004", "Privilege Escalation", "Privilege Escalation")


def detect_defense_evasion_summary(findings: list[Any]) -> dict[str, Any]:
    """Consolida o resumo de evasão de defesa (TA0005).

    Recebe achados de outros detectores (dicionários com
    ``technique_id``/``tactic`` ou strings com o ID da técnica) e
    devolve só as técnicas de evasão de defesa, agrupadas por
    técnica, com contagem e severidade geral.
    """
    if not isinstance(findings, (list, tuple)):
        raise ValidationError("findings deve ser uma lista")
    evasion: dict[str, dict[str, Any]] = {}
    other = 0
    for item in findings:
        if isinstance(item, dict):
            tech_id = str(item.get("technique_id") or "")
            tactic = str(item.get("tactic") or "")
            name = str(item.get("technique") or item.get("description") or tech_id)
            evidence = item.get("evidence")
        elif isinstance(item, str):
            tech_id, tactic, name, evidence = item, "", item, None
        else:
            raise ValidationError("findings deve conter dicionários ou strings")
        base = tech_id.split(".")[0]
        is_evasion = tactic.lower() in ("defense evasion", "evasão de defesa") or tech_id in _EVASION_TECHNIQUES or base in _EVASION_TECHNIQUES
        if not is_evasion:
            other += 1
            continue
        entry = evasion.setdefault(tech_id, {"technique_id": tech_id, "technique": name,
                                             "tactic": "Defense Evasion", "evidence": [], "count": 0})
        if evidence:
            entry["evidence"].append(str(evidence))
        entry["count"] += 1
    techniques = sorted(evasion.values(), key=lambda t: t["technique_id"])
    total = sum(t["count"] for t in techniques)
    severity = "alta" if total >= 5 else "média" if total >= 2 else "baixa"
    return {
        "tactic": "Defense Evasion",
        "tactic_id": "TA0005",
        "techniques": techniques,
        "total_evasion_findings": total,
        "other_findings": other,
        "detected": bool(techniques),
        "severity": severity,
    }
