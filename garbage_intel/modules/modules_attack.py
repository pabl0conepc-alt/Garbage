"""Referência MITRE ATT&CK offline: técnicas, táticas, mitigações e relações.

Catálogo curado (subconjunto de referência) de técnicas ATT&CK com
táticas, plataformas, sub-técnicas, componentes de dados, mitigações,
grupos, software, campanhas e exemplos de procedimentos. As funções
trabalham sobre esse catálogo ou sobre um dataset fornecido pelo operador
(no formato do MITRE CTI / STIX 2.1); nenhuma função acessa a rede.

Limitação LGPD: o catálogo descreve técnicas e atores de ameaça de
fontes públicas; nada aqui identifica pessoas nem usa dados pessoais.
"""

from __future__ import annotations

import re
from typing import Any

from ..errors import ValidationError

__all__ = [
    "attack_tactic_coverage",
    "attack_technique_subtechniques",
    "attack_data_component_list",
    "attack_data_source_map",
    "attack_mitigation_map",
    "attack_group_software_map",
    "attack_campaign_techniques",
    "attack_procedure_examples",
    "attack_platform_filter",
    "attack_version_diff",
    "attack_technique_search",
    "attack_relationship_chain",
    "attack_mitre_cti_parse",
    "attack_software_vuln_link",
    "attack_tactic_progression",
]

MAX_LIST = 10_000
_TECHNIQUE_ID = re.compile(r"^T\d{4}(?:\.\d{3})?$")

# Ordem canônica das táticas na kill chain (Enterprise).
_TACTIC_ORDER = [
    "Reconnaissance",
    "Resource Development",
    "Initial Access",
    "Execution",
    "Persistence",
    "Privilege Escalation",
    "Defense Evasion",
    "Credential Access",
    "Discovery",
    "Lateral Movement",
    "Collection",
    "Command and Control",
    "Exfiltration",
    "Impact",
]

# Catálogo curado de referência (técnicas reais do ATT&CK Enterprise).
# Cada entrada: nome, táticas, plataformas, sub-técnicas, componentes de
# dados, mitigações e descrição curta.
_TECHNIQUES: dict[str, dict[str, Any]] = {
    "T1595": {"name": "Active Scanning", "tactics": ["Reconnaissance"],
              "platforms": ["Windows", "Linux", "macOS", "Network"],
              "subtechniques": [("T1595.001", "Scanning IP Blocks"), ("T1595.002", "Vulnerability Scanning")],
              "data_components": ["Network Traffic", "Network Traffic Flow"],
              "mitigations": [("M1056", "Pre-compromise")],
              "description": "Varredura ativa de redes e serviços do alvo."},
    "T1592": {"name": "Gather Victim Host Information", "tactics": ["Reconnaissance"],
              "platforms": ["Windows", "Linux", "macOS"],
              "subtechniques": [("T1592.001", "Hardware"), ("T1592.002", "Software"), ("T1592.004", "Client Configurations")],
              "data_components": ["Network Traffic"],
              "mitigations": [("M1056", "Pre-compromise")],
              "description": "Coleta de informações sobre o host da vítima."},
    "T1566": {"name": "Phishing", "tactics": ["Initial Access"],
              "platforms": ["Windows", "Linux", "macOS"],
              "subtechniques": [("T1566.001", "Spearphishing Attachment"), ("T1566.002", "Spearphishing Link"), ("T1566.003", "Spearphishing via Service")],
              "data_components": ["Email", "Network Traffic"],
              "mitigations": [("M1049", "Antivirus/Antimalware"), ("M1017", "User Training")],
              "description": "Phishing para obter acesso inicial ou credenciais."},
    "T1190": {"name": "Exploit Public-Facing Application", "tactics": ["Initial Access"],
              "platforms": ["Windows", "Linux", "Network"],
              "subtechniques": [],
              "data_components": ["Application Log", "Network Traffic"],
              "mitigations": [("M1050", "Exploit Protection"), ("M1026", "Privileged Account Management")],
              "description": "Exploração de aplicação exposta à internet."},
    "T1133": {"name": "External Remote Services", "tactics": ["Initial Access"],
              "platforms": ["Windows", "Linux", "macOS"],
              "subtechniques": [],
              "data_components": ["Logon Session", "Network Traffic"],
              "mitigations": [("M1032", "Multi-factor Authentication"), ("M1028", "Operating System Configuration")],
              "description": "Acesso por serviços remotos externos (VPN, RDP)."},
    "T1059": {"name": "Command and Scripting Interpreter", "tactics": ["Execution"],
              "platforms": ["Windows", "Linux", "macOS"],
              "subtechniques": [("T1059.001", "PowerShell"), ("T1059.003", "Windows Command Shell"), ("T1059.004", "Unix Shell"), ("T1059.005", "Visual Basic"), ("T1059.006", "Python")],
              "data_components": ["Command", "Process"],
              "mitigations": [("M1049", "Antivirus/Antimalware"), ("M1040", "Behavior Prevention on Endpoint")],
              "description": "Execução de comandos por interpretadores de script."},
    "T1204": {"name": "User Execution", "tactics": ["Execution"],
              "platforms": ["Windows", "Linux", "macOS"],
              "subtechniques": [("T1204.001", "Malicious Link"), ("T1204.002", "Malicious File")],
              "data_components": ["File", "Process"],
              "mitigations": [("M1017", "User Training"), ("M1049", "Antivirus/Antimalware")],
              "description": "Execução de conteúdo malicioso pelo usuário."},
    "T1053": {"name": "Scheduled Task/Job", "tactics": ["Execution", "Persistence"],
              "platforms": ["Windows", "Linux", "macOS"],
              "subtechniques": [("T1053.002", "At"), ("T1053.003", "Cron"), ("T1053.005", "Scheduled Task")],
              "data_components": ["Scheduled Job", "Process"],
              "mitigations": [("M1047", "Audit"), ("M1026", "Privileged Account Management")],
              "description": "Agendamento de tarefas para execução ou persistência."},
    "T1547": {"name": "Boot or Logon Autostart Execution", "tactics": ["Persistence"],
              "platforms": ["Windows", "Linux", "macOS"],
              "subtechniques": [("T1547.001", "Registry Run Keys / Startup Folder"), ("T1547.004", "Winlogon Helper DLL")],
              "data_components": ["Windows Registry", "Process"],
              "mitigations": [("M1022", "Restrict File and Directory Permissions"), ("M1047", "Audit")],
              "description": "Persistência por autostart no boot ou logon."},
    "T1078": {"name": "Valid Accounts", "tactics": ["Persistence", "Defense Evasion", "Privilege Escalation", "Initial Access"],
              "platforms": ["Windows", "Linux", "macOS", "Network"],
              "subtechniques": [("T1078.001", "Default Accounts"), ("T1078.002", "Domain Accounts"), ("T1078.003", "Local Accounts")],
              "data_components": ["Logon Session", "User Account"],
              "mitigations": [("M1032", "Multi-factor Authentication"), ("M1018", "User Account Management")],
              "description": "Uso de contas válidas roubadas ou padrão."},
    "T1134": {"name": "Access Token Manipulation", "tactics": ["Defense Evasion", "Privilege Escalation"],
              "platforms": ["Windows"],
              "subtechniques": [("T1134.001", "Token Impersonation/Theft"), ("T1134.002", "Create Process with Token")],
              "data_components": ["Logon Session", "Process"],
              "mitigations": [("M1026", "Privileged Account Management"), ("M1040", "Behavior Prevention on Endpoint")],
              "description": "Manipulação de tokens de acesso para escalar privilégio."},
    "T1027": {"name": "Obfuscated Files or Information", "tactics": ["Defense Evasion"],
              "platforms": ["Windows", "Linux", "macOS"],
              "subtechniques": [("T1027.002", "Software Packing"), ("T1027.009", "Embedded Payloads"), ("T1027.010", "Command Obfuscation")],
              "data_components": ["File", "Command"],
              "mitigations": [("M1049", "Antivirus/Antimalware"), ("M1050", "Exploit Protection")],
              "description": "Ofuscação de arquivos ou informações para evitar detecção."},
    "T1055": {"name": "Process Injection", "tactics": ["Defense Evasion", "Privilege Escalation"],
              "platforms": ["Windows", "Linux", "macOS"],
              "subtechniques": [("T1055.001", "Dynamic-link Library Injection"), ("T1055.012", "Process Hollowing")],
              "data_components": ["Process", "Module"],
              "mitigations": [("M1040", "Behavior Prevention on Endpoint"), ("M1050", "Exploit Protection")],
              "description": "Injeção de código em processo em execução."},
    "T1070": {"name": "Indicator Removal", "tactics": ["Defense Evasion"],
              "platforms": ["Windows", "Linux", "macOS"],
              "subtechniques": [("T1070.001", "Clear Windows Event Logs"), ("T1070.004", "File Deletion")],
              "data_components": ["File", "Logon Session"],
              "mitigations": [("M1029", "Remote Data Storage"), ("M1047", "Audit")],
              "description": "Remoção de indicadores de comprometimento."},
    "T1003": {"name": "OS Credential Dumping", "tactics": ["Credential Access"],
              "platforms": ["Windows", "Linux", "macOS"],
              "subtechniques": [("T1003.001", "LSASS Memory"), ("T1003.002", "Security Account Manager"), ("T1003.003", "NTDS")],
              "data_components": ["Credential", "Process"],
              "mitigations": [("M1043", "Credential Access Protection"), ("M1027", "Password Policies")],
              "description": "Extração de credenciais do sistema operacional."},
    "T1555": {"name": "Credentials from Password Stores", "tactics": ["Credential Access"],
              "platforms": ["Windows", "Linux", "macOS"],
              "subtechniques": [("T1555.001", "Keychain"), ("T1555.003", "Credentials from Web Browsers")],
              "data_components": ["Credential", "File"],
              "mitigations": [("M1043", "Credential Access Protection"), ("M1027", "Password Policies")],
              "description": "Roubo de credenciais de cofres de senhas."},
    "T1110": {"name": "Brute Force", "tactics": ["Credential Access"],
              "platforms": ["Windows", "Linux", "macOS", "Network"],
              "subtechniques": [("T1110.001", "Password Guessing"), ("T1110.002", "Password Cracking"), ("T1110.004", "Credential Stuffing")],
              "data_components": ["Logon Session", "Network Traffic"],
              "mitigations": [("M1032", "Multi-factor Authentication"), ("M1036", "Account Use Policies")],
              "description": "Força bruta contra credenciais."},
    "T1083": {"name": "File and Directory Discovery", "tactics": ["Discovery"],
              "platforms": ["Windows", "Linux", "macOS"],
              "subtechniques": [],
              "data_components": ["File", "Process"],
              "mitigations": [("M1040", "Behavior Prevention on Endpoint")],
              "description": "Descoberta de arquivos e diretórios no host."},
    "T1018": {"name": "Remote System Discovery", "tactics": ["Discovery"],
              "platforms": ["Windows", "Linux", "macOS"],
              "subtechniques": [],
              "data_components": ["Network Traffic", "Process"],
              "mitigations": [("M1040", "Behavior Prevention on Endpoint")],
              "description": "Descoberta de sistemas remotos na rede."},
    "T1046": {"name": "Network Service Discovery", "tactics": ["Discovery"],
              "platforms": ["Windows", "Linux", "macOS", "Network"],
              "subtechniques": [],
              "data_components": ["Network Traffic", "Network Traffic Flow"],
              "mitigations": [("M1037", "Filter Network Traffic")],
              "description": "Descoberta de serviços de rede."},
    "T1057": {"name": "Process Discovery", "tactics": ["Discovery"],
              "platforms": ["Windows", "Linux", "macOS"],
              "subtechniques": [],
              "data_components": ["Process"],
              "mitigations": [("M1040", "Behavior Prevention on Endpoint")],
              "description": "Descoberta de processos em execução."},
    "T1021": {"name": "Remote Services", "tactics": ["Lateral Movement"],
              "platforms": ["Windows", "Linux", "macOS"],
              "subtechniques": [("T1021.001", "Remote Desktop Protocol"), ("T1021.002", "SMB/Windows Admin Shares"), ("T1021.004", "SSH")],
              "data_components": ["Logon Session", "Network Traffic"],
              "mitigations": [("M1032", "Multi-factor Authentication"), ("M1037", "Filter Network Traffic")],
              "description": "Movimento lateral por serviços remotos."},
    "T1091": {"name": "Replication Through Removable Media", "tactics": ["Lateral Movement"],
              "platforms": ["Windows", "Linux", "macOS"],
              "subtechniques": [],
              "data_components": ["Drive", "File"],
              "mitigations": [("M1034", "Limit Hardware Installation"), ("M1049", "Antivirus/Antimalware")],
              "description": "Replicação por mídia removível."},
    "T1071": {"name": "Application Layer Protocol", "tactics": ["Command and Control"],
              "platforms": ["Windows", "Linux", "macOS", "Network"],
              "subtechniques": [("T1071.001", "Web Protocols"), ("T1071.004", "DNS")],
              "data_components": ["Network Traffic", "Network Traffic Flow"],
              "mitigations": [("M1037", "Filter Network Traffic"), ("M1020", "SSL/TLS Inspection")],
              "description": "Comando e controle por protocolo de aplicação."},
    "T1105": {"name": "Ingress Tool Transfer", "tactics": ["Command and Control"],
              "platforms": ["Windows", "Linux", "macOS"],
              "subtechniques": [],
              "data_components": ["File", "Network Traffic"],
              "mitigations": [("M1037", "Filter Network Traffic"), ("M1049", "Antivirus/Antimalware")],
              "description": "Transferência de ferramentas para o host comprometido."},
    "T1041": {"name": "Exfiltration Over C2 Channel", "tactics": ["Exfiltration"],
              "platforms": ["Windows", "Linux", "macOS"],
              "subtechniques": [],
              "data_components": ["Network Traffic", "Network Traffic Flow"],
              "mitigations": [("M1057", "Data Loss Prevention"), ("M1037", "Filter Network Traffic")],
              "description": "Exfiltração pelo próprio canal de C2."},
    "T1048": {"name": "Exfiltration Over Alternative Protocol", "tactics": ["Exfiltration"],
              "platforms": ["Windows", "Linux", "macOS"],
              "subtechniques": [("T1048.002", "Exfiltration Over Asymmetric Encrypted Non-C2 Protocol"), ("T1048.003", "Exfiltration Over Unencrypted Non-C2 Protocol")],
              "data_components": ["Network Traffic"],
              "mitigations": [("M1057", "Data Loss Prevention")],
              "description": "Exfiltração por protocolo alternativo ao C2."},
    "T1486": {"name": "Data Encrypted for Impact", "tactics": ["Impact"],
              "platforms": ["Windows", "Linux", "macOS"],
              "subtechniques": [],
              "data_components": ["File", "Process"],
              "mitigations": [("M1040", "Behavior Prevention on Endpoint"), ("M1053", "Data Backup")],
              "description": "Criptografia de dados para impacto (ransomware)."},
    "T1490": {"name": "Inhibit System Recovery", "tactics": ["Impact"],
              "platforms": ["Windows", "Linux", "macOS"],
              "subtechniques": [],
              "data_components": ["Command", "Process"],
              "mitigations": [("M1053", "Data Backup"), ("M1022", "Restrict File and Directory Permissions")],
              "description": "Inibição da recuperação do sistema."},
    "T1561": {"name": "Disk Wipe", "tactics": ["Impact"],
              "platforms": ["Windows", "Linux", "macOS"],
              "subtechniques": [("T1561.001", "Disk Content Wipe"), ("T1561.002", "Disk Structure Wipe")],
              "data_components": ["Drive", "Process"],
              "mitigations": [("M1053", "Data Backup")],
              "description": "Apagamento de disco para impacto."},
}

_GROUPS: dict[str, dict[str, Any]] = {
    "G0007": {"name": "APT28", "software": ["X-Agent", "CHOPSTICK", "Zebrocy"],
              "techniques": ["T1566", "T1059", "T1003", "T1071"]},
    "G0016": {"name": "APT29", "software": ["Cobalt Strike", "WellMess", "GoldMax"],
              "techniques": ["T1566", "T1059", "T1078", "T1105"]},
    "G0046": {"name": "FIN7", "software": ["Carbanak", "Cobalt Strike", "Bateleur"],
              "techniques": ["T1566", "T1059", "T1027", "T1003"]},
    "G0032": {"name": "Lazarus Group", "software": ["Manuscrypt", "BISTROMATH", "DRATzarus"],
              "techniques": ["T1566", "T1190", "T1059", "T1486"]},
    "G0027": {"name": "Threat Group-3390", "software": ["China Chopper", "Emdivi"],
              "techniques": ["T1190", "T1059", "T1021"]},
}

_CAMPAIGNS: dict[str, dict[str, Any]] = {
    "C0016": {"name": "SolarWinds Compromise", "techniques": ["T1566", "T1078", "T1059", "T1105", "T1027"]},
    "C0013": {"name": "Operation Wocao", "techniques": ["T1133", "T1059", "T1021", "T1003"]},
    "C0007": {"name": "Night Dragon", "techniques": ["T1566", "T1078", "T1003", "T1041"]},
    "C0025": {"name": "2015 Ukraine Electric Power Attack", "techniques": ["T1566", "T1059", "T1078", "T1486"]},
}

_SOFTWARE_VULNS: dict[str, list[str]] = {
    "Cobalt Strike": ["CVE-2022-42981", "CVE-2021-44228"],
    "Carbanak": ["CVE-2017-0199"],
    "X-Agent": ["CVE-2020-1472"],
    "China Chopper": ["CVE-2020-0688"],
    "WellMess": ["CVE-2020-5902"],
    "Manuscrypt": ["CVE-2021-26855"],
}

_PROCEDURES: dict[str, list[dict[str, str]]] = {
    "T1566": [{"group": "APT28", "description": "Envio de spearphishing com anexo malicioso para alvos selecionados."},
              {"group": "FIN7", "description": "Phishing com documentos Office contendo macros."}],
    "T1059": [{"group": "APT29", "description": "Uso de PowerShell para execução em memória."},
              {"group": "Lazarus Group", "description": "Scripts em lote para execução de payloads."}],
    "T1003": [{"group": "APT28", "description": "Dump de credenciais LSASS com Mimikatz."},
              {"group": "FIN7", "description": "Extração de hashes do SAM."}],
    "T1027": [{"group": "FIN7", "description": "Empacotamento de payloads para evitar detecção."}],
    "T1078": [{"group": "APT29", "description": "Uso de contas de nuvem válidas comprometidas."}],
    "T1105": [{"group": "APT29", "description": "Download de ferramentas via HTTPS."}],
}


def _require_list(value: Any, field: str) -> list[Any]:
    """Exige uma lista (limitada) e devolve-a."""
    if not isinstance(value, list):
        raise ValidationError(f"{field} deve ser uma lista", field=field)
    if len(value) > MAX_LIST:
        raise ValidationError(f"{field} excede {MAX_LIST} itens", field=field)
    return value


def _require_dict(value: Any, field: str) -> dict[str, Any]:
    """Exige um dict e devolve-o."""
    if not isinstance(value, dict):
        raise ValidationError(f"{field} deve ser um dict", field=field)
    return value


def _technique_id(value: Any, field: str = "technique_id") -> str:
    """Valida um ID de técnica ATT&CK (T0000 ou T0000.000)."""
    if not isinstance(value, str) or not _TECHNIQUE_ID.match(value.strip().upper()):
        raise ValidationError(f"{field} deve ser um ID ATT&CK como T1059 ou T1059.001", field=field)
    return value.strip().upper()


def _base_id(technique_id: str) -> str:
    """Devolve o ID base de uma técnica (sem o sufixo de sub-técnica)."""
    return technique_id.split(".")[0]


def _catalog_entry(technique_id: str) -> dict[str, Any]:
    """Devolve a entrada do catálogo para uma técnica ou sub-técnica."""
    base = _base_id(technique_id)
    entry = _TECHNIQUES.get(base)
    if entry is None:
        raise ValidationError(f"técnica {technique_id} não está no catálogo", field="technique_id")
    return entry


def _sub_name(technique_id: str) -> str | None:
    """Devolve o nome da sub-técnica, ou ``None`` se for técnica base."""
    if "." not in technique_id:
        return None
    entry = _TECHNIQUES.get(_base_id(technique_id))
    if entry is None:
        return None
    for sub_id, sub_name in entry["subtechniques"]:
        if sub_id == technique_id:
            return sub_name
    return None


def attack_tactic_coverage(rules: list[dict[str, Any]], *, catalog: dict[str, Any] | None = None) -> dict[str, Any]:
    """Calcula a cobertura de detecção por tática ATT&CK a partir das regras locais.

    Cada regra informa as técnicas que cobre; a cobertura por tática é a
    fração de técnicas do catálogo daquela tática com ao menos uma regra.
    """
    rules = _require_list(rules, "rules")
    techniques = catalog or _TECHNIQUES
    covered: dict[str, set[str]] = {}
    for rule in rules:
        rule = _require_dict(rule, "rules")
        for tech in rule.get("techniques") or []:
            tech = str(tech)
            if not _TECHNIQUE_ID.match(tech):
                continue
            entry = techniques.get(_base_id(tech))
            if entry is None:
                continue
            for tactic in entry["tactics"]:
                covered.setdefault(tactic, set()).add(_base_id(tech))
    per_tactic: dict[str, dict[str, Any]] = {}
    total = total_covered = 0
    for tactic in _TACTIC_ORDER:
        ids = [tid for tid, e in techniques.items() if tactic in e["tactics"]]
        have = covered.get(tactic, set()) & set(ids)
        total += len(ids)
        total_covered += len(have)
        per_tactic[tactic] = {
            "techniques": len(ids),
            "covered": len(have),
            "coverage": round(len(have) / len(ids), 4) if ids else 0.0,
            "uncovered": sorted(set(ids) - have),
        }
    return {
        "per_tactic": per_tactic,
        "overall_coverage": round(total_covered / total, 4) if total else 0.0,
        "techniques_total": total,
        "techniques_covered": total_covered,
        "rule_count": len(rules),
    }


def attack_technique_subtechniques(technique_id: str) -> dict[str, Any]:
    """Lista sub-técnicas de uma técnica ATT&CK com descrições resumidas."""
    technique_id = _technique_id(technique_id)
    entry = _catalog_entry(technique_id)
    return {
        "technique_id": _base_id(technique_id),
        "name": entry["name"],
        "subtechniques": [
            {"id": sub_id, "name": sub_name, "description": f"Variante {sub_name} de {entry['name']}."}
            for sub_id, sub_name in entry["subtechniques"]
        ],
        "subtechnique_count": len(entry["subtechniques"]),
    }


def attack_data_component_list(technique_id: str) -> dict[str, Any]:
    """Lista componentes de dados que evidenciam cada técnica ATT&CK."""
    technique_id = _technique_id(technique_id)
    entry = _catalog_entry(technique_id)
    return {
        "technique_id": _base_id(technique_id),
        "name": entry["name"],
        "data_components": list(entry["data_components"]),
        "data_component_count": len(entry["data_components"]),
    }


def attack_data_source_map(local_sources: list[dict[str, Any]]) -> dict[str, Any]:
    """Mapeia fontes de dados locais aos componentes de dados ATT&CK.

    Cada fonte local declara os componentes que produz; devolve o mapa
    componente -> fontes e os componentes sem nenhuma fonte local.
    """
    local_sources = _require_list(local_sources, "local_sources")
    mapping: dict[str, list[str]] = {}
    for source in local_sources:
        source = _require_dict(source, "local_sources")
        name = str(source.get("name") or "")
        if not name:
            raise ValidationError("local_sources.name não pode ser vazio", field="local_sources")
        for component in source.get("data_components") or []:
            mapping.setdefault(str(component), []).append(name)
    all_components = sorted({c for e in _TECHNIQUES.values() for c in e["data_components"]})
    uncovered = [c for c in all_components if c not in mapping]
    return {
        "mapping": {c: sorted(v) for c, v in sorted(mapping.items())},
        "covered_components": len(mapping),
        "total_components": len(all_components),
        "uncovered_components": uncovered,
    }


def attack_mitigation_map(technique_id: str) -> dict[str, Any]:
    """Liga técnicas ATT&CK às mitigações recomendadas pelo MITRE."""
    technique_id = _technique_id(technique_id)
    entry = _catalog_entry(technique_id)
    return {
        "technique_id": _base_id(technique_id),
        "name": entry["name"],
        "mitigations": [
            {"id": mid, "name": mname} for mid, mname in entry["mitigations"]
        ],
        "mitigation_count": len(entry["mitigations"]),
    }


def attack_group_software_map(group_id: str | None = None) -> dict[str, Any]:
    """Mapeia grupos ATT&CK ao software que eles usam.

    Sem argumento, devolve todos os grupos do catálogo; com um ID de
    grupo (G0000), devolve só esse grupo.
    """
    if group_id is None:
        return {
            "groups": [
                {"id": gid, "name": g["name"], "software": list(g["software"]),
                 "techniques": list(g["techniques"])}
                for gid, g in sorted(_GROUPS.items())
            ],
            "group_count": len(_GROUPS),
        }
    if not isinstance(group_id, str) or not re.match(r"^G\d{4}$", group_id.strip().upper()):
        raise ValidationError("group_id deve ser um ID como G0007", field="group_id")
    group = _GROUPS.get(group_id.strip().upper())
    if group is None:
        raise ValidationError(f"grupo {group_id} não está no catálogo", field="group_id")
    return {
        "id": group_id.strip().upper(),
        "name": group["name"],
        "software": list(group["software"]),
        "techniques": list(group["techniques"]),
    }


def attack_campaign_techniques(campaign_id: str) -> dict[str, Any]:
    """Lista as técnicas associadas a uma campanha ATT&CK."""
    if not isinstance(campaign_id, str) or not re.match(r"^C\d{4}$", campaign_id.strip().upper()):
        raise ValidationError("campaign_id deve ser um ID como C0016", field="campaign_id")
    campaign = _CAMPAIGNS.get(campaign_id.strip().upper())
    if campaign is None:
        raise ValidationError(f"campanha {campaign_id} não está no catálogo", field="campaign_id")
    techniques = []
    for tid in campaign["techniques"]:
        entry = _TECHNIQUES.get(tid)
        techniques.append({
            "id": tid,
            "name": entry["name"] if entry else "",
            "tactics": list(entry["tactics"]) if entry else [],
        })
    return {
        "campaign_id": campaign_id.strip().upper(),
        "name": campaign["name"],
        "techniques": techniques,
        "technique_count": len(techniques),
    }


def attack_procedure_examples(technique_id: str) -> dict[str, Any]:
    """Extrai exemplos de procedimentos documentados para uma técnica ATT&CK."""
    technique_id = _technique_id(technique_id)
    entry = _catalog_entry(technique_id)
    procedures = _PROCEDURES.get(_base_id(technique_id), [])
    return {
        "technique_id": _base_id(technique_id),
        "name": entry["name"],
        "procedures": [{"group": p["group"], "description": p["description"]} for p in procedures],
        "procedure_count": len(procedures),
    }


def attack_platform_filter(platform: str) -> dict[str, Any]:
    """Filtra técnicas ATT&CK por plataforma (Windows, Linux, macOS, nuvem, rede)."""
    if not isinstance(platform, str) or not platform.strip():
        raise ValidationError("platform deve ser um texto não vazio", field="platform")
    norm = platform.strip().lower()
    aliases = {"windows": "Windows", "linux": "Linux", "macos": "macOS", "mac": "macOS",
               "nuvem": "Cloud", "cloud": "Cloud", "rede": "Network", "network": "Network"}
    if norm not in aliases:
        raise ValidationError(
            "platform deve ser Windows, Linux, macOS, nuvem ou rede", field="platform"
        )
    target = aliases[norm]
    matched = [
        {"id": tid, "name": e["name"], "tactics": list(e["tactics"])}
        for tid, e in sorted(_TECHNIQUES.items()) if target in e["platforms"]
    ]
    return {
        "platform": target,
        "techniques": matched,
        "technique_count": len(matched),
    }


def attack_version_diff(old_dataset: dict[str, Any], new_dataset: dict[str, Any]) -> dict[str, Any]:
    """Compara duas versões do dataset ATT&CK e lista técnicas novas e alteradas.

    Cada dataset tem ``version`` e ``techniques`` (lista de dicts com
    ``id`` e demais campos). Alteração é qualquer diferença de campos
    entre a mesma técnica nas duas versões.
    """
    old_dataset = _require_dict(old_dataset, "old_dataset")
    new_dataset = _require_dict(new_dataset, "new_dataset")

    def _index(dataset: dict[str, Any], field: str) -> dict[str, dict[str, Any]]:
        techniques = _require_list(dataset.get("techniques"), field + ".techniques")
        index: dict[str, dict[str, Any]] = {}
        for tech in techniques:
            tech = _require_dict(tech, field + ".techniques")
            tid = _technique_id(tech.get("id"), field + ".techniques.id")
            index[_base_id(tid)] = tech
        return index

    old_index = _index(old_dataset, "old_dataset")
    new_index = _index(new_dataset, "new_dataset")
    added = sorted(set(new_index) - set(old_index))
    removed = sorted(set(old_index) - set(new_index))
    changed: list[dict[str, Any]] = []
    for tid in sorted(set(old_index) & set(new_index)):
        old_tech, new_tech = old_index[tid], new_index[tid]
        diff_fields = sorted(
            k for k in set(old_tech) | set(new_tech)
            if k != "id" and old_tech.get(k) != new_tech.get(k)
        )
        if diff_fields:
            changed.append({"id": tid, "changed_fields": diff_fields})
    return {
        "old_version": old_dataset.get("version"),
        "new_version": new_dataset.get("version"),
        "added": added,
        "removed": removed,
        "changed": changed,
        "added_count": len(added),
        "removed_count": len(removed),
        "changed_count": len(changed),
    }


def attack_technique_search(query: str, *, tactic: str | None = None, data_component: str | None = None) -> dict[str, Any]:
    """Busca técnicas ATT&CK por palavra-chave, tática ou componente de dados."""
    if not isinstance(query, str) or not query.strip():
        raise ValidationError("query deve ser um texto não vazio", field="query")
    needle = query.strip().lower()
    results = []
    for tid, entry in sorted(_TECHNIQUES.items()):
        if tactic is not None and tactic not in entry["tactics"]:
            continue
        if data_component is not None and data_component not in entry["data_components"]:
            continue
        haystack = " ".join([tid, entry["name"], entry["description"]] + entry["tactics"] + entry["data_components"]).lower()
        if needle in haystack:
            results.append({
                "id": tid, "name": entry["name"], "tactics": list(entry["tactics"]),
                "platforms": list(entry["platforms"]),
            })
    return {"query": query.strip(), "tactic": tactic, "data_component": data_component,
            "results": results, "result_count": len(results)}


def attack_relationship_chain(start: str, *, max_depth: int = 3) -> dict[str, Any]:
    """Encadeia relacionamentos ATT&CK entre grupo, software, técnica e mitigação.

    A partir de um grupo (G0000), software (nome) ou técnica (T0000),
    percorre os relacionamentos conhecidos até ``max_depth`` e devolve a
    cadeia encontrada.
    """
    if not isinstance(start, str) or not start.strip():
        raise ValidationError("start deve ser um texto não vazio", field="start")
    if not isinstance(max_depth, int) or isinstance(max_depth, bool) or not 1 <= max_depth <= 5:
        raise ValidationError("max_depth deve ser um inteiro entre 1 e 5", field="max_depth")
    start = start.strip()
    chain: list[dict[str, str]] = []
    seen: set[str] = set()

    def _add(kind: str, ref: str, label: str) -> None:
        key = f"{kind}:{ref}"
        if key not in seen:
            seen.add(key)
            chain.append({"type": kind, "id": ref, "name": label})

    if re.match(r"^G\d{4}$", start.upper()):
        group = _GROUPS.get(start.upper())
        if group is None:
            raise ValidationError(f"grupo {start} não está no catálogo", field="start")
        _add("group", start.upper(), group["name"])
        if max_depth >= 2:
            for software in group["software"]:
                _add("software", software, software)
        if max_depth >= 3:
            for tid in group["techniques"]:
                entry = _TECHNIQUES.get(tid)
                _add("technique", tid, entry["name"] if entry else "")
        if max_depth >= 4:
            for tid in group["techniques"]:
                entry = _TECHNIQUES.get(tid)
                if entry:
                    for mid, mname in entry["mitigations"]:
                        _add("mitigation", mid, mname)
    elif _TECHNIQUE_ID.match(start.upper()):
        entry = _catalog_entry(start.upper())
        _add("technique", _base_id(start.upper()), entry["name"])
        if max_depth >= 2:
            for mid, mname in entry["mitigations"]:
                _add("mitigation", mid, mname)
            for sub_id, sub_name in entry["subtechniques"]:
                _add("technique", sub_id, sub_name)
        if max_depth >= 3:
            for gid, group in _GROUPS.items():
                if _base_id(start.upper()) in group["techniques"]:
                    _add("group", gid, group["name"])
    else:
        groups = [gid for gid, g in _GROUPS.items() if start in g["software"]]
        if not groups:
            raise ValidationError(f"software {start} não está no catálogo", field="start")
        _add("software", start, start)
        if max_depth >= 2:
            for gid in groups:
                _add("group", gid, _GROUPS[gid]["name"])
        if max_depth >= 3:
            for gid in groups:
                for tid in _GROUPS[gid]["techniques"]:
                    entry = _TECHNIQUES.get(tid)
                    _add("technique", tid, entry["name"] if entry else "")
    return {"start": start, "max_depth": max_depth, "chain": chain, "chain_length": len(chain)}


def attack_mitre_cti_parse(bundle: dict[str, Any]) -> dict[str, Any]:
    """Interpreta o dataset MITRE CTI local em STIX e indexa por tipo de objeto.

    Recebe um bundle STIX 2.1 (dict com ``objects``) e devolve contagens
    por tipo, índices de técnicas/grupos/software/campanhas e os
    relacionamentos entre eles. Nada é buscado na rede.
    """
    bundle = _require_dict(bundle, "bundle")
    objects = _require_list(bundle.get("objects"), "bundle.objects")
    by_type: dict[str, list[dict[str, Any]]] = {}
    techniques: dict[str, dict[str, Any]] = {}
    groups: dict[str, dict[str, Any]] = {}
    software: dict[str, dict[str, Any]] = {}
    campaigns: dict[str, dict[str, Any]] = {}
    relationships: list[dict[str, str]] = []
    for obj in objects:
        obj = _require_dict(obj, "bundle.objects")
        obj_type = str(obj.get("type") or "")
        by_type.setdefault(obj_type, []).append(obj)
        if obj_type == "attack-pattern":
            ext = ""
            for ref in obj.get("external_references") or []:
                if isinstance(ref, dict) and ref.get("source_name") == "mitre-attack":
                    ext = str(ref.get("external_id") or "")
            if ext:
                techniques[ext] = {"id": str(obj.get("id") or ""), "name": str(obj.get("name") or "")}
        elif obj_type == "intrusion-set":
            groups[str(obj.get("name") or "")] = {"id": str(obj.get("id") or ""), "name": str(obj.get("name") or "")}
        elif obj_type in ("malware", "tool"):
            software[str(obj.get("name") or "")] = {"id": str(obj.get("id") or ""), "name": str(obj.get("name") or ""), "type": obj_type}
        elif obj_type == "campaign":
            campaigns[str(obj.get("name") or "")] = {"id": str(obj.get("id") or ""), "name": str(obj.get("name") or "")}
        elif obj_type == "relationship":
            relationships.append({
                "relationship_type": str(obj.get("relationship_type") or ""),
                "source_ref": str(obj.get("source_ref") or ""),
                "target_ref": str(obj.get("target_ref") or ""),
            })
    return {
        "spec_version": bundle.get("spec_version"),
        "object_count": len(objects),
        "by_type": {t: len(v) for t, v in sorted(by_type.items())},
        "techniques": techniques,
        "groups": groups,
        "software": software,
        "campaigns": campaigns,
        "relationships": relationships,
        "relationship_count": len(relationships),
    }


def attack_software_vuln_link(software_name: str) -> dict[str, Any]:
    """Liga software ATT&CK a CVEs conhecidas associadas a ele."""
    if not isinstance(software_name, str) or not software_name.strip():
        raise ValidationError("software_name deve ser um texto não vazio", field="software_name")
    name = software_name.strip()
    cves = _SOFTWARE_VULNS.get(name)
    if cves is None:
        # Busca insensível a caixa antes de desistir.
        for known, values in _SOFTWARE_VULNS.items():
            if known.lower() == name.lower():
                cves = values
                name = known
                break
    if cves is None:
        raise ValidationError(f"software {software_name} não tem CVEs no catálogo", field="software_name")
    groups = sorted(gid for gid, g in _GROUPS.items() if name in g["software"])
    return {
        "software": name,
        "cves": list(cves),
        "cve_count": len(cves),
        "used_by_groups": groups,
    }


def attack_tactic_progression(technique_ids: list[str]) -> dict[str, Any]:
    """Ordena técnicas observadas segundo a progressão típica das táticas.

    Cada técnica é colocada na posição da sua primeira tática na ordem
    canônica; técnicas fora do catálogo são listadas como desconhecidas.
    """
    technique_ids = _require_list(technique_ids, "technique_ids")
    ordered: list[dict[str, Any]] = []
    unknown: list[str] = []
    for raw in technique_ids:
        tid = _technique_id(raw, "technique_ids")
        entry = _TECHNIQUES.get(_base_id(tid))
        if entry is None:
            unknown.append(tid)
            continue
        first_tactic = min(entry["tactics"], key=lambda t: _TACTIC_ORDER.index(t) if t in _TACTIC_ORDER else 99)
        ordered.append({
            "id": tid,
            "name": entry["name"],
            "subtechnique": _sub_name(tid),
            "tactic": first_tactic,
            "stage": _TACTIC_ORDER.index(first_tactic) if first_tactic in _TACTIC_ORDER else 99,
        })
    ordered.sort(key=lambda o: (o["stage"], o["id"]))
    return {
        "ordered": ordered,
        "ordered_count": len(ordered),
        "unknown": sorted(set(unknown)),
        "stages": [o["tactic"] for o in ordered],
    }
