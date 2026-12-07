"""Ciclo de vida de detecções: regras Sigma, cobertura ATT&CK e tuning (grupo G, lote G04).

Redação de regras Sigma a partir de caças, mapeamento de regras a técnicas
ATT&CK e fontes de log, pontuação de precisão e taxa de falsos positivos,
sugestões de tuning, quarentena de regras ruidosas, versionamento,
auditoria de cobertura, backlog de detecções e correlação de disparos.

Tudo aqui é offline e só biblioteca padrão: as regras, o histórico de
disparos e as técnicas entram como dicts já fornecidos pelo operador;
nenhuma função faz requisição de rede nem executa conteúdo. A entrada
nunca é mutada.

Limitação LGPD: este módulo só trabalha com regras de detecção e
estatísticas agregadas de disparos fornecidas pelo operador. Não resolve
pessoas, não busca dados pessoais e não faz doxxing.
"""

from __future__ import annotations

import copy
import hashlib
import re
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from ..errors import ValidationError

__all__ = [
    "draft_sigma_rule_from_hunt",
    "map_rule_to_mitre_technique",
    "map_rule_to_log_source",
    "score_rule_precision",
    "estimate_rule_false_positive_rate",
    "suggest_rule_tuning",
    "quarantine_noisy_rule",
    "compare_rule_versions",
    "audit_rule_coverage_gaps",
    "map_coverage_by_tactic",
    "map_coverage_by_data_source",
    "suggest_missing_detections",
    "rank_detections_by_risk",
    "correlate_rule_hits",
    "build_detection_backlog",
    "prioritize_detection_backlog",
]

# Catálogo mínimo de técnicas ATT&CK usadas para mapear regras e priorizar.
# Campos: nome, tática, risco (1-5), fontes de log típicas e ideia de detecção.
_TECHNIQUES: dict[str, dict[str, Any]] = {
    "T1059": {"name": "Command and Scripting Interpreter", "tactic": "execution",
              "risk": 4, "sources": ["process_creation"],
              "detection": "Linha de comando suspeita em interpretadores (cmd, powershell, bash)."},
    "T1078": {"name": "Valid Accounts", "tactic": "initial-access",
              "risk": 4, "sources": ["authentication"],
              "detection": "Logon fora do padrão (horário, origem ou volume) em conta válida."},
    "T1003": {"name": "OS Credential Dumping", "tactic": "credential-access",
              "risk": 5, "sources": ["process_creation", "file"],
              "detection": "Acesso a LSASS ou a arquivos de credencial por processo incomum."},
    "T1027": {"name": "Obfuscated Files or Information", "tactic": "defense-evasion",
              "risk": 3, "sources": ["process_creation", "file"],
              "detection": "Comando com codificação/base64 ou ofuscação embutida."},
    "T1055": {"name": "Process Injection", "tactic": "defense-evasion",
              "risk": 4, "sources": ["process_creation"],
              "detection": "Abertura de handle remoto e escrita em processo alheio."},
    "T1547": {"name": "Boot or Logon Autostart Execution", "tactic": "persistence",
              "risk": 3, "sources": ["registry", "file"],
              "detection": "Criação de chave de autostart ou arquivo em pasta de inicialização."},
    "T1071": {"name": "Application Layer Protocol", "tactic": "command-and-control",
              "risk": 3, "sources": ["network", "dns"],
              "detection": "Tráfego para destino incomum em protocolo comum (HTTP/DNS)."},
    "T1105": {"name": "Ingress Tool Transfer", "tactic": "command-and-control",
              "risk": 3, "sources": ["network", "file"],
              "detection": "Download de executável por processo que não é navegador/atualizador."},
    "T1566": {"name": "Phishing", "tactic": "initial-access",
              "risk": 4, "sources": ["email"],
              "detection": "Anexo ou link malicioso em e-mail com remetente recém-criado."},
    "T1204": {"name": "User Execution", "tactic": "execution",
              "risk": 3, "sources": ["process_creation", "email"],
              "detection": "Execução de anexo ou instalador por aplicativo de e-mail/escritório."},
    "T1083": {"name": "File and Directory Discovery", "tactic": "discovery",
              "risk": 2, "sources": ["process_creation"],
              "detection": "Enumeração em massa de arquivos por processo não administrativo."},
    "T1046": {"name": "Network Service Discovery", "tactic": "discovery",
              "risk": 2, "sources": ["network"],
              "detection": "Varredura de portas a partir de um host interno."},
    "T1110": {"name": "Brute Force", "tactic": "credential-access",
              "risk": 4, "sources": ["authentication"],
              "detection": "Muitas falhas de logon seguidas para a mesma conta ou origem."},
    "T1486": {"name": "Data Encrypted for Impact", "tactic": "impact",
              "risk": 5, "sources": ["file", "process_creation"],
              "detection": "Criptografia em massa de arquivos com extensão nova ou renomeação."},
    "T1490": {"name": "Inhibit System Recovery", "tactic": "impact",
              "risk": 4, "sources": ["process_creation"],
              "detection": "Exclusão de cópias de sombra (vssadmin/bcdedit) por processo incomum."},
    "T1041": {"name": "Exfiltration Over C2 Channel", "tactic": "exfiltration",
              "risk": 4, "sources": ["network"],
              "detection": "Volume de saída anômalo para destino de comando e controle."},
    "T1070": {"name": "Indicator Removal", "tactic": "defense-evasion",
              "risk": 3, "sources": ["process_creation"],
              "detection": "Limpeza de logs (wevtutil/clear) logo após atividade suspeita."},
    "T1218": {"name": "System Binary Proxy Execution", "tactic": "defense-evasion",
              "risk": 3, "sources": ["process_creation"],
              "detection": "Binário do sistema executando comando fora do seu uso normal."},
    "T1190": {"name": "Exploit Public-Facing Application", "tactic": "initial-access",
              "risk": 4, "sources": ["network", "file"],
              "detection": "Requisição com padrão de exploit contra aplicação exposta."},
    "T1133": {"name": "External Remote Services", "tactic": "initial-access",
              "risk": 3, "sources": ["authentication", "network"],
              "detection": "Logon remoto (RDP/SSH/VPN) de origem nunca vista antes."},
}

_TACTICS = ("reconnaissance", "resource-development", "initial-access", "execution",
            "persistence", "privilege-escalation", "defense-evasion", "credential-access",
            "discovery", "lateral-movement", "collection", "command-and-control",
            "exfiltration", "impact")

# Fontes de log conhecidas por categoria de dado.
_LOG_SOURCE_CATALOG: dict[str, list[str]] = {
    "process_creation": ["Sysmon Event 1 (ProcessCreate)", "EDR process telemetry",
                         "Windows Security 4688"],
    "authentication": ["Active Directory / DC logs", "Windows Security 4624/4625",
                       "VPN/RDP gateway logs"],
    "dns": ["DNS server logs", "EDR DNS telemetry"],
    "network": ["Firewall logs", "Proxy logs", "NetFlow"],
    "file": ["Sysmon Event 11 (FileCreate)", "File audit logs"],
    "registry": ["Sysmon Event 12/13/14 (Registry)"],
    "email": ["Email gateway logs", "Mailbox audit logs"],
    "cloud": ["CloudTrail / cloud audit logs"],
}

# Palavras de campo de detecção -> categoria de dado.
_FIELD_CATEGORIES = (
    (("Image", "CommandLine", "ParentImage", "ProcessName"), "process_creation"),
    (("User", "LogonType", "TargetUserName", "SubjectUserName"), "authentication"),
    (("QueryName", "QueryResults"), "dns"),
    (("DestinationIp", "DestinationPort", "SourceIp", "DestinationHostname"), "network"),
    (("TargetFilename", "FileName", "Hashes"), "file"),
    (("TargetObject", "Details"), "registry"),
)

# Tipo de indicador -> campo Sigma na seleção.
_INDICATOR_FIELDS = {
    "ip": "DestinationIp",
    "domain": "QueryName",
    "url": "Url",
    "hash": "Hashes",
    "process": "Image",
    "command": "CommandLine",
    "file": "TargetFilename",
    "registry": "TargetObject",
    "email": "Sender",
}

_MAX_RULES = 10_000
_MAX_HITS = 100_000


def _require_mapping(value: Any, name: str = "rule") -> dict[str, Any]:
    """Valida que ``value`` é um dict e devolve uma cópia profunda."""
    if not isinstance(value, dict):
        raise ValidationError(f"{name} must be a dict")
    return copy.deepcopy(value)


def _require_list(value: Any, name: str) -> list[Any]:
    """Valida que ``value`` é uma lista e devolve uma cópia profunda."""
    if not isinstance(value, list):
        raise ValidationError(f"{name} must be a list")
    return copy.deepcopy(value)


def _now_iso() -> str:
    """Timestamp UTC atual em ISO 8601."""
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _technique_ids(rule: dict[str, Any]) -> list[str]:
    """IDs de técnica ATT&CK declarados numa regra (``technique_id`` ou ``techniques``)."""
    ids: list[str] = []
    single = rule.get("technique_id")
    if isinstance(single, str) and single.strip():
        ids.append(single.strip().upper())
    for item in rule.get("techniques", []) or []:
        if isinstance(item, str) and item.strip():
            ids.append(item.strip().upper())
        elif isinstance(item, dict) and item.get("id"):
            ids.append(str(item["id"]).strip().upper())
    return sorted(set(ids))


def _parse_verdict(entry: dict[str, Any]) -> str | None:
    """Normaliza o veredito de um disparo: ``"tp"`` ou ``"fp"`` (ou None)."""
    verdict = entry.get("verdict") or entry.get("outcome") or entry.get("result")
    if isinstance(verdict, str):
        norm = verdict.strip().lower().replace(" ", "_").replace("-", "_")
        if norm in ("true_positive", "tp", "true"):
            return "tp"
        if norm in ("false_positive", "fp", "false"):
            return "fp"
    if isinstance(entry.get("true_positive"), bool):
        return "tp" if entry["true_positive"] else "fp"
    if isinstance(entry.get("is_false_positive"), bool):
        return "fp" if entry["is_false_positive"] else "tp"
    return None


def _count_verdicts(history: Any) -> tuple[int, int]:
    """Conta (verdadeiros positivos, falsos positivos) no histórico de disparos."""
    history = _require_list(history, "history")
    if len(history) > _MAX_HITS:
        raise ValidationError(f"too many history entries: max {_MAX_HITS}")
    tp = fp = 0
    for entry in history:
        if not isinstance(entry, dict):
            raise ValidationError("history entries must be dicts")
        verdict = _parse_verdict(entry)
        if verdict == "tp":
            tp += 1
        elif verdict == "fp":
            fp += 1
    return tp, fp


def _yaml_value(value: Any, indent: int = 0) -> str:
    """Serializa um valor simples (str/int/bool/lista/dict) como YAML básico."""
    pad = "  " * indent
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    if value is None:
        return "null"
    if isinstance(value, list):
        if not value:
            return "[]"
        lines = [f"{pad}- {_yaml_value(item, indent + 1)}" for item in value]
        return "\n" + "\n".join(lines)
    if isinstance(value, dict):
        if not value:
            return "{}"
        lines = []
        for key, item in value.items():
            rendered = _yaml_value(item, indent + 1)
            if "\n" in rendered:
                lines.append(f"{pad}{key}:{rendered}")
            else:
                lines.append(f"{pad}{key}: {rendered}")
        return "\n" + "\n".join(lines)
    text = str(value).replace("\\", "\\\\").replace('"', '\\"')
    return f'"{text}"' if re.search(r"[:#\n]|^\s|\s$", text) else text


def draft_sigma_rule_from_hunt(hunt: Any, indicators: Any = None) -> dict[str, Any]:
    """Redige uma regra Sigma a partir de uma caça bem-sucedida e seus indicadores.

    ``hunt`` traz ``name`` (ou ``title``), ``hypothesis`` e, quando houver,
    ``technique_id``, ``log_source``/``category`` e ``description``.
    ``indicators`` é a lista de ``{"type", "value"}`` (ip, domain, hash,
    process, command, file, url, registry, email). Devolve a regra como
    dict e o texto YAML pronto para revisão.
    """
    hunt = _require_mapping(hunt, "hunt")
    title = str(hunt.get("name") or hunt.get("title") or "").strip()
    if not title:
        raise ValidationError("hunt must have a non-empty 'name'/'title'")
    hypothesis = str(hunt.get("hypothesis") or "").strip()
    if not hypothesis:
        raise ValidationError("hunt must have a non-empty 'hypothesis'")
    indicators = _require_list(indicators if indicators is not None else [], "indicators")
    selection: dict[str, Any] = {}
    for indicator in indicators:
        if not isinstance(indicator, dict):
            raise ValidationError("indicators must be dicts with 'type' and 'value'")
        itype = str(indicator.get("type", "")).strip().lower()
        value = str(indicator.get("value", "")).strip()
        if not value:
            raise ValidationError("indicator 'value' must not be empty")
        field = _INDICATOR_FIELDS.get(itype)
        if field is None:
            raise ValidationError(f"unsupported indicator type: {itype}")
        if itype in ("process",):
            selection.setdefault(field, []).append(f"*{value}")
        elif itype in ("command", "hash"):
            selection.setdefault(field, []).append(f"*{value}*")
        else:
            selection.setdefault(field, []).append(value)
    category = str(hunt.get("category") or hunt.get("log_source") or "process_creation").strip()
    product = str(hunt.get("product") or "windows").strip()
    technique_id = str(hunt.get("technique_id") or "").strip().upper()
    level = str(hunt.get("level") or "medium").strip().lower()
    if level not in ("informational", "low", "medium", "high", "critical"):
        raise ValidationError(f"unsupported level: {level}")
    rule: dict[str, Any] = {
        "title": title,
        "id": str(uuid.uuid5(uuid.NAMESPACE_URL, f"garbeige-sigma:{title}")),
        "status": "experimental",
        "description": str(hunt.get("description") or hypothesis),
        "author": str(hunt.get("analyst") or "garbeige"),
        "date": datetime.now(timezone.utc).strftime("%Y/%m/%d"),
        "logsource": {"product": product, "category": category},
        "detection": {"selection": selection,
                      "condition": "selection"} if selection else {"selection": {},
                      "condition": "selection"},
        "level": level,
    }
    if technique_id:
        rule["tags"] = [f"attack.{technique_id.lower()}"]
        rule["technique_id"] = technique_id
    yaml_lines = []
    for key in ("title", "id", "status", "description", "author", "date", "level"):
        yaml_lines.append(f"{key}: {_yaml_value(rule[key])}")
    if "tags" in rule:
        yaml_lines.append(f"tags:{_yaml_value(rule['tags'])}")
    yaml_lines.append(f"logsource:{_yaml_value(rule['logsource'], 1)}")
    yaml_lines.append(f"detection:{_yaml_value(rule['detection'], 1)}")
    return {"rule": rule, "yaml": "\n".join(yaml_lines) + "\n",
            "indicator_count": len(indicators)}


def map_rule_to_mitre_technique(rule: Any) -> dict[str, Any]:
    """Mapeia uma regra de detecção à técnica ATT&CK que ela cobre.

    Lê ``technique_id``/``techniques`` da regra (ou das tags
    ``attack.tXXXX``) e devolve, por técnica, nome, tática, risco e se a
    técnica é conhecida no catálogo local. Técnicas desconhecidas voltam
    com tática ``"unknown"`` e risco neutro.
    """
    rule = _require_mapping(rule, "rule")
    ids = _technique_ids(rule)
    for tag in rule.get("tags", []) or []:
        match = re.match(r"attack\.(t\d{4})", str(tag).strip().lower())
        if match:
            ids.append(match.group(1).upper())
    ids = sorted(set(ids))
    if not ids:
        raise ValidationError("rule has no technique_id, techniques or attack.* tag")
    techniques = []
    for technique_id in ids:
        known = _TECHNIQUES.get(technique_id)
        techniques.append({
            "technique_id": technique_id,
            "name": known["name"] if known else "unknown technique",
            "tactic": known["tactic"] if known else "unknown",
            "risk": known["risk"] if known else 3,
            "known": known is not None,
        })
    return {"rule_id": str(rule.get("id") or rule.get("title") or ""),
            "techniques": techniques,
            "tactics": sorted({t["tactic"] for t in techniques}),
            "max_risk": max(t["risk"] for t in techniques)}


def map_rule_to_log_source(rule: Any) -> dict[str, Any]:
    """Indica quais fontes de log cada regra precisa para disparar.

    Infere as categorias de dado da ``logsource`` da regra e dos campos
    usados na ``detection`` (ex.: ``CommandLine`` pede criação de
    processo). Devolve as fontes, os campos exigidos e as categorias sem
    fonte conhecida no catálogo local.
    """
    rule = _require_mapping(rule, "rule")
    categories: set[str] = set()
    logsource = rule.get("logsource", {})
    if isinstance(logsource, dict):
        category = str(logsource.get("category") or "").strip().lower()
        if category in _LOG_SOURCE_CATALOG:
            categories.add(category)
        elif category:
            categories.add(category)
    detection = rule.get("detection", {})
    fields: set[str] = set()
    if isinstance(detection, dict):
        for selection in detection.values():
            if isinstance(selection, dict):
                fields.update(str(k).split("|")[0] for k in selection)
            elif isinstance(selection, list):
                for item in selection:
                    if isinstance(item, dict):
                        fields.update(str(k).split("|")[0] for k in item)
    for field_names, category in _FIELD_CATEGORIES:
        if fields & set(field_names):
            categories.add(category)
    if not categories:
        raise ValidationError("rule has no identifiable log source (logsource or detection fields)")
    sources: list[dict[str, Any]] = []
    uncovered: list[str] = []
    for category in sorted(categories):
        known = _LOG_SOURCE_CATALOG.get(category)
        if known:
            sources.append({"category": category, "sources": list(known)})
        else:
            uncovered.append(category)
    return {"rule_id": str(rule.get("id") or rule.get("title") or ""),
            "categories": sorted(categories),
            "log_sources": sources,
            "required_fields": sorted(fields),
            "uncovered_categories": uncovered}


def score_rule_precision(rule: Any, history: Any) -> dict[str, Any]:
    """Pontua a precisão da regra pelo histórico de acertos e falsos positivos.

    Precisão = verdadeiros positivos / (verdadeiros + falsos positivos).
    Sem histórico com veredito, a precisão volta ``None`` com grau
    ``"sem dados"``. Graus: >= 0.9 ``"alta"``, >= 0.7 ``"média"``,
    abaixo disso ``"baixa"``.
    """
    rule = _require_mapping(rule, "rule")
    tp, fp = _count_verdicts(history)
    total = tp + fp
    if total == 0:
        return {"rule_id": str(rule.get("id") or rule.get("title") or ""),
                "true_positives": 0, "false_positives": 0, "total": 0,
                "precision": None, "grade": "sem dados"}
    precision = tp / total
    grade = "alta" if precision >= 0.9 else "média" if precision >= 0.7 else "baixa"
    return {"rule_id": str(rule.get("id") or rule.get("title") or ""),
            "true_positives": tp, "false_positives": fp, "total": total,
            "precision": round(precision, 4), "grade": grade}


def estimate_rule_false_positive_rate(rule: Any, history: Any) -> dict[str, Any]:
    """Estima a taxa de falsos positivos da regra no histórico local.

    Taxa = falsos positivos / total de disparos com veredito. Sem
    disparos, a taxa volta ``None``. Avaliação: <= 0.10 ``"aceitável"``,
    <= 0.30 ``"ruidosa"``, acima disso ``"muito ruidosa"``.
    """
    rule = _require_mapping(rule, "rule")
    tp, fp = _count_verdicts(history)
    total = tp + fp
    if total == 0:
        return {"rule_id": str(rule.get("id") or rule.get("title") or ""),
                "false_positives": 0, "total": 0,
                "false_positive_rate": None, "assessment": "sem dados"}
    rate = fp / total
    assessment = "aceitável" if rate <= 0.10 else "ruidosa" if rate <= 0.30 else "muito ruidosa"
    return {"rule_id": str(rule.get("id") or rule.get("title") or ""),
            "false_positives": fp, "total": total,
            "false_positive_rate": round(rate, 4), "assessment": assessment}


def suggest_rule_tuning(rule: Any, history: Any) -> dict[str, Any]:
    """Sugere ajustes de limiar e filtro para reduzir o ruído da regra.

    Usa a taxa de falsos positivos e os valores mais repetidos entre os
    falsos positivos (``value``/``field`` de cada disparo) para propor
    exclusão por allowlist, limiar mínimo de contagem ou refinamento de
    campo. Sem ruído relevante, devolve lista vazia com o motivo.
    """
    rule = _require_mapping(rule, "rule")
    history = _require_list(history, "history")
    tp, fp = _count_verdicts(history)
    total = tp + fp
    suggestions: list[dict[str, str]] = []
    if total == 0:
        return {"rule_id": str(rule.get("id") or rule.get("title") or ""),
                "suggestions": [], "reason": "sem histórico com veredito"}
    fp_rate = fp / total
    if fp_rate > 0.30:
        suggestions.append({
            "action": "raise_threshold",
            "detail": "Taxa de falsos positivos acima de 30%: exigir contagem mínima "
                      "maior (ex.: 5 ocorrências em 10 minutos) antes de alertar.",
            "expected_effect": "Reduzir disparos de eventos isolados benignos.",
        })
    if fp_rate > 0.10:
        common: dict[str, int] = {}
        for entry in history:
            if isinstance(entry, dict) and _parse_verdict(entry) == "fp":
                value = str(entry.get("value") or entry.get("field") or "").strip()
                if value:
                    common[value] = common.get(value, 0) + 1
        top = sorted(common.items(), key=lambda kv: (-kv[1], kv[0]))[:3]
        for value, count in top:
            suggestions.append({
                "action": "add_allowlist_filter",
                "detail": f"Excluir o valor '{value}' ({count} falsos positivos) "
                          "com filtro de exceção documentado na regra.",
                "expected_effect": "Remover a fonte mais repetida de falsos positivos.",
            })
        suggestions.append({
            "action": "refine_field",
            "detail": "Restringir a seleção a campos mais específicos "
                      "(ex.: CommandLine com o argumento exato em vez do processo).",
            "expected_effect": "Aumentar a precisão sem perder os verdadeiros positivos.",
        })
    if not suggestions:
        return {"rule_id": str(rule.get("id") or rule.get("title") or ""),
                "suggestions": [], "reason": "taxa de falsos positivos aceitável"}
    return {"rule_id": str(rule.get("id") or rule.get("title") or ""),
            "false_positive_rate": round(fp_rate, 4), "suggestions": suggestions}


def quarantine_noisy_rule(rule: Any, reason: str, *, reviewer: str | None = None,
                          review_after_days: int = 14) -> dict[str, Any]:
    """Coloca uma regra ruidosa em quarentena documentada até revisão.

    Devolve o registro da quarentena com a regra copiada, motivo, quem
    determinou, data de início e prazo de revisão. A regra original não
    é alterada; o status passa a ``"quarantined"`` só na cópia devolvida.
    """
    rule = _require_mapping(rule, "rule")
    if not isinstance(reason, str) or not reason.strip():
        raise ValidationError("reason must be a non-empty string")
    if not isinstance(review_after_days, int) or review_after_days < 1:
        raise ValidationError("review_after_days must be a positive integer")
    if reviewer is not None and (not isinstance(reviewer, str) or not reviewer.strip()):
        raise ValidationError("reviewer must be a non-empty string when given")
    quarantined = copy.deepcopy(rule)
    quarantined["status"] = "quarantined"
    now = datetime.now(timezone.utc)
    return {"rule": quarantined,
            "rule_id": str(rule.get("id") or rule.get("title") or ""),
            "status": "quarantined",
            "reason": reason.strip(),
            "reviewer": reviewer.strip() if reviewer else None,
            "quarantined_at": now.isoformat().replace("+00:00", "Z"),
            "review_due": (now + timedelta(days=review_after_days)).isoformat().replace("+00:00", "Z")}


def _flatten(mapping: dict[str, Any], prefix: str = "") -> dict[str, Any]:
    """Achata um dict aninhado em chaves pontilhadas para comparação."""
    flat: dict[str, Any] = {}
    for key, value in mapping.items():
        full = f"{prefix}.{key}" if prefix else str(key)
        if isinstance(value, dict):
            flat.update(_flatten(value, full))
        else:
            flat[full] = value
    return flat


def compare_rule_versions(old: Any, new: Any) -> dict[str, Any]:
    """Compara duas versões da mesma regra e lista o que mudou.

    Compara os dicts achatados (chaves pontilhadas) e devolve campos
    adicionados, removidos, alterados (com valor antigo e novo) e
    inalterados, além de um resumo em texto. As versões devem ter o mesmo
    ``id``/``title`` quando ambos estiverem presentes.
    """
    old = _require_mapping(old, "old")
    new = _require_mapping(new, "new")
    for key in ("id", "title"):
        if old.get(key) and new.get(key) and str(old[key]) != str(new[key]):
            raise ValidationError(f"versions refer to different rules ({key} differs)")
    flat_old, flat_new = _flatten(old), _flatten(new)
    added = {k: copy.deepcopy(v) for k, v in flat_new.items() if k not in flat_old}
    removed = {k: copy.deepcopy(v) for k, v in flat_old.items() if k not in flat_new}
    changed = {k: {"old": copy.deepcopy(flat_old[k]), "new": copy.deepcopy(flat_new[k])}
               for k in flat_old if k in flat_new and flat_old[k] != flat_new[k]}
    unchanged = sorted(k for k in flat_old if k in flat_new and flat_old[k] == flat_new[k])
    parts = []
    if added:
        parts.append(f"{len(added)} campo(s) adicionado(s)")
    if removed:
        parts.append(f"{len(removed)} campo(s) removido(s)")
    if changed:
        parts.append(f"{len(changed)} campo(s) alterado(s)")
    summary = "; ".join(parts) if parts else "nenhuma mudança"
    return {"added": added, "removed": removed, "changed": changed,
            "unchanged": unchanged, "summary": summary,
            "changed_count": len(added) + len(removed) + len(changed)}


def _rules_techniques(rules: Any) -> list[tuple[dict[str, Any], list[str]]]:
    """Valida a lista de regras e devolve (regra, [técnicas]) por regra."""
    rules = _require_list(rules, "rules")
    if len(rules) > _MAX_RULES:
        raise ValidationError(f"too many rules: max {_MAX_RULES}")
    parsed = []
    for rule in rules:
        if not isinstance(rule, dict):
            raise ValidationError("rules must be dicts")
        parsed.append((copy.deepcopy(rule), _technique_ids(rule)))
    return parsed


def audit_rule_coverage_gaps(rules: Any, techniques: Any) -> dict[str, Any]:
    """Audita lacunas de cobertura das regras por tática e fonte de dados.

    ``techniques`` é a lista de técnicas que deveriam estar cobertas
    (ids como ``"T1059"`` ou dicts com ``id``/``tactic``). Devolve as
    técnicas cobertas e descobertas, a taxa de cobertura e as lacunas
    agrupadas por tática.
    """
    parsed = _rules_techniques(rules)
    techniques = _require_list(techniques, "techniques")
    wanted: dict[str, str] = {}
    for item in techniques:
        if isinstance(item, str) and item.strip():
            tid = item.strip().upper()
            known = _TECHNIQUES.get(tid)
            wanted[tid] = known["tactic"] if known else "unknown"
        elif isinstance(item, dict) and item.get("id"):
            tid = str(item["id"]).strip().upper()
            wanted[tid] = str(item.get("tactic") or
                              (_TECHNIQUES[tid]["tactic"] if tid in _TECHNIQUES else "unknown"))
        else:
            raise ValidationError("techniques must be ids or dicts with 'id'")
    if not wanted:
        raise ValidationError("techniques must not be empty")
    covered = {tid for _, tids in parsed for tid in tids} & set(wanted)
    uncovered = sorted(set(wanted) - covered)
    gaps_by_tactic: dict[str, list[str]] = {}
    for tid in uncovered:
        gaps_by_tactic.setdefault(wanted[tid], []).append(tid)
    return {"covered": sorted(covered), "uncovered": uncovered,
            "coverage_rate": round(len(covered) / len(wanted), 4),
            "total_techniques": len(wanted),
            "gaps_by_tactic": {k: sorted(v) for k, v in sorted(gaps_by_tactic.items())}}


def map_coverage_by_tactic(rules: Any) -> dict[str, Any]:
    """Mapeia a cobertura de detecção por tática do ATT&CK.

    Conta, por tática, quantas regras e quantas técnicas distintas estão
    cobertas. Técnicas fora do catálogo local caem em ``"unknown"``.
    """
    parsed = _rules_techniques(rules)
    coverage: dict[str, dict[str, Any]] = {}
    for rule, tids in parsed:
        rule_id = str(rule.get("id") or rule.get("title") or "")
        for tid in tids:
            tactic = _TECHNIQUES[tid]["tactic"] if tid in _TECHNIQUES else "unknown"
            entry = coverage.setdefault(tactic, {"rule_count": 0, "techniques": set(), "rules": []})
            entry["rule_count"] += 1
            entry["techniques"].add(tid)
            entry["rules"].append(rule_id)
    result = {tactic: {"rule_count": entry["rule_count"],
                       "techniques": sorted(entry["techniques"]),
                       "technique_count": len(entry["techniques"]),
                       "rules": sorted(set(entry["rules"]))}
             for tactic, entry in sorted(coverage.items())}
    uncovered_tactics = [t for t in _TACTICS if t not in result]
    return {"by_tactic": result, "covered_tactics": sorted(result),
            "uncovered_tactics": uncovered_tactics}


def map_coverage_by_data_source(rules: Any) -> dict[str, Any]:
    """Mapeia a cobertura de detecção por fonte de dados disponível.

    Usa :func:`map_rule_to_log_source` em cada regra e agrega por
    categoria de dado. Regras sem fonte identificável são listadas em
    ``unmapped_rules`` em vez de abortar a agregação.
    """
    parsed = _rules_techniques(rules)
    coverage: dict[str, dict[str, Any]] = {}
    unmapped: list[str] = []
    for rule, _tids in parsed:
        rule_id = str(rule.get("id") or rule.get("title") or "")
        try:
            mapped = map_rule_to_log_source(rule)
        except ValidationError:
            unmapped.append(rule_id)
            continue
        for category in mapped["categories"]:
            entry = coverage.setdefault(category, {"rule_count": 0, "rules": []})
            entry["rule_count"] += 1
            entry["rules"].append(rule_id)
    result = {cat: {"rule_count": entry["rule_count"], "rules": sorted(set(entry["rules"]))}
             for cat, entry in sorted(coverage.items())}
    uncovered = [cat for cat in sorted(_LOG_SOURCE_CATALOG) if cat not in result]
    return {"by_data_source": result, "covered_sources": sorted(result),
            "uncovered_sources": uncovered, "unmapped_rules": sorted(unmapped)}


def suggest_missing_detections(techniques: Any, rules: Any) -> dict[str, Any]:
    """Sugere detecções ausentes a partir de técnicas sem cobertura.

    Para cada técnica de ``techniques`` sem regra que a cubra, devolve
    uma sugestão com nome, tática, prioridade (pelo risco da técnica) e
    a fonte de log sugerida. Técnicas fora do catálogo local voltam com
    prioridade ``"média"`` e sugestão genérica.
    """
    audit = audit_rule_coverage_gaps(rules, techniques)
    suggestions = []
    for tid in audit["uncovered"]:
        known = _TECHNIQUES.get(tid)
        if known:
            priority = "alta" if known["risk"] >= 4 else "média" if known["risk"] == 3 else "baixa"
            suggestions.append({
                "technique_id": tid, "name": known["name"], "tactic": known["tactic"],
                "priority": priority, "risk": known["risk"],
                "suggested_log_sources": list(known["sources"]),
                "detection_idea": known["detection"],
            })
        else:
            suggestions.append({
                "technique_id": tid, "name": "unknown technique", "tactic": "unknown",
                "priority": "média", "risk": 3, "suggested_log_sources": [],
                "detection_idea": "Levantar a técnica no ATT&CK e mapear a fonte de log antes de redigir a regra.",
            })
    suggestions.sort(key=lambda s: (-s["risk"], s["technique_id"]))
    return {"suggestions": suggestions, "missing_count": len(suggestions),
            "covered_count": len(audit["covered"])}


def rank_detections_by_risk(detections: Any, exposure: Any = None) -> list[dict[str, Any]]:
    """Ordena detecções pelo risco da técnica coberta e exposição do ambiente.

    ``detections`` é a lista de regras (com ``technique_id``/``techniques``).
    ``exposure`` é um dict ``{technique_id: fator}`` (0 a 2; padrão 0) que
    eleva a pontuação quando a técnica é mais exposta no ambiente. A
    pontuação é ``risco * (1 + exposição)``; empates desempatam pelo id.
    """
    parsed = _rules_techniques(detections)
    exposure = _require_mapping(exposure, "exposure") if exposure is not None else {}
    ranked = []
    for rule, tids in parsed:
        risk = 0
        for tid in tids:
            risk = max(risk, _TECHNIQUES[tid]["risk"] if tid in _TECHNIQUES else 3)
        factor = 0.0
        for tid in tids:
            value = exposure.get(tid, 0)
            if not isinstance(value, (int, float)) or isinstance(value, bool) or not 0 <= value <= 2:
                raise ValidationError(f"exposure for {tid} must be a number between 0 and 2")
            factor = max(factor, float(value))
        score = round(risk * (1 + factor), 2)
        ranked.append({"rule_id": str(rule.get("id") or rule.get("title") or ""),
                       "technique_ids": tids, "risk": risk,
                       "exposure_factor": factor, "risk_score": score})
    ranked.sort(key=lambda item: (-item["risk_score"], item["rule_id"]))
    return ranked


def correlate_rule_hits(hits: Any) -> dict[str, Any]:
    """Correlaciona disparos de regras diferentes sobre o mesmo evento.

    Agrupa os disparos por ``event_id`` quando presente; sem ele, agrupa
    por (ativo, minuto do timestamp). Cada grupo lista as regras que
    dispararam juntas, o que indica um mesmo comportamento observado por
    ângulos diferentes.
    """
    hits = _require_list(hits, "hits")
    if len(hits) > _MAX_HITS:
        raise ValidationError(f"too many hits: max {_MAX_HITS}")
    groups: dict[str, dict[str, Any]] = {}
    for hit in hits:
        if not isinstance(hit, dict):
            raise ValidationError("hits must be dicts")
        rule_id = str(hit.get("rule_id") or hit.get("rule") or "").strip()
        if not rule_id:
            raise ValidationError("hit must have a 'rule_id'")
        event_id = str(hit.get("event_id") or "").strip()
        if event_id:
            key = f"event:{event_id}"
        else:
            asset = str(hit.get("asset") or hit.get("host") or "unknown").strip()
            when = str(hit.get("timestamp") or hit.get("time") or "").strip()
            minute = when[:16] if len(when) >= 16 else when or "unknown"
            key = f"asset-time:{asset}@{minute}"
        entry = groups.setdefault(key, {"key": key, "rule_ids": [], "hits": [], "count": 0})
        entry["hits"].append(copy.deepcopy(hit))
        if rule_id not in entry["rule_ids"]:
            entry["rule_ids"].append(rule_id)
        entry["count"] += 1
    ordered = sorted(groups.values(), key=lambda g: (-len(g["rule_ids"]), -g["count"], g["key"]))
    for entry in ordered:
        entry["rule_ids"] = sorted(entry["rule_ids"])
    multi = [g for g in ordered if len(g["rule_ids"]) > 1]
    return {"groups": ordered, "group_count": len(ordered),
            "correlated_groups": len(multi), "total_hits": len(hits),
            "multi_rule_groups": multi}


def build_detection_backlog(gaps: Any) -> list[dict[str, Any]]:
    """Monta o backlog de detecções a criar a partir das lacunas mapeadas.

    ``gaps`` é a lista de técnicas sem cobertura (ids ou dicts com
    ``id``/``tactic``). Cada item ganha título, prioridade pelo risco da
    técnica e esforço estimado (táticas de descoberta/coleta tendem a
    esforço baixo; acesso a credencial e impacto, alto).
    """
    gaps = _require_list(gaps, "gaps")
    if not gaps:
        raise ValidationError("gaps must not be empty")
    low_effort = {"discovery", "collection", "reconnaissance"}
    high_effort = {"credential-access", "impact", "privilege-escalation"}
    backlog = []
    for index, gap in enumerate(gaps, start=1):
        if isinstance(gap, str):
            tid, tactic = gap.strip().upper(), None
        elif isinstance(gap, dict) and gap.get("id"):
            tid = str(gap["id"]).strip().upper()
            tactic = str(gap.get("tactic") or "").strip().lower() or None
        else:
            raise ValidationError("gaps must be technique ids or dicts with 'id'")
        if not tid:
            raise ValidationError("gap technique id must not be empty")
        known = _TECHNIQUES.get(tid)
        tactic = tactic or (known["tactic"] if known else "unknown")
        risk = known["risk"] if known else 3
        priority = "alta" if risk >= 4 else "média" if risk == 3 else "baixa"
        effort = "baixo" if tactic in low_effort else "alto" if tactic in high_effort else "médio"
        backlog.append({
            "id": f"DET-{index:03d}",
            "title": f"Detecção para {tid}" + (f" — {known['name']}" if known else ""),
            "technique_id": tid, "tactic": tactic, "priority": priority,
            "risk": risk, "effort": effort, "status": "backlog",
        })
    return backlog


def prioritize_detection_backlog(backlog: Any) -> list[dict[str, Any]]:
    """Prioriza o backlog de detecções por risco e esforço estimado.

    Pontuação = risco * 2 − peso do esforço (baixo 0, médio 1, alto 2).
    Ordena do maior para o menor e atribui ``priority_rank`` e tier
    (``P1`` para pontuação >= 8, ``P2`` para >= 5, ``P3`` para o resto).
    """
    backlog = _require_list(backlog, "backlog")
    if not backlog:
        raise ValidationError("backlog must not be empty")
    effort_weight = {"baixo": 0, "médio": 1, "medio": 1, "alto": 2}
    prioritized = []
    for item in backlog:
        if not isinstance(item, dict):
            raise ValidationError("backlog items must be dicts")
        risk = item.get("risk")
        if not isinstance(risk, (int, float)) or isinstance(risk, bool) or not 1 <= risk <= 5:
            raise ValidationError("backlog item 'risk' must be a number between 1 and 5")
        effort = str(item.get("effort") or "médio").strip().lower()
        if effort not in effort_weight:
            raise ValidationError(f"unsupported effort: {effort}")
        score = risk * 2 - effort_weight[effort]
        entry = copy.deepcopy(item)
        entry["score"] = score
        entry["tier"] = "P1" if score >= 8 else "P2" if score >= 5 else "P3"
        prioritized.append(entry)
    prioritized.sort(key=lambda item: (-item["score"], item.get("id", "")))
    for rank, item in enumerate(prioritized, start=1):
        item["priority_rank"] = rank
    return prioritized
