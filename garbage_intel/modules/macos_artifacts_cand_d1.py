"""Artefatos do macOS — lote D04 (grupo D).

Parsers offline e somente leitura de artefatos do macOS fornecidos
pelo operador como texto exportado: saída do ``csrutil status``,
logs do Gatekeeper/XProtect/MRT, export do ``log show``, panic logs,
saídas do ``pmset`` e do ``system_profiler``, status do FileVault,
da senha de firmware, do Secure Enclave, do Activation Lock e da
inscrição MDM/DEP.

Nada aqui executa comandos nem acessa o disco ou a rede: a entrada
é sempre texto (ou dict já decodificado) entregue pelo operador.
Valores de segredos nunca aparecem na saída — o inventário do
FileVault, por exemplo, registra apenas a existência de chaves de
recuperação, nunca o valor da chave.

Limitação LGPD: os artefatos podem conter dados pessoais do dono
do dispositivo (nomes de usuário, apps, caminhos). Este módulo só
normaliza artefatos de um dispositivo que o próprio operador possui
e forneceu; nada é correlacionado com terceiros nem serve para
doxxing.
"""

from __future__ import annotations

import plistlib
import re
from typing import Any

from ..errors import ValidationError

_MAX_TEXT = 50_000_000
_MAX_ROWS = 100_000

_RE_TIMESTAMP = re.compile(
    r"(\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:[+-]\d{2}:?\d{2}|Z)?)"
)
_RE_PMSET_TS = re.compile(
    r"^(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}(?:\.\d+)?\s*[+-]\d{4})"
)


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
    """Devolve as linhas não vazias do texto."""
    return [line.strip() for line in text.splitlines() if line.strip()]


def _load_plist_or_dict(source: Any, what: str) -> dict[str, Any]:
    """Decodifica um plist XML (texto/bytes) ou aceita dict pronto."""
    if isinstance(source, dict):
        return source
    if isinstance(source, (bytes, bytearray)):
        raw = bytes(source)
    elif isinstance(source, str):
        raw = _require_text(source, what).encode("utf-8")
    else:
        raise ValidationError(f"{what} precisa ser texto plist, bytes ou dicionário")
    if len(raw) > _MAX_TEXT:
        raise ValidationError(f"{what} excede o limite de {_MAX_TEXT} caracteres")
    try:
        data = plistlib.loads(raw)
    except Exception as exc:
        raise ValidationError(f"{what} não é um plist válido: {exc}") from exc
    if not isinstance(data, dict):
        raise ValidationError(f"{what} precisa ser um plist de nível superior (dict)")
    return data


def _bool_word(value: str | None) -> bool | None:
    """Converte enabled/disabled/yes/no/on/off para bool."""
    if value is None:
        return None
    word = value.strip().lower()
    if word in ("enabled", "enable", "yes", "on", "true", "1"):
        return True
    if word in ("disabled", "disable", "no", "off", "false", "0"):
        return False
    return None


def _parse_bool_field(text: str, labels: tuple[str, ...]) -> bool | None:
    """Procura ``Label: valor`` no texto e converte o valor para bool."""
    for label in labels:
        match = re.search(rf"(?im)^{re.escape(label)}\s*:\s*(.+?)\s*$", text)
        if match:
            result = _bool_word(match.group(1))
            if result is not None:
                return result
    return None


# ---------------------------------------------------------------------------
# SIP / Gatekeeper / XProtect / MRT
# ---------------------------------------------------------------------------


def parse_sip_status(text: str) -> dict[str, Any]:
    """Verifica o status da Proteção de Integridade do Sistema (SIP).

    Lê a saída do ``csrutil status``. Devolve se o SIP está
    habilitado e o mapa de configurações (Apple Internal, Kext
    Signing, Filesystem Protections, Debugging Restrictions, DTrace
    Restrictions, NVRAM Protections, BaseSystem Verification).
    """
    text = _require_text(text, "a saída do csrutil status")
    status = None
    match = re.search(
        r"System Integrity Protection status:\s*(\w+)", text, re.IGNORECASE
    )
    if match:
        status = match.group(1).lower()
    config: dict[str, bool] = {}
    for line in text.splitlines():
        item = re.match(r"\s*([A-Za-z][A-Za-z ]*?):\s*(enabled|disabled)\s*\.?\s*$", line)
        if item:
            key = item.group(1).strip()
            if key.lower() != "system integrity protection status":
                config[key] = item.group(2).lower() == "enabled"
    if status is None and not config:
        raise ValidationError("saída do csrutil status não reconhecida")
    return {
        "status": status,
        "enabled": status == "enabled" if status is not None else None,
        "configuration": config,
    }


def parse_gatekeeper_history(text: str) -> dict[str, Any]:
    """Reconstrói o histórico de decisões do Gatekeeper.

    Lê linhas de log com data, decisão (allowed/denied/blocked),
    aplicativo e caminho. Devolve as decisões ordenadas como no log
    e o resumo por decisão.
    """
    text = _require_text(text, "o log do Gatekeeper")
    decisions: list[dict[str, Any]] = []
    counts: dict[str, int] = {}
    for line in _lines(text):
        match = re.search(
            r"(?i)\b(allowed|denied|blocked|rejected|quarantined)\b", line
        )
        if not match:
            continue
        decision = match.group(1).lower()
        ts = _RE_TIMESTAMP.search(line)
        path_match = re.search(r"(/[\w\-./ ]+?\.(?:app|dmg|pkg))\b", line)
        app_match = re.search(r"(?i)(?:app|application)\s*[:=]\s*([^\s,;]+)", line)
        decisions.append(
            {
                "timestamp": ts.group(1) if ts else None,
                "decision": decision,
                "app": app_match.group(1) if app_match else None,
                "path": path_match.group(1).strip() if path_match else None,
                "line": line,
            }
        )
        counts[decision] = counts.get(decision, 0) + 1
    if not decisions:
        raise ValidationError("nenhuma decisão do Gatekeeper encontrada no log")
    return {"decisions": decisions, "total": len(decisions), "by_decision": counts}


def parse_xprotect_remediation(text: str) -> dict[str, Any]:
    """Lista remediações executadas pelo XProtect.

    Lê linhas com data, ação (removed/quarantined/blocked) e nome
    da ameaça ou caminho. Devolve as remediações e o resumo por
    ameaça.
    """
    text = _require_text(text, "o log do XProtect")
    remediations: list[dict[str, Any]] = []
    by_threat: dict[str, int] = {}
    for line in _lines(text):
        match = re.search(
            r"(?i)\b(removed|quarantined|blocked|deleted|cleaned|remediated)\b",
            line,
        )
        if not match:
            continue
        ts = _RE_TIMESTAMP.search(line)
        threat_match = re.search(
            r"(?i)(?:threat|malware|detected|remediation)\s*[:=]\s*([A-Za-z0-9._\-/ ]+?)(?:\s+at\s+|\s*$)",
            line,
        )
        path_match = re.search(r"(/[\w\-./ ]+)", line)
        threat = threat_match.group(1).strip() if threat_match else None
        remediations.append(
            {
                "timestamp": ts.group(1) if ts else None,
                "action": match.group(1).lower(),
                "threat": threat,
                "path": path_match.group(1).strip() if path_match else None,
                "line": line,
            }
        )
        if threat:
            by_threat[threat] = by_threat.get(threat, 0) + 1
    if not remediations:
        raise ValidationError("nenhuma remediação do XProtect encontrada no log")
    return {
        "remediations": remediations,
        "total": len(remediations),
        "by_threat": by_threat,
    }


def parse_mrt_logs(text: str) -> dict[str, Any]:
    """Lista eventos da ferramenta de remoção de malware (MRT).

    Lê linhas de log da MRT com data, evento e detalhes. Devolve
    os eventos e o resumo por tipo de evento.
    """
    text = _require_text(text, "o log da MRT")
    events: list[dict[str, Any]] = []
    by_event: dict[str, int] = {}
    for line in _lines(text):
        if not re.search(r"(?i)\b(mrt|malware removal|removal tool)\b", line):
            continue
        ts = _RE_TIMESTAMP.search(line)
        kind_match = re.search(
            r"(?i)\b(scan|removal|update|detection|quarantine|finished|started|complete)\b",
            line,
        )
        kind = kind_match.group(1).lower() if kind_match else "event"
        events.append(
            {
                "timestamp": ts.group(1) if ts else None,
                "event": kind,
                "line": line,
            }
        )
        by_event[kind] = by_event.get(kind, 0) + 1
    if not events:
        raise ValidationError("nenhum evento da MRT encontrado no log")
    return {"events": events, "total": len(events), "by_event": by_event}


# ---------------------------------------------------------------------------
# Log unificado / kernel panic
# ---------------------------------------------------------------------------


def parse_unified_log_filters(
    text: str, filters: dict[str, Any] | None = None
) -> dict[str, Any]:
    """Aplica filtros ao log unificado exportado (``log show``).

    Cada linha é analisada em data, nível, processo/subsystem e
    mensagem. ``filters`` aceita ``level``, ``process``,
    ``subsystem`` e ``message_contains`` (todos opcionais, com
    comparação sem diferenciar maiúsculas e minúsculas). Devolve
    as entradas que passam em todos os filtros e o resumo por nível.
    """
    text = _require_text(text, "o export do log unificado")
    filters = filters or {}
    if not isinstance(filters, dict):
        raise ValidationError("filters precisa ser um dicionário")
    level = str(filters.get("level", "")).lower() or None
    process = str(filters.get("process", "")).lower() or None
    subsystem = str(filters.get("subsystem", "")).lower() or None
    message_contains = str(filters.get("message_contains", "")).lower() or None
    entries: list[dict[str, Any]] = []
    by_level: dict[str, int] = {}
    for line in _lines(text):
        ts = _RE_TIMESTAMP.search(line)
        level_match = re.search(
            r"\b(Default|Info|Debug|Error|Fault)\b", line
        )
        entry_level = level_match.group(1).lower() if level_match else None
        proc_match = re.search(
            r"\b(?:0x[0-9a-fA-F]+\s+)?(?:Default|Info|Debug|Error|Fault)\s+\d+\s+\d+\s+([A-Za-z0-9_.\-]+)",
            line,
        )
        proc = proc_match.group(1) if proc_match else None
        subsystem_match = re.search(r"\[([^\]]+)\]", line)
        entry_subsystem = subsystem_match.group(1) if subsystem_match else None
        message = line
        if level and entry_level != level:
            continue
        if process and (proc or "").lower() != process:
            continue
        if subsystem and (entry_subsystem or "").lower() != subsystem:
            continue
        if message_contains and message_contains not in message.lower():
            continue
        entries.append(
            {
                "timestamp": ts.group(1) if ts else None,
                "level": entry_level,
                "process": proc,
                "subsystem": entry_subsystem,
                "message": message,
            }
        )
        if entry_level:
            by_level[entry_level] = by_level.get(entry_level, 0) + 1
    return {
        "entries": entries,
        "total": len(entries),
        "by_level": by_level,
        "filters_applied": {
            k: v
            for k, v in filters.items()
            if k in ("level", "process", "subsystem", "message_contains")
        },
    }


def parse_kernel_panic_logs(text: str) -> dict[str, Any]:
    """Extrai kernel panics com causa e backtrace.

    Lê panic logs: cada bloco começa com ``panic(cpu ...)`` e
    pode trazer a causa, o processo e a seção ``Kernel Extensions
    in backtrace``. Devolve um item por panic com causa, processo
    e lista de extensões do backtrace.
    """
    text = _require_text(text, "o panic log")
    blocks = re.split(r"(?m)(?=^panic\(cpu)", text)
    panics: list[dict[str, Any]] = []
    for block in blocks:
        if not block.strip().startswith("panic(cpu"):
            continue
        first_line = block.splitlines()[0]
        cpu_match = re.search(r"panic\(cpu\s+(\d+)", first_line)
        caller_match = re.search(r"caller\s+(0x[0-9a-fA-F]+)", first_line)
        cause_match = re.search(
            r"(?im)^panic.*?:\s*(.+)$", first_line
        )
        cause = None
        if cause_match:
            cause = cause_match.group(1).strip()
        proc_match = re.search(
            r"(?im)^\s*(?:Process name|BSD process name|Process):\s*(.+?)\s*$",
            block,
        )
        ts_match = _RE_TIMESTAMP.search(block)
        backtrace: list[str] = []
        in_bt = False
        for line in block.splitlines():
            if re.search(r"Kernel Extensions in backtrace", line, re.IGNORECASE):
                in_bt = True
                continue
            if in_bt:
                item = re.match(r"\s*([A-Za-z0-9_.]+(?:\([^)]*\))?)\s*$", line)
                if item and item.group(1):
                    backtrace.append(item.group(1))
                elif line.strip() == "":
                    continue
                elif re.match(r"^\s*[A-Z][A-Za-z ]+:", line):
                    in_bt = False
        panics.append(
            {
                "cpu": int(cpu_match.group(1)) if cpu_match else None,
                "caller": caller_match.group(1) if caller_match else None,
                "cause": cause,
                "process": proc_match.group(1).strip() if proc_match else None,
                "timestamp": ts_match.group(1) if ts_match else None,
                "backtrace": backtrace,
            }
        )
    if not panics:
        raise ValidationError("nenhum kernel panic encontrado no log")
    return {"panics": panics, "total": len(panics)}


# ---------------------------------------------------------------------------
# Energia / sono / térmico / bateria
# ---------------------------------------------------------------------------


def parse_sleep_wake_events(text: str) -> dict[str, Any]:
    """Lista eventos de suspensão e wake.

    Lê a saída do ``pmset -g log`` (ou do log unificado) e
    classifica cada linha em sleep, wake, dark wake ou hibernação.
    Devolve os eventos ordenados como no log e o resumo por tipo.
    """
    text = _require_text(text, "o log de suspensão/wake")
    events: list[dict[str, Any]] = []
    by_type: dict[str, int] = {}
    for line in _lines(text):
        lowered = line.lower()
        if "darkwake" in lowered or "dark wake" in lowered:
            kind = "darkwake"
        elif "hibernat" in lowered:
            kind = "hibernate"
        elif re.search(r"\bwake\b", lowered):
            kind = "wake"
        elif re.search(r"\bsleep\b", lowered):
            kind = "sleep"
        else:
            continue
        ts = _RE_PMSET_TS.search(line) or _RE_TIMESTAMP.search(line)
        reason_match = re.search(r"(?i)(?:reason|cause)\s*[:=]\s*([^\s,;]+)", line)
        events.append(
            {
                "timestamp": ts.group(1) if ts else None,
                "type": kind,
                "reason": reason_match.group(1) if reason_match else None,
                "line": line,
            }
        )
        by_type[kind] = by_type.get(kind, 0) + 1
    if not events:
        raise ValidationError("nenhum evento de suspensão/wake encontrado no log")
    return {"events": events, "total": len(events), "by_type": by_type}


def parse_power_events(text: str) -> dict[str, Any]:
    """Lista eventos de energia e bateria (``pmset``).

    Lê linhas do ``pmset -g log``/``pmset -g batt`` com troca de
    fonte (AC/bateria), carga, descarga e bateria fraca. Devolve
    os eventos e o resumo por tipo.
    """
    text = _require_text(text, "o log de energia")
    events: list[dict[str, Any]] = []
    by_type: dict[str, int] = {}
    for line in _lines(text):
        lowered = line.lower()
        if "using ac" in lowered or "ac power" in lowered or "charging" in lowered:
            kind = "ac_power"
        elif "using batt" in lowered or "battery power" in lowered:
            kind = "battery_power"
        elif "low battery" in lowered or "battery low" in lowered:
            kind = "low_battery"
        elif "charge" in lowered:
            kind = "charge"
        elif "discharg" in lowered:
            kind = "discharge"
        elif "power" in lowered or "battery" in lowered:
            kind = "power"
        else:
            continue
        ts = _RE_PMSET_TS.search(line) or _RE_TIMESTAMP.search(line)
        pct_match = re.search(r"(\d{1,3})\s*%", line)
        events.append(
            {
                "timestamp": ts.group(1) if ts else None,
                "type": kind,
                "battery_percent": int(pct_match.group(1)) if pct_match else None,
                "line": line,
            }
        )
        by_type[kind] = by_type.get(kind, 0) + 1
    if not events:
        raise ValidationError("nenhum evento de energia encontrado no log")
    return {"events": events, "total": len(events), "by_type": by_type}


def parse_thermal_events(text: str) -> dict[str, Any]:
    """Lista eventos térmicos e throttling.

    Lê linhas com menção a temperatura, throttling, ventoinha ou
    pressão térmica. Devolve os eventos com a temperatura em
    graus Celsius quando informada e o resumo por tipo.
    """
    text = _require_text(text, "o log térmico")
    events: list[dict[str, Any]] = []
    by_type: dict[str, int] = {}
    for line in _lines(text):
        lowered = line.lower()
        if "throttl" in lowered:
            kind = "throttle"
        elif "thermal" in lowered or "temperature" in lowered:
            kind = "thermal"
        elif "fan" in lowered:
            kind = "fan"
        elif "overheat" in lowered:
            kind = "overheat"
        else:
            continue
        ts = _RE_TIMESTAMP.search(line)
        temp_match = re.search(r"(-?\d+(?:\.\d+)?)\s*°?\s*[Cc]\b", line)
        events.append(
            {
                "timestamp": ts.group(1) if ts else None,
                "type": kind,
                "temperature_c": float(temp_match.group(1)) if temp_match else None,
                "line": line,
            }
        )
        by_type[kind] = by_type.get(kind, 0) + 1
    if not events:
        raise ValidationError("nenhum evento térmico encontrado no log")
    return {"events": events, "total": len(events), "by_type": by_type}


def parse_battery_health(source: Any) -> dict[str, Any]:
    """Lê a saúde da bateria (ciclos, capacidade).

    Aceita a saída textual do ``system_profiler SPPowerDataType``
    ou um dict já decodificado com as chaves ``Cycle Count``,
    ``Condition``, ``Maximum Capacity``, ``Full Charge Capacity``
    e ``Design Capacity``. Devolve ciclos, condição e a saúde em
    porcentagem (capacidade máxima / capacidade de projeto).
    """
    if isinstance(source, dict):
        data = source
    else:
        text = _require_text(source, "a saída do system_profiler")
        data = {}
        for line in text.splitlines():
            item = re.match(r"\s*([^:]+):\s*(.+?)\s*$", line)
            if item:
                data[item.group(1).strip()] = item.group(2).strip()
    if not data:
        raise ValidationError("nenhum dado de bateria encontrado")
    cycles = data.get("Cycle Count") or data.get("cycle_count")
    try:
        cycles = int(str(cycles).replace(",", "")) if cycles is not None else None
    except (TypeError, ValueError):
        cycles = None
    condition = data.get("Condition") or data.get("condition")
    max_cap = data.get("Maximum Capacity") or data.get("maximum_capacity")
    full_cap = data.get("Full Charge Capacity") or data.get("full_charge_capacity")
    design_cap = data.get("Design Capacity") or data.get("design_capacity")

    def _num(value: Any) -> float | None:
        if value is None:
            return None
        try:
            return float(str(value).replace(",", "").replace(" mAh", ""))
        except (TypeError, ValueError):
            return None

    max_cap_n = _num(max_cap)
    design_cap_n = _num(design_cap)
    full_cap_n = _num(full_cap)
    health_pct = None
    if max_cap_n is not None and design_cap_n:
        health_pct = round(max_cap_n / design_cap_n * 100, 1)
    elif full_cap_n is not None and design_cap_n:
        health_pct = round(full_cap_n / design_cap_n * 100, 1)
    return {
        "cycle_count": cycles,
        "condition": condition,
        "maximum_capacity_mah": max_cap_n,
        "full_charge_capacity_mah": full_cap_n,
        "design_capacity_mah": design_cap_n,
        "health_percent": health_pct,
    }


# ---------------------------------------------------------------------------
# Segurança do dispositivo
# ---------------------------------------------------------------------------


def parse_filevault_recovery(source: Any) -> dict[str, Any]:
    """Inventaria chaves de recuperação FileVault registradas.

    Lê a saída do ``fdesetup status``/``fdesetup list`` (ou dict).
    Devolve se o FileVault está ativo, os usuários com acesso e se
    há chave de recuperação registrada. O valor da chave nunca é
    lido nem devolvido — apenas a existência do registro.
    """
    if isinstance(source, dict):
        data = source
        enabled = data.get("enabled")
        if enabled is None:
            enabled = data.get("FileVault")
        users = data.get("users") or []
        recovery = data.get("recovery_key_registered")
        if recovery is None:
            recovery = data.get("has_recovery_key")
        return {
            "enabled": bool(enabled) if enabled is not None else None,
            "users": [str(u) for u in users],
            "recovery_key_registered": bool(recovery) if recovery is not None else None,
        }
    text = _require_text(source, "a saída do fdesetup")
    enabled = _parse_bool_field(text, ("FileVault is", "FileVault"))
    if enabled is None:
        match = re.search(r"(?i)FileVault is (On|Off)", text)
        if match:
            enabled = match.group(1).lower() == "on"
    users: list[str] = []
    for line in text.splitlines():
        item = re.match(r"\s*([A-Za-z0-9_.\-]+)\s*,\s*[0-9A-Fa-f-]{36}\s*$", line)
        if item:
            users.append(item.group(1))
        elif re.search(r"(?i)user\s*[:=]\s*(\S+)", line):
            users.append(re.search(r"(?i)user\s*[:=]\s*(\S+)", line).group(1))
    recovery = None
    if re.search(r"(?i)recovery key", text):
        recovery = not re.search(r"(?i)no recovery key|recovery key:\s*(none|not set)", text)
    return {
        "enabled": enabled,
        "users": users,
        "recovery_key_registered": recovery,
    }


def parse_firmware_password(text: str) -> dict[str, Any]:
    """Verifica o status da senha de firmware.

    Lê a saída do ``firmwarepasswd -check``. Devolve se a senha
    está habilitada e o modo (full/command) quando informado.
    """
    text = _require_text(text, "a saída do firmwarepasswd")
    enabled = _parse_bool_field(text, ("Password Enabled", "Firmware Password"))
    if enabled is None:
        if re.search(r"(?i)password enabled:\s*yes", text):
            enabled = True
        elif re.search(r"(?i)password enabled:\s*no", text):
            enabled = False
    mode_match = re.search(r"(?i)mode\s*[:=]\s*(\w+)", text)
    if enabled is None:
        raise ValidationError("status da senha de firmware não reconhecido")
    return {
        "enabled": enabled,
        "mode": mode_match.group(1).lower() if mode_match else None,
    }


def parse_secure_enclave(text: str) -> dict[str, Any]:
    """Verifica o status do Secure Enclave.

    Lê texto de diagnóstico do Secure Enclave (SEP). Devolve se
    o enclave está presente/ativo e os recursos informados
    (Touch ID, Face ID, chaves).
    """
    text = _require_text(text, "o diagnóstico do Secure Enclave")
    if not re.search(r"(?i)secure enclave|sep\b", text):
        raise ValidationError("nenhuma menção ao Secure Enclave no texto")
    status = _parse_bool_field(text, ("Secure Enclave", "SEP Status", "Status"))
    present = status
    if present is None:
        present = not re.search(r"(?i)not (present|available|supported)", text)
    features: list[str] = []
    for feature in ("Touch ID", "Face ID", "Secure Enclave Processor"):
        if re.search(re.escape(feature), text, re.IGNORECASE):
            features.append(feature)
    return {"present": present, "status": status, "features": features}


def parse_activation_lock(text: str) -> dict[str, Any]:
    """Verifica o status do Activation Lock.

    Lê a saída de ``profiles``/MDM ou do ``system_profiler`` com
    o campo Activation Lock. Devolve se o bloqueio está ativado.
    """
    text = _require_text(text, "a saída com o Activation Lock")
    enabled = _parse_bool_field(text, ("Activation Lock",))
    if enabled is None:
        if re.search(r"(?i)activation lock:\s*enabled", text):
            enabled = True
        elif re.search(r"(?i)activation lock:\s*disabled", text):
            enabled = False
    if enabled is None:
        raise ValidationError("status do Activation Lock não reconhecido")
    return {"enabled": enabled}


def parse_mdm_enrollment(source: Any) -> dict[str, Any]:
    """Detalha a inscrição MDM/DEP do dispositivo.

    Aceita a saída textual do ``profiles status -type enrollment``
    (ou ``profiles show``) ou um dict. Devolve se o dispositivo
    está inscrito, o tipo (MDM/DEP), o servidor e os perfis
    instalados.
    """
    if isinstance(source, dict):
        data = source
        enrolled = data.get("enrolled")
        if enrolled is None:
            enrolled = data.get("Enrolled via DEP") or data.get("MDM enrollment")
        profiles = data.get("profiles") or data.get("Profiles") or []
        return {
            "enrolled": bool(enrolled) if enrolled is not None else None,
            "enrollment_type": data.get("enrollment_type") or data.get("type"),
            "mdm_server": data.get("mdm_server") or data.get("server"),
            "dep": bool(data.get("dep")) if data.get("dep") is not None else None,
            "profiles": [str(p) for p in profiles],
        }
    text = _require_text(source, "a saída do profiles")
    enrolled = _parse_bool_field(text, ("Enrolled via DEP", "MDM enrollment", "Enrolled"))
    if enrolled is None:
        enrolled = bool(re.search(r"(?i)enrolled:\s*yes|enrollment:\s*yes", text))
    dep = None
    if re.search(r"(?i)\bDEP\b", text):
        dep = bool(re.search(r"(?i)enrolled via dep:\s*yes|dep:\s*yes", text))
    server_match = re.search(r"(?i)(?:mdm server|server)\s*[:=]\s*(\S+)", text)
    profiles: list[str] = []
    for line in text.splitlines():
        item = re.match(r"\s*(?:Profile|profile)\s*[:=]?\s*(.+?)\s*$", line)
        if item:
            profiles.append(item.group(1))
    if enrolled is None and not profiles and server_match is None:
        raise ValidationError("nenhuma informação de inscrição MDM encontrada")
    return {
        "enrolled": enrolled,
        "enrollment_type": "DEP" if dep else ("MDM" if enrolled else None),
        "mdm_server": server_match.group(1) if server_match else None,
        "dep": dep,
        "profiles": profiles,
    }
