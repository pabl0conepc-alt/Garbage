"""Rede industrial — lote I04 (grupo I).

Auditoria offline de inventário e de exports de rede ICS: firmware
de CLP, mudanças de programa, historiador SCADA, segmentação pelo
modelo Purdue, inventário de ativos, acesso remoto, cobertura de
backup, diodo de dados, regras de firewall ICS e exports de HMI.

As entradas são exports já parseados (listas/dicts) fornecidos pelo
operador — o módulo não faz rede nem executa nada. Só biblioteca
padrão.

Limitação LGPD: logs de acesso e exports de HMI podem conter nomes
de usuário e credenciais; nomes de usuário nunca voltam nas saídas
(só contadores e o fato de haver ou não jump host) e credenciais
nunca são devolvidas — só a presença delas é sinalizada. Nada aqui
coleta dados de terceiros nem serve para doxxing.
"""

from __future__ import annotations

import hashlib
import re
from datetime import datetime, timezone
from typing import Any

from ..errors import ValidationError

__all__ = [
    "audit_plc_firmware_versions",
    "audit_plc_program_changes",
    "audit_scada_historian_exports",
    "audit_purdue_model_segmentation",
    "audit_ics_asset_inventory",
    "audit_ics_remote_access",
    "audit_ics_backup_coverage",
    "audit_data_diode_rules",
    "audit_ics_firewall_rules",
    "audit_hmi_exports",
]

_MAX_ITEMS = 10000

# Níveis Purdue esperados por tipo de ativo.
_PURDUE_EXPECTED: dict[str, set[int]] = {
    "sensor": {0, 1},
    "actuator": {0, 1},
    "plc": {1},
    "rtu": {1},
    "hmi": {2},
    "scada_server": {2, 3},
    "historian": {3},
    "engineering_workstation": {3},
    "jump_host": {3},
    "dmz_server": {3},
    "firewall": {3},
    "switch": {2, 3},
    "router": {3},
    "workstation": {4},
    "server": {4, 5},
    "internet_gateway": {5},
}

# Portas/serviços ICS conhecidos (para o firewall).
_ICS_PORTS = {
    102: "S7comm", 502: "Modbus/TCP", 44818: "EtherNet/IP",
    2222: "EtherNet/IP", 47808: "BACnet", 20000: "DNP3",
    2404: "IEC 60870-5-104", 34962: "PROFINET", 34963: "PROFINET",
    34964: "PROFINET", 1089: "FF HSE", 1090: "FF HSE", 1091: "FF HSE",
    4840: "OPC UA", 9600: "Omron FINS", 5007: "MELSEC",
    8501: "GE SRTP", 18245: "GE SRTP", 55555: "LS Electric",
}

_CREDENTIAL_KEYS = ("password", "passwd", "pwd", "secret", "credential",
                    "token", "apikey", "api_key", "private_key", "psk",
                    "community", "senha")


def _require_list(value: Any, what: str) -> list[Any]:
    """Valida uma lista de registros de export."""
    if not isinstance(value, list):
        raise ValidationError(f"{what} precisa ser uma lista", field="export")
    if len(value) > _MAX_ITEMS:
        raise ValidationError(f"{what} excede o limite de {_MAX_ITEMS} itens",
                              field="export")
    return value


def _require_dict(value: Any, what: str) -> dict[str, Any]:
    """Valida um dict de export."""
    if not isinstance(value, dict):
        raise ValidationError(f"{what} precisa ser um dict", field="export")
    return value


def _finding(rule: str, severity: str, resource: str,
             detail: str, **extra: Any) -> dict[str, Any]:
    """Monta um achado padronizado."""
    finding: dict[str, Any] = {"rule": rule, "severity": severity,
                               "resource": resource, "detail": detail}
    finding.update(extra)
    return finding


def _asset_ref(asset: dict[str, Any]) -> str:
    """Identificador legível de um ativo (nome, IP ou MAC)."""
    for key in ("name", "hostname", "ip", "mac", "id"):
        value = asset.get(key)
        if value:
            return str(value)
    return "?"


def _parse_version(value: Any) -> tuple[int, ...] | None:
    """Normaliza uma versão 'x.y.z' para tupla de ints; ``None`` se inválida."""
    if value is None:
        return None
    parts = str(value).strip().lstrip("vV").split(".")
    out: list[int] = []
    for part in parts:
        match = re.match(r"^(\d+)", part)
        if not match:
            return None
        out.append(int(match.group(1)))
    return tuple(out) if out else None


def _canonical_hash(value: Any) -> str:
    """Hash SHA-256 estável de um valor (para comparar programas)."""
    import json
    text = json.dumps(value, sort_keys=True, default=str, ensure_ascii=False)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------------
# Firmware, programa e historiador
# ---------------------------------------------------------------------------

def audit_plc_firmware_versions(inventory: Any, reference: Any) -> dict[str, Any]:
    """Sinaliza firmware de CLP fora da versão de referência em exports.

    ``inventory`` é a lista de ativos (com ``type``, ``vendor``,
    ``model`` e ``firmware``); ``reference`` mapeia
    ``(vendor, model)`` ou só ``model`` para a versão de referência
    (string ou dict com ``version`` e ``minimum``). Sinaliza firmware
    ausente, abaixo do mínimo e diferente da referência.
    """
    assets = _require_list(inventory, "o inventário")
    ref = _require_dict(reference, "a referência de firmware")
    findings: list[dict[str, Any]] = []
    checked = 0
    for asset in assets:
        if not isinstance(asset, dict):
            continue
        asset_type = str(asset.get("type") or "").lower()
        if asset_type not in ("plc", "rtu", "controller"):
            continue
        checked += 1
        name = _asset_ref(asset)
        vendor = str(asset.get("vendor") or "")
        model = str(asset.get("model") or "")
        firmware = asset.get("firmware")
        target = ref.get((vendor, model)) or ref.get(model) or ref.get(vendor)
        if target is None:
            findings.append(_finding(
                "plc_sem_referencia_firmware", "low", name,
                f"sem versão de referência para {vendor or '?'} "
                f"{model or '?'}"))
            continue
        if isinstance(target, dict):
            expected = target.get("version")
            minimum = target.get("minimum")
        else:
            expected, minimum = target, None
        if firmware is None or str(firmware).strip() == "":
            findings.append(_finding(
                "plc_firmware_ausente", "high", name,
                "firmware não declarado no inventário"))
            continue
        current = _parse_version(firmware)
        if current is None:
            findings.append(_finding(
                "plc_firmware_invalido", "medium", name,
                f"versão de firmware ilegível: {firmware}"))
            continue
        if minimum is not None:
            min_v = _parse_version(minimum)
            if min_v is not None and current < min_v:
                findings.append(_finding(
                    "plc_firmware_abaixo_minimo", "high", name,
                    f"firmware {firmware} abaixo do mínimo {minimum}"))
                continue
        if expected is not None:
            exp_v = _parse_version(expected)
            if exp_v is not None and current != exp_v:
                findings.append(_finding(
                    "plc_firmware_fora_referencia", "medium", name,
                    f"firmware {firmware} diferente da referência {expected}"))
    return {"plcs_checked": checked,
            "findings": findings,
            "finding_count": len(findings)}


def audit_plc_program_changes(before: Any, after: Any) -> dict[str, Any]:
    """Detecta mudanças de programa de CLP entre exports de projeto.

    Compara dois exports de projeto (listas de blocos/rungs com
    ``name`` e conteúdo). Cada bloco recebe um hash do conteúdo;
    blocos adicionados, removidos ou com hash diferente são
    listados. O conteúdo em si não volta na saída — só o nome do
    bloco, o tipo de mudança e os hashes.
    """
    old = _require_list(before, "o export antigo")
    new = _require_list(after, "o export novo")

    def index(export: list[Any]) -> dict[str, dict[str, Any]]:
        out: dict[str, dict[str, Any]] = {}
        for block in export:
            if not isinstance(block, dict):
                continue
            name = str(block.get("name") or block.get("block") or "?")
            content = {k: v for k, v in block.items()
                       if k not in ("name", "block")}
            out[name] = {"hash": _canonical_hash(content),
                         "type": str(block.get("type") or "?")}
        return out

    old_index = index(old)
    new_index = index(new)
    changes: list[dict[str, Any]] = []
    for name in sorted(set(old_index) | set(new_index)):
        if name not in old_index:
            changes.append({"block": name, "change": "adicionado",
                            "type": new_index[name]["type"],
                            "new_hash": new_index[name]["hash"][:16]})
        elif name not in new_index:
            changes.append({"block": name, "change": "removido",
                            "type": old_index[name]["type"],
                            "old_hash": old_index[name]["hash"][:16]})
        elif old_index[name]["hash"] != new_index[name]["hash"]:
            changes.append({"block": name, "change": "modificado",
                            "type": new_index[name]["type"],
                            "old_hash": old_index[name]["hash"][:16],
                            "new_hash": new_index[name]["hash"][:16]})
    return {"blocks_before": len(old_index), "blocks_after": len(new_index),
            "changes": changes, "change_count": len(changes),
            "changed": bool(changes)}


def audit_scada_historian_exports(rows: Any, expected: Any) -> dict[str, Any]:
    """Sinaliza dados de historiador SCADA fora do padrão esperado.

    ``rows`` é a lista de amostras (``tag``, ``value``,
    ``timestamp``); ``expected`` mapeia cada tag para
    ``{"min": x, "max": y, "max_age_seconds": n}``. Sinaliza valores
    fora da faixa, timestamps no futuro, amostras paradas (mesmo
    valor repetido além do limite) e tags sem faixa declarada.
    """
    samples = _require_list(rows, "o export do historiador")
    ranges = _require_dict(expected, "as faixas esperadas")
    findings: list[dict[str, Any]] = []
    now = datetime.now(timezone.utc)
    seen_tags: set[str] = set()
    last_value: dict[str, Any] = {}
    last_seen: dict[str, datetime] = {}
    for sample in samples:
        if not isinstance(sample, dict):
            continue
        tag = str(sample.get("tag") or "?")
        seen_tags.add(tag)
        value = sample.get("value")
        timestamp_raw = sample.get("timestamp")
        when: datetime | None = None
        if isinstance(timestamp_raw, (int, float)):
            when = datetime.fromtimestamp(timestamp_raw, tz=timezone.utc)
        elif isinstance(timestamp_raw, str):
            try:
                when = datetime.fromisoformat(
                    timestamp_raw.replace("Z", "+00:00"))
            except ValueError:
                when = None
        if when is not None and when > now:
            findings.append(_finding(
                "historian_timestamp_futuro", "medium", tag,
                f"amostra com timestamp no futuro: {timestamp_raw}"))
        spec = ranges.get(tag)
        if spec is None:
            findings.append(_finding(
                "historian_tag_sem_faixa", "low", tag,
                "tag sem faixa esperada declarada"))
            continue
        if not isinstance(spec, dict):
            continue
        if isinstance(value, (int, float)):
            low = spec.get("min")
            high = spec.get("max")
            if low is not None and value < low:
                findings.append(_finding(
                    "historian_valor_abaixo_faixa", "high", tag,
                    f"valor {value} abaixo do mínimo {low}"))
            elif high is not None and value > high:
                findings.append(_finding(
                    "historian_valor_acima_faixa", "high", tag,
                    f"valor {value} acima do máximo {high}"))
        if when is not None:
            max_age = spec.get("max_age_seconds")
            if max_age is not None:
                age = (now - when).total_seconds()
                if age > float(max_age):
                    findings.append(_finding(
                        "historian_amostra_desatualizada", "medium", tag,
                        f"amostra com {age:.0f}s de idade "
                        f"(limite {max_age}s)"))
            if tag in last_value and last_value[tag] == value \
                    and tag in last_seen:
                gap = (when - last_seen[tag]).total_seconds()
                stale_after = spec.get("stale_after_seconds")
                if stale_after is not None and gap > float(stale_after):
                    findings.append(_finding(
                        "historian_valor_parado", "medium", tag,
                        f"valor {value} inalterado por {gap:.0f}s"))
            last_value[tag] = value
            last_seen[tag] = when
    return {"samples_checked": len(samples),
            "tags_seen": sorted(seen_tags),
            "findings": findings,
            "finding_count": len(findings)}


# ---------------------------------------------------------------------------
# Inventário, segmentação Purdue e acesso remoto
# ---------------------------------------------------------------------------

def audit_purdue_model_segmentation(inventory: Any) -> dict[str, Any]:
    """Detecta ativos fora do nível Purdue esperado em inventário ICS.

    Cada tipo de ativo tem níveis Purdue esperados (0–1 campo,
    1 controle, 2 supervisão, 3 operações, 4 TI corporativa,
    5 internet). Sinaliza ativos com nível fora do esperado
    (ex.: CLP no nível 4, workstation no nível 1) e ativos sem
    nível declarado.
    """
    assets = _require_list(inventory, "o inventário")
    findings: list[dict[str, Any]] = []
    checked = 0
    for asset in assets:
        if not isinstance(asset, dict):
            continue
        checked += 1
        name = _asset_ref(asset)
        asset_type = str(asset.get("type") or "").lower()
        level = asset.get("purdue_level")
        if level is None:
            level = asset.get("level")
        if level is None:
            findings.append(_finding(
                "purdue_nivel_ausente", "medium", name,
                f"ativo do tipo {asset_type or '?'} sem nível Purdue"))
            continue
        try:
            level_int = int(level)
        except (TypeError, ValueError):
            findings.append(_finding(
                "purdue_nivel_invalido", "medium", name,
                f"nível Purdue ilegível: {level}"))
            continue
        expected = _PURDUE_EXPECTED.get(asset_type)
        if expected is None:
            findings.append(_finding(
                "purdue_tipo_desconhecido", "low", name,
                f"tipo de ativo sem nível esperado mapeado: {asset_type}"))
            continue
        if level_int not in expected:
            findings.append(_finding(
                "purdue_nivel_inesperado", "high", name,
                f"{asset_type} no nível Purdue {level_int}, esperado "
                f"{sorted(expected)}", expected=sorted(expected),
                actual=level_int))
    return {"assets_checked": checked,
            "findings": findings,
            "finding_count": len(findings)}


def audit_ics_asset_inventory(exports: Any) -> dict[str, Any]:
    """Monta inventário de ativos ICS a partir de exports de rede.

    Recebe uma lista de registros (descoberta de rede, varredura,
    ARP, DHCP) com ``ip``, ``mac``, ``vendor``/``type`` e monta o
    inventário deduplicado por MAC (ou por IP quando não há MAC),
    contando conflitos (mesmo MAC com IPs diferentes, mesmo IP com
    MACs diferentes) e ativos sem identificação.
    """
    records = _require_list(exports, "os exports de rede")
    by_mac: dict[str, dict[str, Any]] = {}
    by_ip: dict[str, list[str]] = {}
    conflicts: list[dict[str, Any]] = []
    unidentified = 0
    for record in records:
        if not isinstance(record, dict):
            continue
        mac = str(record.get("mac") or "").lower()
        ip = str(record.get("ip") or "")
        key = mac or f"ip:{ip}" if ip else None
        if key is None:
            unidentified += 1
            continue
        asset = by_mac.get(key)
        if asset is None:
            asset = {"key": key, "mac": mac or None, "ips": [],
                     "vendor": record.get("vendor"),
                     "type": record.get("type"),
                     "hostname": record.get("hostname"),
                     "first_seen": record.get("timestamp"),
                     "sources": set()}
            by_mac[key] = asset
        if ip and ip not in asset["ips"]:
            asset["ips"].append(ip)
        for field in ("vendor", "type", "hostname"):
            if record.get(field) and not asset.get(field):
                asset[field] = record.get(field)
        source = record.get("source")
        if source:
            asset["sources"].add(str(source))
        if ip:
            by_ip.setdefault(ip, [])
            if key not in by_ip[ip]:
                by_ip[ip].append(key)
    for ip, keys in by_ip.items():
        if len(keys) > 1:
            conflicts.append({"kind": "ip_compartilhado", "ip": ip,
                              "assets": len(keys)})
    for asset in by_mac.values():
        if len(asset["ips"]) > 1:
            conflicts.append({"kind": "mac_multi_ip", "mac": asset["mac"],
                              "ips": asset["ips"]})
    inventory = []
    for asset in sorted(by_mac.values(), key=lambda a: a["key"]):
        inventory.append({"key": asset["key"], "mac": asset["mac"],
                          "ips": asset["ips"], "vendor": asset.get("vendor"),
                          "type": asset.get("type"),
                          "hostname": asset.get("hostname"),
                          "sources": sorted(asset["sources"])})
    return {"assets": inventory, "asset_count": len(inventory),
            "conflicts": conflicts, "conflict_count": len(conflicts),
            "unidentified_records": unidentified}


def audit_ics_remote_access(logs: Any) -> dict[str, Any]:
    """Sinaliza acessos remotos a ICS sem jump host em logs exportados.

    Cada registro de log traz ``source``, ``destination``,
    ``via_jump_host`` (ou ``jump_host``) e ``protocol``. Sinaliza
    acessos de fora da rede OT (origem externa ou sem jump host)
    e acessos com protocolos inseguros (Telnet, FTP, HTTP sem TLS)
    a ativos ICS. Nomes de usuário nunca voltam nas saídas: só
    contadores e os destinos afetados.
    """
    entries = _require_list(logs, "os logs de acesso")
    findings: list[dict[str, Any]] = []
    checked = 0
    destinations: set[str] = set()
    insecure = {"telnet": 23, "ftp": 21, "http": 80, "vnc": 5900,
                "rdp": 3389}
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        checked += 1
        destination = str(entry.get("destination") or entry.get("target") or "?")
        destinations.add(destination)
        via_jump = entry.get("via_jump_host")
        if via_jump is None:
            via_jump = entry.get("jump_host")
        source = str(entry.get("source") or "")
        external = bool(entry.get("external")) or source.startswith("ext:")
        protocol = str(entry.get("protocol") or "").lower()
        port = entry.get("port")
        if not via_jump:
            findings.append(_finding(
                "ics_acesso_remoto_sem_jump_host", "high", destination,
                f"acesso remoto a {destination} sem jump host "
                f"(origem {source or 'não declarada'})",
                protocol=protocol or None))
        if protocol in insecure or port in insecure.values():
            findings.append(_finding(
                "ics_acesso_protocolo_inseguro", "high", destination,
                f"acesso via {protocol or 'porta ' + str(port)} "
                "(protocolo sem criptografia)"))
        if external and not via_jump:
            findings.append(_finding(
                "ics_acesso_externo_direto", "high", destination,
                "acesso externo direto a ativo ICS, sem jump host"))
    return {"entries_checked": checked,
            "destinations_seen": sorted(destinations),
            "findings": findings,
            "finding_count": len(findings)}


def audit_ics_backup_coverage(inventory: Any) -> dict[str, Any]:
    """Lista CLPs e HMIs sem backup de projeto em inventário.

    Para cada ativo do tipo CLP, RTU ou HMI, verifica os campos
    ``last_backup``/``backup_date`` e ``backup_present``: sinaliza
    ausência de backup, backup vencido (mais de 90 dias, ou o
    limite informado em ``max_backup_age_days``) e data ilegível.
    """
    assets = _require_list(inventory, "o inventário")
    findings: list[dict[str, Any]] = []
    checked = 0
    covered = 0
    now = datetime.now(timezone.utc)
    for asset in assets:
        if not isinstance(asset, dict):
            continue
        asset_type = str(asset.get("type") or "").lower()
        if asset_type not in ("plc", "rtu", "hmi", "controller"):
            continue
        checked += 1
        name = _asset_ref(asset)
        max_age = asset.get("max_backup_age_days", 90)
        try:
            max_age_days = float(max_age)
        except (TypeError, ValueError):
            max_age_days = 90.0
        present = asset.get("backup_present")
        last = asset.get("last_backup") or asset.get("backup_date")
        if present is False:
            findings.append(_finding(
                "ics_backup_ausente", "high", name,
                f"{asset_type} sem backup de projeto registrado"))
            continue
        if last is None:
            if present is not True:
                findings.append(_finding(
                    "ics_backup_ausente", "high", name,
                    f"{asset_type} sem data de último backup"))
            else:
                covered += 1
            continue
        when: datetime | None = None
        if isinstance(last, (int, float)):
            when = datetime.fromtimestamp(last, tz=timezone.utc)
        elif isinstance(last, str):
            try:
                when = datetime.fromisoformat(last.replace("Z", "+00:00"))
            except ValueError:
                when = None
        if when is None:
            findings.append(_finding(
                "ics_backup_data_invalida", "medium", name,
                f"data de backup ilegível: {last}"))
            continue
        age_days = (now - when).total_seconds() / 86400.0
        if age_days > max_age_days:
            findings.append(_finding(
                "ics_backup_vencido", "medium", name,
                f"último backup há {age_days:.0f} dias "
                f"(limite {max_age_days:.0f} dias)"))
        else:
            covered += 1
    return {"assets_checked": checked, "assets_with_backup": covered,
            "findings": findings,
            "finding_count": len(findings)}


# ---------------------------------------------------------------------------
# Diodo de dados, firewall ICS e HMI
# ---------------------------------------------------------------------------

def audit_data_diode_rules(rules: Any) -> dict[str, Any]:
    """Detecta regras de diodo de dados mal configuradas em exports.

    Um diodo de dados só permite fluxo em um sentido. Sinaliza
    regras bidirecionais (``direction: both`` ou duas regras
    espelhadas), regras que permitem retorno de dados (ACK/resposta
    no sentido proibido) e regras sem direção declarada.
    """
    entries = _require_list(rules, "os exports de diodo de dados")
    findings: list[dict[str, Any]] = []
    seen: dict[tuple[str, str, str], dict[str, Any]] = {}
    for rule in entries:
        if not isinstance(rule, dict):
            continue
        name = str(rule.get("name") or rule.get("id") or "?")
        src = str(rule.get("source") or rule.get("from") or "?")
        dst = str(rule.get("destination") or rule.get("to") or "?")
        direction = str(rule.get("direction") or "").lower()
        action = str(rule.get("action") or "").lower()
        if action not in ("allow", "permit"):
            continue
        if not direction:
            findings.append(_finding(
                "diodo_sem_direcao", "medium", name,
                f"regra {src} -> {dst} sem direção declarada"))
            continue
        if direction in ("both", "bidirectional", "any"):
            findings.append(_finding(
                "diodo_bidirecional", "high", name,
                f"regra {src} <-> {dst} permite fluxo nos dois sentidos"))
            continue
        key = (src, dst, direction)
        reverse = (dst, src, direction)
        if reverse in seen:
            findings.append(_finding(
                "diodo_regras_espelhadas", "high", name,
                f"regras espelhadas {src} -> {dst} e {dst} -> {src}: "
                "fluxo bidirecional efetivo"))
        seen[key] = rule
        if rule.get("allow_return") or rule.get("allow_response"):
            findings.append(_finding(
                "diodo_permite_retorno", "high", name,
                f"regra {src} -> {dst} permite retorno de dados no "
                "sentido proibido"))
    return {"rules_checked": len(entries),
            "findings": findings,
            "finding_count": len(findings)}


def audit_ics_firewall_rules(rules: Any) -> dict[str, Any]:
    """Sinaliza regras de firewall ICS permissivas em exports.

    Sinaliza regras Allow com origem e destino amplos (any/any ou
    0.0.0.0/0), portas de protocolo ICS abertas a partir da rede
    corporativa/externa (Modbus 502, S7comm 102, EtherNet/IP 44818,
    DNP3 20000, IEC 104 2404, OPC UA 4840...), e regras sem
    log/registro.
    """
    entries = _require_list(rules, "os exports de firewall ICS")
    findings: list[dict[str, Any]] = []
    for rule in entries:
        if not isinstance(rule, dict):
            continue
        name = str(rule.get("name") or rule.get("id") or "?")
        action = str(rule.get("action") or "").lower()
        if action not in ("allow", "permit", "accept"):
            continue
        src = str(rule.get("source") or rule.get("src") or "")
        dst = str(rule.get("destination") or rule.get("dst") or "")
        src_wide = src in ("", "any", "*", "0.0.0.0/0", "::/0")
        dst_wide = dst in ("", "any", "*", "0.0.0.0/0", "::/0")
        if src_wide and dst_wide:
            findings.append(_finding(
                "ics_firewall_any_any", "high", name,
                "regra Allow com origem e destino amplos (any/any)"))
            continue
        ports: list[int] = []
        raw_ports = rule.get("ports") or rule.get("dport") or rule.get("port")
        if isinstance(raw_ports, (list, tuple)):
            for port in raw_ports:
                try:
                    ports.append(int(port))
                except (TypeError, ValueError):
                    continue
        elif raw_ports is not None:
            try:
                ports.append(int(raw_ports))
            except (TypeError, ValueError):
                pass
        for port in ports:
            proto = _ICS_PORTS.get(port)
            if proto and (src_wide or "corp" in src.lower()
                          or "ext" in src.lower() or "internet" in src.lower()):
                findings.append(_finding(
                    "ics_firewall_porta_ics_exposta", "high", name,
                    f"porta {port} ({proto}) aberta a partir de "
                    f"origem ampla/corporativa: {src or 'any'}"))
        if rule.get("log") is False:
            findings.append(_finding(
                "ics_firewall_sem_log", "low", name,
                "regra Allow sem registro (log) habilitado"))
    return {"rules_checked": len(entries),
            "findings": findings,
            "finding_count": len(findings)}


def audit_hmi_exports(projects: Any) -> dict[str, Any]:
    """Detecta exports de HMI com credenciais embutidas.

    Varre projetos de HMI exportados (dicts aninhados ou texto) em
    busca de chaves de credencial (password, secret, token, api_key,
    community SNMP, PSK). Nenhum valor é devolvido: só o caminho da
    chave, o tipo de credencial e a presença. Projetos com
    credencial embutida são sinalizados como achado alto.
    """
    entries = _require_list(projects, "os exports de HMI")
    findings: list[dict[str, Any]] = []
    checked = 0

    def scan(node: Any, path: str, hits: list[dict[str, str]]) -> None:
        """Varre o projeto em busca de chaves de credencial."""
        if isinstance(node, dict):
            for key, value in node.items():
                key_lower = str(key).lower()
                child_path = f"{path}.{key}" if path else str(key)
                if any(fragment in key_lower for fragment in _CREDENTIAL_KEYS):
                    if isinstance(value, str) and value.strip():
                        kind = "password" if "pass" in key_lower else \
                            "token" if "token" in key_lower else \
                            "api_key" if "api" in key_lower else \
                            "snmp_community" if "community" in key_lower else \
                            "secret"
                        hits.append({"path": child_path, "kind": kind})
                scan(value, child_path, hits)
        elif isinstance(node, list):
            for index, item in enumerate(node):
                scan(item, f"{path}[{index}]", hits)

    for project in entries:
        checked += 1
        name = "?"
        if isinstance(project, dict):
            name = str(project.get("name") or project.get("project") or "?")
        hits: list[dict[str, str]] = []
        scan(project, "", hits)
        for hit in hits:
            findings.append(_finding(
                "hmi_credencial_embutida", "high", name,
                f"credencial embutida ({hit['kind']}) em {hit['path']}: "
                "só a presença é registrada, nunca o valor",
                credential_kind=hit["kind"], path=hit["path"]))
    return {"projects_checked": checked,
            "findings": findings,
            "finding_count": len(findings)}
