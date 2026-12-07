"""Auditoria do roteador próprio (grupo H, lote H04) — candidatas.

Analisa apenas configurações e inventários já fornecidos pelo operador
sobre a própria rede: mapeamentos UPnP/NAT-PMP, redirecionamentos de
porta, exposição da interface de administração, firmware e serviços na
WAN. Nada aqui faz rede, varredura nem login no roteador: a entrada é
sempre um texto, dicionário ou lista entregue pelo operador.

Limitação LGPD: este módulo só analisa infraestrutura da rede do
operador. Não resolve pessoas, não busca dados pessoais e não faz
doxxing; IPs aqui são identificadores da rede auditada. Senhas e PSKs
nunca entram nas saídas — no máximo flags de presença.
"""

from __future__ import annotations

import ipaddress
import json
import re
from typing import Any, Iterable

from ..errors import ValidationError

__all__ = [
    "upnp_mapping_inventory",
    "nat_pmp_mapping_inventory",
    "port_forward_risk_report",
    "admin_interface_exposure_audit",
    "router_firmware_version_report",
    "router_firmware_cve_match",
    "tr069_exposure_audit",
    "wan_service_inventory",
    "double_nat_detect",
    "cgnat_detect",
]

_MAX_ITEMS = 10_000
_MAX_TEXT = 5 * 1024 * 1024

#: Portas externas cuja exposição costuma ser crítica.
_CRITICAL_PORTS = {21, 23, 445, 1433, 3306, 3389, 5432, 6379, 27017, 11211, 5900}
#: Portas externas sensíveis (serviço com autenticação ou dado).
_SENSITIVE_PORTS = {22, 25, 110, 143, 993, 995, 2049, 8080, 8443, 9000}
_TR069_PORTS = {7547, 7550, 5678}
_WAN_RISK = {21: "high", 23: "critical", 22: "high", 80: "medium", 443: "low",
             445: "critical", 3389: "critical", 3306: "critical", 5432: "critical",
             6379: "critical", 7547: "critical", 8080: "medium", 53: "high"}


def _clean(text: Any, limit: int = 4096) -> str:
    """Texto sem caracteres de controle, cortado em ``limit``."""
    return re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", str(text or ""))[:limit]


def _to_int(value: Any) -> int | None:
    """Inteiro de ``value`` ou None quando não for número."""
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None


def _to_bool(value: Any) -> bool:
    """Booleano de ``value`` (aceita str, int e bool)."""
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    if isinstance(value, str):
        return value.strip().lower() in ("1", "true", "yes", "on", "enabled", "enable", "sim")
    return False


def _require_text(source: Any, name: str = "source") -> str:
    """Texto de entrada (str ou bytes) com limite de tamanho."""
    if isinstance(source, (bytes, bytearray, memoryview)):
        data = bytes(source)
        if len(data) > _MAX_TEXT:
            raise ValidationError(f"{name} too large: max {_MAX_TEXT} bytes")
        return data.decode("utf-8", "replace")
    if isinstance(source, str):
        if len(source.encode("utf-8", "replace")) > _MAX_TEXT:
            raise ValidationError(f"{name} too large: max {_MAX_TEXT} bytes")
        return source
    raise TypeError(f"{name} must be str or bytes")


def _coerce_items(source: Any, key: str = "mappings") -> list[dict[str, Any]]:
    """Lista de registros dict a partir de lista, dict ou texto JSON."""
    if isinstance(source, list):
        items = list(source)
    elif isinstance(source, dict):
        inner = source.get(key) or source.get("items") or source.get("forwards") or []
        items = inner if isinstance(inner, list) else [source]
    elif isinstance(source, (str, bytes)):
        text = _require_text(source)
        stripped = text.strip()
        if stripped.startswith(("{", "[")):
            try:
                parsed = json.loads(stripped)
            except ValueError as exc:
                raise ValidationError(f"JSON_INVALID: {exc}") from exc
            if isinstance(parsed, dict):
                return _coerce_items(parsed, key)
            if isinstance(parsed, list):
                items = parsed
            else:
                raise ValidationError("JSON must be an object or a list")
        else:
            raise TypeError("text input must be JSON for this helper")
    else:
        raise TypeError("source must be a list, dict or JSON text")
    if len(items) > _MAX_ITEMS:
        raise ValidationError(f"too many items: max {_MAX_ITEMS}")
    if not all(isinstance(item, dict) for item in items):
        raise TypeError("items must be dicts")
    return [dict(item) for item in items]


def _valid_ip(value: Any) -> str:
    """IP válido como string, ou ``""`` quando inválido."""
    try:
        return str(ipaddress.ip_address(str(value).strip()))
    except (ValueError, AttributeError):
        return ""


def _is_private_ip(value: str) -> bool:
    """Se ``value`` é um IP privado (RFC 1918 / ULA)."""
    try:
        return ipaddress.ip_address(value).is_private
    except ValueError:
        return False


def _version_tuple(version: Any) -> tuple[int, ...]:
    """Tupla numérica de uma versão (``1.2.3`` -> ``(1, 2, 3)``)."""
    parts: list[int] = []
    for piece in re.split(r"[.\-+_]", str(version or "")):
        num = re.match(r"(\d+)", piece)
        parts.append(int(num.group(1)) if num else 0)
    return tuple(parts) or (0,)


def _parse_port(value: Any) -> int | None:
    """Porta válida (1-65535) ou None."""
    port = _to_int(value)
    return port if port is not None and 1 <= port <= 65535 else None


def _mapping_from_dict(item: dict[str, Any], kind: str) -> dict[str, Any] | None:
    """Normaliza um mapeamento (UPnP ou NAT-PMP) a partir de um dict."""
    ext = _parse_port(item.get("external_port", item.get("external", item.get("port"))))
    internal = _parse_port(item.get("internal_port", item.get("internal", item.get("port"))))
    if ext is None:
        return None
    protocol = _clean(item.get("protocol", "TCP"), 16).upper() or "TCP"
    if protocol not in ("TCP", "UDP", "TCP/UDP", "BOTH"):
        protocol = "TCP"
    internal_ip = _valid_ip(item.get("internal_ip", item.get("internal_host", item.get("host", ""))))
    lease = _to_int(item.get("lease_seconds", item.get("lease_duration", item.get("lifetime"))))
    return {
        "kind": kind,
        "external_port": ext,
        "protocol": protocol,
        "internal_ip": internal_ip,
        "internal_port": internal if internal is not None else ext,
        "description": _clean(item.get("description", item.get("desc", "")), 256),
        "enabled": _to_bool(item.get("enabled", True)),
        "lease_seconds": lease,
        "remote_host": _clean(item.get("remote_host", ""), 64),
    }


_UPNP_LINE = re.compile(
    r"(?i)\b(TCP|UDP)\b[^0-9]{0,20}(\d{1,5})\s*(?:->|=>|to|para)\s*"
    r"(\d{1,3}(?:\.\d{1,3}){3})(?::(\d{1,5}))?"
    r"(?:\s*[\[\(]?\s*([^)\]\n]*))?"
)
_NATPMP_LINE = re.compile(
    r"(?i)(?:NAT-PMP|natpmp)?\s*(TCP|UDP)\s+(\d{1,5})\s*(?:->|=>|to)\s*"
    r"(\d{1,3}(?:\.\d{1,3}){3})(?::(\d{1,5}))?"
    r"(?:\s+lifetime\s+(\d+))?"
)


def _mappings_from_text(text: str, kind: str) -> list[dict[str, Any]]:
    """Mapeamentos extraídos de texto livre (uma linha por mapeamento)."""
    pattern = _UPNP_LINE if kind == "upnp" else _NATPMP_LINE
    out: list[dict[str, Any]] = []
    for line in text.splitlines():
        match = pattern.search(line)
        if not match:
            continue
        groups = match.groups()
        protocol, ext, ip = groups[0].upper(), _parse_port(groups[1]), _valid_ip(groups[2])
        if ext is None or not ip:
            continue
        internal = _parse_port(groups[3]) if len(groups) > 3 and groups[3] else ext
        lease = _to_int(groups[4]) if len(groups) > 4 and groups[4] else None
        desc = ""
        if kind == "upnp" and len(groups) > 4 and groups[4]:
            desc = groups[4].strip("[]() ").strip()
        out.append({
            "kind": kind, "external_port": ext, "protocol": protocol,
            "internal_ip": ip, "internal_port": internal or ext,
            "description": _clean(desc, 256), "enabled": True,
            "lease_seconds": lease, "remote_host": "",
        })
    return out


def _inventory(source: Any, kind: str, key: str) -> dict[str, Any]:
    """Inventário genérico de mapeamentos (UPnP ou NAT-PMP)."""
    if isinstance(source, (str, bytes)) and not _require_text(source).strip().startswith(("{", "[")):
        mappings = _mappings_from_text(_require_text(source), kind)
    else:
        mappings = []
        for item in _coerce_items(source, key):
            norm = _mapping_from_dict(item, kind)
            if norm is not None:
                mappings.append(norm)
    risky = [m for m in mappings if m["external_port"] in _CRITICAL_PORTS | _SENSITIVE_PORTS]
    by_protocol: dict[str, int] = {}
    for mapping in mappings:
        by_protocol[mapping["protocol"]] = by_protocol.get(mapping["protocol"], 0) + 1
    return {
        "mappings": mappings,
        "totals": {
            "mappings": len(mappings),
            "enabled": sum(1 for m in mappings if m["enabled"]),
            "disabled": sum(1 for m in mappings if not m["enabled"]),
            "risky_ports": len(risky),
            "by_protocol": by_protocol,
        },
        "risky_mappings": risky,
    }


def upnp_mapping_inventory(source: Any) -> dict[str, Any]:
    """Inventaria mapeamentos UPnP ativos no roteador próprio.

    Aceita lista de dicts, dict com chave ``mappings``/``items``, texto
    JSON, ou texto livre com uma linha por mapeamento (ex.:
    ``TCP 8080 -> 192.168.1.10:80 [servidor]``). Cada mapeamento sai
    normalizado (porta externa, protocolo, IP/porta interna, descrição,
    habilitado, lease). Portas críticas/sensíveis vão para
    ``risky_mappings``.
    """
    return _inventory(source, "upnp", "mappings")


def nat_pmp_mapping_inventory(source: Any) -> dict[str, Any]:
    """Inventaria mapeamentos NAT-PMP no roteador próprio.

    Mesmo formato de entrada de :func:`upnp_mapping_inventory`, com
    linhas de texto do tipo ``TCP 8080 -> 192.168.1.5:80 lifetime 3600``.
    O ``lease_seconds`` (lifetime) é preservado quando informado.
    """
    return _inventory(source, "nat-pmp", "mappings")


def _forward_score(mapping: dict[str, Any]) -> tuple[int, list[str]]:
    """Pontuação de risco (0-100) e motivos de um redirecionamento."""
    score = 0
    reasons: list[str] = []
    ext = mapping["external_port"]
    internal = mapping["internal_port"]
    if ext in _CRITICAL_PORTS:
        score += 40
        reasons.append("CRITICAL_EXTERNAL_PORT")
    elif ext in _SENSITIVE_PORTS:
        score += 25
        reasons.append("SENSITIVE_EXTERNAL_PORT")
    if ext < 1024:
        score += 15
        reasons.append("PRIVILEGED_EXTERNAL_PORT")
    if internal in _CRITICAL_PORTS:
        score += 20
        reasons.append("CRITICAL_INTERNAL_PORT")
    elif internal in _SENSITIVE_PORTS:
        score += 10
        reasons.append("SENSITIVE_INTERNAL_PORT")
    if not mapping["internal_ip"] or mapping["internal_ip"] in ("0.0.0.0", "::"):
        score += 20
        reasons.append("WILDCARD_INTERNAL_HOST")
    if mapping.get("remote_host") in ("0.0.0.0", ""):
        score += 5
        reasons.append("OPEN_TO_ANY_REMOTE_HOST")
    if not mapping["description"]:
        score += 5
        reasons.append("NO_DESCRIPTION")
    if mapping["lease_seconds"] is None:
        score += 5
        reasons.append("NO_LEASE_LIMIT")
    return min(score, 100), reasons


def port_forward_risk_report(forwards: Any) -> dict[str, Any]:
    """Pontua risco dos redirecionamentos de porta do roteador.

    Aceita o mesmo formato de :func:`upnp_mapping_inventory`. Cada
    redirecionamento recebe ``score`` (0-100) e ``level``
    (``critical`` >= 70, ``high`` >= 40, ``medium`` >= 20, senão
    ``low``), com os motivos da pontuação.
    """
    inventory = _inventory(forwards, "forward", "forwards")
    scored: list[dict[str, Any]] = []
    for mapping in inventory["mappings"]:
        score, reasons = _forward_score(mapping)
        level = "critical" if score >= 70 else "high" if score >= 40 else "medium" if score >= 20 else "low"
        scored.append({**mapping, "score": score, "level": level, "reasons": reasons})
    scored.sort(key=lambda m: (-m["score"], m["external_port"]))
    by_level: dict[str, int] = {}
    for item in scored:
        by_level[item["level"]] = by_level.get(item["level"], 0) + 1
    return {
        "forwards": scored,
        "totals": {
            "forwards": len(scored),
            "by_level": by_level,
            "max_score": max((s["score"] for s in scored), default=0),
            "critical": by_level.get("critical", 0),
            "high": by_level.get("high", 0),
        },
    }


def _config_dict(source: Any) -> dict[str, Any]:
    """Config como dict, a partir de dict, JSON ou texto ``chave: valor``."""
    if isinstance(source, dict):
        return {str(k): v for k, v in source.items()}
    text = _require_text(source, "config")
    stripped = text.strip()
    if not stripped:
        raise ValidationError("config is empty")
    if stripped.startswith("{"):
        try:
            parsed = json.loads(stripped)
        except ValueError as exc:
            raise ValidationError(f"JSON_INVALID: {exc}") from exc
        if not isinstance(parsed, dict):
            raise ValidationError("config JSON must be an object")
        return {str(k): v for k, v in parsed.items()}
    config: dict[str, Any] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        match = re.match(r"^([A-Za-z0-9_.\-]+)\s*[:=]\s*(.+?)\s*$", line)
        if match:
            key, value = match.groups()
            config[key.strip().lower()] = value.strip()
    if not config:
        raise ValidationError("no key/value pairs found in config text")
    return config


def _cfg_get(config: dict[str, Any], *names: str) -> Any:
    """Primeiro valor presente entre os nomes (case-insensitive)."""
    lowered = {str(k).lower(): v for k, v in config.items()}
    for name in names:
        if name.lower() in lowered:
            return lowered[name.lower()]
    return None


def admin_interface_exposure_audit(config: Any) -> dict[str, Any]:
    """Verifica exposição da interface de admin do roteador.

    ``config`` é um dict (ou texto ``chave: valor`` / JSON) com campos
    como ``remote_admin_enabled``, ``admin_http_port``,
    ``admin_https_port``, ``https_enabled`` e
    ``default_password_changed``. Aponta administração remota, admin por
    HTTP sem TLS e senha padrão mantida. Nunca devolve senhas.
    """
    cfg = _config_dict(config)
    remote = _to_bool(_cfg_get(cfg, "remote_admin_enabled", "remote_access",
                               "wan_admin", "remote_management"))
    https = _to_bool(_cfg_get(cfg, "https_enabled", "admin_https_enabled"))
    default_changed = _cfg_get(cfg, "default_password_changed", "password_changed")
    default_changed_bool = None if default_changed is None else _to_bool(default_changed)
    http_port = _parse_port(_cfg_get(cfg, "admin_http_port", "http_port"))
    https_port = _parse_port(_cfg_get(cfg, "admin_https_port", "https_port"))
    wan_port = _parse_port(_cfg_get(cfg, "wan_admin_port", "remote_admin_port"))
    issues: list[str] = []
    if remote:
        issues.append("REMOTE_ADMIN_ENABLED")
    if wan_port is not None:
        issues.append("ADMIN_PORT_ON_WAN")
    if http_port is not None and not https:
        issues.append("ADMIN_HTTP_WITHOUT_TLS")
    if default_changed_bool is False:
        issues.append("DEFAULT_PASSWORD_NOT_CHANGED")
    if default_changed_bool is None:
        issues.append("DEFAULT_PASSWORD_STATUS_UNKNOWN")
    exposed = remote or wan_port is not None
    return {
        "exposed": exposed,
        "remote_admin_enabled": remote,
        "https_enabled": https,
        "http_port": http_port,
        "https_port": https_port,
        "wan_admin_port": wan_port,
        "default_password_changed": default_changed_bool,
        "issues": issues,
        "risk": "high" if exposed and not https else "medium" if issues else "low",
    }


def router_firmware_version_report(routers: Any) -> dict[str, Any]:
    """Inventaria versão de firmware dos roteadores próprios.

    Aceita lista de dicts (``model``, ``vendor``, ``firmware_version``,
    ``release_date``) ou um único dict. Versões ausentes são marcadas
    como desconhecidas; a versão é normalizada em tupla numérica para
    comparação.
    """
    items = _coerce_items(routers, "routers")
    out: list[dict[str, Any]] = []
    for item in items:
        version = _clean(item.get("firmware_version", item.get("firmware", item.get("version", ""))), 128)
        out.append({
            "model": _clean(item.get("model", ""), 128),
            "vendor": _clean(item.get("vendor", ""), 128),
            "firmware_version": version,
            "version_tuple": list(_version_tuple(version)) if version else [],
            "version_known": bool(version),
            "release_date": _clean(item.get("release_date", item.get("date", "")), 32),
            "hostname": _clean(item.get("hostname", item.get("ip", "")), 128),
        })
    vendors: dict[str, int] = {}
    for router in out:
        vendors[router["vendor"] or "unknown"] = vendors.get(router["vendor"] or "unknown", 0) + 1
    return {
        "routers": sorted(out, key=lambda r: (r["vendor"], r["model"])),
        "totals": {
            "routers": len(out),
            "version_unknown": sum(1 for r in out if not r["version_known"]),
            "vendors": vendors,
        },
    }


def router_firmware_cve_match(firmware: Any, cves: Any) -> dict[str, Any]:
    """Cruza firmware do roteador com lista local de CVEs.

    ``firmware`` é um dict com ``vendor``, ``model`` e
    ``firmware_version``. ``cves`` é uma lista de dicts com ``cve_id``
    (ou ``id``), ``vendor``, ``model``, ``affected_versions`` (lista),
    ``version_before`` (versão corrigida, exclusiva) e ``severity``.
    Só casa quando fornecedor e modelo batem e a versão está na faixa
    afetada.
    """
    if not isinstance(firmware, dict):
        raise TypeError("firmware must be a dict")
    vendor = _clean(firmware.get("vendor", "")).lower()
    model = _clean(firmware.get("model", "")).lower()
    version = _clean(firmware.get("firmware_version", firmware.get("version", "")))
    if not vendor or not model or not version:
        raise ValidationError("firmware needs vendor, model and firmware_version")
    version_tuple = _version_tuple(version)
    if not isinstance(cves, Iterable) or isinstance(cves, (str, bytes, dict)):
        raise TypeError("cves must be a list of dicts")
    cve_list = list(cves)
    if len(cve_list) > _MAX_ITEMS:
        raise ValidationError(f"too many CVEs: max {_MAX_ITEMS}")
    matches: list[dict[str, Any]] = []
    checked = 0
    for entry in cve_list:
        if not isinstance(entry, dict):
            raise TypeError("CVE entries must be dicts")
        checked += 1
        entry_vendor = _clean(entry.get("vendor", "")).lower()
        entry_model = _clean(entry.get("model", "")).lower()
        if entry_vendor and entry_vendor != vendor:
            continue
        if entry_model and entry_model not in model and model not in entry_model:
            continue
        affected = entry.get("affected_versions") or []
        version_before = entry.get("version_before", entry.get("fixed_in", entry.get("fixed_version")))
        hit = False
        if version in [str(v) for v in affected]:
            hit = True
        elif version_before and version_tuple < _version_tuple(version_before):
            hit = True
        elif not affected and not version_before:
            hit = True
        if not hit:
            continue
        matches.append({
            "cve_id": _clean(entry.get("cve_id", entry.get("id", "")), 32),
            "vendor": _clean(entry.get("vendor", ""), 128),
            "model": _clean(entry.get("model", ""), 128),
            "severity": _clean(entry.get("severity", ""), 32).lower() or "unknown",
            "fixed_version": _clean(version_before or "", 64),
            "description": _clean(entry.get("description", entry.get("summary", "")), 512),
        })
    by_severity: dict[str, int] = {}
    for match in matches:
        by_severity[match["severity"]] = by_severity.get(match["severity"], 0) + 1
    return {
        "firmware": {"vendor": vendor, "model": model, "firmware_version": version},
        "matches": sorted(matches, key=lambda m: m["cve_id"]),
        "totals": {"checked": checked, "matches": len(matches), "by_severity": by_severity},
    }


def tr069_exposure_audit(config: Any) -> dict[str, Any]:
    """Verifica exposição de TR-069/CWMP no roteador próprio.

    ``config`` é um dict (ou texto/JSON) com ``tr069_enabled`` /
    ``cwmp_enabled``, ``tr069_port`` (padrão 7547), ``acs_url`` e
    ``wan_reachable``. A URL do ACS nunca é devolvida completa: só se
    usa HTTP ou HTTPS e se há ACS configurado.
    """
    cfg = _config_dict(config)
    enabled = _to_bool(_cfg_get(cfg, "tr069_enabled", "cwmp_enabled", "tr069", "cwmp"))
    port = _parse_port(_cfg_get(cfg, "tr069_port", "cwmp_port", "port")) or 7547
    wan = _to_bool(_cfg_get(cfg, "wan_reachable", "wan_exposed", "exposed_on_wan"))
    acs_url = str(_cfg_get(cfg, "acs_url", "acs", "") or "")
    acs_configured = bool(acs_url.strip())
    acs_https = acs_url.strip().lower().startswith("https://")
    issues: list[str] = []
    if enabled:
        issues.append("TR069_ENABLED")
    if enabled and wan:
        issues.append("TR069_WAN_EXPOSED")
    if port in _TR069_PORTS and enabled:
        issues.append("TR069_PORT_OPEN")
    if acs_configured and not acs_https:
        issues.append("ACS_URL_NOT_HTTPS")
    if enabled and not acs_configured:
        issues.append("TR069_NO_ACS_CONFIGURED")
    return {
        "enabled": enabled,
        "port": port,
        "wan_reachable": wan,
        "acs_configured": acs_configured,
        "acs_uses_https": acs_https if acs_configured else None,
        "exposed": enabled and wan,
        "issues": issues,
    }


def wan_service_inventory(services: Any) -> dict[str, Any]:
    """Inventaria serviços na interface WAN do roteador.

    Aceita lista de dicts (``port``, ``protocol``, ``service``,
    ``state``) ou texto com uma linha por serviço (ex.:
    ``80/tcp open http wan``). Cada serviço recebe um nível de risco
    pela porta; serviços em porta crítica vão para ``high_risk``.
    """
    if isinstance(services, (str, bytes)):
        text = _require_text(services, "services")
        items: list[dict[str, Any]] = []
        for line in text.splitlines():
            match = re.match(r"^\s*(\d{1,5})/(tcp|udp)\s+(\w+)\s+(\S+)?", line, re.IGNORECASE)
            if match:
                port, proto, state, service = match.groups()
                items.append({"port": int(port), "protocol": proto.upper(),
                              "state": state.lower(), "service": service or ""})
        services = items
    items = _coerce_items(services, "services")
    out: list[dict[str, Any]] = []
    for item in items:
        port = _parse_port(item.get("port"))
        if port is None:
            continue
        risk = _WAN_RISK.get(port, "low" if port >= 1024 else "medium")
        out.append({
            "port": port,
            "protocol": _clean(item.get("protocol", "TCP"), 16).upper(),
            "service": _clean(item.get("service", ""), 64),
            "state": _clean(item.get("state", "open"), 32).lower(),
            "interface": _clean(item.get("interface", "wan"), 32),
            "risk": risk,
        })
    open_services = [s for s in out if s["state"] == "open"]
    high_risk = [s for s in open_services if s["risk"] in ("critical", "high")]
    return {
        "services": sorted(out, key=lambda s: s["port"]),
        "totals": {
            "services": len(out),
            "open": len(open_services),
            "high_risk": len(high_risk),
            "by_risk": {level: sum(1 for s in out if s["risk"] == level)
                        for level in ("critical", "high", "medium", "low")},
        },
        "high_risk": high_risk,
    }


def double_nat_detect(wan_ip: Any, lan_gateway: Any = None, lan_ip: Any = None) -> dict[str, Any]:
    """Detecta double NAT a partir de IPs WAN/LAN do roteador.

    Double NAT é provável quando o IP WAN do roteador é privado
    (RFC 1918): há outro roteador/NAT antes dele. ``lan_gateway`` e
    ``lan_ip`` são opcionais e só reforçam o diagnóstico.
    """
    wan = _valid_ip(wan_ip)
    if not wan:
        raise ValidationError(f"invalid WAN IP: {wan_ip!r}")
    gateway = _valid_ip(lan_gateway) if lan_gateway is not None else ""
    lan = _valid_ip(lan_ip) if lan_ip is not None else ""
    if lan_gateway is not None and not gateway:
        raise ValidationError(f"invalid LAN gateway IP: {lan_gateway!r}")
    if lan_ip is not None and not lan:
        raise ValidationError(f"invalid LAN IP: {lan_ip!r}")
    wan_private = _is_private_ip(wan)
    reasons: list[str] = []
    if wan_private:
        reasons.append("WAN_IP_IS_PRIVATE")
    if gateway and gateway == wan:
        reasons.append("WAN_IP_EQUALS_LAN_GATEWAY")
    return {
        "wan_ip": wan,
        "lan_gateway": gateway,
        "lan_ip": lan,
        "wan_ip_private": wan_private,
        "double_nat": bool(reasons),
        "reasons": reasons,
    }


def cgnat_detect(wan_ip: Any) -> dict[str, Any]:
    """Detecta CGNAT comparando IP WAN com faixa pública.

    CGNAT usa a faixa de endereço compartilhado 100.64.0.0/10
    (RFC 6598). IP privado RFC 1918 não é CGNAT; IP público também não.
    """
    wan = _valid_ip(wan_ip)
    if not wan:
        raise ValidationError(f"invalid WAN IP: {wan_ip!r}")
    addr = ipaddress.ip_address(wan)
    shared = addr in ipaddress.ip_network("100.64.0.0/10")
    return {
        "wan_ip": wan,
        "cgnat": shared,
        "in_shared_address_space": shared,
        "is_private": addr.is_private,
        "is_global": addr.is_global,
        "classification": "cgnat" if shared else "private" if addr.is_private else "public",
    }
