"""Auditoria de DNS do sistema (grupo H, lote H04) — candidatas.

Analisa apenas configurações e saídas já fornecidas pelo operador:
saída de ``dig``, ``resolv.conf``/systemd-resolved, ``/etc/hosts`` e
configurações de DoH/DoT e de encaminhamento. Nada aqui faz consulta
DNS nem rede: a entrada é sempre texto, dict ou lista do operador.

Limitação LGPD: este módulo só analisa configuração de DNS da máquina
do operador. Não resolve pessoas, não busca dados pessoais e não faz
doxxing; IPs aqui são identificadores de infraestrutura.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any

from ..errors import ValidationError

__all__ = [
    "parse_dig_output",
    "dns_resolver_audit",
    "dns_leak_indicator",
    "dns_over_https_audit",
    "dns_over_tls_audit",
    "hosts_file_conflict_report",
    "dns_forwarding_audit",
    "dnssec_validation_report",
    "dns_rebinding_guard_audit",
]

_MAX_TEXT = 5 * 1024 * 1024
_MAX_ITEMS = 10_000

_KNOWN_PUBLIC_RESOLVERS = {
    "8.8.8.8": "Google", "8.8.4.4": "Google",
    "1.1.1.1": "Cloudflare", "1.0.0.1": "Cloudflare",
    "9.9.9.9": "Quad9", "149.112.112.112": "Quad9",
    "208.67.222.222": "OpenDNS", "208.67.220.220": "OpenDNS",
    "77.88.8.8": "Yandex",
}
_KNOWN_DOH_PROVIDERS = ("cloudflare", "google", "quad9", "nextdns", "adguard",
                        "opendns", "mozilla", "dns.google", "one.one.one.one")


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


def _valid_ip(value: Any) -> str:
    """IP válido como string, ou ``""`` quando inválido."""
    try:
        return str(ipaddress.ip_address(str(value).strip()))
    except (ValueError, AttributeError):
        return ""


def _classify_resolver(ip: str) -> dict[str, str]:
    """Classificação de um resolvedor: loopback, privado ou público."""
    addr = ipaddress.ip_address(ip)
    if addr.is_loopback:
        return {"kind": "loopback", "provider": "local"}
    if addr.is_private:
        return {"kind": "private", "provider": "local/router"}
    if ip in _KNOWN_PUBLIC_RESOLVERS:
        return {"kind": "public", "provider": _KNOWN_PUBLIC_RESOLVERS[ip]}
    return {"kind": "public", "provider": "unknown"}


def _config_dict(source: Any) -> dict[str, Any]:
    """Config como dict, a partir de dict ou texto ``chave: valor``/``chave=valor``."""
    if isinstance(source, dict):
        return {str(k): v for k, v in source.items()}
    text = _require_text(source, "config")
    if not text.strip():
        raise ValidationError("config is empty")
    config: dict[str, Any] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith(("#", ";")):
            continue
        match = re.match(r"^([A-Za-z0-9_.\-]+)\s*[:=]\s*(.+?)\s*$", line)
        if match:
            key, value = match.groups()
            key = key.strip().lower()
            if key in config and isinstance(config[key], list):
                config[key].append(value.strip())
            elif key in config:
                config[key] = [config[key], value.strip()]
            else:
                config[key] = value.strip()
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


def _as_list(value: Any) -> list[str]:
    """Valor como lista de strings (str vira lista separada por vírgula/espaço)."""
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        return [_clean(v, 256) for v in value if str(v).strip()]
    if isinstance(value, str):
        return [part.strip() for part in re.split(r"[,\s]+", value) if part.strip()]
    return [_clean(value, 256)]


def parse_dig_output(source: Any) -> dict[str, Any]:
    """Lê saída de ``dig`` e normaliza respostas e tempos.

    Extrai status (``NOERROR``, ``NXDOMAIN``...), flags do cabeçalho
    (``qr rd ra ad``...), seção de pergunta, registros da seção
    ``ANSWER`` (nome, TTL, classe, tipo, dado), tempo da consulta e o
    servidor usado. Aceita texto ou bytes.
    """
    text = _require_text(source, "dig output")
    if not text.strip():
        raise ValidationError("dig output is empty")
    status = ""
    flags: list[str] = []
    question: dict[str, str] = {}
    answers: list[dict[str, Any]] = []
    query_time_ms: int | None = None
    server = ""
    msg_size: int | None = None
    section = ""
    for line in text.splitlines():
        stripped = line.strip()
        header = re.match(r"^;;\s+->>HEADER<<-\s+opcode:\s+\S+,\s+status:\s+(\S+),\s+id:\s+\d+", stripped)
        if header:
            status = header.group(1)
            flag_match = re.search(r"flags:\s+([^;]+);", stripped)
            if flag_match:
                flags = flag_match.group(1).split()
            continue
        if stripped.startswith(";; flags:"):
            flags = stripped.split(":", 1)[1].split(";")[0].strip().split()
            continue
        if stripped.startswith(";; Query time:"):
            query_time_ms = _to_int(re.search(r"(\d+)", stripped).group(1)) if re.search(r"(\d+)", stripped) else None
            continue
        if stripped.startswith(";; SERVER:"):
            server = stripped.split(":", 1)[1].strip().split()[0] if ":" in stripped else ""
            continue
        if stripped.startswith(";; MSG SIZE"):
            msg_size = _to_int(re.search(r"(\d+)", stripped).group(1)) if re.search(r"(\d+)", stripped) else None
            continue
        section_match = re.match(r"^;;\s+(QUESTION|ANSWER|AUTHORITY|ADDITIONAL) SECTION:", stripped)
        if section_match:
            section = section_match.group(1)
            continue
        if stripped.startswith(";;"):
            continue
        if not stripped:
            continue
        if section == "QUESTION":
            parts = stripped.split()
            if len(parts) >= 3:
                question = {"name": parts[0].rstrip("."), "class": parts[1], "type": parts[2]}
            continue
        if section == "ANSWER":
            parts = stripped.split(None, 4)
            if len(parts) == 5:
                name, ttl, cls, rtype, rdata = parts
                answers.append({
                    "name": name.rstrip("."), "ttl": _to_int(ttl),
                    "class": cls, "type": rtype,
                    "data": rdata.strip().rstrip(".") if rtype != "TXT" else rdata.strip(),
                })
            continue
    if not status and not answers and not question:
        raise ValidationError("not a dig output: no header, question or answer found")
    return {
        "status": status or "UNKNOWN",
        "flags": flags,
        "question": question,
        "answers": answers,
        "answer_count": len(answers),
        "query_time_ms": query_time_ms,
        "server": server,
        "msg_size": msg_size,
        "has_ad_flag": "ad" in flags,
        "has_rrsig": any(a["type"] == "RRSIG" for a in answers),
    }


def _nameservers_from_config(config: dict[str, Any]) -> list[str]:
    """Resolvedores de uma config (resolv.conf, systemd-resolved ou dict)."""
    servers: list[str] = []
    for key in ("nameserver", "nameservers", "dns", "dns_servers", "servers"):
        servers.extend(_as_list(_cfg_get(config, key)))
    raw = _cfg_get(config, "resolv_conf", "resolv.conf")
    if isinstance(raw, str):
        for line in raw.splitlines():
            match = re.match(r"^\s*nameserver\s+(\S+)", line)
            if match:
                servers.append(match.group(1))
    seen: list[str] = []
    for server in servers:
        ip = _valid_ip(server)
        if ip and ip not in seen:
            seen.append(ip)
    return seen


def dns_resolver_audit(config: Any) -> dict[str, Any]:
    """Audita resolvedores configurados (systemd-resolved/resolv.conf).

    Aceita dict, texto ``resolv.conf`` (linhas ``nameserver ...``) ou
    texto ``chave: valor``. Cada resolvedor é classificado como
    loopback, privado ou público (com provedor conhecido quando houver).
    Aponta falta de resolvedor, uso só de loopback e resolvedor público
    desconhecido.
    """
    if isinstance(config, (str, bytes)):
        text = _require_text(config, "config")
        if re.search(r"^\s*nameserver\s+", text, re.MULTILINE):
            cfg: dict[str, Any] = {"nameserver": re.findall(r"^\s*nameserver\s+(\S+)", text, re.MULTILINE)}
            for line in text.splitlines():
                match = re.match(r"^\s*(search|domain|options)\s+(.+)$", line)
                if match:
                    cfg[match.group(1)] = match.group(2).strip()
        else:
            cfg = _config_dict(text)
    else:
        cfg = _config_dict(config)
    servers = _nameservers_from_config(cfg)
    classified = [{**_classify_resolver(ip), "ip": ip} for ip in servers]
    search = _as_list(_cfg_get(cfg, "search", "search_domains", "domains"))
    issues: list[str] = []
    if not servers:
        issues.append("NO_NAMESERVER")
    if servers and all(c["kind"] == "loopback" for c in classified):
        issues.append("LOOPBACK_ONLY")
    if any(c["kind"] == "public" and c["provider"] == "unknown" for c in classified):
        issues.append("UNKNOWN_PUBLIC_RESOLVER")
    if any(c["kind"] == "private" for c in classified):
        issues.append("PRIVATE_RESOLVER_ROUTER_OR_LAN")
    return {
        "nameservers": classified,
        "search_domains": search,
        "issues": issues,
        "totals": {
            "nameservers": len(servers),
            "public": sum(1 for c in classified if c["kind"] == "public"),
            "private": sum(1 for c in classified if c["kind"] == "private"),
            "loopback": sum(1 for c in classified if c["kind"] == "loopback"),
        },
    }


def dns_leak_indicator(config: Any, observed: Any = None) -> dict[str, Any]:
    """Sinaliza vazamento de DNS a partir de config e teste local.

    ``config`` traz os resolvedores esperados (ver
    :func:`dns_resolver_audit`); ``observed`` é a lista de IPs de
    resolvedores vistos num teste de vazamento (ou dict com chave
    ``observed_resolvers``/``resolvers``). Há vazamento quando um
    resolvedor observado não está entre os esperados.
    """
    audit = dns_resolver_audit(config)
    expected = {entry["ip"] for entry in audit["nameservers"]}
    observed_ips: list[str] = []
    if observed is not None:
        if isinstance(observed, dict):
            raw = observed.get("observed_resolvers", observed.get("resolvers", observed.get("observed", [])))
            observed_ips = [_valid_ip(v) for v in _as_list(raw)]
        else:
            observed_ips = [_valid_ip(v) for v in _as_list(observed)]
        observed_ips = [ip for ip in observed_ips if ip]
    unexpected = sorted(set(observed_ips) - expected)
    leaked = bool(unexpected)
    return {
        "leaked": leaked,
        "expected_resolvers": sorted(expected),
        "observed_resolvers": sorted(set(observed_ips)),
        "unexpected_resolvers": unexpected,
        "issues": ["DNS_LEAK"] if leaked else [],
        "totals": {"expected": len(expected), "observed": len(set(observed_ips)),
                   "unexpected": len(unexpected)},
    }


def dns_over_https_audit(config: Any) -> dict[str, Any]:
    """Verifica configuração de DNS-over-HTTPS do sistema.

    ``config`` é dict ou texto com ``doh_enabled``/``trr_mode``,
    ``doh_provider``/``doh_url`` e ``doh_mode``. O provedor é
    identificado por nome conhecido na URL; a URL em si não é
    devolvida, só o provedor e se usa HTTPS.
    """
    cfg = _config_dict(config)
    enabled_raw = _cfg_get(cfg, "doh_enabled", "doh", "trr_enabled", "dns_over_https")
    mode_raw = _cfg_get(cfg, "trr_mode", "doh_mode", "mode")
    enabled = _to_bool(enabled_raw)
    if mode_raw is not None and str(mode_raw).strip() in ("2", "3"):
        enabled = True
    url = str(_cfg_get(cfg, "doh_url", "doh_provider", "provider", "url") or "")
    provider = "unknown"
    lowered = url.lower()
    for known in _KNOWN_DOH_PROVIDERS:
        if known in lowered:
            provider = known
            break
    uses_https = lowered.startswith("https://") if lowered else None
    issues: list[str] = []
    if not enabled:
        issues.append("DOH_DISABLED")
    if enabled and provider == "unknown":
        issues.append("DOH_PROVIDER_UNKNOWN")
    if enabled and uses_https is False:
        issues.append("DOH_URL_NOT_HTTPS")
    return {
        "enabled": enabled,
        "mode": _clean(mode_raw, 32) if mode_raw is not None else "",
        "provider": provider,
        "uses_https": uses_https,
        "issues": issues,
    }


def dns_over_tls_audit(config: Any) -> dict[str, Any]:
    """Verifica configuração de DNS-over-TLS do sistema.

    ``config`` é dict ou texto com ``dot_enabled``/``dns_over_tls``,
    ``dot_server``/``dot_servers`` e ``dot_mode`` (``strict`` ou
    ``opportunistic``). Porta padrão 853; modo oportunista é marcado
    como mais fraco que o estrito.
    """
    cfg = _config_dict(config)
    enabled = _to_bool(_cfg_get(cfg, "dot_enabled", "dot", "dns_over_tls", "dns-over-tls"))
    mode = _clean(_cfg_get(cfg, "dot_mode", "mode", "tls_mode") or "", 32).lower()
    if mode in ("strict", "opportunistic"):
        enabled = True
    servers = [_valid_ip(s) for s in _as_list(_cfg_get(cfg, "dot_server", "dot_servers", "servers"))]
    servers = [s for s in servers if s]
    port = _to_int(_cfg_get(cfg, "dot_port", "port")) or 853
    issues: list[str] = []
    if not enabled:
        issues.append("DOT_DISABLED")
    if enabled and not servers:
        issues.append("DOT_NO_SERVER")
    if enabled and mode == "opportunistic":
        issues.append("DOT_OPPORTUNISTIC_MODE")
    if enabled and port != 853:
        issues.append("DOT_NONSTANDARD_PORT")
    return {
        "enabled": enabled,
        "mode": mode,
        "servers": servers,
        "port": port,
        "issues": issues,
    }


def _parse_hosts(source: Any) -> dict[str, list[str]]:
    """Mapa hostname -> IPs a partir de texto /etc/hosts ou dict."""
    mapping: dict[str, list[str]] = {}
    if isinstance(source, dict):
        for host, ips in source.items():
            values = [_valid_ip(v) for v in _as_list(ips)]
            mapping[_clean(host, 253).lower()] = [v for v in values if v]
        return mapping
    text = _require_text(source, "hosts file")
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        ip = _valid_ip(parts[0]) if parts else ""
        if not ip or len(parts) < 2:
            continue
        for host in parts[1:]:
            key = host.lower().rstrip(".")
            mapping.setdefault(key, [])
            if ip not in mapping[key]:
                mapping[key].append(ip)
    return mapping


def _dns_answers_map(answers: Any) -> dict[str, list[str]]:
    """Mapa hostname -> IPs a partir de respostas DNS."""
    mapping: dict[str, list[str]] = {}
    if isinstance(answers, dict):
        for host, ips in answers.items():
            values = [_valid_ip(v) for v in _as_list(ips)]
            mapping[_clean(host, 253).lower().rstrip(".")] = [v for v in values if v]
        return mapping
    if isinstance(answers, (list, tuple)):
        for item in answers:
            if isinstance(item, dict):
                host = _clean(item.get("name", item.get("hostname", "")), 253).lower().rstrip(".")
                data = _valid_ip(item.get("data", item.get("ip", item.get("address", ""))))
                if host and data and item.get("type", "A") in ("A", "AAAA"):
                    mapping.setdefault(host, [])
                    if data not in mapping[host]:
                        mapping[host].append(data)
            elif isinstance(item, (list, tuple)) and len(item) >= 2:
                host = _clean(item[0], 253).lower().rstrip(".")
                data = _valid_ip(item[1])
                if host and data:
                    mapping.setdefault(host, [])
                    if data not in mapping[host]:
                        mapping[host].append(data)
        return mapping
    if isinstance(answers, (str, bytes)):
        parsed = parse_dig_output(answers)
        for answer in parsed["answers"]:
            if answer["type"] in ("A", "AAAA"):
                host = answer["name"].lower()
                data = _valid_ip(answer["data"])
                if data:
                    mapping.setdefault(host, [])
                    if data not in mapping[host]:
                        mapping[host].append(data)
        return mapping
    raise TypeError("dns answers must be a dict, list or dig output text")


def hosts_file_conflict_report(hosts_source: Any, dns_answers: Any) -> dict[str, Any]:
    """Aponta conflitos entre /etc/hosts e respostas DNS.

    Há conflito quando um hostname existe nos dois lados com IPs
    diferentes. Entradas de ``/etc/hosts`` que apontam para loopback
    (127.0.0.1/::1, bloqueio local) são marcadas como ``blocked`` e não
    contam como conflito.
    """
    hosts = _parse_hosts(hosts_source)
    dns = _dns_answers_map(dns_answers)
    conflicts: list[dict[str, Any]] = []
    blocked: list[str] = []
    for host, host_ips in sorted(hosts.items()):
        if all(ipaddress.ip_address(ip).is_loopback for ip in host_ips):
            blocked.append(host)
            continue
        dns_ips = dns.get(host, [])
        if dns_ips and set(host_ips) != set(dns_ips):
            conflicts.append({
                "hostname": host,
                "hosts_ips": sorted(host_ips),
                "dns_ips": sorted(dns_ips),
            })
    return {
        "conflicts": conflicts,
        "blocked_local": sorted(blocked),
        "totals": {
            "hosts_entries": len(hosts),
            "dns_entries": len(dns),
            "conflicts": len(conflicts),
            "blocked_local": len(blocked),
        },
    }


def dns_forwarding_audit(config: Any) -> dict[str, Any]:
    """Audita encaminhamento DNS (upstreams, split-DNS, domínios locais).

    ``config`` é dict ou texto com ``forwarders``/``upstreams``,
    ``split_dns``/``conditional_forwarding`` (domínio -> servidor) e
    ``local_domains``. Domínio local encaminhado para upstream público
    é marcado como vazamento de nome local.
    """
    cfg = _config_dict(config)
    forwarders = [_valid_ip(s) for s in _as_list(_cfg_get(cfg, "forwarders", "forward", "upstreams", "upstream", "forward_to"))]
    forwarders = [f for f in forwarders if f]
    local_domains = [d.lower().rstrip(".") for d in _as_list(_cfg_get(cfg, "local_domains", "local_domain", "local_zones"))]
    split_raw = _cfg_get(cfg, "split_dns", "conditional_forwarding", "forward_zones")
    split: dict[str, list[str]] = {}
    if isinstance(split_raw, dict):
        for domain, servers in split_raw.items():
            split[_clean(domain, 253).lower().rstrip(".")] = [_valid_ip(s) for s in _as_list(servers) if _valid_ip(s)]
    elif isinstance(split_raw, str):
        for part in re.split(r"[,\s]+", split_raw):
            if "=" in part or ":" in part:
                domain, server = re.split(r"[=:]", part, 1)
                split.setdefault(domain.lower().rstrip("."), [])
                ip = _valid_ip(server)
                if ip:
                    split[domain.lower().rstrip(".")].append(ip)
    issues: list[str] = []
    if not forwarders and not split:
        issues.append("NO_FORWARDER")
    if any(ipaddress.ip_address(f).is_loopback for f in forwarders):
        issues.append("FORWARDER_LOOPBACK")
    leaked_local = [d for d in local_domains if d in split]
    if leaked_local:
        issues.append("LOCAL_DOMAIN_FORWARDED")
    return {
        "forwarders": forwarders,
        "local_domains": local_domains,
        "split_dns": split,
        "local_domains_forwarded": leaked_local,
        "issues": issues,
        "totals": {"forwarders": len(forwarders), "split_zones": len(split),
                   "local_domains": len(local_domains)},
    }


def dnssec_validation_report(dig_output: Any) -> dict[str, Any]:
    """Resume validação DNSSEC a partir de saída dig +dnssec.

    Aceita a saída de ``dig`` (texto) ou o dict de
    :func:`parse_dig_output`. Validado quando a flag ``ad`` está
    presente; assinado quando há RRSIG nas respostas; ``SERVFAIL`` com
    ``ad`` ausente indica falha de validação.
    """
    parsed = dig_output if isinstance(dig_output, dict) and "answers" in dig_output else parse_dig_output(dig_output)
    status = str(parsed.get("status", "UNKNOWN"))
    flags = [str(f) for f in parsed.get("flags", [])]
    validated = "ad" in flags and status == "NOERROR"
    signed = bool(parsed.get("has_rrsig")) or any(
        str(a.get("type", "")) == "RRSIG" for a in parsed.get("answers", []))
    issues: list[str] = []
    if status == "SERVFAIL":
        issues.append("DNSSEC_VALIDATION_FAILURE")
    if status == "NOERROR" and not signed:
        issues.append("ZONE_UNSIGNED")
    if signed and not validated:
        issues.append("NOT_VALIDATED_BY_RESOLVER")
    return {
        "status": status,
        "validated": validated,
        "signed": signed,
        "ad_flag": "ad" in flags,
        "rrsig_count": sum(1 for a in parsed.get("answers", []) if str(a.get("type", "")) == "RRSIG"),
        "flags": flags,
        "issues": issues,
    }


def dns_rebinding_guard_audit(config: Any) -> dict[str, Any]:
    """Verifica proteção contra DNS rebinding no resolvedor e roteador.

    ``config`` é dict ou texto com ``rebind_protection``,
    ``private_address_blocked`` / ``block_private``,
    ``rebind_domain_ok`` (domínios liberados, ex. dnsmasq) e
    ``router_rebind_protection``. Domínios liberados são listados, mas
    só a contagem e os nomes — sem expor dados além da config.
    """
    cfg = _config_dict(config)
    protection = _to_bool(_cfg_get(cfg, "rebind_protection", "rebinding_protection",
                                   "dns_rebinding_protection", "rebind_protect"))
    block_private = _to_bool(_cfg_get(cfg, "private_address_blocked", "block_private",
                                      "stop_dns_rebind", "rebind_localhost_ok"))
    # ``rebind_localhost_ok`` invertido: True significa permitir localhost.
    if _cfg_get(cfg, "rebind_localhost_ok") is not None:
        block_private = not _to_bool(_cfg_get(cfg, "rebind_localhost_ok"))
    router = _cfg_get(cfg, "router_rebind_protection", "router_protection")
    router_protection = None if router is None else _to_bool(router)
    allowed = [d.lower().rstrip(".") for d in _as_list(_cfg_get(cfg, "rebind_domain_ok", "rebind_domains_ok", "allowed_domains"))]
    issues: list[str] = []
    if not protection:
        issues.append("REBIND_PROTECTION_DISABLED")
    if not block_private:
        issues.append("PRIVATE_ADDRESSES_NOT_BLOCKED")
    if allowed:
        issues.append("REBIND_EXCEPTIONS_CONFIGURED")
    if router_protection is False:
        issues.append("ROUTER_REBIND_PROTECTION_DISABLED")
    return {
        "rebind_protection": protection,
        "private_addresses_blocked": block_private,
        "router_rebind_protection": router_protection,
        "rebind_exceptions": allowed,
        "protected": protection and block_private,
        "issues": issues,
    }
