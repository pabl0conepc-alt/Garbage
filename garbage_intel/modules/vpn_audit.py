"""Auditoria de VPN, proxy e Tor próprios (grupo H, lote H04) — candidatas.

Analisa apenas configurações já fornecidas pelo operador sobre a
própria máquina/rede: regras de firewall, rotas, configs WireGuard,
OpenVPN, IPsec/strongSwan, proxy e torrc. Nada aqui faz rede, conecta
VPN nem executa nada: a entrada é texto, dict ou lista do operador.

Limitação LGPD: este módulo só analisa configuração da máquina do
operador. Não resolve pessoas, não busca dados pessoais e não faz
doxxing. Chaves, PSKs e senhas nunca são devolvidas — no máximo flags
de presença e fingerprints (hash) de chaves públicas.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from typing import Any

from ..errors import ValidationError

__all__ = [
    "vpn_kill_switch_audit",
    "vpn_split_tunnel_audit",
    "vpn_dns_leak_audit",
    "wireguard_peer_audit",
    "openvpn_tls_auth_audit",
    "ipsec_config_audit",
    "proxy_config_audit",
    "tor_config_audit",
]

_MAX_TEXT = 5 * 1024 * 1024
_MAX_ITEMS = 10_000

_WEAK_CIPHERS = {"des", "3des", "bf", "blowfish", "rc4", "rc2", "idea", "cast5", "seed", "none"}
_WEAK_AUTHS = {"md5", "sha1", "none"}
_WEAK_IKE = {"3des", "des", "md5", "sha1", "modp768", "modp1024", "aes128-sha1", "aes256-sha1"}
_SENSITIVE_NETWORKS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)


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


def _config_dict(source: Any) -> dict[str, Any]:
    """Config como dict, a partir de dict, JSON ou texto ``chave valor``/``chave=valor``."""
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
        if not line or line.startswith(("#", ";")):
            continue
        match = re.match(r"^([A-Za-z0-9_.\-]+)\s*[=:\s]\s*(.+?)\s*$", line)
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


def _as_list(value: Any) -> list[str]:
    """Valor como lista de strings (str vira lista separada por vírgula/espaço)."""
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        return [_clean(v, 512) for v in value if str(v).strip()]
    if isinstance(value, str):
        return [part.strip() for part in re.split(r"[,\s]+", value) if part.strip()]
    return [_clean(value, 512)]


def _valid_ip(value: Any) -> str:
    """IP válido como string, ou ``""`` quando inválido."""
    try:
        return str(ipaddress.ip_address(str(value).strip()))
    except (ValueError, AttributeError):
        return ""


def _parse_network(value: Any) -> Any:
    """Rede IP (``ipaddress``) ou None quando inválida."""
    try:
        return ipaddress.ip_network(str(value).strip(), strict=False)
    except ValueError:
        return None


def _coerce_items(source: Any, key: str = "items") -> list[dict[str, Any]]:
    """Lista de registros dict a partir de lista, dict ou texto JSON."""
    if isinstance(source, list):
        items = list(source)
    elif isinstance(source, dict):
        inner = source.get(key) or source.get("items") or []
        items = inner if isinstance(inner, list) else [source]
    elif isinstance(source, (str, bytes)):
        text = _require_text(source)
        if text.strip().startswith(("{", "[")):
            try:
                parsed = json.loads(text.strip())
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


def _fingerprint(value: str) -> str:
    """SHA-256 hex de uma chave pública (nunca devolve a chave)."""
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def vpn_kill_switch_audit(rules: Any, vpn_interface: str = "tun0") -> dict[str, Any]:
    """Verifica se firewall bloqueia tráfego fora do túnel VPN.

    ``rules`` é lista de dicts (``action``, ``direction``, ``interface``,
    ``policy``) ou texto iptables/nft (linhas ``-A OUTPUT ...``,
    ``policy DROP``). Kill switch existe quando a política padrão de
    saída é DROP/REJECT e há regra permitindo saída só pela interface
    VPN (``tun0`` por padrão) ou bloqueando saída por outras interfaces.
    """
    iface = _clean(vpn_interface, 32) or "tun0"
    if isinstance(rules, (str, bytes)):
        text = _require_text(rules, "firewall rules")
        parsed: list[dict[str, Any]] = []
        default_policy = ""
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            policy = re.match(r"(?i)^(?::\s*)?(OUTPUT|INPUT|FORWARD)\s+(DROP|REJECT|ACCEPT)", line)
            if policy:
                if policy.group(1).upper() == "OUTPUT":
                    default_policy = policy.group(2).upper()
                continue
            if "OUTPUT" in line.upper() or "-A OUTPUT" in line.upper():
                action = "DROP" if "DROP" in line.upper() else "REJECT" if "REJECT" in line.upper() else "ACCEPT" if "ACCEPT" in line.upper() else ""
                interface = ""
                match = re.search(r"(?:-o|--out-interface)\s+(\S+)", line)
                if match:
                    interface = match.group(1)
                parsed.append({"action": action, "direction": "out", "interface": interface, "raw": line})
        rules_list = parsed
    else:
        rules_list = _coerce_items(rules, "rules")
        default_policy = ""
        for rule in rules_list:
            if str(rule.get("chain", "")).upper() == "OUTPUT" or str(rule.get("direction", "")).lower() == "out":
                policy = str(rule.get("policy", "")).upper()
                if policy in ("DROP", "REJECT", "ACCEPT"):
                    default_policy = policy
    default_policy = default_policy or str(_cfg_get(
        {"policy": ""}, "policy") or "")
    allows_vpn_only = False
    blocks_non_vpn = False
    for rule in rules_list:
        action = str(rule.get("action", "")).upper()
        interface = str(rule.get("interface", rule.get("out_interface", "")))
        direction = str(rule.get("direction", "out")).lower()
        if direction not in ("out", "output"):
            continue
        if action == "ACCEPT" and interface == iface:
            allows_vpn_only = True
        if action in ("DROP", "REJECT") and interface and interface != iface:
            blocks_non_vpn = True
        if action in ("DROP", "REJECT") and not interface and "!" in str(rule.get("raw", "")):
            blocks_non_vpn = True
    kill_switch = default_policy in ("DROP", "REJECT") and (allows_vpn_only or blocks_non_vpn)
    issues: list[str] = []
    if default_policy not in ("DROP", "REJECT"):
        issues.append("OUTPUT_POLICY_NOT_RESTRICTIVE")
    if not allows_vpn_only:
        issues.append("NO_VPN_ONLY_ALLOW_RULE")
    if not blocks_non_vpn:
        issues.append("NO_NON_VPN_BLOCK_RULE")
    return {
        "vpn_interface": iface,
        "kill_switch": kill_switch,
        "default_output_policy": default_policy,
        "allows_vpn_only": allows_vpn_only,
        "blocks_non_vpn": blocks_non_vpn,
        "rules_checked": len(rules_list),
        "issues": issues,
    }


def vpn_split_tunnel_audit(routes: Any) -> dict[str, Any]:
    """Audita rotas de split-tunnel da VPN própria.

    ``routes`` é lista de dicts (``destination``, ``via``/``interface``,
    ``tunneled``) ou texto de tabela de rotas (``10.0.0.0/8 via tun0``).
    Rotas fora do túnel para redes privadas (RFC 1918) são marcadas
    como ``risky_bypass``; bypass de destino público é de risco menor.
    """
    if isinstance(routes, (str, bytes)):
        text = _require_text(routes, "routes")
        items: list[dict[str, Any]] = []
        for line in text.splitlines():
            match = re.search(r"(\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?|default)\s+(?:via\s+\S+\s+)?dev\s+(\S+)", line)
            if match:
                dest, dev = match.groups()
                items.append({"destination": dest, "interface": dev})
        routes_list = items
    else:
        routes_list = _coerce_items(routes, "routes")
    out: list[dict[str, Any]] = []
    for item in routes_list:
        dest_raw = str(item.get("destination", item.get("dest", item.get("network", "")))).strip()
        interface = _clean(item.get("interface", item.get("dev", item.get("via", ""))), 64)
        tunneled = item.get("tunneled")
        if tunneled is None:
            tunneled = interface.lower().startswith(("tun", "wg", "ppp", "tap"))
        network = _parse_network("0.0.0.0/0" if dest_raw == "default" else dest_raw)
        if network is None:
            raise ValidationError(f"invalid route destination: {dest_raw!r}")
        bypass = not bool(tunneled)
        sensitive = any(network.subnet_of(sensitive) or network.overlaps(sensitive)
                        for sensitive in _SENSITIVE_NETWORKS) if bypass else False
        out.append({
            "destination": str(network),
            "interface": interface,
            "tunneled": bool(tunneled),
            "bypass": bypass,
            "sensitive_bypass": bool(sensitive),
        })
    risky = [r for r in out if r["sensitive_bypass"]]
    return {
        "routes": out,
        "totals": {
            "routes": len(out),
            "tunneled": sum(1 for r in out if r["tunneled"]),
            "bypass": sum(1 for r in out if r["bypass"]),
            "risky_bypass": len(risky),
        },
        "risky_bypass": risky,
    }


def vpn_dns_leak_audit(config: Any, observed: Any = None) -> dict[str, Any]:
    """Verifica vazamento de DNS com VPN ativa (config/teste).

    ``config`` traz ``vpn_dns_servers`` (esperados) e
    ``system_dns_servers`` (em uso) e ``vpn_active``. ``observed`` é a
    lista de IPs de resolvedores vistos num teste. Há vazamento quando
    a VPN está ativa e um resolvedor em uso/observado não está entre os
    da VPN.
    """
    cfg = _config_dict(config) if not isinstance(config, dict) else {str(k): v for k, v in config.items()}
    vpn_active = _to_bool(_cfg_get(cfg, "vpn_active", "active", "connected"))
    vpn_dns = {_valid_ip(s) for s in _as_list(_cfg_get(cfg, "vpn_dns_servers", "vpn_dns", "dns_servers"))}
    vpn_dns = {ip for ip in vpn_dns if ip}
    system_dns = [_valid_ip(s) for s in _as_list(_cfg_get(cfg, "system_dns_servers", "system_dns", "resolvers"))]
    system_dns = [ip for ip in system_dns if ip]
    observed_ips: list[str] = []
    if observed is not None:
        if isinstance(observed, dict):
            raw = observed.get("observed_resolvers", observed.get("resolvers", []))
            observed_ips = [_valid_ip(v) for v in _as_list(raw)]
        else:
            observed_ips = [_valid_ip(v) for v in _as_list(observed)]
        observed_ips = [ip for ip in observed_ips if ip]
    in_use = set(system_dns) | set(observed_ips)
    unexpected = sorted(in_use - vpn_dns) if vpn_active else []
    leaked = bool(unexpected)
    issues: list[str] = []
    if not vpn_active:
        issues.append("VPN_NOT_ACTIVE")
    if not vpn_dns:
        issues.append("NO_VPN_DNS_CONFIGURED")
    if leaked:
        issues.append("DNS_LEAK")
    return {
        "vpn_active": vpn_active,
        "leaked": leaked,
        "vpn_dns_servers": sorted(vpn_dns),
        "system_dns_servers": system_dns,
        "observed_resolvers": sorted(set(observed_ips)),
        "unexpected_resolvers": unexpected,
        "issues": issues,
    }


def _parse_sections(text: str) -> list[dict[str, Any]]:
    """Seções ``[Nome]`` de um arquivo de config, como lista de dicts."""
    sections: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith(("#", ";")):
            continue
        header = re.match(r"^\[([^\]]+)\]\s*$", line)
        if header:
            current = {"section": header.group(1).strip(), "values": {}}
            sections.append(current)
            continue
        match = re.match(r"^([^=]+?)\s*=\s*(.+?)\s*$", line)
        if match and current is not None:
            key, value = match.groups()
            current["values"][key.strip()] = value.strip()
        elif match and current is None:
            current = {"section": "", "values": {match.group(1).strip(): match.group(2).strip()}}
            sections.append(current)
    return sections


def wireguard_peer_audit(config: Any) -> dict[str, Any]:
    """Audita peers WireGuard (AllowedIPs, rotação de chaves).

    Aceita texto de config WireGuard (seções ``[Interface]``/``[Peer]``)
    ou dict com ``peers``. Chaves públicas nunca são devolvidas: só
    ``has_public_key`` e o fingerprint SHA-256. PSK também só vira
    flag de presença. ``AllowedIPs`` 0.0.0.0/0 é marcado como amplo.
    """
    if isinstance(config, dict) and "peers" in config:
        raw_peers = config.get("peers") or []
        if not isinstance(raw_peers, list):
            raise TypeError("peers must be a list")
        peers_in = [dict(p) if isinstance(p, dict) else {} for p in raw_peers]
        sections = []
        for peer in peers_in:
            sections.append({"section": "Peer", "values": {
                "PublicKey": str(peer.get("public_key", peer.get("PublicKey", ""))),
                "AllowedIPs": ", ".join(_as_list(peer.get("allowed_ips", peer.get("AllowedIPs")))),
                "Endpoint": str(peer.get("endpoint", peer.get("Endpoint", ""))),
                "PersistentKeepalive": str(peer.get("persistent_keepalive", peer.get("PersistentKeepalive", ""))),
                "PresharedKey": "present" if peer.get("preshared_key", peer.get("PresharedKey")) else "",
            }})
    else:
        text = _require_text(config, "WireGuard config")
        sections = _parse_sections(text)
    peers: list[dict[str, Any]] = []
    for section in sections:
        if section["section"].lower() != "peer":
            continue
        values = section["values"]
        public_key = str(values.get("PublicKey", "")).strip()
        allowed = [a.strip() for a in str(values.get("AllowedIPs", "")).split(",") if a.strip()]
        allowed_networks = []
        broad = False
        for entry in allowed:
            network = _parse_network(entry)
            if network is None:
                continue
            allowed_networks.append(str(network))
            if network == ipaddress.ip_network("0.0.0.0/0") or network == ipaddress.ip_network("::/0"):
                broad = True
        issues: list[str] = []
        if not public_key:
            issues.append("MISSING_PUBLIC_KEY")
        if broad:
            issues.append("ALLOWEDIPS_TOO_BROAD")
        if not allowed_networks:
            issues.append("NO_ALLOWEDIPS")
        if not str(values.get("Endpoint", "")).strip():
            issues.append("NO_ENDPOINT")
        peers.append({
            "public_key_fingerprint": _fingerprint(public_key) if public_key else "",
            "has_public_key": bool(public_key),
            "has_preshared_key": bool(str(values.get("PresharedKey", "")).strip()),
            "allowed_ips": allowed_networks,
            "endpoint": _clean(values.get("Endpoint", ""), 256),
            "persistent_keepalive": _to_int(values.get("PersistentKeepalive")),
            "issues": issues,
        })
    return {
        "peers": peers,
        "totals": {
            "peers": len(peers),
            "with_preshared_key": sum(1 for p in peers if p["has_preshared_key"]),
            "broad_allowed_ips": sum(1 for p in peers if "ALLOWEDIPS_TOO_BROAD" in p["issues"]),
            "issues": sum(len(p["issues"]) for p in peers),
        },
    }


def openvpn_tls_auth_audit(config: Any) -> dict[str, Any]:
    """Audita tls-auth/tls-crypt em config OpenVPN própria.

    Aceita texto de config OpenVPN ou dict. Verifica presença de
    ``tls-auth``/``tls-crypt``, cifra (``cipher``), digest (``auth``),
    ``remote-cert-tls`` e ``key-direction``. Chaves e segredos nunca
    são devolvidos — só flags de presença. Cifras e digests fracos são
    apontados.
    """
    cfg = _config_dict(config)
    lowered = {str(k).lower(): v for k, v in cfg.items()}
    has_tls_auth = "tls-auth" in lowered or "tls_auth" in lowered
    has_tls_crypt = "tls-crypt" in lowered or "tls_crypt" in lowered
    cipher = _clean(_cfg_get(cfg, "cipher", "data-ciphers"), 64).lower()
    auth = _clean(_cfg_get(cfg, "auth"), 64).lower()
    remote_tls = _cfg_get(cfg, "remote-cert-tls", "remote_cert_tls")
    key_direction = _to_int(_cfg_get(cfg, "key-direction", "key_direction"))
    issues: list[str] = []
    if not has_tls_auth and not has_tls_crypt:
        issues.append("NO_TLS_AUTH_OR_CRYPT")
    if cipher in _WEAK_CIPHERS or any(
            cipher.startswith(weak + "-") or cipher.endswith("-" + weak)
            for weak in _WEAK_CIPHERS):
        issues.append("WEAK_CIPHER")
    if auth in _WEAK_AUTHS:
        issues.append("WEAK_AUTH_DIGEST")
    if remote_tls is None or not _to_bool(remote_tls) and str(remote_tls).lower() not in ("server", "client"):
        if remote_tls is None:
            issues.append("NO_REMOTE_CERT_TLS")
    return {
        "tls_auth": has_tls_auth,
        "tls_crypt": has_tls_crypt,
        "cipher": cipher,
        "auth": auth,
        "remote_cert_tls": _clean(remote_tls, 32) if remote_tls is not None else "",
        "key_direction": key_direction,
        "proto": _clean(_cfg_get(cfg, "proto"), 16),
        "port": _to_int(_cfg_get(cfg, "port")),
        "issues": issues,
    }


def ipsec_config_audit(config: Any) -> dict[str, Any]:
    """Audita config IPsec/strongSwan (cifras, PSK, DPD).

    Aceita texto ``ipsec.conf``/``swanctl.conf`` ou dict. Extrai
    propostas IKE/ESP, aponta algoritmos fracos (3DES, MD5, SHA-1,
    DH pequeno), autenticação por PSK (só flag de presença, nunca o
    segredo) e DPD ausente/desabilitado.
    """
    if isinstance(config, dict):
        cfg = {str(k): v for k, v in config.items()}
        text = ""
    else:
        text = _require_text(config, "IPsec config")
        cfg = _config_dict(text) if re.search(r"^\s*\w+\s*=", text, re.MULTILINE) else {}
    proposals: list[str] = []
    for key in ("ike", "esp", "proposals", "proposal"):
        proposals.extend(_as_list(_cfg_get(cfg, key)))
    if text:
        for match in re.finditer(r"(?im)^\s*(?:ike|esp|proposals?)\s*=\s*(.+)$", text):
            proposals.extend([p.strip() for p in match.group(1).split(",") if p.strip()])
        for match in re.finditer(r"(?im)^\s*proposals\s*=\s*(.+)$", text):
            proposals.extend([p.strip() for p in match.group(1).split(",") if p.strip()])
    proposals = sorted(set(proposals))
    weak = sorted({p for p in proposals for w in _WEAK_IKE if w in p.lower()})
    authby = _clean(_cfg_get(cfg, "authby", "auth"), 64).lower()
    psk_present = False
    if text:
        psk_present = bool(re.search(r"(?im)^\s*(?:psk|pre-shared-key|secret)\b", text))
    if isinstance(_cfg_get(cfg, "psk", "preshared_key", "secret"), str) and _cfg_get(cfg, "psk", "preshared_key", "secret"):
        psk_present = True
    dpd_raw = _cfg_get(cfg, "dpdaction", "dpd_action", "dpd")
    dpd_enabled = dpd_raw is not None and str(dpd_raw).lower() not in ("none", "clear", "disabled", "off")
    issues: list[str] = []
    if weak:
        issues.append("WEAK_IKE_ESP_ALGORITHMS")
    if authby in ("secret", "psk") or psk_present:
        issues.append("PSK_AUTHENTICATION")
    if not dpd_enabled:
        issues.append("DPD_DISABLED")
    if not proposals:
        issues.append("NO_PROPOSALS")
    return {
        "proposals": proposals,
        "weak_algorithms": weak,
        "authby": authby,
        "psk_present": psk_present,
        "dpd_enabled": dpd_enabled,
        "dpd_action": _clean(dpd_raw, 32) if dpd_raw is not None else "",
        "issues": issues,
    }


def proxy_config_audit(config: Any) -> dict[str, Any]:
    """Audita configurações de proxy do sistema e navegador local.

    ``config`` é dict ou texto com ``http_proxy``, ``https_proxy``,
    ``all_proxy`` e ``no_proxy``. Credenciais embutidas na URL nunca
    são devolvidas: só ``has_auth``. Proxy HTTP sem TLS e ``no_proxy``
    vazio são apontados.
    """
    cfg = _config_dict(config)
    proxies: dict[str, dict[str, Any]] = {}
    for key in ("http_proxy", "https_proxy", "all_proxy", "ftp_proxy", "socks_proxy"):
        raw = _cfg_get(cfg, key)
        if raw is None or not str(raw).strip():
            continue
        value = str(raw).strip()
        has_auth = "@" in value.split("://", 1)[-1].split("/", 1)[0]
        host = value.split("://", 1)[-1].split("@", 1)[-1].split("/", 1)[0]
        proxies[key] = {
            "scheme": value.split("://", 1)[0].lower() if "://" in value else "",
            "host": _clean(host, 256),
            "has_auth": has_auth,
        }
    no_proxy = [h.lower() for h in _as_list(_cfg_get(cfg, "no_proxy", "NO_PROXY"))]
    issues: list[str] = []
    if not proxies:
        issues.append("NO_PROXY_CONFIGURED")
    if "http_proxy" in proxies and proxies["http_proxy"]["scheme"] == "http":
        issues.append("HTTP_PROXY_PLAINTEXT")
    if proxies and not no_proxy:
        issues.append("NO_PROXY_EXCEPTIONS_MISSING")
    if not any(h in ("localhost", "127.0.0.1") for h in no_proxy) and proxies:
        issues.append("LOCALHOST_NOT_IN_NO_PROXY")
    return {
        "proxies": proxies,
        "no_proxy": no_proxy,
        "issues": issues,
        "totals": {"proxies": len(proxies), "no_proxy_entries": len(no_proxy)},
    }


def tor_config_audit(config: Any) -> dict[str, Any]:
    """Audita torrc próprio (portas, bridges, isolamento).

    Aceita texto torrc ou dict. Verifica SocksPort/ControlPort,
    bridges (só contagem e tipo de transporte — nunca a linha completa
    da bridge), isolamento de circuito e presença de senha de controle
    (só flag). SocksPort em 0.0.0.0 e falta de isolamento são apontados.
    """
    cfg = _config_dict(config)
    lowered = {str(k).lower(): v for k, v in cfg.items()}
    socks = _clean(_cfg_get(cfg, "socksport", "socks_port"), 64)
    control = _clean(_cfg_get(cfg, "controlport", "control_port"), 64)
    use_bridges = _to_bool(_cfg_get(cfg, "usebridges", "use_bridges"))
    bridge_raw = _cfg_get(cfg, "bridge", "bridges")
    bridges = [str(bridge_raw)] if isinstance(bridge_raw, str) else _as_list(bridge_raw)
    transports: list[str] = []
    for bridge in bridges:
        match = re.search(r"\b(obfs4|obfs3|scramblesuit|meek|webtunnel|snowflake)\b", bridge, re.IGNORECASE)
        if match:
            transports.append(match.group(1).lower())
    isolation = [key for key in ("isolateclientaddr", "isolateclientprotocol", "isolatesocksauth", "isolatedestaddr", "isolatedestport")
                 if _to_bool(lowered.get(key))]
    has_control_password = any(
        key in lowered for key in ("hashedcontrolpassword", "hashed_control_password", "controlpassword"))
    issues: list[str] = []
    if socks.startswith("0.0.0.0"):
        issues.append("SOCKS_PORT_ON_ALL_INTERFACES")
    if not socks:
        issues.append("NO_SOCKS_PORT")
    if control and not has_control_password:
        issues.append("CONTROL_PORT_WITHOUT_AUTH")
    if use_bridges and not bridges:
        issues.append("BRIDGES_ENABLED_BUT_NONE_CONFIGURED")
    if not isolation:
        issues.append("NO_CIRCUIT_ISOLATION")
    return {
        "socks_port": socks,
        "control_port": control,
        "use_bridges": use_bridges,
        "bridge_count": len(bridges),
        "bridge_transports": sorted(set(transports)),
        "isolation_flags": isolation,
        "has_control_password": has_control_password,
        "exit_nodes": _as_list(_cfg_get(cfg, "exitnodes", "exit_nodes")),
        "strict_nodes": _to_bool(_cfg_get(cfg, "strictnodes", "strict_nodes")),
        "issues": issues,
    }
