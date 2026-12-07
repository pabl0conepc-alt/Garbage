"""Forense de protocolos de rede — lote H01 (grupo H).

Análise offline de observações já extraídas de capturas pelo
operador: domínios (DGA), versões e cifras TLS, SNI, fingerprints
JA3/JA3S, eventos DHCP, HTTP em claro e HSTS.

Tudo é somente leitura e offline: as funções recebem listas de
observações (dicts) ou strings e devolvem dicts. Nenhuma rede é
acessada e nenhum pacote é capturado aqui.

Limitação LGPD: este módulo só analisa tráfego da própria rede do
operador, já coletado por ele. Domínios, SNIs e hosts podem revelar
hábitos de navegação de pessoas da rede local; os resultados devem
ficar restritos à investigação autorizada e nunca servir para
vigilância de terceiros ou doxxing.
"""

from __future__ import annotations

import hashlib
import math
import re
from typing import Any

from ..errors import ValidationError

_MAX_ITEMS = 10000

_WEAK_CIPHER_PATTERNS = (
    "RC4", "3DES", "DES", "EXPORT", "NULL", "MD5", "ANON", "ADH", "AECDH",
)
_WEAK_CIPHERS = {
    "TLS_RSA_WITH_RC4_128_SHA", "TLS_RSA_WITH_RC4_128_MD5",
    "TLS_RSA_WITH_3DES_EDE_CBC_SHA", "TLS_RSA_WITH_DES_CBC_SHA",
    "TLS_RSA_EXPORT_WITH_RC4_40_MD5", "TLS_RSA_EXPORT_WITH_DES40_CBC_SHA",
    "TLS_RSA_WITH_NULL_SHA", "TLS_RSA_WITH_NULL_MD5",
    "TLS_DH_ANON_WITH_AES_128_CBC_SHA", "TLS_ECDH_ANON_WITH_AES_128_CBC_SHA",
}
_OLD_TLS = {"SSLV2", "SSLV3", "TLS1.0", "TLS1.1", "TLS 1.0", "TLS 1.1",
            "TLSV1", "TLSV1.0", "TLSV1.1", "1.0", "1.1"}
_VOWELS = set("aeiou")

__all__ = [
    "dga_domain_score",
    "tls_version_census",
    "tls_cipher_census",
    "tls_sni_inventory",
    "tls_weak_cipher_detect",
    "ja3_fingerprint_compute",
    "ja3s_fingerprint_compute",
    "dhcp_starvation_indicator",
    "rogue_dhcp_detect",
    "http_cleartext_inventory",
    "hsts_audit_capture",
]


# ---------------------------------------------------------------------------
# Validação


def _require_list(value: Any, what: str = "a lista") -> list:
    """Valida que a entrada é uma lista dentro do limite."""
    if not isinstance(value, (list, tuple)):
        raise ValidationError(f"{what} precisa ser uma lista")
    if len(value) > _MAX_ITEMS:
        raise ValidationError(f"{what} excede o limite de {_MAX_ITEMS} itens")
    return list(value)


def _require_dict(value: Any, what: str = "o dicionário") -> dict:
    """Valida que a entrada é um dicionário."""
    if not isinstance(value, dict):
        raise ValidationError(f"{what} precisa ser um dicionário")
    return value


def _domain_of(item: Any) -> str:
    """Extrai o domínio de uma string ou de um dict com 'domain'."""
    if isinstance(item, str):
        return item.strip().lower()
    if isinstance(item, dict):
        for key in ("domain", "host", "sni", "server_name"):
            if item.get(key):
                return str(item[key]).strip().lower()
    raise ValidationError("cada domínio precisa ser string ou dict com 'domain'")


def _normalize_tls_version(value: Any) -> str:
    """Normaliza versão TLS para 'TLS 1.2', 'TLS 1.3', 'SSLv3' etc."""
    text = str(value).strip().upper().replace("_", ".").replace("V", "")
    mapping = {
        "771": "TLS 1.2", "772": "TLS 1.3", "769": "TLS 1.0",
        "770": "TLS 1.1", "768": "SSLv3",
        "1.2": "TLS 1.2", "1.3": "TLS 1.3", "1.0": "TLS 1.0",
        "1.1": "TLS 1.1", "3.0": "SSLv3", "3.3": "TLS 1.2",
        "3.4": "TLS 1.3", "3.1": "TLS 1.0", "3.2": "TLS 1.1",
    }
    if text in mapping:
        return mapping[text]
    if text.startswith("TLS"):
        return text.replace("TLS", "TLS ").replace("  ", " ")
    return text


# ---------------------------------------------------------------------------
# DGA e TLS


def _shannon_entropy(text: str) -> float:
    """Entropia de Shannon (bits por caractere) de uma string."""
    if not text:
        return 0.0
    counts: dict[str, int] = {}
    for char in text:
        counts[char] = counts.get(char, 0) + 1
    entropy = 0.0
    for count in counts.values():
        p = count / len(text)
        entropy -= p * math.log2(p)
    return entropy


def dga_domain_score(domains: Any) -> dict[str, Any]:
    """Pontua domínios do tráfego por semelhança com DGA.

    Heurística offline sobre o rótulo principal (SLD): entropia
    alta, baixa proporção de vogais, sequências longas de
    consoantes, muitos dígitos e rótulo longo somam pontos.
    Pontuação 0-100: >= 70 é ``suspeito``, >= 40 é ``incerto``,
    abaixo é ``provavelmente legítimo``.
    """
    domains = _require_list(domains, "os domínios")
    scored: list[dict[str, Any]] = []
    for item in domains:
        domain = _domain_of(item)
        if not domain or "." not in domain:
            raise ValidationError(f"domínio inválido: {item!r}")
        labels = domain.split(".")
        sld = labels[-2] if len(labels) >= 2 else labels[0]
        score = 0
        reasons: list[str] = []
        entropy = _shannon_entropy(sld)
        if entropy >= 4.0:
            score += 30
            reasons.append("entropia alta")
        elif entropy >= 3.5:
            score += 15
            reasons.append("entropia moderada")
        letters = [c for c in sld if c.isalpha()]
        if letters:
            vowel_ratio = sum(1 for c in letters if c in _VOWELS) / len(letters)
            if vowel_ratio < 0.2:
                score += 20
                reasons.append("poucas vogais")
            elif vowel_ratio < 0.3:
                score += 10
                reasons.append("vogais abaixo do normal")
        digits = sum(1 for c in sld if c.isdigit())
        if sld and digits / len(sld) > 0.3:
            score += 15
            reasons.append("muitos dígitos")
        longest_run = 0
        current_run = 0
        for char in sld:
            if char.isalpha() and char not in _VOWELS:
                current_run += 1
                longest_run = max(longest_run, current_run)
            else:
                current_run = 0
        if longest_run >= 6:
            score += 20
            reasons.append("sequência longa de consoantes")
        elif longest_run >= 4:
            score += 10
            reasons.append("sequência de consoantes")
        if len(sld) >= 20:
            score += 15
            reasons.append("rótulo muito longo")
        elif len(sld) >= 15:
            score += 5
            reasons.append("rótulo longo")
        score = min(100, score)
        level = "suspeito" if score >= 70 else "incerto" if score >= 40 \
            else "provavelmente legítimo"
        scored.append({"domain": domain, "sld": sld, "score": score,
                       "level": level, "entropy": round(entropy, 2),
                       "reasons": reasons})
    return {"scored": scored, "domain_count": len(scored),
            "suspect_count": sum(1 for s in scored if s["level"] == "suspeito"),
            "uncertain_count": sum(1 for s in scored if s["level"] == "incerto")}


def tls_version_census(observations: Any) -> dict[str, Any]:
    """Censo de versões TLS negociadas por host/servidor.

    Cada observação é um dict com ``tls_version`` (ou ``version``)
    e ``host``/``server_name``. Versões antigas (SSLv3, TLS 1.0
    e 1.1) são contadas à parte como obsoletas.
    """
    observations = _require_list(observations, "as observações")
    counts: dict[str, int] = {}
    by_host: dict[str, dict[str, int]] = {}
    for obs in observations:
        if not isinstance(obs, dict):
            raise ValidationError("cada observação precisa ser um dicionário")
        version = obs.get("tls_version") or obs.get("version")
        if version is None:
            raise ValidationError("cada observação precisa de 'tls_version'")
        normalized = _normalize_tls_version(version)
        counts[normalized] = counts.get(normalized, 0) + 1
        host = str(obs.get("host") or obs.get("server_name") or "desconhecido")
        by_host.setdefault(host, {})
        by_host[host][normalized] = by_host[host].get(normalized, 0) + 1
    obsolete = {v: c for v, c in counts.items()
                if v.upper().replace(" ", "") in
                {o.replace(" ", "") for o in _OLD_TLS} or v in _OLD_TLS}
    return {"by_version": counts, "by_host": by_host,
            "obsolete": obsolete,
            "obsolete_count": sum(obsolete.values()),
            "observation_count": len(observations)}


def tls_cipher_census(observations: Any) -> dict[str, Any]:
    """Censo de cifras negociadas e obsoletas.

    Cada observação é um dict com ``cipher`` (nome ou código) e,
    opcionalmente, ``host``. Cifras fracas conhecidas são contadas
    à parte como obsoletas.
    """
    observations = _require_list(observations, "as observações")
    counts: dict[str, int] = {}
    by_host: dict[str, dict[str, int]] = {}
    for obs in observations:
        if not isinstance(obs, dict):
            raise ValidationError("cada observação precisa ser um dicionário")
        cipher = obs.get("cipher") or obs.get("cipher_suite")
        if cipher is None:
            raise ValidationError("cada observação precisa de 'cipher'")
        name = str(cipher).strip()
        counts[name] = counts.get(name, 0) + 1
        host = str(obs.get("host") or obs.get("server_name") or "desconhecido")
        by_host.setdefault(host, {})
        by_host[host][name] = by_host[host].get(name, 0) + 1
    obsolete = {c: n for c, n in counts.items()
                if _is_weak_cipher(c)}
    return {"by_cipher": counts, "by_host": by_host,
            "obsolete": obsolete,
            "obsolete_count": sum(obsolete.values()),
            "observation_count": len(observations)}


def _is_weak_cipher(cipher: str) -> bool:
    """Diz se uma cifra é fraca (RC4, 3DES, DES, EXPORT, NULL, MD5)."""
    upper = cipher.upper()
    if upper in _WEAK_CIPHERS:
        return True
    return any(pattern in upper for pattern in _WEAK_CIPHER_PATTERNS)


def tls_sni_inventory(observations: Any) -> dict[str, Any]:
    """Inventaria SNIs visitados por host interno.

    Cada observação é um dict com ``host`` (interno) e ``sni``
    (ou ``server_name``). Devolve os SNIs por host e os SNIs
    mais visitados.
    """
    observations = _require_list(observations, "as observações")
    by_host: dict[str, list[str]] = {}
    counts: dict[str, int] = {}
    for obs in observations:
        if not isinstance(obs, dict):
            raise ValidationError("cada observação precisa ser um dicionário")
        sni = obs.get("sni") or obs.get("server_name")
        if not sni:
            raise ValidationError("cada observação precisa de 'sni'")
        sni = str(sni).strip().lower()
        host = str(obs.get("host") or obs.get("client") or "desconhecido")
        by_host.setdefault(host, [])
        if sni not in by_host[host]:
            by_host[host].append(sni)
        counts[sni] = counts.get(sni, 0) + 1
    for host in by_host:
        by_host[host] = sorted(by_host[host])
    return {"by_host": by_host, "host_count": len(by_host),
            "sni_count": len(counts),
            "top_sni": sorted(counts.items(), key=lambda kv: -kv[1])[:10]}


def tls_weak_cipher_detect(observations: Any) -> dict[str, Any]:
    """Sinaliza cifras fracas (RC4, 3DES, EXPORT) negociadas.

    Cada observação é um dict com ``cipher`` e, opcionalmente,
    ``host``/``server_name``. Cifra fraca é achado de severidade
    alta, com o motivo (padrão encontrado no nome).
    """
    observations = _require_list(observations, "as observações")
    findings: list[dict[str, Any]] = []
    for obs in observations:
        if not isinstance(obs, dict):
            raise ValidationError("cada observação precisa ser um dicionário")
        cipher = obs.get("cipher") or obs.get("cipher_suite")
        if cipher is None:
            raise ValidationError("cada observação precisa de 'cipher'")
        name = str(cipher)
        if _is_weak_cipher(name):
            matched = [p for p in _WEAK_CIPHER_PATTERNS if p in name.upper()]
            findings.append({"cipher": name,
                             "host": obs.get("host") or obs.get("server_name"),
                             "severity": "alta",
                             "matched": matched or ["lista conhecida"],
                             "observation": obs})
    return {"findings": findings, "finding_count": len(findings),
            "observation_count": len(observations)}


# ---------------------------------------------------------------------------
# JA3 / JA3S


def _int_list(value: Any, what: str) -> list[int]:
    """Valida uma lista de inteiros (códigos TLS)."""
    if not isinstance(value, (list, tuple)):
        raise ValidationError(f"{what} precisa ser uma lista de inteiros")
    out: list[int] = []
    for item in value:
        if isinstance(item, bool) or not isinstance(item, int):
            raise ValidationError(f"{what} precisa conter só inteiros")
        out.append(item)
    return out


def _ja3_string(version: Any, ciphers: list[int], extensions: list[int],
                curves: list[int], point_formats: list[int]) -> str:
    """Monta a string JA3 canônica a partir dos campos do ClientHello."""
    if isinstance(version, int):
        version_str = str(version)
    else:
        version_str = str(version).strip()
    return ",".join([
        version_str,
        "-".join(str(c) for c in ciphers),
        "-".join(str(e) for e in extensions),
        "-".join(str(c) for c in curves),
        "-".join(str(p) for p in point_formats),
    ])


def ja3_fingerprint_compute(client_hello: Any) -> dict[str, Any]:
    """Calcula JA3 a partir do ClientHello da captura.

    Recebe um dict com ``tls_version`` (int, ex. 771, ou string),
    ``ciphers`` (lista de ints), ``extensions`` (lista de ints),
    ``elliptic_curves`` e ``ec_point_formats`` (listas de ints,
    podem ser vazias). Devolve a string JA3 e seu MD5.
    """
    hello = _require_dict(client_hello, "o ClientHello")
    if hello.get("tls_version") is None:
        raise ValidationError("ClientHello precisa de 'tls_version'")
    ciphers = _int_list(hello.get("ciphers"), "ciphers")
    if not ciphers:
        raise ValidationError("ClientHello precisa de ao menos uma cifra")
    extensions = _int_list(hello.get("extensions") or [], "extensions")
    curves = _int_list(hello.get("elliptic_curves") or [], "elliptic_curves")
    point_formats = _int_list(hello.get("ec_point_formats") or [],
                              "ec_point_formats")
    ja3 = _ja3_string(hello["tls_version"], ciphers, extensions, curves,
                      point_formats)
    return {"ja3": ja3,
            "md5": hashlib.md5(ja3.encode("ascii")).hexdigest(),
            "cipher_count": len(ciphers),
            "extension_count": len(extensions)}


def ja3s_fingerprint_compute(server_hello: Any) -> dict[str, Any]:
    """Calcula JA3S a partir do ServerHello da captura.

    Recebe um dict com ``tls_version``, ``cipher`` (int) e
    ``extensions`` (lista de ints). Devolve a string JA3S e seu MD5.
    """
    hello = _require_dict(server_hello, "o ServerHello")
    if hello.get("tls_version") is None:
        raise ValidationError("ServerHello precisa de 'tls_version'")
    cipher = hello.get("cipher")
    if isinstance(cipher, bool) or not isinstance(cipher, int):
        raise ValidationError("ServerHello precisa de 'cipher' inteiro")
    extensions = _int_list(hello.get("extensions") or [], "extensions")
    version_str = str(hello["tls_version"])
    ja3s = ",".join([version_str, str(cipher),
                     "-".join(str(e) for e in extensions)])
    return {"ja3s": ja3s,
            "md5": hashlib.md5(ja3s.encode("ascii")).hexdigest(),
            "cipher": cipher, "extension_count": len(extensions)}


# ---------------------------------------------------------------------------
# DHCP e HTTP


def _timestamp_seconds(value: Any) -> float | None:
    """Converte timestamp (float/int ou ISO) em segundos, ou None."""
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        from datetime import datetime
        try:
            return datetime.fromisoformat(value).timestamp()
        except ValueError:
            return None
    return None


def dhcp_starvation_indicator(events: Any, window_seconds: float = 60.0,
                              threshold: int = 20) -> dict[str, Any]:
    """Sinaliza enxurrada de DHCP Discover de MACs distintos.

    Conta MACs distintos por janela de ``window_seconds`` segundos
    (a partir do menor timestamp). Janela com ao menos
    ``threshold`` MACs distintos é achado de exaustão de pool.
    """
    events = _require_list(events, "os eventos DHCP")
    if window_seconds <= 0:
        raise ValidationError("window_seconds precisa ser maior que zero")
    if threshold < 1:
        raise ValidationError("threshold precisa ser maior que zero")
    discovers: list[tuple[float, str]] = []
    for event in events:
        if not isinstance(event, dict):
            raise ValidationError("cada evento precisa ser um dicionário")
        event_type = str(event.get("type") or "").upper()
        if event_type not in ("DISCOVER", "DHCPDISCOVER"):
            continue
        mac = event.get("mac")
        timestamp = _timestamp_seconds(event.get("timestamp"))
        if not mac or timestamp is None:
            continue
        discovers.append((timestamp, str(mac).upper()))
    windows: list[dict[str, Any]] = []
    if discovers:
        start = min(t for t, _ in discovers)
        buckets: dict[int, set[str]] = {}
        for timestamp, mac in discovers:
            bucket = int((timestamp - start) // window_seconds)
            buckets.setdefault(bucket, set()).add(mac)
        for bucket, macs in sorted(buckets.items()):
            windows.append({
                "window_start_offset": bucket * window_seconds,
                "distinct_macs": len(macs),
                "starvation": len(macs) >= threshold,
            })
    max_macs = max((w["distinct_macs"] for w in windows), default=0)
    return {"windows": windows, "window_count": len(windows),
            "max_distinct_macs": max_macs,
            "starvation_detected": max_macs >= threshold,
            "discover_count": len(discovers)}


def rogue_dhcp_detect(events: Any, authorized_servers: Any) -> dict[str, Any]:
    """Detecta servidores DHCP não autorizados oferecendo leases.

    Cada evento é um dict com ``type`` (OFFER/ACK), ``server_ip``
    e/ou ``server_mac``. Oferta de servidor fora de
    ``authorized_servers`` (lista de IPs e/ou MACs) é achado.
    """
    events = _require_list(events, "os eventos DHCP")
    authorized = _require_list(authorized_servers, "os servidores autorizados")
    authorized_set = {str(a).upper() for a in authorized}
    findings: list[dict[str, Any]] = []
    for event in events:
        if not isinstance(event, dict):
            raise ValidationError("cada evento precisa ser um dicionário")
        event_type = str(event.get("type") or "").upper()
        if event_type not in ("OFFER", "ACK", "DHCPOFFER", "DHCPACK"):
            continue
        server_ip = str(event.get("server_ip") or "")
        server_mac = str(event.get("server_mac") or "").upper()
        if not server_ip and not server_mac:
            raise ValidationError(
                "evento OFFER/ACK precisa de 'server_ip' ou 'server_mac'")
        if server_ip not in authorized_set and server_mac not in authorized_set:
            findings.append({**event, "severity": "alta",
                             "issue": "servidor DHCP não autorizado"})
    return {"findings": findings, "finding_count": len(findings),
            "event_count": len(events)}


def http_cleartext_inventory(events: Any) -> dict[str, Any]:
    """Inventaria hosts HTTP sem TLS acessados na captura.

    Cada evento é um dict com ``host`` e ``scheme`` (``http``/
    ``https``) ou ``port`` (80 = claro, 443 = TLS) ou ``url``.
    Agrupa os hosts em claro com a contagem de requisições.
    """
    events = _require_list(events, "os eventos HTTP")
    by_host: dict[str, dict[str, Any]] = {}
    for event in events:
        if not isinstance(event, dict):
            raise ValidationError("cada evento precisa ser um dicionário")
        host = event.get("host")
        if not host:
            url = str(event.get("url") or "")
            match = re.match(r"https?://([^/:]+)", url)
            host = match.group(1) if match else None
        if not host:
            raise ValidationError("cada evento precisa de 'host' ou 'url'")
        scheme = str(event.get("scheme") or "").lower()
        if not scheme and event.get("url"):
            scheme = "https" if str(event["url"]).startswith("https") else "http"
        port = event.get("port")
        cleartext = scheme == "http" or (scheme == "" and port == 80)
        if scheme == "https" or port == 443:
            cleartext = False
        if not cleartext:
            continue
        host = str(host).lower()
        entry = by_host.setdefault(host, {"host": host, "requests": 0,
                                          "ports": set()})
        entry["requests"] += 1
        if isinstance(port, int):
            entry["ports"].add(port)
    hosts = [{"host": entry["host"], "requests": entry["requests"],
              "ports": sorted(entry["ports"])}
             for entry in by_host.values()]
    hosts.sort(key=lambda h: -h["requests"])
    return {"cleartext_hosts": hosts, "cleartext_host_count": len(hosts),
            "total_cleartext_requests": sum(h["requests"] for h in hosts)}


def hsts_audit_capture(responses: Any) -> dict[str, Any]:
    """Verifica presença de HSTS nas respostas HTTP da captura.

    Cada resposta é um dict com ``host`` e ``headers`` (dict, chave
    insensível a maiúsculas). Host sem
    ``Strict-Transport-Security`` é achado; ``max-age`` menor que
    31536000 (1 ano) é achado de severidade média.
    """
    responses = _require_list(responses, "as respostas HTTP")
    findings: list[dict[str, Any]] = []
    audited: list[dict[str, Any]] = []
    for response in responses:
        if not isinstance(response, dict):
            raise ValidationError("cada resposta precisa ser um dicionário")
        host = response.get("host")
        if not host:
            raise ValidationError("cada resposta precisa de 'host'")
        headers = response.get("headers")
        if not isinstance(headers, dict):
            raise ValidationError("cada resposta precisa de 'headers'")
        lowered = {str(k).lower(): v for k, v in headers.items()}
        hsts = lowered.get("strict-transport-security")
        entry: dict[str, Any] = {"host": str(host), "has_hsts": bool(hsts)}
        if hsts is None:
            entry["issue"] = "HSTS ausente"
            entry["severity"] = "média"
            findings.append(entry)
        else:
            match = re.search(r"max-age\s*=\s*(\d+)", str(hsts))
            max_age = int(match.group(1)) if match else None
            entry["max_age"] = max_age
            if max_age is None:
                entry["issue"] = "HSTS sem max-age"
                entry["severity"] = "baixa"
                findings.append(entry)
            elif max_age < 31536000:
                entry["issue"] = "HSTS com max-age curto"
                entry["severity"] = "média"
                findings.append(entry)
        audited.append(entry)
    return {"audited": audited, "host_count": len(audited),
            "findings": findings, "finding_count": len(findings),
            "missing_count": sum(1 for a in audited if not a["has_hsts"])}
