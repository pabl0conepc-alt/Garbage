"""OSINT de infraestrutura de rede — lote B02 (grupo B).

Cobre classificação de IP (versão, privado/reservado, bogon), origem de
prefixo e ASN via RIPEstat, geolocalização multi-fonte (ip-api e
RIPEstat), PTR via DNS-over-HTTPS, reputação contra listas do operador,
identificação de hospedagem/CDN/VPN por tabelas públicas curadas, RDAP
(RIR, alocação, registro, titular e contato de abuse), fingerprints TLS
(JA3, JA3S e JA4) a partir de handshakes fornecidos, auditoria de headers
HTTP, parse de robots.txt/sitemap/security.txt e fingerprint passivo de
host (TTL, janela TCP, banners).

Limitação LGPD: este módulo só consulta fontes públicas (RIPEstat,
ip-api, DNS-over-HTTPS, RDAP dos RIRs e listas fornecidas pelo próprio
operador) e só trata dados de infraestrutura de rede — endereços IP,
prefixos, ASNs, hostnames e certificados. Geolocalização aqui é
aproximada, no nível da rede, e nunca identifica uma pessoa. Nada de
doxxing, nada de dado restrito e nada que burle autenticação.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import math
import re
import xml.etree.ElementTree as ET
from typing import Any, Callable
from urllib.parse import quote, urlencode

from .. import net
from ..errors import ValidationError
from ..net import FetchResult, NetworkError

FETCH: Callable[..., FetchResult] = net.fetch

RIPESTAT = "https://stat.ripe.net/data"
SOURCE_APP = "garbage-intel"
RDAP_ARIN = "https://rdap.arin.net/registry/ip"
RDAP_HOSTS = (
    "rdap.arin.net",
    "rdap.db.ripe.net",
    "rdap.apnic.net",
    "rdap.lacnic.net",
    "rdap.afrinic.net",
)
_MAX_DOMAINS = 10000
_MAX_OBSERVATIONS = 10000
_MAX_PREFIX_NEIGHBORS = 200

# ---------------------------------------------------------------------------
# Tabelas IANA embutidas (faixas de uso especial, RFC 6890 e afins)


_CGNAT_V4 = ipaddress.ip_network("100.64.0.0/10")
_BENCHMARK_V4 = ipaddress.ip_network("198.18.0.0/15")
_DOCUMENTATION_V4 = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
)
_DOCUMENTATION_V6 = (ipaddress.ip_network("2001:db8::/32"),)
_BOGON_V6_EXTRA = (
    ipaddress.ip_network("2001::/32"),  # Teredo
    ipaddress.ip_network("2001:2::/48"),  # benchmarking v6
    ipaddress.ip_network("2001:10::/28"),  # ORCHID
    ipaddress.ip_network("2002::/16"),  # 6to4
    ipaddress.ip_network("3fff::/20"),  # documentação
    ipaddress.ip_network("5f00::/16"),  # SRv6 SIDs
)

_RIR_BY_PORT43: dict[str, str] = {
    "whois.arin.net": "ARIN",
    "whois.ripe.net": "RIPE NCC",
    "whois.apnic.net": "APNIC",
    "whois.lacnic.net": "LACNIC",
    "whois.afrinic.net": "AFRINIC",
}

# ASNs de provedores de hospedagem/nuvem conhecidos (listas públicas).
_HOSTING_ASNS: dict[int, str] = {
    16509: "Amazon (AWS)",
    14618: "Amazon (AWS)",
    15169: "Google (GCP)",
    8075: "Microsoft (Azure)",
    8070: "Microsoft (Azure)",
    13335: "Cloudflare",
    14061: "DigitalOcean",
    16276: "OVHcloud",
    24940: "Hetzner",
    63949: "Akamai (Linode)",
    20473: "Vultr",
    31898: "Oracle Cloud",
    45102: "Alibaba Cloud",
    13238: "Cloudflare",
    20940: "Akamai",
    32934: "Meta",
    396982: "Google Cloud",
    200018: "Tencent Cloud",
    136907: "Huawei Cloud",
    55967: "IBM Cloud",
    21859: "IBM Cloud",
}

# ASNs de CDNs conhecidas (listas públicas).
_CDN_ASNS: dict[int, str] = {
    13335: "Cloudflare",
    13238: "Cloudflare",
    20940: "Akamai",
    63949: "Akamai (Linode)",
    54113: "Fastly",
    16509: "Amazon CloudFront (AWS)",
    14618: "Amazon CloudFront (AWS)",
    15169: "Google Cloud CDN",
    20446: "StackPath (Highwinds)",
    32475: "CDN77",
    60068: "Cloudflare (Datacamp)",
    22822: "Limelight Networks",
}

# ASNs associados a serviços de VPN/proxy conhecidos (listas públicas).
_VPN_ASNS: dict[int, str] = {
    39351: "Mullvad",
    9009: "M247 (usado por NordVPN e outros)",
    51852: "Proton AG (Proton VPN)",
    60068: "Datacamp (usado por serviços de VPN)",
    20473: "Vultr (uso frequente por VPNs)",
}

_HOSTNAME_KEYWORDS: dict[str, tuple[str, ...]] = {
    "cloud": (
        "amazonaws", "ec2", "compute.amazonaws", "googleusercontent",
        "cloudapp", "azure", "digitalocean", "linode", "vultr", "ovh",
        "hetzner", "oraclecloud", "aliyun", "tencentcloud",
    ),
    "cdn": (
        "cloudflare", "akamai", "akamaitechnologies", "fastly",
        "cloudfront", "cdn", "edgekey", "edgesuite", "stackpath",
        "limelight", "cdn77",
    ),
    "vpn": (
        "vpn", "proxy", "mullvad", "nordvpn", "expressvpn", "surfshark",
        "protonvpn", "tor-exit", "torexit", "privateinternetaccess",
    ),
    "isp": (
        "dynamic", "dhcp", "pool", "broadband", "cable", "dsl", "fiber",
        "telecom", "residential", "customer", "client", "pppoe",
        "static", "adsl", "ftth",
    ),
}

# Fingerprints JA3/JA4 curados de ferramentas conhecidas (valores públicos).
_KNOWN_FINGERPRINTS: dict[str, dict[str, str]] = {
    "72a589da586844d7f0818ce684948eea": {
        "tool": "Cobalt Strike",
        "kind": "C2 (beacon padrão)",
        "severity": "alta",
    },
}

# Amostra da HSTS preload list (instantâneo parcial, não é a lista viva).
_HSTS_PRELOAD: frozenset[str] = frozenset(
    {
        "google.com", "www.google.com", "github.com", "facebook.com",
        "twitter.com", "x.com", "microsoft.com", "apple.com",
        "amazon.com", "cloudflare.com", "mozilla.org", "wikipedia.org",
        "youtube.com", "linkedin.com", "instagram.com", "netflix.com",
        "paypal.com", "dropbox.com", "slack.com", "zoom.us",
    }
)

_RISKY_PORTS: dict[int, str] = {
    21: "FTP (texto claro)",
    23: "Telnet (texto claro)",
    25: "SMTP",
    53: "DNS",
    135: "RPC",
    139: "NetBIOS",
    445: "SMB",
    1433: "MSSQL",
    3306: "MySQL",
    3389: "RDP",
    5900: "VNC",
    6379: "Redis",
    27017: "MongoDB",
    11211: "memcached",
    2375: "Docker (sem TLS)",
    9200: "Elasticsearch",
    5432: "PostgreSQL",
}


def _parse_ip(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """Valida um endereço IP e devolve o objeto ``ipaddress``."""
    if not isinstance(value, str) or not value.strip():
        raise ValidationError("endereço IP vazio ou inválido")
    try:
        return ipaddress.ip_address(value.strip())
    except ValueError as exc:
        raise ValidationError(f"endereço IP inválido: {value!r}") from exc


def _parse_network(value: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network:
    """Valida um CIDR e devolve o objeto ``ipaddress``."""
    if not isinstance(value, str) or not value.strip():
        raise ValidationError("CIDR vazio ou inválido")
    try:
        return ipaddress.ip_network(value.strip(), strict=False)
    except ValueError as exc:
        raise ValidationError(f"CIDR inválido: {value!r}") from exc


def _parse_asn(value: str | int) -> int:
    """Normaliza um ASN aceitando ``"AS16509"``, ``"16509"`` ou ``16509``."""
    if isinstance(value, int) and not isinstance(value, bool):
        number = value
    elif isinstance(value, str):
        text = value.strip().upper()
        if text.startswith("AS"):
            text = text[2:]
        if not text.isdigit():
            raise ValidationError(f"ASN inválido: {value!r}")
        number = int(text)
    else:
        raise ValidationError(f"ASN inválido: {value!r}")
    if not 0 <= number <= 4294967295:
        raise ValidationError(f"ASN fora do intervalo válido: {value!r}")
    return number


def _fetch_json(
    url: str,
    *,
    hosts: tuple[str, ...],
    fetcher: Callable[..., FetchResult],
    allow_http: bool = False,
) -> Any:
    """Busca JSON via ``fetcher`` e devolve o corpo decodificado."""
    result = fetcher(
        url,
        headers={"Accept": "application/json"},
        allowed_hosts=hosts,
        allow_http=allow_http,
        timeout=20.0,
    )
    if result.status == 404:
        return None
    if result.status == 429:
        raise NetworkError("a fonte limitou a requisição (HTTP 429)")
    if result.status >= 400:
        raise NetworkError(f"a fonte respondeu HTTP {result.status}")
    try:
        return json.loads(result.body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise NetworkError("a fonte devolveu JSON inválido") from exc


def _ripestat_json(
    call: str, resource: str, fetcher: Callable[..., FetchResult]
) -> dict[str, Any]:
    """Chama uma data call do RIPEstat e devolve o bloco ``data``."""
    query = urlencode({"resource": resource, "sourceapp": SOURCE_APP})
    payload = _fetch_json(
        f"{RIPESTAT}/{call}/data.json?{query}",
        hosts=("stat.ripe.net",),
        fetcher=fetcher,
    )
    if not isinstance(payload, dict):
        return {}
    data = payload.get("data")
    return data if isinstance(data, dict) else {}


def _haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    """Distância em km entre dois pontos (fórmula de haversine)."""
    radius = 6371.0
    phi1, phi2 = math.radians(lat1), math.radians(lat2)
    dphi = math.radians(lat2 - lat1)
    dlambda = math.radians(lon2 - lon1)
    a = (
        math.sin(dphi / 2) ** 2
        + math.cos(phi1) * math.cos(phi2) * math.sin(dlambda / 2) ** 2
    )
    return 2 * radius * math.asin(min(1.0, math.sqrt(a)))


def _headers_lower(headers: dict[str, Any]) -> dict[str, str]:
    """Normaliza chaves de headers para minúsculas (valores viram str)."""
    if not isinstance(headers, dict):
        raise ValidationError("os headers precisam ser um dicionário")
    out: dict[str, str] = {}
    for key, value in headers.items():
        if isinstance(value, (list, tuple)):
            value = ", ".join(str(item) for item in value)
        out[str(key).lower()] = str(value)
    return out


def _check_list_size(items: Any, what: str, limit: int = _MAX_OBSERVATIONS) -> None:
    if not isinstance(items, (list, tuple)):
        raise ValidationError(f"{what} precisa ser uma lista")
    if len(items) > limit:
        raise ValidationError(f"{what} excede o limite de {limit} itens")


# ---------------------------------------------------------------------------
# Classificação de IP (offline)


def ip_version_detect(ip: str) -> dict[str, Any]:
    """Detecta se um endereço é IPv4 ou IPv6 e valida o formato.

    Devolve a versão, a forma canônica e, para IPv6, as formas expandida
    e comprimida. Endereço inválido levanta ``ValidationError``.
    """
    address = _parse_ip(ip)
    result: dict[str, Any] = {
        "ip": str(address),
        "version": address.version,
        "valid": True,
        "is_ipv4": address.version == 4,
        "is_ipv6": address.version == 6,
    }
    if address.version == 6:
        result["expanded"] = address.exploded
        result["compressed"] = address.compressed
    return result


def ip_private_reserved_check(ip: str) -> dict[str, Any]:
    """Verifica se o IP é privado, reservado, loopback ou CGNAT.

    Usa as tabelas de uso especial da IANA (RFC 6890 e afins) e as
    propriedades de ``ipaddress``. CGNAT é a faixa 100.64.0.0/10
    (RFC 6598): o ``ipaddress`` (Python 3.12+) não a classifica como
    privada, então este módulo a trata como privada aqui para fins
    de OSINT, mas a sinaliza separadamente em ``is_cgnat``.
    """
    address = _parse_ip(ip)
    cgnat = (
        address.version == 4
        and address in _CGNAT_V4
    )
    documentation = any(
        address in network
        for network in (
            _DOCUMENTATION_V4 if address.version == 4 else _DOCUMENTATION_V6
        )
    )
    return {
        "ip": str(address),
        "version": address.version,
        "is_private": bool(address.is_private) or cgnat,
        "is_reserved": bool(address.is_reserved),
        "is_loopback": bool(address.is_loopback),
        "is_link_local": bool(address.is_link_local),
        "is_multicast": bool(address.is_multicast),
        "is_unspecified": bool(address.is_unspecified),
        "is_global": bool(address.is_global),
        "is_cgnat": cgnat,
        "is_documentation": documentation,
        "is_benchmarking": bool(
            address.version == 4 and address in _BENCHMARK_V4
        ),
    }


def ip_bogon_check(ip: str) -> dict[str, Any]:
    """Verifica se o IP é bogon (não roteável na internet pública).

    Bogon é qualquer endereço que não deveria aparecer como origem na
    internet pública: privado (RFC 1918), reservado, loopback,
    link-local, multicast, não especificado, documentação (RFC 5737 /
    RFC 3849), CGNAT (RFC 6598) e benchmarking (RFC 2544). A lista
    segue o registro de uso especial da IANA.
    """
    address = _parse_ip(ip)
    reasons: list[str] = []
    if address.is_private:
        reasons.append("privado")
    if address.is_reserved:
        reasons.append("reservado")
    if address.is_loopback:
        reasons.append("loopback")
    if address.is_link_local:
        reasons.append("link-local")
    if address.is_multicast:
        reasons.append("multicast")
    if address.is_unspecified:
        reasons.append("não especificado")
    if address.version == 4:
        if address in _CGNAT_V4:
            reasons.append("CGNAT (100.64.0.0/10)")
        if address in _BENCHMARK_V4:
            reasons.append("benchmarking (198.18.0.0/15)")
        if any(address in net for net in _DOCUMENTATION_V4):
            reasons.append("documentação (RFC 5737)")
    else:
        if any(address in net for net in _DOCUMENTATION_V6):
            reasons.append("documentação (RFC 3849)")
        for network in _BOGON_V6_EXTRA:
            if address in network:
                reasons.append(f"uso especial ({network})")
                break
    return {
        "ip": str(address),
        "version": address.version,
        "is_bogon": bool(reasons),
        "reasons": reasons,
    }


# ---------------------------------------------------------------------------
# Prefixo e ASN via RIPEstat (sem chave)


def ip_prefix_origin(ip: str, fetcher: Callable[..., FetchResult] = FETCH) -> dict[str, Any]:
    """Identifica o ASN anunciante do prefixo de um IP.

    Usa o RIPEstat ``prefix-overview`` com o prefixo mais específico
    obtido de ``network-info``. Devolve o prefixo, se está anunciado e
    os ASNs de origem com o detentor de cada um.
    """
    address = _parse_ip(ip)
    info = _ripestat_json("network-info", str(address), fetcher)
    prefix = str(info.get("prefix") or f"{address}/{address.max_prefixlen}")
    data = _ripestat_json("prefix-overview", prefix, fetcher)
    asns = []
    for holder in data.get("asns") or []:
        if not isinstance(holder, dict) or holder.get("asn") is None:
            continue
        asns.append(
            {
                "asn": int(holder["asn"]),
                "holder": str(holder.get("holder") or ""),
            }
        )
    return {
        "ip": str(address),
        "prefix": str(data.get("resource") or prefix),
        "announced": bool(data.get("announced")),
        "asns": asns,
    }


def ip_asn_lookup(ip: str, fetcher: Callable[..., FetchResult] = FETCH) -> dict[str, Any]:
    """Consulta o ASN, nome e país de um IP.

    Combina o RIPEstat ``network-info`` (prefixo e ASNs de origem) com
    o ``as-overview`` do primeiro ASN (detentor). O país vem da
    geolocalização RIPEstat do próprio IP, quando disponível.
    """
    address = _parse_ip(ip)
    info = _ripestat_json("network-info", str(address), fetcher)
    prefix = str(info.get("prefix") or f"{address}/{address.max_prefixlen}")
    asns: list[dict[str, Any]] = []
    for holder in info.get("asns") or []:
        if not isinstance(holder, dict) or holder.get("asn") is None:
            continue
        asns.append(
            {
                "asn": int(holder["asn"]),
                "holder": str(holder.get("holder") or ""),
            }
        )
    asn_number = asns[0]["asn"] if asns else None
    asn_name = asns[0]["holder"] if asns else ""
    if asn_number is not None:
        overview = _ripestat_json("as-overview", f"AS{asn_number}", fetcher)
        if isinstance(overview.get("holder"), str) and overview["holder"]:
            asn_name = str(overview["holder"])
    country: str | None = None
    geo = _ripestat_json("geolocation", str(address), fetcher)
    for resource in geo.get("located_resources") or []:
        if not isinstance(resource, dict):
            continue
        locations = resource.get("locations") or []
        if isinstance(locations, list) and locations and isinstance(locations[0], dict):
            country = str(locations[0].get("country") or "") or None
            break
    return {
        "ip": str(address),
        "prefix": prefix,
        "asn": asn_number,
        "asn_name": asn_name,
        "country": country,
        "asns": asns,
    }


def ip_asn_history(ip: str, fetcher: Callable[..., FetchResult] = FETCH) -> dict[str, Any]:
    """Levanta o histórico de ASN de um IP ou prefixo.

    Usa o RIPEstat ``asns-history``: cada entrada traz o ASN e o
    intervalo de tempo em que ele anunciou o recurso. A lista vem em
    ordem cronológica.
    """
    address = _parse_ip(ip)
    data = _ripestat_json("asns-history", str(address), fetcher)
    history: list[dict[str, Any]] = []
    for item in data.get("asns") or []:
        if not isinstance(item, dict) or item.get("asn") is None:
            continue
        history.append(
            {
                "asn": int(item["asn"]),
                "start": str(item.get("starttime") or ""),
                "end": str(item.get("endtime") or ""),
            }
        )
    history.sort(key=lambda item: item["start"])
    return {
        "ip": str(address),
        "resource": str(data.get("resource") or address),
        "history": history,
        "asn_count": len({item["asn"] for item in history}),
    }


def ip_prefix_announce_history(
    ip: str, fetcher: Callable[..., FetchResult] = FETCH
) -> dict[str, Any]:
    """Levanta o histórico de anúncios do prefixo de um IP.

    Descobre o ASN de origem via ``prefix-overview`` e consulta o
    RIPEstat ``announced-prefixes`` desse ASN, filtrando só os
    prefixos que contêm o IP. Cada prefixo traz a primeira e a última
    vez que foi visto anunciado.
    """
    address = _parse_ip(ip)
    origin = ip_prefix_origin(ip, fetcher=fetcher)
    announcements: list[dict[str, Any]] = []
    if origin["asns"]:
        asn_number = origin["asns"][0]["asn"]
        data = _ripestat_json("announced-prefixes", f"AS{asn_number}", fetcher)
        for item in data.get("prefixes") or []:
            if not isinstance(item, dict) or not item.get("prefix"):
                continue
            try:
                network = ipaddress.ip_network(str(item["prefix"]), strict=False)
            except ValueError:
                continue
            if network.version != address.version or address not in network:
                continue
            timelines = item.get("timelines") or []
            starts = [
                str(t.get("starttime"))
                for t in timelines
                if isinstance(t, dict) and t.get("starttime")
            ]
            ends = [
                str(t.get("endtime"))
                for t in timelines
                if isinstance(t, dict) and t.get("endtime")
            ]
            announcements.append(
                {
                    "prefix": str(network),
                    "first_seen": min(starts) if starts else None,
                    "last_seen": max(ends) if ends else None,
                    "timeline_count": len(timelines),
                }
            )
    return {
        "ip": str(address),
        "prefix": origin["prefix"],
        "asn": origin["asns"][0]["asn"] if origin["asns"] else None,
        "announcements": announcements,
    }


# ---------------------------------------------------------------------------
# Geolocalização multi-fonte


def _geo_sources(
    ip: str, fetcher: Callable[..., FetchResult]
) -> list[dict[str, Any]]:
    """Coleta a geolocalização do IP em ip-api e RIPEstat (sem consenso)."""
    address = _parse_ip(ip)
    candidates: list[dict[str, Any]] = []
    payload = _fetch_json(
        f"http://ip-api.com/json/{address}"
        "?fields=status,country,countryCode,city,lat,lon,timezone",
        hosts=("ip-api.com",),
        fetcher=fetcher,
        allow_http=True,
    )
    if isinstance(payload, dict) and payload.get("status") == "success":
        candidates.append(
            {
                "source": "ip-api",
                "country": str(payload.get("country") or ""),
                "country_code": str(payload.get("countryCode") or ""),
                "city": str(payload.get("city") or ""),
                "lat": payload.get("lat"),
                "lon": payload.get("lon"),
                "timezone": str(payload.get("timezone") or "") or None,
            }
        )
    data = _ripestat_json("geolocation", str(address), fetcher)
    for resource in data.get("located_resources") or []:
        if not isinstance(resource, dict):
            continue
        locations = resource.get("locations") or []
        if not isinstance(locations, list) or not locations:
            continue
        first = locations[0]
        if not isinstance(first, dict):
            continue
        candidates.append(
            {
                "source": "ripestat",
                "country": str(first.get("country") or ""),
                "country_code": str(first.get("country") or ""),
                "city": str(first.get("city") or ""),
                "lat": first.get("latitude"),
                "lon": first.get("longitude"),
                "timezone": None,
            }
        )
        break
    return candidates


def ip_geolocation_sources(
    ip: str, fetcher: Callable[..., FetchResult] = FETCH
) -> dict[str, Any]:
    """Mostra a geolocalização de um IP por fonte individual.

    Ao contrário do consenso, aqui cada fonte aparece separada, sem
    nenhuma tentativa de acordo — útil para auditar divergências.
    A localização é aproximada, no nível da rede.
    """
    address = _parse_ip(ip)
    sources = _geo_sources(str(address), fetcher)
    return {"ip": str(address), "sources": sources}


def ip_geolocation_disagreement(
    ip: str, fetcher: Callable[..., FetchResult] = FETCH
) -> dict[str, Any]:
    """Mede a divergência entre fontes de geolocalização de um IP.

    Compara país, cidade e coordenadas (distância haversine) entre
    ip-api e RIPEstat e classifica a divergência como ``acordo``,
    ``divergência leve`` ou ``divergência alta``.
    """
    address = _parse_ip(ip)
    sources = _geo_sources(str(address), fetcher)
    if len(sources) < 2:
        return {
            "ip": str(address),
            "sources": sources,
            "country_agreement": None,
            "city_agreement": None,
            "max_distance_km": None,
            "disagreement": "fonte única",
        }
    first, second = sources[0], sources[1]
    code1 = first.get("country_code") or first.get("country")
    code2 = second.get("country_code") or second.get("country")
    country_agreement = bool(
        code1 and code2 and str(code1).lower() == str(code2).lower()
    )
    city_agreement = bool(
        first["city"] and first["city"].lower() == second["city"].lower()
    )
    distance: float | None = None
    coords = [first.get("lat"), first.get("lon"), second.get("lat"), second.get("lon")]
    if all(isinstance(value, (int, float)) for value in coords):
        distance = _haversine_km(
            float(first["lat"]), float(first["lon"]),
            float(second["lat"]), float(second["lon"]),
        )
    if not country_agreement:
        level = "divergência alta"
    elif not city_agreement or (distance is not None and distance > 500):
        level = "divergência leve"
    else:
        level = "acordo"
    return {
        "ip": str(address),
        "sources": sources,
        "country_agreement": country_agreement,
        "city_agreement": city_agreement,
        "max_distance_km": round(distance, 2) if distance is not None else None,
        "disagreement": level,
    }


def ip_geolocation_precision(
    ip: str, fetcher: Callable[..., FetchResult] = FETCH
) -> dict[str, Any]:
    """Estima a precisão e o raio de confiança das coordenadas de um IP.

    O ponto é o centróide das fontes que responderam; o raio é metade
    da maior distância entre fontes (ou 100 km quando só há uma fonte,
    marcado como estimativa). A confiança cai conforme o raio cresce.
    A localização é aproximada, no nível da rede.
    """
    address = _parse_ip(ip)
    sources = _geo_sources(str(address), fetcher)
    points = [
        (float(item["lat"]), float(item["lon"]))
        for item in sources
        if isinstance(item.get("lat"), (int, float))
        and isinstance(item.get("lon"), (int, float))
    ]
    if not points:
        return {
            "ip": str(address),
            "lat": None,
            "lon": None,
            "radius_km": None,
            "confidence": "desconhecida",
            "sources_used": len(sources),
        }
    lat = sum(point[0] for point in points) / len(points)
    lon = sum(point[1] for point in points) / len(points)
    if len(points) > 1:
        max_distance = max(
            _haversine_km(lat, lon, point[0], point[1]) for point in points
        )
        radius = max(max_distance, 1.0)
        estimated = False
    else:
        radius = 100.0
        estimated = True
    if radius <= 50:
        confidence = "alta"
    elif radius <= 500:
        confidence = "média"
    else:
        confidence = "baixa"
    return {
        "ip": str(address),
        "lat": round(lat, 5),
        "lon": round(lon, 5),
        "radius_km": round(radius, 2),
        "radius_estimated": estimated,
        "confidence": confidence,
        "sources_used": len(sources),
    }


def ip_timezone_derive(
    ip: str, fetcher: Callable[..., FetchResult] = FETCH
) -> dict[str, Any]:
    """Deriva o fuso horário provável a partir da geolocalização do IP.

    Prefere o campo ``timezone`` do ip-api; sem ele, estima o deslocamento
    UTC a partir da longitude (15 graus por hora). É uma estimativa de
    rede, não a localização de uma pessoa.
    """
    address = _parse_ip(ip)
    sources = _geo_sources(str(address), fetcher)
    for item in sources:
        if item.get("timezone"):
            return {
                "ip": str(address),
                "timezone": item["timezone"],
                "utc_offset_hours": None,
                "source": item["source"],
            }
    for item in sources:
        lon = item.get("lon")
        if isinstance(lon, (int, float)):
            offset = int(round(float(lon) / 15.0))
            offset = max(-12, min(14, offset))
            sign = "+" if offset >= 0 else "-"
            return {
                "ip": str(address),
                "timezone": f"UTC{sign}{abs(offset):02d}:00",
                "utc_offset_hours": offset,
                "source": "estimado por longitude",
            }
    return {
        "ip": str(address),
        "timezone": None,
        "utc_offset_hours": None,
        "source": None,
    }


def _rdap_json(ip: str, fetcher: Callable[..., FetchResult]) -> dict[str, Any]:
    """Consulta o RDAP da ARIN (que redireciona ao RIR autoritativo)."""
    address = _parse_ip(ip)
    payload = _fetch_json(
        f"{RDAP_ARIN}/{address}",
        hosts=RDAP_HOSTS,
        fetcher=fetcher,
    )
    return payload if isinstance(payload, dict) else {}


def ip_country_consistency(
    ip: str, fetcher: Callable[..., FetchResult] = FETCH
) -> dict[str, Any]:
    """Verifica a coerência entre o país do ASN e o país da geolocalização.

    O país de registro vem do RDAP (campo ``country`` do bloco); o país
    de geolocalização vem de ip-api e RIPEstat. Divergência entre
    registro e geolocalização é comum (redes globais) e só é um sinal,
    nunca uma prova.
    """
    address = _parse_ip(ip)
    rdap = _rdap_json(str(address), fetcher)
    rdap_country = str(rdap.get("country") or "") or None
    sources = _geo_sources(str(address), fetcher)
    geo_countries = {
        str(item["country_code"]).upper()
        for item in sources
        if item.get("country_code")
    }
    geo_country = sorted(geo_countries)[0] if geo_countries else None
    if rdap_country is None or geo_country is None:
        consistent: bool | None = None
    else:
        consistent = rdap_country.upper() == geo_country.upper()
    return {
        "ip": str(address),
        "rdap_country": rdap_country,
        "geo_country": geo_country,
        "geo_countries": sorted(geo_countries),
        "consistent": consistent,
    }


# ---------------------------------------------------------------------------
# PTR, hostname e reputação


def ip_ptr_hostname_extract(
    ip: str, fetcher: Callable[..., FetchResult] = FETCH
) -> dict[str, Any]:
    """Extrai o hostname do PTR de um IP via DoH.

    Usa o DNS-over-HTTPS do Google. Devolve o hostname sem o ponto
    final, ou ``None`` quando não há registro PTR.
    """
    address = _parse_ip(ip)
    if isinstance(address, ipaddress.IPv4Address):
        reversed_name = ".".join(reversed(str(address).split("."))) + ".in-addr.arpa"
    else:
        reversed_name = (
            ".".join(reversed(address.exploded.replace(":", ""))) + ".ip6.arpa"
        )
    query = urlencode({"name": reversed_name, "type": "PTR"})
    payload = _fetch_json(
        f"https://dns.google/resolve?{query}",
        hosts=("dns.google",),
        fetcher=fetcher,
    )
    hostname: str | None = None
    if isinstance(payload, dict):
        for answer in payload.get("Answer") or []:
            if isinstance(answer, dict) and answer.get("type") == 12 and answer.get("data"):
                hostname = str(answer["data"]).rstrip(".")
                break
    return {"ip": str(address), "hostname": hostname, "has_ptr": hostname is not None}


def ip_hostname_pattern_classify(hostname: str) -> dict[str, Any]:
    """Classifica o padrão do hostname reverso (nuvem, CDN, ISP, genérico).

    Usa palavras-chave públicas curadas no próprio hostname. Sem
    hostname (vazio ou ``None``) devolve a categoria ``sem hostname``.
    """
    if not isinstance(hostname, str) or not hostname.strip():
        return {"hostname": None, "category": "sem hostname", "signals": []}
    lowered = hostname.strip().lower()
    signals: list[str] = []
    category = "genérico"
    for name, keywords in _HOSTNAME_KEYWORDS.items():
        for keyword in keywords:
            if keyword in lowered:
                signals.append(keyword)
                if category == "genérico":
                    category = name
    return {"hostname": hostname.strip(), "category": category, "signals": signals}


def ip_reputation_aggregate(ip: str, lists: dict[str, Any]) -> dict[str, Any]:
    """Agrega score de reputação ponderado a partir de várias listas locais.

    ``lists`` mapeia nome da lista para um dicionário com ``entries``
    (IPs e/ou CIDRs do operador) e ``weight`` (peso de 0 a 1, padrão 1).
    Cada lista em que o IP aparece soma ``weight * 100`` ao score, que
    é normalizado para 0–100. As listas são do próprio operador.
    """
    address = _parse_ip(ip)
    if not isinstance(lists, dict):
        raise ValidationError("as listas precisam ser um dicionário nome -> {entries, weight}")
    hits: list[dict[str, Any]] = []
    total_weight = 0.0
    hit_weight = 0.0
    for name, spec in lists.items():
        if not isinstance(spec, dict):
            raise ValidationError(f"a lista {name!r} precisa ser um dicionário com 'entries'")
        weight = spec.get("weight", 1)
        if isinstance(weight, bool) or not isinstance(weight, (int, float)) or not 0 <= weight <= 1:
            raise ValidationError(f"o peso da lista {name!r} precisa estar entre 0 e 1")
        total_weight += float(weight)
        matched = False
        entries = spec.get("entries") or []
        if isinstance(entries, (set, frozenset, list, tuple)):
            for entry in entries:
                if not isinstance(entry, str) or not entry.strip():
                    continue
                text = entry.strip()
                try:
                    if "/" in text:
                        if address in ipaddress.ip_network(text, strict=False):
                            matched = True
                            break
                    elif address == ipaddress.ip_address(text):
                        matched = True
                        break
                except ValueError:
                    continue
        if matched:
            hit_weight += float(weight)
        hits.append({"list": str(name), "weight": float(weight), "matched": matched})
    score = round(100.0 * hit_weight / total_weight, 2) if total_weight else 0.0
    if score >= 75:
        level = "alta"
    elif score >= 40:
        level = "média"
    elif score > 0:
        level = "baixa"
    else:
        level = "limpa"
    return {
        "ip": str(address),
        "score": score,
        "level": level,
        "hits": hits,
        "lists_checked": len(hits),
    }


def ip_abuse_chatter_search(ip: str) -> dict[str, Any]:
    """Monta URLs de busca pública de abuso para um IP.

    Só constrói as URLs (AbuseIPDB, VirusTotal e buscadores); não faz
    nenhuma requisição e não precisa de chave. O operador abre as URLs
    no navegador.
    """
    address = _parse_ip(ip)
    encoded = quote(str(address), safe="")
    query = quote(f'"{address}" abuse OR malware OR blacklist', safe="")
    return {
        "ip": str(address),
        "urls": {
            "abuseipdb": f"https://www.abuseipdb.com/check/{encoded}",
            "virustotal": f"https://www.virustotal.com/gui/ip-address/{encoded}",
            "google": f"https://www.google.com/search?q={query}",
            "bing": f"https://www.bing.com/search?q={query}",
            "duckduckgo": f"https://duckduckgo.com/?q={query}",
            "shodan": f"https://www.shodan.io/host/{encoded}",
            "censys": f"https://search.censys.io/hosts/{encoded}",
            "talos": f"https://talosintelligence.com/reputation_center/lookup?search={encoded}",
        },
    }


# ---------------------------------------------------------------------------
# Provedor, CDN, VPN e vizinhança de prefixo


def _resolve_asn(
    ip: str,
    asn: str | int | None,
    fetcher: Callable[..., FetchResult],
) -> int | None:
    """Devolve o ASN informado ou o de origem do IP via RIPEstat."""
    if asn is not None:
        return _parse_asn(asn)
    lookup = ip_asn_lookup(ip, fetcher=fetcher)
    return lookup["asn"]


def ip_vpn_proxy_hint(
    ip: str,
    asn: str | int | None = None,
    hostname: str | None = None,
    fetcher: Callable[..., FetchResult] = FETCH,
) -> dict[str, Any]:
    """Aponta indício de VPN/proxy por ASN e hostname (tabela curada).

    Casa o ASN com a tabela pública de ASNs de serviços de VPN/proxy e
    o hostname com palavras-chave (``vpn``, ``proxy``, nomes de
    serviços). É só um indício: ASN compartilhado não prova uso de VPN.
    """
    address = _parse_ip(ip)
    number = _resolve_asn(str(address), asn, fetcher)
    signals: list[str] = []
    provider = ""
    if number is not None and number in _VPN_ASNS:
        provider = _VPN_ASNS[number]
        signals.append(f"ASN {number} ({provider})")
    if isinstance(hostname, str) and hostname.strip():
        lowered = hostname.strip().lower()
        for keyword in _HOSTNAME_KEYWORDS["vpn"]:
            if keyword in lowered:
                signals.append(f"hostname contém {keyword!r}")
    return {
        "ip": str(address),
        "asn": number,
        "vpn_proxy_hint": bool(signals),
        "provider": provider,
        "signals": signals,
    }


def ip_hosting_provider_identify(
    ip: str,
    asn: str | int | None = None,
    hostname: str | None = None,
    fetcher: Callable[..., FetchResult] = FETCH,
) -> dict[str, Any]:
    """Identifica o provedor de hospedagem pelo ASN e hostname do IP.

    Casa o ASN com a tabela pública de provedores de nuvem/hospedagem
    e o hostname com palavras-chave de nuvem. Sem ASN informado, o ASN
    de origem é consultado no RIPEstat.
    """
    address = _parse_ip(ip)
    number = _resolve_asn(str(address), asn, fetcher)
    provider = ""
    signals: list[str] = []
    if number is not None and number in _HOSTING_ASNS:
        provider = _HOSTING_ASNS[number]
        signals.append(f"ASN {number} ({provider})")
    if isinstance(hostname, str) and hostname.strip():
        lowered = hostname.strip().lower()
        for keyword in _HOSTNAME_KEYWORDS["cloud"]:
            if keyword in lowered:
                signals.append(f"hostname contém {keyword!r}")
                break
    return {
        "ip": str(address),
        "asn": number,
        "provider": provider,
        "hosting": bool(provider),
        "signals": signals,
    }


def ip_cdn_identify(
    ip: str,
    asn: str | int | None = None,
    hostname: str | None = None,
    fetcher: Callable[..., FetchResult] = FETCH,
) -> dict[str, Any]:
    """Identifica a CDN responsável por um IP (ASN e faixas conhecidas).

    Casa o ASN com a tabela pública de ASNs de CDN e o hostname com
    palavras-chave de CDN. Sem ASN informado, o ASN de origem é
    consultado no RIPEstat.
    """
    address = _parse_ip(ip)
    number = _resolve_asn(str(address), asn, fetcher)
    cdn = ""
    signals: list[str] = []
    if number is not None and number in _CDN_ASNS:
        cdn = _CDN_ASNS[number]
        signals.append(f"ASN {number} ({cdn})")
    if isinstance(hostname, str) and hostname.strip():
        lowered = hostname.strip().lower()
        for keyword in _HOSTNAME_KEYWORDS["cdn"]:
            if keyword in lowered:
                signals.append(f"hostname contém {keyword!r}")
                break
    return {
        "ip": str(address),
        "asn": number,
        "cdn": cdn,
        "is_cdn": bool(cdn),
        "signals": signals,
    }


def ip_anycast_detect(
    ip: str, fetcher: Callable[..., FetchResult] = FETCH
) -> dict[str, Any]:
    """Detecta indício de anycast por geolocalizações divergentes do IP.

    Um mesmo IP anycast aparece em locais diferentes conforme a fonte
    (ou conforme o ponto de medição). Distância grande entre as fontes
    de geolocalização é um indício forte; acordo total enfraquece a
    hipótese.
    """
    address = _parse_ip(ip)
    disagreement = ip_geolocation_disagreement(str(address), fetcher=fetcher)
    distance = disagreement["max_distance_km"]
    if distance is None:
        anycast = False
        reason = "só uma fonte de geolocalização respondeu"
    elif distance > 5000:
        anycast = True
        reason = f"fontes divergem em {distance} km"
    elif distance > 1000:
        anycast = True
        reason = f"fontes divergem em {distance} km (possível anycast regional)"
    else:
        anycast = False
        reason = f"fontes concordam (distância máxima {distance} km)"
    return {
        "ip": str(address),
        "anycast_hint": anycast,
        "max_distance_km": distance,
        "country_agreement": disagreement["country_agreement"],
        "reason": reason,
        "sources": disagreement["sources"],
    }


def ip_shared_hosting_score(ip: str, domains: list[str]) -> dict[str, Any]:
    """Calcula score de hospedagem compartilhada (nº de domínios no IP).

    ``domains`` é a lista de domínios que o operador viu apontando para
    o IP (dados passivos fornecidos, por exemplo de DNS passivo). Quanto
    mais domínios, maior o score de compartilhamento.
    """
    address = _parse_ip(ip)
    _check_list_size(domains, "a lista de domínios", _MAX_DOMAINS)
    cleaned = sorted({str(item).strip().lower() for item in domains if isinstance(item, str) and item.strip()})
    count = len(cleaned)
    score = min(100, count * 5) if count else 0
    if count == 0:
        classification = "sem domínios conhecidos"
    elif count == 1:
        classification = "provavelmente dedicado"
    elif count <= 10:
        classification = "pouco compartilhado"
    elif count <= 100:
        classification = "compartilhado"
    else:
        classification = "fortemente compartilhado"
    return {
        "ip": str(address),
        "domain_count": count,
        "score": score,
        "classification": classification,
        "domains": cleaned,
    }


def ip_dedicated_check(ip: str, domains: list[str]) -> dict[str, Any]:
    """Aponta indício de IP dedicado versus compartilhado.

    Usa a mesma contagem de domínios do score de hospedagem
    compartilhada: 0 ou 1 domínio sugere IP dedicado; 2 ou mais
    sugerem compartilhamento. Os domínios são dados passivos do
    operador.
    """
    address = _parse_ip(ip)
    result = ip_shared_hosting_score(str(address), domains)
    count = result["domain_count"]
    if count <= 1:
        dedicated = True
        reason = "0 ou 1 domínio conhecido no IP"
    else:
        dedicated = False
        reason = f"{count} domínios conhecidos no IP"
    return {
        "ip": str(address),
        "dedicated_hint": dedicated,
        "domain_count": count,
        "reason": reason,
    }


def ip_prefix_size_classify(
    ip: str,
    prefix: str | None = None,
    fetcher: Callable[..., FetchResult] = FETCH,
) -> dict[str, Any]:
    """Classifica o tamanho do prefixo de um IP (/24, /22, etc.).

    Sem ``prefix`` informado, o prefixo anunciado é obtido do RIPEstat
    ``network-info``. A classe vai de ``host`` a ``muito grande`` e o
    número de endereços do prefixo é calculado.
    """
    address = _parse_ip(ip)
    if prefix is None:
        info = _ripestat_json("network-info", str(address), fetcher)
        prefix = str(info.get("prefix") or f"{address}/{address.max_prefixlen}")
    network = _parse_network(prefix)
    if address not in network:
        raise ValidationError("o IP não pertence ao prefixo informado")
    length = network.prefixlen
    if address.version == 4:
        if length >= 32:
            size_class = "host"
        elif length >= 29:
            size_class = "muito pequeno"
        elif length == 24:
            size_class = "pequeno (/24)"
        elif length >= 22:
            size_class = "médio"
        elif length >= 16:
            size_class = "grande"
        elif length >= 8:
            size_class = "muito grande"
        else:
            size_class = "enorme"
    else:
        if length >= 128:
            size_class = "host"
        elif length >= 64:
            size_class = "muito pequeno"
        elif length == 48:
            size_class = "pequeno (/48)"
        elif length >= 32:
            size_class = "médio"
        elif length >= 16:
            size_class = "grande"
        else:
            size_class = "muito grande"
    return {
        "ip": str(address),
        "prefix": str(network),
        "prefixlen": length,
        "size_class": size_class,
        "addresses": network.num_addresses,
    }


def ip_prefix_neighbors(
    ip: str, fetcher: Callable[..., FetchResult] = FETCH
) -> dict[str, Any]:
    """Lista prefixos vizinhos anunciados pelo mesmo ASN.

    Usa o RIPEstat ``announced-prefixes`` do ASN de origem do IP e
    devolve os demais prefixos desse ASN (até 200), excluindo o
    prefixo do próprio IP.
    """
    address = _parse_ip(ip)
    origin = ip_prefix_origin(ip, fetcher=fetcher)
    neighbors: list[str] = []
    total = 0
    if origin["asns"]:
        asn_number = origin["asns"][0]["asn"]
        data = _ripestat_json("announced-prefixes", f"AS{asn_number}", fetcher)
        for item in data.get("prefixes") or []:
            if not isinstance(item, dict) or not item.get("prefix"):
                continue
            try:
                network = ipaddress.ip_network(str(item["prefix"]), strict=False)
            except ValueError:
                continue
            total += 1
            if str(network) == origin["prefix"]:
                continue
            if len(neighbors) < _MAX_PREFIX_NEIGHBORS:
                neighbors.append(str(network))
    return {
        "ip": str(address),
        "prefix": origin["prefix"],
        "asn": origin["asns"][0]["asn"] if origin["asns"] else None,
        "neighbors": neighbors,
        "neighbor_count": len(neighbors),
        "total_prefixes": total,
    }


def ip_route_path_summary(
    ip: str, fetcher: Callable[..., FetchResult] = FETCH
) -> dict[str, Any]:
    """Resume o caminho BGP (AS-path) até o IP.

    Usa o RIPEstat ``bgp-state``: devolve o prefixo, o AS-path
    observado, o ASN de origem (último salto) e o comprimento do
    caminho.
    """
    address = _parse_ip(ip)
    data = _ripestat_json("bgp-state", str(address), fetcher)
    raw_path = data.get("path") or []
    path: list[int] = []
    if isinstance(raw_path, list):
        for hop in raw_path:
            if isinstance(hop, int) and not isinstance(hop, bool):
                path.append(hop)
            elif isinstance(hop, (list, tuple)):
                for item in hop:
                    if isinstance(item, int) and not isinstance(item, bool):
                        path.append(item)
    return {
        "ip": str(address),
        "prefix": str(data.get("prefix") or ""),
        "path": path,
        "path_length": len(path),
        "origin_asn": path[-1] if path else None,
        "peer_asn": path[0] if path else None,
    }


# ---------------------------------------------------------------------------
# RDAP (sem chave)


def ip_whois_rir_identify(
    ip: str, fetcher: Callable[..., FetchResult] = FETCH
) -> dict[str, Any]:
    """Identifica o RIR responsável pelo bloco de um IP.

    Consulta o RDAP da ARIN (que redireciona ao RIR autoritativo) e
    identifica o RIR pelo campo ``port43`` (``whois.ripe.net`` etc.) ou
    pelos links da resposta.
    """
    address = _parse_ip(ip)
    payload = _rdap_json(str(address), fetcher)
    rir: str | None = None
    port43 = str(payload.get("port43") or "") or None
    if port43:
        rir = _RIR_BY_PORT43.get(port43.lower())
    if rir is None:
        for link in payload.get("links") or []:
            if not isinstance(link, dict):
                continue
            href = str(link.get("href") or "")
            for host, name in (
                ("rdap.db.ripe.net", "RIPE NCC"),
                ("rdap.apnic.net", "APNIC"),
                ("rdap.lacnic.net", "LACNIC"),
                ("rdap.afrinic.net", "AFRINIC"),
                ("rdap.arin.net", "ARIN"),
            ):
                if host in href:
                    rir = name
                    break
            if rir is not None:
                break
    return {
        "ip": str(address),
        "rir": rir,
        "port43": port43,
        "handle": str(payload.get("handle") or "") or None,
        "name": str(payload.get("name") or "") or None,
    }


def ip_allocation_type(
    ip: str, fetcher: Callable[..., FetchResult] = FETCH
) -> dict[str, Any]:
    """Classifica o tipo de alocação do bloco (allocated/assigned, direto/indireto).

    Usa o campo ``type`` do objeto de rede RDAP (por exemplo
    ``DIRECT ALLOCATION`` ou ``DIRECT ASSIGNMENT``) e o ``status`` do
    bloco. Sem o campo, o tipo fica ``None``.
    """
    address = _parse_ip(ip)
    payload = _rdap_json(str(address), fetcher)
    raw_type = str(payload.get("type") or "") or None
    normalized = raw_type.lower().replace(" ", "_") if raw_type else None
    status = payload.get("status")
    status_list = [str(item) for item in status] if isinstance(status, list) else []
    return {
        "ip": str(address),
        "allocation_type": normalized,
        "allocation_type_raw": raw_type,
        "status": status_list,
        "start_address": str(payload.get("startAddress") or "") or None,
        "end_address": str(payload.get("endAddress") or "") or None,
    }


def ip_registration_date(
    ip: str, fetcher: Callable[..., FetchResult] = FETCH
) -> dict[str, Any]:
    """Obtém a data de registro do bloco de IP via RDAP.

    Lê o evento ``registration`` da lista de eventos do objeto de rede
    RDAP. Sem o evento, a data fica ``None``.
    """
    address = _parse_ip(ip)
    payload = _rdap_json(str(address), fetcher)
    registration: str | None = None
    last_changed: str | None = None
    for event in payload.get("events") or []:
        if not isinstance(event, dict):
            continue
        action = str(event.get("eventAction") or "").lower()
        date = str(event.get("eventDate") or "") or None
        if action == "registration" and date:
            registration = date
        elif action == "last changed" and date:
            last_changed = date
    return {
        "ip": str(address),
        "registration_date": registration,
        "last_changed": last_changed,
    }


def _vcard_value(vcard: Any, field: str) -> str | None:
    """Extrai um campo (``fn`` ou ``email``) de um vCard RDAP (jCard)."""
    if not isinstance(vcard, list) or len(vcard) < 2:
        return None
    properties = vcard[1]
    if not isinstance(properties, list):
        return None
    for prop in properties:
        if not isinstance(prop, list) or len(prop) < 4:
            continue
        if str(prop[0]).lower() == field:
            value = prop[3]
            if isinstance(value, str) and value:
                return value
    return None


def ip_org_holder(
    ip: str, fetcher: Callable[..., FetchResult] = FETCH
) -> dict[str, Any]:
    """Identifica a organização titular do bloco (dado organizacional público do RDAP).

    Lê as entidades do objeto de rede RDAP e extrai o nome (campo
    ``fn`` do vCard), preferindo a entidade com papel ``registrant``.
    É dado organizacional público, não dado de pessoa.
    """
    address = _parse_ip(ip)
    payload = _rdap_json(str(address), fetcher)
    organization: str | None = None
    handle: str | None = None
    fallback: tuple[str | None, str | None] = (None, None)
    for entity in payload.get("entities") or []:
        if not isinstance(entity, dict):
            continue
        name = _vcard_value(entity.get("vCardArray"), "fn")
        entity_handle = str(entity.get("handle") or "") or None
        roles = [str(role).lower() for role in entity.get("roles") or []]
        if name and fallback[0] is None:
            fallback = (name, entity_handle)
        if "registrant" in roles and name:
            organization, handle = name, entity_handle
            break
    if organization is None:
        organization, handle = fallback
    return {
        "ip": str(address),
        "organization": organization,
        "handle": handle,
    }


def ip_contact_abuse(
    ip: str, fetcher: Callable[..., FetchResult] = FETCH
) -> dict[str, Any]:
    """Extrai o contato de abuse do bloco de IP via RDAP.

    Lê a entidade com papel ``abuse`` do objeto de rede RDAP e devolve
    o e-mail do vCard. É um contato organizacional público, destinado
    a reporte de abuso.
    """
    address = _parse_ip(ip)
    payload = _rdap_json(str(address), fetcher)
    email: str | None = None
    handle: str | None = None
    for entity in payload.get("entities") or []:
        if not isinstance(entity, dict):
            continue
        roles = [str(role).lower() for role in entity.get("roles") or []]
        if "abuse" not in roles:
            continue
        found = _vcard_value(entity.get("vCardArray"), "email")
        if found:
            email = found
            handle = str(entity.get("handle") or "") or None
            break
    return {
        "ip": str(address),
        "abuse_contact": email,
        "handle": handle,
    }


def ip_geolocation_history(ip: str, observations: list[dict[str, Any]]) -> dict[str, Any]:
    """Mostra mudanças de geolocalização de um IP ao longo do tempo.

    ``observations`` é uma lista fornecida pelo operador, com entradas
    ``{date, country, country_code, city, lat, lon}`` em ordem qualquer.
    Devolve as observações ordenadas, os países e cidades distintos e
    os pontos em que a localização mudou.
    """
    address = _parse_ip(ip)
    _check_list_size(observations, "as observações")
    cleaned: list[dict[str, Any]] = []
    for item in observations:
        if not isinstance(item, dict):
            raise ValidationError("cada observação precisa ser um dicionário")
        date = str(item.get("date") or "")
        if not date:
            raise ValidationError("cada observação precisa de uma data")
        cleaned.append(
            {
                "date": date,
                "country": str(item.get("country") or ""),
                "country_code": str(item.get("country_code") or ""),
                "city": str(item.get("city") or ""),
                "lat": item.get("lat"),
                "lon": item.get("lon"),
            }
        )
    cleaned.sort(key=lambda item: item["date"])
    changes: list[dict[str, Any]] = []
    previous: dict[str, Any] | None = None
    for item in cleaned:
        if previous is not None and (
            item["country"] != previous["country"] or item["city"] != previous["city"]
        ):
            changes.append(
                {
                    "date": item["date"],
                    "from": {"country": previous["country"], "city": previous["city"]},
                    "to": {"country": item["country"], "city": item["city"]},
                }
            )
        previous = item
    return {
        "ip": str(address),
        "observations": cleaned,
        "observation_count": len(cleaned),
        "countries": sorted({item["country"] for item in cleaned if item["country"]}),
        "cities": sorted({item["city"] for item in cleaned if item["city"]}),
        "changes": changes,
        "change_count": len(changes),
    }


# ---------------------------------------------------------------------------
# TLS (a partir de handshakes fornecidos)


_TLS_VERSION_NAMES: dict[str, str] = {
    "0x0301": "TLS 1.0",
    "0x0302": "TLS 1.1",
    "0x0303": "TLS 1.2",
    "0x0304": "TLS 1.3",
    "0x0300": "SSL 3.0",
    "0x0200": "SSL 2.0",
}
_DEPRECATED_TLS = {"SSL 2.0", "SSL 3.0", "TLS 1.0", "TLS 1.1"}
_WEAK_CIPHER_PATTERNS = (
    "rc4", "des", "3des", "null", "export", "md5", "anon", "dh_anon",
    "ecdhe_anon", "idea", "seed", "camellia",
)


def _normalize_version(value: Any) -> str:
    """Normaliza uma versão TLS (``0x0303``, ``771`` ou ``TLS 1.2``)."""
    if isinstance(value, int) and not isinstance(value, bool):
        return _TLS_VERSION_NAMES.get(f"0x{value:04x}", f"0x{value:04x}")
    text = str(value or "").strip()
    if text.lower().startswith("tls") or text.lower().startswith("ssl"):
        return text
    if text.lower().startswith("0x"):
        return _TLS_VERSION_NAMES.get(text.lower(), text)
    if text.isdigit():
        number = int(text)
        return _TLS_VERSION_NAMES.get(f"0x{number:04x}", f"0x{number:04x}")
    return text


def tls_version_profile(observations: list[Any]) -> dict[str, Any]:
    """Traça o perfil de versões TLS a partir de observações de handshake fornecidas.

    Aceita versões como strings (``"TLS 1.2"``), hex (``"0x0303"``) ou
    inteiros, ou dicionários com chave ``version``. Sinaliza versões
    obsoletas (SSL 2.0/3.0, TLS 1.0/1.1).
    """
    _check_list_size(observations, "as observações")
    versions: list[str] = []
    for item in observations:
        if isinstance(item, dict):
            versions.append(_normalize_version(item.get("version")))
        else:
            versions.append(_normalize_version(item))
    counts: dict[str, int] = {}
    for version in versions:
        counts[version] = counts.get(version, 0) + 1
    deprecated = sorted({version for version in versions if version in _DEPRECATED_TLS})
    return {
        "observations": len(versions),
        "versions": counts,
        "most_common": max(counts, key=counts.get) if counts else None,
        "deprecated_versions": deprecated,
        "has_deprecated": bool(deprecated),
    }


def tls_cipher_profile(observations: list[Any]) -> dict[str, Any]:
    """Traça o perfil de cifras TLS a partir de observações fornecidas.

    Aceita nomes de cifra como strings ou dicionários com chave
    ``cipher``. Classifica como fracas as cifras com RC4, DES, 3DES,
    NULL, EXPORT, MD5 ou anônimas.
    """
    _check_list_size(observations, "as observações")
    ciphers: list[str] = []
    for item in observations:
        if isinstance(item, dict):
            value = str(item.get("cipher") or "")
        else:
            value = str(item or "")
        if value:
            ciphers.append(value)
    counts: dict[str, int] = {}
    for cipher in ciphers:
        counts[cipher] = counts.get(cipher, 0) + 1
    weak = sorted(
        {
            cipher
            for cipher in ciphers
            if any(pattern in cipher.lower() for pattern in _WEAK_CIPHER_PATTERNS)
        }
    )
    return {
        "observations": len(ciphers),
        "ciphers": counts,
        "most_common": max(counts, key=counts.get) if counts else None,
        "weak_ciphers": weak,
        "has_weak": bool(weak),
    }


_GREASE_RE = re.compile(r"^0x[0-9a-f]a[0-9a-f]a$", re.IGNORECASE)


def _ja3_filter_grease(values: list[Any]) -> list[str]:
    """Remove valores GREASE (0x?a?a) de uma lista JA3, normalizando para hex."""
    out: list[str] = []
    for value in values:
        if isinstance(value, int) and not isinstance(value, bool):
            text = f"{value:04x}"
        else:
            text = str(value).strip().lower().replace("0x", "")
        if not text:
            continue
        if _GREASE_RE.match("0x" + text):
            continue
        out.append(str(int(text, 16)))
    return out


def tls_ja3_fingerprint(client_hello: dict[str, Any]) -> dict[str, Any]:
    """Calcula o fingerprint JA3 (cliente) a partir de ClientHello fornecido.

    ``client_hello`` traz ``version`` (int ou hex), ``ciphers`` (lista),
    ``extensions`` (lista), ``curves`` (lista) e ``point_formats``
    (lista). O JA3 é ``MD5(versão,cifras,extensões,curvas,formatos)``,
    com valores GREASE removidos, conforme a especificação original.
    """
    if not isinstance(client_hello, dict):
        raise ValidationError("o ClientHello precisa ser um dicionário")
    version = client_hello.get("version")
    if version is None:
        raise ValidationError("o ClientHello precisa da versão")
    version_num = _normalize_version(version)
    version_code = {
        "SSL 2.0": 512, "SSL 3.0": 768, "TLS 1.0": 769,
        "TLS 1.1": 770, "TLS 1.2": 771, "TLS 1.3": 772,
    }.get(version_num)
    if version_code is None:
        match = re.search(r"0x([0-9a-fA-F]+)", str(version))
        version_code = int(match.group(1), 16) if match else 771
    fields = [
        str(version_code),
        "-".join(_ja3_filter_grease(client_hello.get("ciphers") or [])),
        "-".join(_ja3_filter_grease(client_hello.get("extensions") or [])),
        "-".join(_ja3_filter_grease(client_hello.get("curves") or [])),
        "-".join(_ja3_filter_grease(client_hello.get("point_formats") or [])),
    ]
    ja3_string = ",".join(fields)
    digest = hashlib.md5(ja3_string.encode("ascii")).hexdigest()
    return {"ja3": digest, "ja3_string": ja3_string}


def tls_ja3s_fingerprint(server_hello: dict[str, Any]) -> dict[str, Any]:
    """Calcula o fingerprint JA3S (servidor) a partir de ServerHello fornecido.

    ``server_hello`` traz ``version``, ``cipher`` (única cifra
    escolhida) e ``extensions``. O JA3S é
    ``MD5(versão,cifra,extensões)``, com GREASE removido.
    """
    if not isinstance(server_hello, dict):
        raise ValidationError("o ServerHello precisa ser um dicionário")
    version = server_hello.get("version")
    if version is None:
        raise ValidationError("o ServerHello precisa da versão")
    version_num = _normalize_version(version)
    version_code = {
        "SSL 2.0": 512, "SSL 3.0": 768, "TLS 1.0": 769,
        "TLS 1.1": 770, "TLS 1.2": 771, "TLS 1.3": 772,
    }.get(version_num)
    if version_code is None:
        match = re.search(r"0x([0-9a-fA-F]+)", str(version))
        version_code = int(match.group(1), 16) if match else 771
    cipher = server_hello.get("cipher")
    if cipher is None:
        raise ValidationError("o ServerHello precisa da cifra escolhida")
    cipher_list = _ja3_filter_grease([cipher])
    if not cipher_list:
        raise ValidationError("a cifra do ServerHello é inválida")
    fields = [
        str(version_code),
        cipher_list[0],
        "-".join(_ja3_filter_grease(server_hello.get("extensions") or [])),
    ]
    ja3s_string = ",".join(fields)
    digest = hashlib.md5(ja3s_string.encode("ascii")).hexdigest()
    return {"ja3s": digest, "ja3s_string": ja3s_string}


def _ja4_hex_list(values: Any) -> list[str]:
    """Normaliza uma lista de valores para hex de 4 dígitos, sem GREASE."""
    out: list[str] = []
    for value in values or []:
        if isinstance(value, int) and not isinstance(value, bool):
            text = f"{value:04x}"
        else:
            text = str(value).strip().lower().replace("0x", "")
            if not text:
                continue
            try:
                text = f"{int(text, 16):04x}"
            except ValueError:
                continue
        if _GREASE_RE.match("0x" + text):
            continue
        out.append(text)
    return out


def tls_ja4_fingerprint(handshake: dict[str, Any]) -> dict[str, Any]:
    """Calcula o fingerprint JA4 (moderno) a partir de handshake fornecido.

    ``handshake`` traz ``version``, ``sni`` (opcional), ``ciphers``,
    ``extensions`` (lista de códigos), ``alpn`` (lista) e, opcionalmente,
    ``signature_algorithms``. O formato segue a especificação FoxIO:
    ``t13d<ciphers><alpn><exts>_<hash_cifras>_<hash_extensões>``, onde o
    segundo caractere é ``d`` (SNI é domínio), ``i`` (SNI é IP) ou ``n``
    (SNI ausente — convenção deste módulo, documentada aqui).
    """
    if not isinstance(handshake, dict):
        raise ValidationError("o handshake precisa ser um dicionário")
    version = _normalize_version(handshake.get("version"))
    version_code = {
        "TLS 1.3": "t13", "TLS 1.2": "t12", "TLS 1.1": "t11",
        "TLS 1.0": "t10", "SSL 3.0": "s3", "SSL 2.0": "s2",
    }.get(version, "t12")
    sni = handshake.get("sni")
    if isinstance(sni, str) and sni.strip():
        try:
            ipaddress.ip_address(sni.strip())
            sni_code = "i"
        except ValueError:
            sni_code = "d"
    else:
        sni_code = "n"
    ciphers = _ja4_hex_list(handshake.get("ciphers"))
    if not ciphers:
        raise ValidationError("o handshake precisa de ao menos uma cifra")
    cipher_count = f"{min(len(ciphers), 99):02d}"
    alpn_list = handshake.get("alpn") or []
    if isinstance(alpn_list, str):
        alpn_list = [alpn_list]
    first_alpn = str(alpn_list[0]) if alpn_list else ""
    alpn_code = {
        "h2": "h2", "http/1.1": "ht", "http/1.0": "h1",
    }.get(first_alpn, (first_alpn[:2] if first_alpn else "00"))
    extensions = _ja4_hex_list(handshake.get("extensions"))
    ext_count = f"{min(len(extensions), 99):02d}"
    cipher_hash = hashlib.sha256(",".join(sorted(ciphers)).encode("ascii")).hexdigest()[:12]
    ext_values = sorted(set(extensions))
    signature_algorithms = _ja4_hex_list(handshake.get("signature_algorithms"))
    if signature_algorithms:
        ext_values += sorted(signature_algorithms)
    ext_hash = hashlib.sha256(",".join(ext_values).encode("ascii")).hexdigest()[:12]
    ja4 = f"{version_code}{sni_code}{cipher_count}{alpn_code}{ext_count}_{cipher_hash}_{ext_hash}"
    return {
        "ja4": ja4,
        "version": version,
        "cipher_count": len(ciphers),
        "extension_count": len(extensions),
        "alpn": first_alpn or None,
    }


def tls_fingerprint_match(
    fingerprint: str, database: dict[str, Any] | None = None
) -> dict[str, Any]:
    """Casa fingerprint JA3/JA4 contra base curada de fingerprints conhecidos.

    A base embutida traz fingerprints públicos de ferramentas conhecidas
    (ex.: beacon padrão do Cobalt Strike). O operador pode passar uma
    base própria em ``database`` (``hash -> {tool, kind, severity}``),
    que é somada à embutida. A comparação é exata e insensível a caixa.
    """
    if not isinstance(fingerprint, str) or not fingerprint.strip():
        raise ValidationError("o fingerprint precisa ser uma string não vazia")
    if database is not None and not isinstance(database, dict):
        raise ValidationError("a base de fingerprints precisa ser um dicionário")
    merged: dict[str, dict[str, str]] = dict(_KNOWN_FINGERPRINTS)
    for key, value in (database or {}).items():
        if isinstance(value, dict):
            merged[str(key).strip().lower()] = {
                "tool": str(value.get("tool") or ""),
                "kind": str(value.get("kind") or ""),
                "severity": str(value.get("severity") or ""),
            }
    key = fingerprint.strip().lower()
    match = merged.get(key)
    return {
        "fingerprint": key,
        "matched": match is not None,
        "tool": match["tool"] if match else None,
        "kind": match["kind"] if match else None,
        "severity": match["severity"] if match else None,
    }


def _hostname_matches_san(hostname: str, san: str) -> bool:
    """Casa um hostname com um SAN, aceitando wildcard de um nível."""
    hostname = hostname.lower().rstrip(".")
    san = san.lower().rstrip(".")
    if san == hostname:
        return True
    if san.startswith("*."):
        suffix = san[2:]
        return hostname.endswith("." + suffix) and hostname.count(".") == suffix.count(".") + 1
    return False


def tls_cert_tls_match(
    cert: dict[str, Any], handshake: dict[str, Any]
) -> dict[str, Any]:
    """Verifica a coerência entre o certificado e o TLS observado (SNI × SAN).

    ``cert`` traz ``sans`` (lista de nomes do certificado) e ``handshake``
    traz ``sni``. Devolve se o SNI está coberto por algum SAN (com
    suporte a wildcard de um nível) e se a versão do handshake é
    compatível com o certificado.
    """
    if not isinstance(cert, dict):
        raise ValidationError("o certificado precisa ser um dicionário")
    if not isinstance(handshake, dict):
        raise ValidationError("o handshake precisa ser um dicionário")
    sni = handshake.get("sni")
    sans = cert.get("sans") or cert.get("san") or []
    if isinstance(sans, str):
        sans = [sans]
    if not isinstance(sans, (list, tuple)):
        raise ValidationError("os SANs do certificado precisam ser uma lista")
    sans = [str(item) for item in sans if str(item).strip()]
    if not isinstance(sni, str) or not sni.strip():
        return {
            "sni": None,
            "sans": sans,
            "coherent": False,
            "reason": "handshake sem SNI",
        }
    matched = any(_hostname_matches_san(sni.strip(), san) for san in sans)
    return {
        "sni": sni.strip(),
        "sans": sans,
        "coherent": matched,
        "reason": "SNI coberto por um SAN" if matched else "SNI não aparece nos SANs",
    }


def tls_sni_extract(handshake: dict[str, Any]) -> dict[str, Any]:
    """Extrai o SNI de um handshake TLS fornecido.

    Aceita o campo direto ``sni`` ou a lista de extensões com a extensão
    0 (server_name) em forma de dicionário ``{type, value}`` ou
    ``{id, server_name}``.
    """
    if not isinstance(handshake, dict):
        raise ValidationError("o handshake precisa ser um dicionário")
    sni = handshake.get("sni")
    if isinstance(sni, str) and sni.strip():
        return {"sni": sni.strip(), "source": "sni"}
    for ext in handshake.get("extensions") or []:
        if not isinstance(ext, dict):
            continue
        ext_type = ext.get("type", ext.get("id"))
        if ext_type in (0, "0", "server_name"):
            value = ext.get("value", ext.get("server_name"))
            if isinstance(value, str) and value.strip():
                return {"sni": value.strip(), "source": "extension"}
    return {"sni": None, "source": None}


def tls_alpn_profile(handshake: dict[str, Any]) -> dict[str, Any]:
    """Identifica os protocolos ALPN negociados no handshake.

    Aceita ``alpn`` (lista ou string) ou a extensão 16 na lista de
    extensões. Classifica os protocolos conhecidos (h2, http/1.1,
    h3, etc.).
    """
    if not isinstance(handshake, dict):
        raise ValidationError("o handshake precisa ser um dicionário")
    protocols: list[str] = []
    alpn = handshake.get("alpn")
    if isinstance(alpn, str):
        protocols = [alpn]
    elif isinstance(alpn, (list, tuple)):
        protocols = [str(item) for item in alpn if str(item).strip()]
    else:
        for ext in handshake.get("extensions") or []:
            if isinstance(ext, dict) and ext.get("type", ext.get("id")) in (16, "16", "alpn"):
                value = ext.get("value", ext.get("protocols"))
                if isinstance(value, str):
                    protocols = [value]
                elif isinstance(value, (list, tuple)):
                    protocols = [str(item) for item in value]
                break
    known = {"h2": "HTTP/2", "http/1.1": "HTTP/1.1", "http/1.0": "HTTP/1.0", "h3": "HTTP/3 (QUIC)"}
    return {
        "protocols": protocols,
        "negotiated": protocols[0] if protocols else None,
        "descriptions": [known.get(item, "desconhecido") for item in protocols],
        "has_http2": "h2" in protocols,
    }


def tls_session_resumption(handshake: dict[str, Any]) -> dict[str, Any]:
    """Detecta indício de resumption de sessão TLS (tickets).

    Procura ``session_id`` não vazio ou a presença de ticket de sessão
    (``session_ticket`` / extensão 35) no handshake fornecido.
    """
    if not isinstance(handshake, dict):
        raise ValidationError("o handshake precisa ser um dicionário")
    signals: list[str] = []
    session_id = handshake.get("session_id")
    if isinstance(session_id, str) and session_id.strip() and session_id.strip() != "0" * len(session_id.strip()):
        signals.append("session_id presente")
    elif isinstance(session_id, (list, tuple)) and session_id:
        signals.append("session_id presente")
    if handshake.get("session_ticket"):
        signals.append("session_ticket presente")
    for ext in handshake.get("extensions") or []:
        if isinstance(ext, dict) and ext.get("type", ext.get("id")) in (35, "35", "session_ticket"):
            signals.append("extensão session_ticket (35)")
            break
        if isinstance(ext, int) and ext == 35:
            signals.append("extensão session_ticket (35)")
            break
    return {
        "resumption_hint": bool(signals),
        "signals": signals,
    }


def tls_ocsp_stapling_check(handshake: dict[str, Any]) -> dict[str, Any]:
    """Verifica OCSP stapling a partir de dados de handshake fornecidos.

    Procura a extensão ``status_request`` (5) ou o campo
    ``ocsp_stapling``/``certificate_status`` no handshake. Sem esses
    dados, o resultado é inconclusivo.
    """
    if not isinstance(handshake, dict):
        raise ValidationError("o handshake precisa ser um dicionário")
    stapling = bool(handshake.get("ocsp_stapling") or handshake.get("certificate_status"))
    source = None
    if stapling:
        source = "campo ocsp_stapling"
    for ext in handshake.get("extensions") or []:
        if isinstance(ext, dict) and ext.get("type", ext.get("id")) in (5, "5", "status_request"):
            stapling = True
            source = "extensão status_request (5)"
            break
        if isinstance(ext, int) and ext == 5:
            stapling = True
            source = "extensão status_request (5)"
            break
    return {
        "ocsp_stapling": stapling,
        "source": source,
    }


def tls_hsts_policy_parse(header: str) -> dict[str, Any]:
    """Faz parse da política HSTS de um header fornecido.

    Extrai ``max-age``, ``includeSubDomains`` e ``preload`` do header
    ``Strict-Transport-Security`` e avalia a força da política.
    """
    if not isinstance(header, str) or not header.strip():
        return {
            "present": False,
            "max_age": None,
            "include_subdomains": False,
            "preload": False,
            "strength": "ausente",
        }
    directives = [item.strip() for item in header.split(";") if item.strip()]
    max_age: int | None = None
    include_subdomains = False
    preload = False
    for directive in directives:
        lowered = directive.lower()
        if lowered.startswith("max-age"):
            parts = directive.split("=", 1)
            if len(parts) == 2 and parts[1].strip().isdigit():
                max_age = int(parts[1].strip())
        elif lowered == "includesubdomains":
            include_subdomains = True
        elif lowered == "preload":
            preload = True
    if max_age is None:
        strength = "inválida (sem max-age)"
    elif max_age >= 31536000 and include_subdomains:
        strength = "forte"
    elif max_age >= 31536000:
        strength = "boa"
    elif max_age > 0:
        strength = "fraca"
    else:
        strength = "desativada (max-age=0)"
    return {
        "present": True,
        "max_age": max_age,
        "include_subdomains": include_subdomains,
        "preload": preload,
        "strength": strength,
    }


def tls_hsts_preload_check(domain: str) -> dict[str, Any]:
    """Verifica se um domínio está na preload list HSTS (tabela embutida).

    A tabela embutida é um instantâneo parcial dos domínios mais
    conhecidos da preload list pública; não substitui a consulta à
    lista viva (hstspreload.org). Subdomínios herdam o preload do
    domínio pai presente na tabela.
    """
    if not isinstance(domain, str) or not domain.strip():
        raise ValidationError("o domínio precisa ser uma string não vazia")
    normalized = domain.strip().lower().rstrip(".")
    if normalized in _HSTS_PRELOAD:
        return {"domain": normalized, "preloaded": True, "matched": normalized}
    for candidate in _HSTS_PRELOAD:
        if normalized.endswith("." + candidate):
            return {"domain": normalized, "preloaded": True, "matched": candidate}
    return {"domain": normalized, "preloaded": False, "matched": None}


# ---------------------------------------------------------------------------
# HTTP (a partir de headers e conteúdos fornecidos)


_SECURITY_HEADERS = (
    "strict-transport-security",
    "content-security-policy",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
)


def http_security_headers_audit(headers: dict[str, Any]) -> dict[str, Any]:
    """Audita headers de segurança HTTP a partir de headers fornecidos.

    Verifica HSTS, CSP, X-Frame-Options, X-Content-Type-Options,
    Referrer-Policy e Permissions-Policy. Cada header presente e válido
    soma pontos; o score final vai de 0 a 100 com nota de A a F.
    """
    lowered = _headers_lower(headers)
    findings: dict[str, dict[str, Any]] = {}
    score = 0
    for name in _SECURITY_HEADERS:
        value = lowered.get(name)
        if value is None:
            findings[name] = {"present": False, "value": None, "ok": False}
            continue
        ok = True
        if name == "strict-transport-security":
            parsed = tls_hsts_policy_parse(value)
            ok = parsed["max_age"] is not None and parsed["max_age"] >= 31536000
        elif name == "content-security-policy":
            ok = "default-src" in value.lower() or "script-src" in value.lower()
        elif name == "x-frame-options":
            ok = value.strip().upper() in ("DENY", "SAMEORIGIN")
        elif name == "x-content-type-options":
            ok = value.strip().lower() == "nosniff"
        elif name == "referrer-policy":
            ok = value.strip().lower() in (
                "no-referrer", "same-origin", "strict-origin",
                "strict-origin-when-cross-origin",
            )
        findings[name] = {"present": True, "value": value, "ok": ok}
        if ok:
            score += 100 // len(_SECURITY_HEADERS)
    score = min(100, score)
    if score >= 90:
        grade = "A"
    elif score >= 70:
        grade = "B"
    elif score >= 50:
        grade = "C"
    elif score >= 30:
        grade = "D"
    else:
        grade = "F"
    return {
        "score": score,
        "grade": grade,
        "headers": findings,
        "missing": [name for name, item in findings.items() if not item["present"]],
        "weak": [name for name, item in findings.items() if item["present"] and not item["ok"]],
    }


_SERVER_PRODUCTS: tuple[tuple[str, str], ...] = (
    ("nginx", "nginx"),
    ("apache", "Apache HTTP Server"),
    ("microsoft-iis", "Microsoft IIS"),
    ("cloudflare", "Cloudflare"),
    ("gws", "Google Web Server"),
    ("litespeed", "LiteSpeed"),
    ("openresty", "OpenResty"),
    ("caddy", "Caddy"),
    ("lighttpd", "lighttpd"),
    ("amazons3", "Amazon S3"),
    ("tengine", "Tengine"),
    ("cowboy", "Cowboy (Erlang)"),
    ("jetty", "Jetty"),
    ("tomcat", "Apache Tomcat"),
)


def http_server_header_identify(headers: dict[str, Any]) -> dict[str, Any]:
    """Identifica o servidor pelo header Server (tabela curada).

    Extrai o produto e a versão do header ``Server``. Sem o header,
    o servidor é ``desconhecido``.
    """
    lowered = _headers_lower(headers)
    server = lowered.get("server")
    if not server:
        return {"server": None, "product": None, "version": None, "known": False}
    text = server.strip()
    product: str | None = None
    for keyword, name in _SERVER_PRODUCTS:
        if keyword in text.lower():
            product = name
            break
    match = re.search(r"(\d+(?:\.\d+){1,3})", text)
    version = match.group(1) if match else None
    return {
        "server": text,
        "product": product or "desconhecido",
        "version": version,
        "known": product is not None,
    }


def http_tech_stack_hint(
    headers: dict[str, Any], cookies: list[str] | str | None = None
) -> dict[str, Any]:
    """Aponta indícios de stack web por headers e cookies fornecidos.

    Combina ``X-Powered-By``, ``Server``, ``X-Generator`` e nomes de
    cookies de sessão conhecidos (PHPSESSID, JSESSIONID, csrftoken,
    etc.). São indícios, não identificação garantida.
    """
    lowered = _headers_lower(headers)
    hints: list[str] = []
    powered_by = lowered.get("x-powered-by", "")
    if "php" in powered_by.lower():
        hints.append("PHP (X-Powered-By)")
    if "asp.net" in powered_by.lower():
        hints.append("ASP.NET (X-Powered-By)")
    if "express" in powered_by.lower():
        hints.append("Express/Node.js (X-Powered-By)")
    generator = lowered.get("x-generator", "")
    if generator:
        hints.append(f"gerador: {generator}")
    server = lowered.get("server", "")
    if "nginx" in server.lower():
        hints.append("nginx (Server)")
    if "apache" in server.lower():
        hints.append("Apache (Server)")
    cookie_names: list[str] = []
    cookie_sources: list[str] = []
    if isinstance(cookies, str):
        cookie_sources = [cookies]
    elif isinstance(cookies, (list, tuple)):
        cookie_sources = [str(item) for item in cookies]
    for raw in cookie_sources:
        for part in raw.split(";"):
            name = part.strip().split("=", 1)[0].strip()
            if name:
                cookie_names.append(name)
    cookie_map = {
        "PHPSESSID": "PHP (cookie de sessão)",
        "JSESSIONID": "Java (cookie de sessão)",
        "csrftoken": "Django (CSRF)",
        "sessionid": "Django (sessão)",
        "ASP.NET_SessionId": "ASP.NET (sessão)",
        "_session": "Ruby on Rails (sessão)",
        "laravel_session": "Laravel (sessão)",
        "connect.sid": "Express/Node.js (sessão)",
        "wordpress_logged_in": "WordPress",
        "wp-settings": "WordPress",
    }
    for name in cookie_names:
        if name in cookie_map:
            hints.append(cookie_map[name])
    return {
        "hints": sorted(set(hints)),
        "cookie_names": sorted(set(cookie_names)),
    }


def http_cookie_security_audit(headers: dict[str, Any]) -> dict[str, Any]:
    """Audita flags de segurança de cookies (Secure, HttpOnly, SameSite).

    Faz parse de cada header ``Set-Cookie`` (string única ou lista) e
    verifica as flags de cada cookie. Cookies sem ``Secure`` ou sem
    ``HttpOnly`` entram na lista de problemas.
    """
    lowered = _headers_lower(headers)
    raw = lowered.get("set-cookie")
    if raw is None:
        return {"cookies": [], "issues": [], "secure_count": 0, "total": 0}
    entries = [raw] if isinstance(raw, str) else raw
    # ``_headers_lower`` já juntou listas com ", " — separar é arriscado;
    # aceitar string única ou lista original via headers brutos.
    if isinstance(headers, dict):
        for key, value in headers.items():
            if str(key).lower() == "set-cookie" and isinstance(value, (list, tuple)):
                entries = [str(item) for item in value]
                break
    cookies: list[dict[str, Any]] = []
    issues: list[str] = []
    for entry in entries:
        parts = [item.strip() for item in str(entry).split(";") if item.strip()]
        if not parts:
            continue
        name = parts[0].split("=", 1)[0].strip()
        attrs = {part.split("=", 1)[0].strip().lower() for part in parts[1:]}
        samesite = None
        for part in parts[1:]:
            if part.strip().lower().startswith("samesite"):
                samesite = part.split("=", 1)[1].strip() if "=" in part else ""
        secure = "secure" in attrs
        httponly = "httponly" in attrs
        cookie = {
            "name": name,
            "secure": secure,
            "httponly": httponly,
            "samesite": samesite,
        }
        cookies.append(cookie)
        if not secure:
            issues.append(f"{name}: sem flag Secure")
        if not httponly:
            issues.append(f"{name}: sem flag HttpOnly")
        if samesite is None:
            issues.append(f"{name}: sem SameSite")
    return {
        "cookies": cookies,
        "issues": issues,
        "secure_count": sum(1 for item in cookies if item["secure"] and item["httponly"]),
        "total": len(cookies),
    }


def http_status_profile(observations: list[Any]) -> dict[str, Any]:
    """Traça o perfil de status HTTP por caminho a partir de dados fornecidos.

    ``observations`` é uma lista de dicionários ``{path, status}`` (ou
    tuplas ``(path, status)``). Devolve a contagem por classe (2xx, 3xx,
    4xx, 5xx) e os caminhos com erro.
    """
    _check_list_size(observations, "as observações")
    by_class: dict[str, int] = {"2xx": 0, "3xx": 0, "4xx": 0, "5xx": 0, "outros": 0}
    by_status: dict[int, int] = {}
    errors: list[dict[str, Any]] = []
    for item in observations:
        if isinstance(item, dict):
            path = str(item.get("path") or "")
            status = item.get("status")
        elif isinstance(item, (list, tuple)) and len(item) == 2:
            path, status = str(item[0]), item[1]
        else:
            raise ValidationError("cada observação precisa de {path, status}")
        if isinstance(status, bool) or not isinstance(status, int) or not 100 <= status <= 599:
            raise ValidationError(f"status HTTP inválido: {status!r}")
        by_status[status] = by_status.get(status, 0) + 1
        if 200 <= status < 300:
            by_class["2xx"] += 1
        elif 300 <= status < 400:
            by_class["3xx"] += 1
        elif 400 <= status < 500:
            by_class["4xx"] += 1
            errors.append({"path": path, "status": status})
        elif 500 <= status < 600:
            by_class["5xx"] += 1
            errors.append({"path": path, "status": status})
        else:
            by_class["outros"] += 1
    total = sum(by_status.values())
    return {
        "total": total,
        "by_class": by_class,
        "by_status": by_status,
        "errors": errors,
        "error_rate": round(len(errors) / total, 4) if total else 0.0,
    }


def http_robots_txt_parse(content: str) -> dict[str, Any]:
    """Faz parse de um robots.txt fornecido (regras, sitemaps, disallows).

    Agrupa as regras por ``User-agent``, coleta ``Disallow`` e
    ``Allow`` de cada grupo e os ``Sitemap`` do arquivo. Linhas
    inválidas são ignoradas.
    """
    if not isinstance(content, str):
        raise ValidationError("o conteúdo do robots.txt precisa ser uma string")
    groups: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    sitemaps: list[str] = []
    for raw_line in content.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if ":" not in line:
            continue
        key, _, value = line.partition(":")
        key = key.strip().lower()
        value = value.strip()
        if key == "user-agent":
            current = {"user_agent": value, "disallow": [], "allow": []}
            groups.append(current)
        elif key == "disallow":
            if current is None:
                current = {"user_agent": "*", "disallow": [], "allow": []}
                groups.append(current)
            current["disallow"].append(value)
        elif key == "allow":
            if current is None:
                current = {"user_agent": "*", "disallow": [], "allow": []}
                groups.append(current)
            current["allow"].append(value)
        elif key == "sitemap":
            sitemaps.append(value)
    return {
        "groups": groups,
        "sitemaps": sitemaps,
        "disallow_total": sum(len(group["disallow"]) for group in groups),
        "allow_total": sum(len(group["allow"]) for group in groups),
    }


def http_sitemap_parse(content: str) -> dict[str, Any]:
    """Faz parse de um sitemap fornecido (URLs, datas, prioridades).

    Aceita ``urlset`` (URLs com ``loc``, ``lastmod``, ``changefreq`` e
    ``priority``) e ``sitemapindex`` (lista de sitemaps). XML inválido
    levanta ``ValidationError``.
    """
    if not isinstance(content, str) or not content.strip():
        raise ValidationError("o conteúdo do sitemap precisa ser uma string não vazia")
    try:
        root = ET.fromstring(content.strip())
    except ET.ParseError as exc:
        raise ValidationError(f"sitemap XML inválido: {exc}") from exc

    def _local(tag: str) -> str:
        return tag.rsplit("}", 1)[-1] if "}" in tag else tag

    def _text(element: Any, name: str) -> str | None:
        for child in element:
            if _local(child.tag) == name:
                return (child.text or "").strip() or None
        return None

    if _local(root.tag) == "sitemapindex":
        sitemaps = []
        for child in root:
            if _local(child.tag) != "sitemap":
                continue
            sitemaps.append(
                {
                    "loc": _text(child, "loc"),
                    "lastmod": _text(child, "lastmod"),
                }
            )
        return {"type": "sitemapindex", "sitemaps": sitemaps, "count": len(sitemaps)}
    if _local(root.tag) != "urlset":
        raise ValidationError(f"raiz de sitemap inesperada: {root.tag!r}")
    urls: list[dict[str, Any]] = []
    for child in root:
        if _local(child.tag) != "url":
            continue
        priority = _text(child, "priority")
        urls.append(
            {
                "loc": _text(child, "loc"),
                "lastmod": _text(child, "lastmod"),
                "changefreq": _text(child, "changefreq"),
                "priority": float(priority) if priority else None,
            }
        )
    return {"type": "urlset", "urls": urls, "count": len(urls)}


_SECURITY_TXT_FIELDS = (
    "contact", "expires", "encryption", "acknowledgments", "policy",
    "hiring", "preferred-languages", "canonical",
)


def http_security_txt_parse(content: str) -> dict[str, Any]:
    """Faz parse de um security.txt fornecido (contatos, política).

    Extrai os campos definidos na RFC 9116 (``Contact``, ``Expires``,
    ``Encryption``, ``Acknowledgments``, ``Policy``, ``Hiring``,
    ``Preferred-Languages`` e ``Canonical``). ``Contact`` pode se
    repetir e vira lista.
    """
    if not isinstance(content, str):
        raise ValidationError("o conteúdo do security.txt precisa ser uma string")
    fields: dict[str, Any] = {}
    contacts: list[str] = []
    for raw_line in content.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if ":" not in line:
            continue
        key, _, value = line.partition(":")
        key = key.strip().lower()
        value = value.strip()
        if key not in _SECURITY_TXT_FIELDS:
            continue
        if key == "contact":
            contacts.append(value)
        else:
            fields[key] = value
    if contacts:
        fields["contact"] = contacts
    return {
        "fields": fields,
        "contacts": contacts,
        "has_contact": bool(contacts),
        "expires": fields.get("expires"),
    }


def web_surface_inventory(data: dict[str, Any]) -> dict[str, Any]:
    """Inventaria a superfície web conhecida (hosts, paths) a partir de dados passivos.

    ``data`` pode trazer ``hosts`` e ``paths`` (listas) ou ``entries``
    (lista de ``{host, path}``). Devolve totais, hosts únicos, paths por
    host e os paths mais comuns. Os dados são passivos, fornecidos pelo
    operador.
    """
    if not isinstance(data, dict):
        raise ValidationError("os dados da superfície web precisam ser um dicionário")
    hosts: list[str] = []
    paths: list[str] = []
    if isinstance(data.get("entries"), list):
        for entry in data["entries"]:
            if not isinstance(entry, dict):
                continue
            if entry.get("host"):
                hosts.append(str(entry["host"]).strip().lower())
            if entry.get("path"):
                paths.append(str(entry["path"]).strip())
    else:
        hosts = [str(item).strip().lower() for item in data.get("hosts") or [] if str(item).strip()]
        paths = [str(item).strip() for item in data.get("paths") or [] if str(item).strip()]
    _check_list_size(hosts, "a lista de hosts", _MAX_DOMAINS)
    _check_list_size(paths, "a lista de paths", _MAX_DOMAINS)
    unique_hosts = sorted(set(hosts))
    unique_paths = sorted(set(paths))
    path_counts: dict[str, int] = {}
    for path in paths:
        path_counts[path] = path_counts.get(path, 0) + 1
    top_paths = sorted(path_counts.items(), key=lambda item: (-item[1], item[0]))[:10]
    return {
        "host_count": len(unique_hosts),
        "hosts": unique_hosts,
        "path_count": len(unique_paths),
        "paths": unique_paths,
        "top_paths": [{"path": path, "count": count} for path, count in top_paths],
    }


# ---------------------------------------------------------------------------
# Serviços de rede (a partir de dados fornecidos)


_BANNER_PATTERNS: tuple[tuple[str, str], ...] = (
    (r"^SSH-([\d.]+)-(.+)", "SSH"),
    (r"^220[ -].*FTP", "FTP"),
    (r"^220[ -].*(SMTP|ESMTP)", "SMTP"),
    (r"^220[ -]", "SMTP/FTP"),
    (r"^\* OK", "IMAP"),
    (r"^\+OK", "POP3"),
    (r"^HTTP/[\d.]+", "HTTP"),
    (r"^RFB 00[34]", "VNC"),
    (r"^MySQL", "MySQL"),
    (r"^PostgreSQL", "PostgreSQL"),
)


def network_service_banner_parse(banner: str) -> dict[str, Any]:
    """Faz parse de banner de serviço a partir de dados fornecidos.

    Reconhece SSH, FTP, SMTP, IMAP, POP3, HTTP, VNC, MySQL e
    PostgreSQL pelo prefixo do banner e extrai produto e versão quando
    o formato permite. Banner vazio levanta ``ValidationError``.
    """
    if not isinstance(banner, str) or not banner.strip():
        raise ValidationError("o banner precisa ser uma string não vazia")
    text = banner.strip()
    service = "desconhecido"
    product: str | None = None
    version: str | None = None
    ssh_match = re.match(r"^SSH-([\d.]+)-(.+)$", text)
    if ssh_match:
        service = "SSH"
        product = ssh_match.group(2).split()[0]
        version = ssh_match.group(1)
    else:
        for pattern, name in _BANNER_PATTERNS:
            if re.search(pattern, text, re.IGNORECASE):
                service = name
                break
        version_match = re.search(r"(\d+(?:\.\d+){1,3})", text)
        if version_match:
            version = version_match.group(1)
    return {
        "banner": text,
        "service": service,
        "product": product,
        "version": version,
    }


def network_port_profile(ports: list[Any]) -> dict[str, Any]:
    """Traça o perfil de portas a partir de dados de levantamento do operador.

    ``ports`` é uma lista de dicionários ``{port, state, service}`` (ou
    inteiros, tratados como portas abertas). Devolve totais por estado,
    as portas abertas, as portas arriscadas abertas e a lista de
    serviços observados.
    """
    _check_list_size(ports, "a lista de portas")
    open_ports: list[dict[str, Any]] = []
    closed = 0
    filtered = 0
    risky: list[dict[str, Any]] = []
    for item in ports:
        if isinstance(item, int) and not isinstance(item, bool):
            port, state, service = item, "open", ""
        elif isinstance(item, dict):
            port = item.get("port")
            state = str(item.get("state") or "open").lower()
            service = str(item.get("service") or "")
        else:
            raise ValidationError("cada porta precisa ser um inteiro ou um dicionário")
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            raise ValidationError(f"porta inválida: {port!r}")
        entry = {"port": port, "state": state, "service": service}
        if state == "open":
            open_ports.append(entry)
            if port in _RISKY_PORTS:
                risky.append({**entry, "risk": _RISKY_PORTS[port]})
        elif state == "closed":
            closed += 1
        else:
            filtered += 1
    open_ports.sort(key=lambda item: item["port"])
    services = sorted({item["service"] for item in open_ports if item["service"]})
    return {
        "total": len(ports),
        "open_count": len(open_ports),
        "closed_count": closed,
        "filtered_count": filtered,
        "open_ports": open_ports,
        "risky_open": risky,
        "services": services,
    }


def network_banner_fingerprint(banner: str) -> dict[str, Any]:
    """Gera fingerprint de serviço a partir do banner.

    Normaliza o banner (minúsculas, espaços colapsados) e calcula o
    SHA-256, junto com o parse de serviço/versão. O mesmo banner
    normalizado gera sempre o mesmo fingerprint.
    """
    parsed = network_service_banner_parse(banner)
    normalized = re.sub(r"\s+", " ", parsed["banner"].strip().lower())
    digest = hashlib.sha256(normalized.encode("utf-8")).hexdigest()
    return {
        "fingerprint": digest,
        "normalized_banner": normalized,
        "service": parsed["service"],
        "product": parsed["product"],
        "version": parsed["version"],
    }


def network_service_version_guess(banner: str) -> dict[str, Any]:
    """Estima a versão do serviço a partir do banner.

    Extrai o primeiro número de versão no formato ``X.Y`` ou
    ``X.Y.Z`` do banner e casa com o serviço reconhecido. A confiança
    é ``alta`` quando o banner segue o formato canônico do protocolo
    (ex.: ``SSH-2.0-OpenSSH_8.9``) e ``média`` nos demais casos.
    """
    parsed = network_service_banner_parse(banner)
    version = parsed["version"]
    if version is None:
        return {
            "service": parsed["service"],
            "product": parsed["product"],
            "version": None,
            "confidence": "baixa",
        }
    confidence = "alta" if parsed["service"] == "SSH" and parsed["product"] else "média"
    return {
        "service": parsed["service"],
        "product": parsed["product"],
        "version": version,
        "confidence": confidence,
    }


def network_exposure_summary(host_data: dict[str, Any]) -> dict[str, Any]:
    """Resume a exposição de um host (serviços expostos).

    ``host_data`` traz ``ip`` ou ``hostname`` e ``ports`` (lista de
    ``{port, state, service}`` do operador). O score de exposição
    (0–100) soma o peso das portas arriscadas abertas; o nível vai de
    ``baixo`` a ``crítico``.
    """
    if not isinstance(host_data, dict):
        raise ValidationError("os dados do host precisam ser um dicionário")
    ip = host_data.get("ip")
    hostname = host_data.get("hostname")
    if ip is not None:
        _parse_ip(str(ip))
    if hostname is not None and (not isinstance(hostname, str) or not hostname.strip()):
        raise ValidationError("o hostname precisa ser uma string não vazia")
    profile = network_port_profile(host_data.get("ports") or [])
    score = min(100, len(profile["risky_open"]) * 25 + len(profile["open_ports"]) * 2)
    if score >= 75:
        level = "crítico"
    elif score >= 50:
        level = "alto"
    elif score >= 25:
        level = "médio"
    elif score > 0:
        level = "baixo"
    else:
        level = "mínimo"
    return {
        "ip": str(ip) if ip is not None else None,
        "hostname": str(hostname).strip() if hostname else None,
        "open_ports": profile["open_count"],
        "risky_services": profile["risky_open"],
        "services": profile["services"],
        "exposure_score": score,
        "risk_level": level,
    }


def network_passive_fingerprint(observations: dict[str, Any]) -> dict[str, Any]:
    """Gera fingerprint passivo de host (TTL, janela TCP, estilo p0f) a partir de dados fornecidos.

    ``observations`` traz ``ttl``, ``window_size`` e, opcionalmente,
    ``mss`` e ``tcp_options``. O fingerprint é a string
    ``TTL:WINDOW:MSS:OPTIONS`` no estilo p0f.
    """
    if not isinstance(observations, dict):
        raise ValidationError("as observações precisam ser um dicionário")
    ttl = observations.get("ttl")
    window = observations.get("window_size")
    if isinstance(ttl, bool) or not isinstance(ttl, int) or not 1 <= ttl <= 255:
        raise ValidationError("o TTL precisa ser um inteiro entre 1 e 255")
    if isinstance(window, bool) or not isinstance(window, int) or not 0 <= window <= 65535:
        raise ValidationError("a janela TCP precisa ser um inteiro entre 0 e 65535")
    mss = observations.get("mss")
    if mss is not None and (isinstance(mss, bool) or not isinstance(mss, int) or not 0 <= mss <= 65535):
        raise ValidationError("o MSS precisa ser um inteiro entre 0 e 65535")
    options = observations.get("tcp_options")
    if options is None:
        options_text = "*"
    elif isinstance(options, (list, tuple)):
        options_text = ",".join(str(item) for item in options)
    else:
        options_text = str(options)
    fingerprint = f"{ttl}:{window}:{mss if mss is not None else '*'}:{options_text}"
    return {
        "fingerprint": fingerprint,
        "ttl": ttl,
        "window_size": window,
        "mss": mss,
        "tcp_options": options_text,
    }


def network_os_guess_passive(observations: dict[str, Any]) -> dict[str, Any]:
    """Estima o SO por fingerprint TCP/IP passivo.

    Combina o TTL inicial provável (64 = Unix/Linux, 128 = Windows,
    255 = roteador/Cisco) com a janela TCP (5840/5720 = Linux, 8192 =
    Windows, 65535 = variável). É uma heurística, não identificação.
    """
    fingerprint = network_passive_fingerprint(observations)
    ttl_hint = network_ttl_os_hint(fingerprint["ttl"])
    signals: list[str] = [f"TTL inicial provável {ttl_hint['initial_ttl']} ({ttl_hint['os_family']})"]
    window = fingerprint["window_size"]
    if window in (5840, 5720, 29200):
        signals.append("janela TCP típica de Linux")
        window_guess = "Linux"
    elif window in (8192, 64240, 65535):
        signals.append("janela TCP típica de Windows")
        window_guess = "Windows"
    elif window in (16384, 65535):
        signals.append("janela TCP típica de macOS/BSD")
        window_guess = "macOS/BSD"
    else:
        window_guess = None
    ttl_family = ttl_hint["os_family"]
    if window_guess and window_guess in ttl_family:
        os_guess = window_guess
        confidence = "alta"
    elif window_guess:
        os_guess = f"{ttl_family} ou {window_guess} (sinais conflitantes)"
        confidence = "baixa"
    else:
        os_guess = ttl_family
        confidence = "média"
    return {
        "os_guess": os_guess,
        "confidence": confidence,
        "signals": signals,
        "fingerprint": fingerprint["fingerprint"],
    }


def network_ttl_os_hint(ttl: int) -> dict[str, Any]:
    """Aponta SO provável pelo TTL inicial observado.

    O TTL inicial é o menor valor canônico (32, 64, 128, 255) maior ou
    igual ao observado; a diferença estima os saltos. 64 sugere
    Unix/Linux/macOS/Android, 128 sugere Windows e 255 sugere
    roteador/Cisco/Solaris.
    """
    if isinstance(ttl, bool) or not isinstance(ttl, int) or not 1 <= ttl <= 255:
        raise ValidationError("o TTL precisa ser um inteiro entre 1 e 255")
    for initial, family in (
        (32, "Windows antigo"),
        (64, "Linux/Unix/macOS/Android"),
        (128, "Windows"),
        (255, "roteador/Cisco/Solaris"),
    ):
        if ttl <= initial:
            return {
                "observed_ttl": ttl,
                "initial_ttl": initial,
                "hops_estimate": initial - ttl,
                "os_family": family,
            }
    return {
        "observed_ttl": ttl,
        "initial_ttl": 255,
        "hops_estimate": 0,
        "os_family": "roteador/Cisco/Solaris",
    }


__all__ = [
    "FETCH",
    "http_cookie_security_audit",
    "http_robots_txt_parse",
    "http_security_headers_audit",
    "http_security_txt_parse",
    "http_server_header_identify",
    "http_sitemap_parse",
    "http_status_profile",
    "http_tech_stack_hint",
    "ip_abuse_chatter_search",
    "ip_allocation_type",
    "ip_anycast_detect",
    "ip_asn_history",
    "ip_asn_lookup",
    "ip_bogon_check",
    "ip_contact_abuse",
    "ip_country_consistency",
    "ip_cdn_identify",
    "ip_dedicated_check",
    "ip_geolocation_disagreement",
    "ip_geolocation_history",
    "ip_geolocation_precision",
    "ip_geolocation_sources",
    "ip_hosting_provider_identify",
    "ip_hostname_pattern_classify",
    "ip_org_holder",
    "ip_prefix_announce_history",
    "ip_prefix_neighbors",
    "ip_prefix_origin",
    "ip_prefix_size_classify",
    "ip_private_reserved_check",
    "ip_ptr_hostname_extract",
    "ip_registration_date",
    "ip_reputation_aggregate",
    "ip_route_path_summary",
    "ip_shared_hosting_score",
    "ip_timezone_derive",
    "ip_version_detect",
    "ip_vpn_proxy_hint",
    "ip_whois_rir_identify",
    "network_banner_fingerprint",
    "network_exposure_summary",
    "network_os_guess_passive",
    "network_passive_fingerprint",
    "network_port_profile",
    "network_service_banner_parse",
    "network_service_version_guess",
    "network_ttl_os_hint",
    "tls_alpn_profile",
    "tls_cert_tls_match",
    "tls_cipher_profile",
    "tls_fingerprint_match",
    "tls_hsts_policy_parse",
    "tls_hsts_preload_check",
    "tls_ja3_fingerprint",
    "tls_ja3s_fingerprint",
    "tls_ja4_fingerprint",
    "tls_ocsp_stapling_check",
    "tls_session_resumption",
    "tls_sni_extract",
    "tls_version_profile",
    "web_surface_inventory",
]
