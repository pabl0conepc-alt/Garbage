"""IPs e rede — funções OSINT passivas do grupo G5.

Cobre CIDR (contenção, divisão e resumo), BGP via RIPEstat (prefixo,
visibilidade e vizinhos de ASN), faixas de nuvem pública (AWS/GCP/Azure),
consenso de geolocalização, heurística de ASN de datacenter, PTR em lote
via DNS-over-HTTPS, reputação contra listas locais do operador e
expansão/compressão de IPv6.

Limitação LGPD: este módulo só consulta fontes públicas (RIPEstat,
ip-api, DNS-over-HTTPS e listas fornecidas pelo próprio operador) e só
trata dados de infraestrutura de rede — endereços IP, prefixos e ASNs.
Geolocalização aqui é aproximada, no nível da rede, e nunca identifica
uma pessoa. Nada de doxxing, nada de dado restrito e nada que burle
autenticação. Dados pessoais só aparecem quando já são públicos, e
mesmo assim fora do escopo destas funções.
"""

from __future__ import annotations

import ipaddress
import json
from typing import Any, Callable
from urllib.parse import quote, urlencode

from .. import net
from ..errors import ValidationError
from ..net import FetchResult, NetworkError

FETCH: Callable[..., FetchResult] = net.fetch

RIPESTAT = "https://stat.ripe.net/data"
SOURCE_APP = "garbage-intel"
_MAX_REVERSE_DNS = 100
_MAX_CIDR_SPLIT = 65536

# ASNs de provedores de nuvem/datacenter conhecidos (listas públicas).
_DATACENTER_ASNS: dict[int, str] = {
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
    32934: "Meta (Facebook)",
    396982: "Google Cloud",
    200018: "Tencent Cloud",
    136907: "Huawei Cloud",
    55967: "IBM Cloud",
    21859: "IBM Cloud",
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


def _parse_asn(value: str | int) -> int:
    """Normaliza um ASN aceitando ``"AS16509"``, ``"16509"`` ou ``16509``."""
    if isinstance(value, int):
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


# ---------------------------------------------------------------------------
# CIDR (offline)


def cidr_contains(cidr: str, ip: str) -> bool:
    """Testa se um IP está contido num CIDR.

    Aceita IPv4 e IPv6, mas CIDR e IP precisam ser da mesma versão.
    """
    network = _parse_network(cidr)
    address = _parse_ip(ip)
    if network.version != address.version:
        raise ValidationError("CIDR e IP precisam ser da mesma versão (v4 ou v6)")
    return address in network


def cidr_split(cidr: str, new_prefix: int) -> list[str]:
    """Divide um CIDR em sub-redes com o novo prefixo.

    O novo prefixo precisa ser maior que o prefixo original. O número de
    sub-redes geradas é limitado para não explodir a memória.
    """
    network = _parse_network(cidr)
    if isinstance(new_prefix, bool) or not isinstance(new_prefix, int):
        raise ValidationError("o novo prefixo precisa ser um inteiro")
    if new_prefix <= network.prefixlen:
        raise ValidationError(
            f"o novo prefixo ({new_prefix}) precisa ser maior que o prefixo atual ({network.prefixlen})"
        )
    if new_prefix > network.max_prefixlen:
        raise ValidationError(f"o novo prefixo ({new_prefix}) excede o máximo da versão IP")
    count = 2 ** (new_prefix - network.prefixlen)
    if count > _MAX_CIDR_SPLIT:
        raise ValidationError(f"a divisão geraria {count} sub-redes (limite {_MAX_CIDR_SPLIT})")
    return [str(subnet) for subnet in network.subnets(new_prefix=new_prefix)]


def cidr_summarize(ips: list[str]) -> list[str]:
    """Resume uma lista de IPs nos menores CIDRs que os cobrem.

    Aceita uma mistura de IPv4 e IPv6; cada versão é resumida
    separadamente. Lista vazia devolve lista vazia.
    """
    if not isinstance(ips, (list, tuple)):
        raise ValidationError("a lista de IPs precisa ser uma lista")
    addresses = [_parse_ip(item) for item in ips]
    if not addresses:
        return []
    networks = [ipaddress.ip_network(str(addr)) for addr in addresses]
    summarized: list[str] = []
    for version in (4, 6):
        same_version = [net for net in networks if net.version == version]
        summarized += [str(net) for net in ipaddress.collapse_addresses(same_version)]
    return summarized


# ---------------------------------------------------------------------------
# BGP via RIPEstat (sem chave)


def bgp_prefix_info(prefix: str, fetcher: Callable[..., FetchResult] = FETCH) -> dict[str, Any]:
    """Visão geral de um prefixo BGP via RIPEstat ``prefix-overview``.

    Devolve o prefixo, se está anunciado, os ASNs de origem com o
    detentor de cada um e o recurso consultado.
    """
    network = _parse_network(prefix)
    data = _ripestat_json("prefix-overview", str(network), fetcher)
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
        "prefix": str(data.get("resource") or network),
        "announced": bool(data.get("announced")),
        "asns": asns,
        "resource": str(data.get("resource") or network),
    }


def bgp_visibility(prefix: str, fetcher: Callable[..., FetchResult] = FETCH) -> dict[str, Any]:
    """Visibilidade de um prefixo no RIS via RIPEstat ``prefix-visibility``.

    ``visibility`` é a fração de pares RIS que veem o prefixo (0 a 1);
    ``peers_seen`` é quantos pares o veem.
    """
    network = _parse_network(prefix)
    data = _ripestat_json("prefix-visibility", str(network), fetcher)
    visibility = data.get("visibility")
    peers_seen = data.get("peers_seen")
    return {
        "prefix": str(data.get("resource") or network),
        "visibility": float(visibility) if isinstance(visibility, (int, float)) else None,
        "peers_seen": int(peers_seen) if isinstance(peers_seen, int) else 0,
        "peers_total": int(data["peers_total"]) if isinstance(data.get("peers_total"), int) else None,
    }


def asn_neighbours(asn: str | int, fetcher: Callable[..., FetchResult] = FETCH) -> dict[str, Any]:
    """Vizinhos BGP de um ASN via RIPEstat ``asn-neighbours``.

    Separa os vizinhos em upstreams (``left``), downstreams (``right``)
    e peers (``peer``), com o ASN, o nome e o peso de cada vizinho.
    """
    number = _parse_asn(asn)
    data = _ripestat_json("asn-neighbours", f"AS{number}", fetcher)
    groups: dict[str, list[dict[str, Any]]] = {
        "upstreams": [],
        "downstreams": [],
        "peers": [],
    }
    type_map = {
        "left": "upstreams",
        "upstream": "upstreams",
        "right": "downstreams",
        "downstream": "downstreams",
        "peer": "peers",
    }
    for item in data.get("neighbours") or []:
        if not isinstance(item, dict) or item.get("asn") is None:
            continue
        group = type_map.get(str(item.get("type") or "").lower(), "peers")
        groups[group].append(
            {
                "asn": int(item["asn"]),
                "name": str(item.get("name") or ""),
                "power": int(item["power"]) if isinstance(item.get("power"), int) else None,
            }
        )
    return {
        "asn": number,
        "upstreams": groups["upstreams"],
        "downstreams": groups["downstreams"],
        "peers": groups["peers"],
    }


# ---------------------------------------------------------------------------
# Faixas de nuvem pública (offline, dados do operador)


def _normalize_cloud_entry(
    prefix: Any, service: Any, region: Any
) -> dict[str, Any] | None:
    """Normaliza uma entrada de faixa de nuvem ou devolve ``None``."""
    if not isinstance(prefix, str) or not prefix.strip():
        return None
    try:
        network = ipaddress.ip_network(prefix.strip(), strict=False)
    except ValueError:
        return None
    return {
        "prefix": str(network),
        "service": str(service or ""),
        "region": str(region or ""),
    }


def load_cloud_ranges(data: dict[str, Any]) -> list[dict[str, Any]]:
    """Carrega faixas de nuvem no formato JSON público dos provedores.

    Aceita os três formatos públicos:

    - AWS ``ip-ranges.json``: ``prefixes`` (``ip_prefix``) e
      ``ipv6_prefixes`` (``ipv6_prefix``), com ``service`` e ``region``;
    - GCP: ``prefixes`` com ``ipv4Prefix``/``ipv6Prefix`` e ``scope``;
    - Azure: ``values`` com ``properties.addressPrefixes``,
      ``properties.region`` e ``properties.systemService``.
    """
    if not isinstance(data, dict):
        raise ValidationError("os dados das faixas de nuvem precisam ser um objeto JSON")
    ranges: list[dict[str, Any]] = []

    for item in data.get("prefixes") or []:
        if not isinstance(item, dict):
            continue
        prefix = item.get("ip_prefix") or item.get("ipv6_prefix") or item.get("ipv4Prefix") or item.get("ipv6Prefix")
        entry = _normalize_cloud_entry(prefix, item.get("service"), item.get("region") or item.get("scope"))
        if entry is not None:
            ranges.append(entry)
    for item in data.get("ipv6_prefixes") or []:
        if not isinstance(item, dict):
            continue
        entry = _normalize_cloud_entry(item.get("ipv6_prefix"), item.get("service"), item.get("region"))
        if entry is not None:
            ranges.append(entry)
    for item in data.get("values") or []:
        if not isinstance(item, dict):
            continue
        props = item.get("properties") or {}
        if not isinstance(props, dict):
            continue
        for prefix in props.get("addressPrefixes") or []:
            entry = _normalize_cloud_entry(prefix, props.get("systemService"), props.get("region"))
            if entry is not None:
                ranges.append(entry)
    return ranges


def cloud_range_match(ip: str, ranges: list[dict[str, Any]]) -> dict[str, Any] | None:
    """Casa um IP com as faixas de nuvem carregadas por ``load_cloud_ranges``.

    Quando várias faixas casam, vence a mais específica (maior prefixo).
    Devolve ``None`` quando nenhuma faixa contém o IP.
    """
    address = _parse_ip(ip)
    if not isinstance(ranges, (list, tuple)):
        raise ValidationError("as faixas precisam ser uma lista")
    best: dict[str, Any] | None = None
    best_prefixlen = -1
    for entry in ranges:
        if not isinstance(entry, dict):
            continue
        try:
            network = ipaddress.ip_network(str(entry.get("prefix", "")), strict=False)
        except ValueError:
            continue
        if network.version != address.version or address not in network:
            continue
        if network.prefixlen > best_prefixlen:
            best_prefixlen = network.prefixlen
            best = {
                "matched": True,
                "prefix": str(network),
                "service": str(entry.get("service") or ""),
                "region": str(entry.get("region") or ""),
            }
    return best


# ---------------------------------------------------------------------------
# Geolocalização por consenso (fontes públicas)


def ip_geolocation_consensus(ip: str, fetcher: Callable[..., FetchResult] = FETCH) -> dict[str, Any]:
    """Consenso de geolocalização entre ip-api e RIPEstat.

    Compara país e cidade das duas fontes e classifica o acordo como
    ``full`` (país e cidade iguais), ``partial`` (só o país), ``none``
    (países diferentes) ou ``single-source`` (só uma fonte respondeu).
    A localização é aproximada, no nível da rede, e não identifica
    uma pessoa.
    """
    address = _parse_ip(ip)
    candidates: list[dict[str, Any]] = []

    payload = _fetch_json(
        f"http://ip-api.com/json/{address}?fields=status,country,countryCode,city,lat,lon",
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
            }
        )
        break

    if not candidates:
        return {
            "ip": str(address),
            "country": None,
            "country_code": None,
            "city": None,
            "lat": None,
            "lon": None,
            "agreement": "none",
            "sources": [],
        }
    first = candidates[0]
    if len(candidates) == 1:
        agreement = "single-source"
    elif first["country"] and first["country"] == candidates[1]["country"]:
        if first["city"] and first["city"] == candidates[1]["city"]:
            agreement = "full"
        else:
            agreement = "partial"
    else:
        agreement = "none"
    return {
        "ip": str(address),
        "country": first["country"] or None,
        "country_code": first["country_code"] or None,
        "city": first["city"] or None,
        "lat": first["lat"],
        "lon": first["lon"],
        "agreement": agreement,
        "sources": candidates,
    }


# ---------------------------------------------------------------------------
# ASN de datacenter (tabela pública embutida)


def datacenter_asn_check(ip: str, asn: str | int) -> dict[str, Any]:
    """Heurística de ASN de datacenter a partir de tabela conhecida.

    Devolve se o ASN pertence a um provedor de nuvem/datacenter
    conhecido e o nome do operador. O IP só é validado, não é
    consultado — a decisão é só pelo ASN.
    """
    _parse_ip(ip)
    number = _parse_asn(asn)
    name = _DATACENTER_ASNS.get(number)
    return {
        "ip": ip.strip() if isinstance(ip, str) else ip,
        "asn": number,
        "datacenter": name is not None,
        "asn_name": name or "",
    }


# ---------------------------------------------------------------------------
# DNS reverso em lote via DoH


def reverse_dns_bulk(
    ips: list[str], fetcher: Callable[..., FetchResult] = FETCH
) -> dict[str, str | None]:
    """PTR em lote via DNS-over-HTTPS (Google), com limite de 100 IPs.

    Devolve um dicionário ``ip -> nome PTR``; IPs sem registro PTR
    devolvem ``None``.
    """
    if not isinstance(ips, (list, tuple)):
        raise ValidationError("a lista de IPs precisa ser uma lista")
    if len(ips) > _MAX_REVERSE_DNS:
        raise ValidationError(f"o limite é {_MAX_REVERSE_DNS} IPs por chamada")
    results: dict[str, str | None] = {}
    for value in ips:
        address = _parse_ip(value)
        if isinstance(address, ipaddress.IPv4Address):
            reversed_name = ".".join(reversed(str(address).split("."))) + ".in-addr.arpa"
        else:
            reversed_name = ".".join(reversed(address.exploded.replace(":", ""))) + ".ip6.arpa"
        query = urlencode({"name": reversed_name, "type": "PTR"})
        payload = _fetch_json(
            f"https://dns.google/resolve?{query}",
            hosts=("dns.google",),
            fetcher=fetcher,
        )
        ptr: str | None = None
        if isinstance(payload, dict):
            for answer in payload.get("Answer") or []:
                if isinstance(answer, dict) and answer.get("type") == 12 and answer.get("data"):
                    ptr = str(answer["data"]).rstrip(".")
                    break
        results[str(address)] = ptr
    return results


# ---------------------------------------------------------------------------
# Reputação contra listas locais do operador


def ip_reputation_local(ip: str, lists: dict[str, Any]) -> list[dict[str, Any]]:
    """Casa um IP contra listas locais fornecidas pelo operador.

    ``lists`` mapeia nome da lista para um conjunto de IPs e/ou CIDRs.
    Devolve uma entrada por lista, com ``matched`` indicando se o IP
    (ou a rede que o contém) está na lista.
    """
    address = _parse_ip(ip)
    if not isinstance(lists, dict):
        raise ValidationError("as listas precisam ser um dicionário nome -> conjunto de IPs/CIDRs")
    results: list[dict[str, Any]] = []
    for name, entries in lists.items():
        matched = False
        if isinstance(entries, (set, frozenset, list, tuple)):
            for entry in entries:
                if not isinstance(entry, str):
                    continue
                text = entry.strip()
                if not text:
                    continue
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
        results.append({"list": str(name), "matched": matched})
    return results


# ---------------------------------------------------------------------------
# IPv6: expansão e compressão


def ipv6_expand_compress(addr: str) -> dict[str, str]:
    """Expande e comprime um endereço IPv6.

    ``expanded`` é a forma completa com 8 grupos de 4 dígitos;
    ``compressed`` é a forma canônica mais curta (RFC 5952).
    """
    if not isinstance(addr, str) or not addr.strip():
        raise ValidationError("endereço IPv6 vazio ou inválido")
    try:
        parsed = ipaddress.IPv6Address(addr.strip())
    except ValueError as exc:
        raise ValidationError(f"endereço IPv6 inválido: {addr!r}") from exc
    return {"expanded": parsed.exploded, "compressed": parsed.compressed}


__all__ = [
    "FETCH",
    "asn_neighbours",
    "bgp_prefix_info",
    "bgp_visibility",
    "cidr_contains",
    "cidr_split",
    "cidr_summarize",
    "cloud_range_match",
    "datacenter_asn_check",
    "ip_geolocation_consensus",
    "ip_reputation_local",
    "ipv6_expand_compress",
    "load_cloud_ranges",
    "reverse_dns_bulk",
]
