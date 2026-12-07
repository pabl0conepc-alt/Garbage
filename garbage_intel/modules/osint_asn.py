"""Números de Sistema Autônomo (ASN) e roteamento BGP (lote B04, grupo B).

Funções passivas sobre dados públicos de roteamento: informações do ASN,
prefixos anunciados, cone de clientes, PeeringDB, consistência de
roteamento, detecção de hijack/MOAS, RPKI/ROA, linha do tempo de anúncios,
organização, contato de abuse e heurísticas de reputação, nuvem e tier.
As consultas de rede usam o RIPEstat, o PeeringDB e o RDAP, sempre
através de ``garbage_intel.net.fetch``.

Limitação LGPD: só são usados dados de fontes públicas (registros de
roteamento e de registro de recursos da Internet). Nenhum dado pessoal é
coletado: só o contato de abuse organizacional (papel ``abuse`` do RDAP)
é devolvido, e dados pessoais de registrante são descartados. Nada aqui
identifica pessoas, burla autenticação ou acessa dado restrito.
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

RIPESTAT_URL = "https://stat.ripe.net/data"
RIPESTAT_HOSTS = ("stat.ripe.net",)
PEERINGDB_URL = "https://www.peeringdb.com/api"
PEERINGDB_HOSTS = ("www.peeringdb.com",)
RDAP_URL = "https://rdap.org"
RDAP_HOSTS = ("rdap.org",)

_MAX_PREFIXES = 200
_MAX_LEAK_PREFIXES = 50
_MAX_COUNTRY_PREFIXES = 50

# Intervalos de ASN reservados/privados/documentação (IANA): origem neles
# é um bogon, nunca um ASN válido em produção na Internet pública.
_BOGON_ASN_RANGES: tuple[tuple[int, int, str], ...] = (
    (0, 0, "AS0 reservado"),
    (23456, 23456, "AS_TRANS (transição 16/32 bits)"),
    (64496, 64511, "documentação (RFC 5398)"),
    (64512, 65534, "uso privado"),
    (65535, 65535, "reservado"),
    (65536, 65551, "documentação (RFC 5398)"),
    (65552, 131071, "reservado pela IANA"),
    (4200000000, 4294967294, "uso privado (32 bits)"),
    (4294967295, 4294967295, "reservado"),
)

# ASNs com relatos públicos recorrentes de abuso (listas curadas públicas).
# É só um indício heurístico, nunca um veredito: a lista pode estar
# desatualizada e um ASN listado pode ter mudado de dono ou de conduta.
_KNOWN_ABUSE_ASNS: dict[int, dict[str, str]] = {
    9009: {"org": "M247", "note": "relatos públicos recorrentes de hospedagem de abuso"},
    53667: {"org": "PonyNet", "note": "relatos públicos recorrentes de abuso"},
    206834: {"org": "PONYNET", "note": "relatos públicos recorrentes de abuso"},
    44477: {"org": "STARK INDUSTRIES", "note": "relatos públicos recorrentes de abuso"},
    395886: {"org": "AS395886", "note": "relatos públicos recorrentes de abuso"},
}

# Mapeamento curado ASN -> provedor de nuvem (tabelas públicas de ASNs).
_CLOUD_ASNS: dict[int, str] = {
    16509: "Amazon Web Services",
    14618: "Amazon Web Services",
    7224: "Amazon Web Services",
    15169: "Google",
    396982: "Google Cloud",
    36040: "Google Cloud",
    8075: "Microsoft Azure",
    12076: "Microsoft Azure",
    8068: "Microsoft Azure",
    13335: "Cloudflare",
    14061: "DigitalOcean",
    63949: "Akamai Connected Cloud (Linode)",
    16276: "OVHcloud",
    20473: "Vultr",
    54113: "Fastly",
    20940: "Akamai",
    32934: "Meta",
    714: "Apple",
    1100: "Oracle Cloud",
    31898: "Oracle Cloud",
    45102: "Alibaba Cloud",
    37963: "Alibaba Cloud",
    132203: "Tencent Cloud",
    55990: "Hetzner",
    24940: "Hetzner",
    21859: "Zenlayer",
    174: "Cogent",
    3356: "Lumen",
    1299: "Telia",
    2914: "NTT",
    6762: "Telecom Italia",
    9002: "RETN",
}

_TIER1_ASNS: frozenset[int] = frozenset({
    174, 1299, 2914, 3257, 3320, 3356, 3491, 5511, 6453, 6461, 6762,
    6830, 701, 7018, 1239, 2828, 4134, 4809, 7473, 7922, 12956, 3549,
})


def _validate_asn(value: Any) -> int:
    """Normaliza um ASN (int, ``"123"`` ou ``"AS123"``); levanta ValidationError."""
    if isinstance(value, bool):
        raise ValidationError("ASN inválido", field="asn")
    if isinstance(value, int):
        asn = value
    elif isinstance(value, str):
        text = value.strip().upper()
        if text.startswith("AS"):
            text = text[2:]
        if not text.isdigit():
            raise ValidationError(f"ASN inválido: {value!r}", field="asn")
        asn = int(text)
    else:
        raise ValidationError("ASN deve ser int ou string (ex.: 13335 ou 'AS13335')", field="asn")
    if not 1 <= asn <= 4294967295:
        raise ValidationError(f"ASN fora do intervalo válido (1-4294967295): {asn}", field="asn")
    return asn


def _validate_prefix(value: Any) -> ipaddress.IPv4Network | ipaddress.IPv6Network:
    """Normaliza e valida um prefixo CIDR; levanta ValidationError se inválido."""
    if not isinstance(value, str) or not value.strip():
        raise ValidationError("prefixo vazio ou inválido", field="prefix")
    try:
        return ipaddress.ip_network(value.strip(), strict=False)
    except ValueError as exc:
        raise ValidationError(f"prefixo inválido: {value!r}", field="prefix") from exc


def _bogon_reason(asn: int) -> str | None:
    """Devolve o motivo pelo qual um ASN é bogon, ou ``None`` se for válido."""
    for start, end, reason in _BOGON_ASN_RANGES:
        if start <= asn <= end:
            return reason
    return None


def _fetch_json(
    url: str,
    hosts: tuple[str, ...],
    fetcher: Callable[..., FetchResult],
    *,
    headers: dict[str, str] | None = None,
    max_bytes: int = 4 * 1024 * 1024,
    timeout: float = 20.0,
) -> Any | None:
    """Busca JSON via ``fetcher``; ``None`` para HTTP 404."""
    result = fetcher(
        url,
        headers={"Accept": "application/json", **(headers or {})},
        allowed_hosts=hosts,
        max_bytes=max_bytes,
        timeout=timeout,
    )
    if result.status == 404:
        return None
    if result.status == 429:
        raise NetworkError("a fonte limitou as requisições (HTTP 429)")
    if result.status >= 400:
        raise NetworkError(f"a fonte respondeu HTTP {result.status}")
    try:
        return json.loads(result.body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise NetworkError("a fonte retornou JSON inválido") from exc


def _ripestat(endpoint: str, params: dict[str, str], fetcher: Callable[..., FetchResult]) -> dict[str, Any]:
    """Consulta um data call do RIPEstat e devolve o objeto ``data``."""
    url = f"{RIPESTAT_URL}/{endpoint}/data.json?{urlencode(params)}"
    payload = _fetch_json(url, RIPESTAT_HOSTS, fetcher)
    if payload is None:
        return {}
    if not isinstance(payload, dict):
        raise NetworkError("o RIPEstat retornou uma resposta inválida")
    data = payload.get("data", payload)
    if not isinstance(data, dict):
        raise NetworkError("o RIPEstat retornou um objeto data inválido")
    return data


def _peeringdb(path: str, fetcher: Callable[..., FetchResult]) -> list[dict[str, Any]]:
    """Consulta a API do PeeringDB e devolve a lista ``data`` (vazia se 404)."""
    payload = _fetch_json(f"{PEERINGDB_URL}{path}", PEERINGDB_HOSTS, fetcher)
    if payload is None:
        return []
    if not isinstance(payload, dict) or not isinstance(payload.get("data"), list):
        raise NetworkError("o PeeringDB retornou uma resposta inválida")
    return [item for item in payload["data"] if isinstance(item, dict)]


def _vcard_emails(entity: dict[str, Any]) -> list[str]:
    """Extrai os e-mails do vCard de uma entidade RDAP."""
    card = entity.get("vcardArray")
    if not isinstance(card, list) or len(card) < 2 or not isinstance(card[1], list):
        return []
    return [
        item[3].strip()
        for item in card[1]
        if isinstance(item, list) and len(item) >= 4 and item[0] == "email"
        and isinstance(item[3], str) and item[3].strip()
    ]


def _vcard_name(entity: dict[str, Any]) -> str:
    """Extrai o nome (``fn``/``org``) do vCard de uma entidade RDAP."""
    card = entity.get("vcardArray")
    if not isinstance(card, list) or len(card) < 2 or not isinstance(card[1], list):
        return ""
    for item in card[1]:
        if isinstance(item, list) and len(item) >= 4 and item[0] in {"fn", "org"}:
            if isinstance(item[3], str) and item[3].strip():
                return item[3].strip()
    return ""


def _fetch_rdap_autnum(asn: int, fetcher: Callable[..., FetchResult]) -> dict[str, Any]:
    """Busca o objeto RDAP do número autônomo (``/autnum/AS<n>``)."""
    data = _fetch_json(
        f"{RDAP_URL}/autnum/{quote(f'AS{asn}', safe='')}",
        RDAP_HOSTS,
        fetcher,
        headers={"Accept": "application/rdap+json, application/json"},
    )
    if not isinstance(data, dict):
        raise ValidationError(f"ASN não encontrado no RDAP: AS{asn}", field="asn")
    return data


def _prefix_origins(prefix: str, fetcher: Callable[..., FetchResult]) -> list[int]:
    """Origens (ASNs) de um prefixo segundo o prefix-overview do RIPEstat."""
    data = _ripestat("prefix-overview", {"resource": prefix}, fetcher)
    origins: list[int] = []
    for item in data.get("asns") or []:
        if isinstance(item, dict):
            raw = item.get("asn")
        else:
            raw = item
        try:
            asn = _validate_asn(raw)
        except ValidationError:
            continue
        if asn not in origins:
            origins.append(asn)
    return origins


def _announced_prefixes(asn: int, fetcher: Callable[..., FetchResult]) -> list[dict[str, Any]]:
    """Prefixos anunciados por um ASN (RIPEstat announced-prefixes)."""
    data = _ripestat("announced-prefixes", {"resource": f"AS{asn}"}, fetcher)
    prefixes: list[dict[str, Any]] = []
    for item in data.get("prefixes") or []:
        if not isinstance(item, dict):
            continue
        raw = str(item.get("prefix") or "")
        if not raw:
            continue
        try:
            network = ipaddress.ip_network(raw, strict=False)
        except ValueError:
            continue
        prefixes.append({
            "prefix": str(network),
            "version": network.version,
            "timelines": item.get("timelines") or [],
        })
    return prefixes


# ---------------------------------------------------------------------------
# 1-3. Informação básica e prefixos anunciados


def asn_info_lookup(asn: Any, fetcher: Callable[..., FetchResult] = FETCH) -> dict[str, Any]:
    """Consulta nome, país, RIR e tipo de um ASN no RIPEstat (as-overview).

    Devolve o ASN, o detentor (``holder``), o tipo (``transit``,
    ``stub`` etc., quando informado) e o país, quando a fonte informar.
    Sem registro no RIPEstat, ``holder`` e ``type`` são ``None``.
    """
    number = _validate_asn(asn)
    data = _ripestat("as-overview", {"resource": f"AS{number}"}, fetcher)
    holder = data.get("holder")
    return {
        "asn": number,
        "as": f"AS{number}",
        "holder": str(holder) if holder else None,
        "name": str(holder) if holder else None,
        "type": str(data["type"]) if data.get("type") else None,
        "country": str(data["country"]) if data.get("country") else None,
        "announced": bool(data.get("announced")),
        "found": bool(data),
    }


def asn_prefix_list(asn: Any, fetcher: Callable[..., FetchResult] = FETCH) -> dict[str, Any]:
    """Lista os prefixos anunciados por um ASN (v4 e v6) no RIPEstat.

    Devolve os prefixos com versão e linhas do tempo de anúncio, além
    das listas separadas ``v4`` e ``v6`` e do total.
    """
    number = _validate_asn(asn)
    prefixes = _announced_prefixes(number, fetcher)
    v4 = [item["prefix"] for item in prefixes if item["version"] == 4]
    v6 = [item["prefix"] for item in prefixes if item["version"] == 6]
    return {
        "asn": number,
        "prefixes": prefixes,
        "v4": v4,
        "v6": v6,
        "v4_count": len(v4),
        "v6_count": len(v6),
        "total": len(prefixes),
    }


def asn_prefix_count(asn: Any, fetcher: Callable[..., FetchResult] = FETCH) -> dict[str, Any]:
    """Conta os prefixos v4/v6 anunciados por um ASN no RIPEstat."""
    number = _validate_asn(asn)
    prefixes = _announced_prefixes(number, fetcher)
    v4 = sum(1 for item in prefixes if item["version"] == 4)
    v6 = sum(1 for item in prefixes if item["version"] == 6)
    return {"asn": number, "v4": v4, "v6": v6, "total": v4 + v6}


# ---------------------------------------------------------------------------
# 4-5. Cone de clientes


def asn_customer_cone(asn: Any, fetcher: Callable[..., FetchResult] = FETCH) -> dict[str, Any]:
    """Calcula o cone de clientes (downstreams transitivos) de um ASN.

    Usa o data call ``customer-cone`` do RIPEstat. O cone inclui o próprio
    ASN e todos os ASNs que dependem dele (direta ou transitivamente)
    para alcançar o resto da Internet.
    """
    number = _validate_asn(asn)
    data = _ripestat("customer-cone", {"resource": f"AS{number}"}, fetcher)
    raw = data.get("asns", data.get("customer_cone", data.get("cone", [])))
    cone: list[int] = []
    if isinstance(raw, dict):
        candidates = list(raw.keys())
    elif isinstance(raw, list):
        candidates = raw
    else:
        candidates = []
    for item in candidates:
        raw_asn = item.get("asn") if isinstance(item, dict) else item
        try:
            parsed = _validate_asn(raw_asn)
        except ValidationError:
            continue
        if parsed not in cone:
            cone.append(parsed)
    return {
        "asn": number,
        "cone": sorted(cone),
        "cone_size": len(cone),
        "includes_self": number in cone,
    }


def asn_customer_cone_size(asn: Any, fetcher: Callable[..., FetchResult] = FETCH) -> dict[str, Any]:
    """Mede o tamanho do cone de clientes de um ASN no RIPEstat."""
    cone = asn_customer_cone(asn, fetcher)
    return {"asn": cone["asn"], "cone_size": cone["cone_size"]}


# ---------------------------------------------------------------------------
# 6-7. PeeringDB


def asn_peering_db_info(asn: Any, fetcher: Callable[..., FetchResult] = FETCH) -> dict[str, Any]:
    """Obtém dados do PeeringDB de um ASN (IXPs, política de peering).

    Devolve nome, apelido, prefixos informados, política de peering
    (geral, locais, razão e contratos), conjunto IRR e site, quando a
    rede estiver cadastrada; senão ``found`` é ``False``.
    """
    number = _validate_asn(asn)
    nets = _peeringdb(f"/net?asn={number}", fetcher)
    if not nets:
        return {"asn": number, "found": False, "name": None}
    entry = nets[0]
    return {
        "asn": number,
        "found": True,
        "net_id": entry.get("id"),
        "name": entry.get("name"),
        "aka": entry.get("aka"),
        "org_id": entry.get("org_id"),
        "info_prefixes4": entry.get("info_prefixes4"),
        "info_prefixes6": entry.get("info_prefixes6"),
        "info_traffic": entry.get("info_traffic"),
        "policy_general": entry.get("policy_general"),
        "policy_locations": entry.get("policy_locations"),
        "policy_ratio": entry.get("policy_ratio"),
        "policy_contracts": entry.get("policy_contracts"),
        "irr_as_set": entry.get("irr_as_set"),
        "website": entry.get("website"),
    }


def asn_ixp_membership(asn: Any, fetcher: Callable[..., FetchResult] = FETCH) -> dict[str, Any]:
    """Lista os IXPs onde um ASN está presente, segundo o PeeringDB.

    Resolve a rede no PeeringDB, lista suas conexões (netixlan) e
    enriquece cada IXP com o nome cadastrado. IXPs sem nome mantêm só
    o ``ix_id``.
    """
    number = _validate_asn(asn)
    nets = _peeringdb(f"/net?asn={number}", fetcher)
    if not nets:
        return {"asn": number, "found": False, "net_id": None, "ixps": [], "count": 0}
    net_id = nets[0].get("id")
    links = _peeringdb(f"/netixlan?net_id={net_id}", fetcher) if net_id is not None else []
    ix_ids = sorted({int(item["ix_id"]) for item in links
                     if isinstance(item.get("ix_id"), int)})
    names: dict[int, str] = {}
    if ix_ids:
        ids_param = ",".join(str(item) for item in ix_ids)
        for item in _peeringdb(f"/ix?id__in={quote(ids_param, safe=',')}", fetcher):
            if isinstance(item.get("id"), int) and item.get("name"):
                names[int(item["id"])] = str(item["name"])
    ixps = [
        {
            "ix_id": item.get("ix_id"),
            "name": names.get(item["ix_id"]) if isinstance(item.get("ix_id"), int) else None,
            "ipv4": item.get("ipaddr4"),
            "ipv6": item.get("ipaddr6"),
            "speed": item.get("speed"),
            "status": item.get("status"),
        }
        for item in links
    ]
    return {"asn": number, "found": True, "net_id": net_id, "ixps": ixps, "count": len(ixps)}


# ---------------------------------------------------------------------------
# 8-12. Consistência, hijack e MOAS


def asn_routing_consistency(asn: Any, fetcher: Callable[..., FetchResult] = FETCH) -> dict[str, Any]:
    """Verifica a coerência do roteamento de um ASN entre fontes BGP.

    Compara, pelo RIPEstat (as-routing-consistency), os prefixos vistos
    no BGP com os registrados no IRR/whois: prefixos só no BGP ou só no
    whois são inconsistências. ``consistency_ratio`` é a fração de
    prefixos coerentes sobre o total.
    """
    number = _validate_asn(asn)
    data = _ripestat("as-routing-consistency", {"resource": f"AS{number}"}, fetcher)
    rows = data.get("prefixes") or []
    consistent: list[str] = []
    in_bgp_only: list[str] = []
    in_whois_only: list[str] = []
    for item in rows:
        if not isinstance(item, dict):
            continue
        prefix = str(item.get("prefix") or "")
        if not prefix:
            continue
        in_bgp = bool(item.get("in_bgp"))
        in_whois = bool(item.get("in_whois"))
        if in_bgp and in_whois:
            consistent.append(prefix)
        elif in_bgp:
            in_bgp_only.append(prefix)
        elif in_whois:
            in_whois_only.append(prefix)
    total = len(consistent) + len(in_bgp_only) + len(in_whois_only)
    return {
        "asn": number,
        "total": total,
        "consistent": consistent,
        "consistent_count": len(consistent),
        "in_bgp_only": in_bgp_only,
        "in_whois_only": in_whois_only,
        "inconsistent": sorted(in_bgp_only + in_whois_only),
        "inconsistent_count": len(in_bgp_only) + len(in_whois_only),
        "consistency_ratio": (len(consistent) / total) if total else 1.0,
    }


def asn_hijack_indicator(prefix: Any, fetcher: Callable[..., FetchResult] = FETCH) -> dict[str, Any]:
    """Aponta indicadores de hijack de prefixo (origem inesperada, MOAS).

    Combina o prefix-overview (origens vistas no BGP) com a validação
    RPKI: múltiplas origens, origem bogon ou RPKI inválido são
    indicadores; nenhum deles, isolado, prova um hijack.
    """
    network = _validate_prefix(prefix)
    text = str(network)
    origins = _prefix_origins(text, fetcher)
    rpki = _ripestat("rpki-validation", {"resource": text}, fetcher)
    rpki_status = str(rpki.get("status") or rpki.get("validity") or "unknown").lower()
    indicators: list[str] = []
    if len(origins) > 1:
        indicators.append(f"moas: {len(origins)} origens distintas ({', '.join(f'AS{a}' for a in origins)})")
    bogon_origins = [asn for asn in origins if _bogon_reason(asn)]
    if bogon_origins:
        indicators.append(f"origem bogon: {', '.join(f'AS{a}' for a in bogon_origins)}")
    if rpki_status in {"invalid", "not_found", "not-found"}:
        indicators.append(f"rpki {rpki_status}")
    if not origins:
        indicators.append("prefixo sem origem visível no BGP")
    return {
        "prefix": text,
        "origins": origins,
        "origin_count": len(origins),
        "moas": len(origins) > 1,
        "rpki_status": rpki_status,
        "hijack_indicators": indicators,
        "suspicious": bool(indicators),
    }


def asn_moas_detect(prefix: Any, fetcher: Callable[..., FetchResult] = FETCH) -> dict[str, Any]:
    """Detecta Multiple Origin AS (mesmo prefixo anunciado por vários ASNs)."""
    network = _validate_prefix(prefix)
    text = str(network)
    origins = _prefix_origins(text, fetcher)
    return {
        "prefix": text,
        "origins": origins,
        "origin_count": len(origins),
        "moas": len(origins) > 1,
    }


def _normalize_snapshot(snapshot: Any) -> dict[str, int]:
    """Normaliza um snapshot prefixo -> ASN (dict ou lista) para dict."""
    if isinstance(snapshot, dict):
        items = snapshot.items()
    elif isinstance(snapshot, list):
        items = []
        for entry in snapshot:
            if isinstance(entry, dict):
                raw_asn = entry.get("asn", entry.get("origin_asn", entry.get("origin")))
                items.append((entry.get("prefix"), raw_asn))
            elif isinstance(entry, (list, tuple)) and len(entry) == 2:
                items.append((entry[0], entry[1]))
            else:
                raise ValidationError("snapshot deve ter itens {prefix, asn} ou pares (prefixo, asn)", field="snapshot")
    else:
        raise ValidationError("snapshot deve ser dict ou lista", field="snapshot")
    result: dict[str, int] = {}
    for raw_prefix, raw_asn in items:
        network = _validate_prefix(raw_prefix)
        result[str(network)] = _validate_asn(raw_asn)
    return result


def asn_origin_change_detect(old_snapshot: Any, new_snapshot: Any) -> dict[str, Any]:
    """Detecta mudança de ASN de origem de um prefixo entre snapshots.

    Compara dois snapshots (dict ``prefixo -> ASN`` ou lista de
    ``{prefix, asn}``) e devolve os prefixos que mudaram de origem, os
    adicionados e os removidos. É uma comparação puramente offline: os
    snapshots são fornecidos pelo operador.
    """
    old = _normalize_snapshot(old_snapshot)
    new = _normalize_snapshot(new_snapshot)
    changed = [
        {"prefix": prefix, "old_asn": old[prefix], "new_asn": new[prefix]}
        for prefix in sorted(set(old) & set(new))
        if old[prefix] != new[prefix]
    ]
    added = sorted(set(new) - set(old))
    removed = sorted(set(old) - set(new))
    return {
        "changed": changed,
        "change_count": len(changed),
        "added": added,
        "added_count": len(added),
        "removed": removed,
        "removed_count": len(removed),
        "unchanged_count": len(set(old) & set(new)) - len(changed),
        "total_old": len(old),
        "total_new": len(new),
    }


def asn_bogon_origin(prefix: Any, fetcher: Callable[..., FetchResult] = FETCH) -> dict[str, Any]:
    """Detecta anúncio com origem em ASN reservado (bogon).

    Verifica as origens do prefixo no RIPEstat contra os intervalos
    reservados/privados da IANA e se o próprio prefixo é bogon
    (privado, reservado ou documentação).
    """
    network = _validate_prefix(prefix)
    text = str(network)
    origins = _prefix_origins(text, fetcher)
    bogon_origins = [
        {"asn": asn, "reason": _bogon_reason(asn)}
        for asn in origins if _bogon_reason(asn)
    ]
    prefix_bogon = bool(
        network.is_private or network.is_reserved or network.is_loopback
        or network.is_link_local or network.is_multicast
        or network.is_unspecified
    )
    reasons = [item["reason"] for item in bogon_origins if item["reason"]]
    if prefix_bogon:
        reasons.append("prefixo bogon (privado/reservado)")
    return {
        "prefix": text,
        "origins": origins,
        "bogon_origins": bogon_origins,
        "prefix_bogon": prefix_bogon,
        "bogon": bool(bogon_origins or prefix_bogon),
        "reasons": reasons,
    }


# ---------------------------------------------------------------------------
# 13-16. RPKI e ROA


def asn_rpki_status(
    prefix: Any, asn: Any = None, fetcher: Callable[..., FetchResult] = FETCH
) -> dict[str, Any]:
    """Consulta o status RPKI de um prefixo (válido, inválido, não encontrado).

    Usa o data call ``rpki-validation`` do RIPEstat, opcionalmente com o
    ASN de origem esperado. ``status`` é ``valid``, ``invalid`` ou
    ``not_found`` (sem ROA cobrindo o prefixo).
    """
    network = _validate_prefix(prefix)
    text = str(network)
    params: dict[str, str] = {"resource": text}
    expected: int | None = None
    if asn is not None:
        expected = _validate_asn(asn)
        params["resource"] = f"AS{expected}"
        params["prefix"] = text
    data = _ripestat("rpki-validation", params, fetcher)
    status = str(data.get("status") or data.get("validity") or "unknown").lower()
    roas = data.get("roas") or []
    return {
        "prefix": text,
        "asn": expected,
        "status": status,
        "validity": status,
        "valid": status == "valid",
        "roas": roas if isinstance(roas, list) else [],
        "description": str(data.get("description") or ""),
    }


def asn_roa_lookup(
    prefix: Any = None, asn: Any = None, fetcher: Callable[..., FetchResult] = FETCH
) -> dict[str, Any]:
    """Consulta as ROAs de um prefixo ou ASN no RIPEstat (rpki-roas).

    Informe ``prefix`` ou ``asn`` (ou os dois: o ASN restringe a busca
    ao prefixo). Sem nenhum dos dois, levanta ``ValidationError``.
    """
    if prefix is None and asn is None:
        raise ValidationError("informe prefix ou asn para consultar ROAs", field="prefix")
    params: dict[str, str] = {}
    text: str | None = None
    number: int | None = None
    if asn is not None:
        number = _validate_asn(asn)
        params["resource"] = f"AS{number}"
    if prefix is not None:
        text = str(_validate_prefix(prefix))
        params.setdefault("resource", text)
        params["prefix"] = text
    data = _ripestat("rpki-roas", params, fetcher)
    raw_roas = data.get("roas") or []
    roas: list[dict[str, Any]] = []
    for item in raw_roas:
        if not isinstance(item, dict):
            continue
        roas.append({
            "prefix": str(item.get("prefix") or ""),
            "asn": item.get("asn"),
            "max_length": item.get("max_length"),
            "source": item.get("source"),
        })
    return {"asn": number, "prefix": text, "roas": roas, "count": len(roas)}


def asn_roa_coverage(asn: Any, fetcher: Callable[..., FetchResult] = FETCH) -> dict[str, Any]:
    """Mede a cobertura de ROA dos prefixos de um ASN.

    Cruza os prefixos anunciados com as ROAs do ASN: um prefixo está
    coberto quando existe uma ROA cujo prefixo o contém (ou é igual) e
    cuja origem é o próprio ASN. Prefixos sem cobertura são listados.
    """
    number = _validate_asn(asn)
    prefixes = _announced_prefixes(number, fetcher)
    lookup = asn_roa_lookup(asn=number, fetcher=fetcher)
    roa_networks: list[tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, Any]] = []
    for roa in lookup["roas"]:
        try:
            roa_networks.append((ipaddress.ip_network(roa["prefix"], strict=False), roa.get("asn")))
        except ValueError:
            continue
    covered: list[str] = []
    uncovered: list[str] = []
    for item in prefixes:
        network = ipaddress.ip_network(item["prefix"])
        hit = any(
            network.version == roa_net.version and network.subnet_of(roa_net)
            and (roa_asn in (None, number, f"AS{number}"))
            for roa_net, roa_asn in roa_networks
        )
        (covered if hit else uncovered).append(item["prefix"])
    total = len(prefixes)
    return {
        "asn": number,
        "total_prefixes": total,
        "covered": covered,
        "covered_count": len(covered),
        "uncovered": uncovered,
        "uncovered_count": len(uncovered),
        "coverage_ratio": (len(covered) / total) if total else 1.0,
    }


def asn_rov_enforcement_hint(prefix: Any, fetcher: Callable[..., FetchResult] = FETCH) -> dict[str, Any]:
    """Aponta indício de enforcement de ROV a partir de dados de visibilidade.

    Heurística: um prefixo com RPKI inválido que continua visível no BGP
    (com origens) sugere que os vizinhos observados não fazem
    validação de origem (ROV); se ele não aparece no BGP, pode ter sido
    filtrado. É só um indício, não uma prova de enforcement.
    """
    network = _validate_prefix(prefix)
    text = str(network)
    origins = _prefix_origins(text, fetcher)
    rpki = _ripestat("rpki-validation", {"resource": text}, fetcher)
    status = str(rpki.get("status") or rpki.get("validity") or "unknown").lower()
    announced = bool(origins)
    if status == "invalid" and announced:
        hint = "rov_not_enforced_visible"
        evidence = "RPKI inválido mas o prefixo segue anunciado e visível no BGP"
    elif status == "invalid" and not announced:
        hint = "rov_possibly_enforced"
        evidence = "RPKI inválido e o prefixo não tem origem visível no BGP"
    elif status == "valid":
        hint = "rpki_valid"
        evidence = "RPKI válido; nada a inferir sobre enforcement"
    else:
        hint = "unknown"
        evidence = "sem ROA ou status desconhecido; nada a inferir"
    return {
        "prefix": text,
        "rpki_status": status,
        "announced": announced,
        "origins": origins,
        "rov_hint": hint,
        "evidence": evidence,
    }


# ---------------------------------------------------------------------------
# 17-21. Vazamento, diversidade de caminhos e linha do tempo


def asn_prefix_leak_detect(asn: Any, fetcher: Callable[..., FetchResult] = FETCH) -> dict[str, Any]:
    """Detecta vazamento de prefixo (anúncio fora do cone esperado).

    Para cada prefixo anunciado pelo ASN (até 50), verifica as origens
    vistas no BGP: um prefixo cuja origem é outro ASN, fora do cone de
    clientes do ASN investigado, é um candidato a vazamento (o ASN está
    anunciando um prefixo que não lhe pertence). A confirmação exige
    checar a política do ASN; aqui é só um indício.
    """
    number = _validate_asn(asn)
    all_prefixes = _announced_prefixes(number, fetcher)
    prefixes = all_prefixes[:_MAX_LEAK_PREFIXES]
    truncated = len(all_prefixes) > _MAX_LEAK_PREFIXES
    cone = asn_customer_cone(number, fetcher)
    cone_set = set(cone["cone"]) | {number}
    leaked: list[dict[str, Any]] = []
    checked = 0
    for item in prefixes:
        origins = _prefix_origins(item["prefix"], fetcher)
        checked += 1
        foreign = [origin for origin in origins if origin not in cone_set]
        if foreign:
            leaked.append({
                "prefix": item["prefix"],
                "origins": origins,
                "foreign_origins": foreign,
            })
    return {
        "asn": number,
        "checked_prefixes": checked,
        "truncated": truncated,
        "leaked": leaked,
        "leak_count": len(leaked),
        "has_leak": bool(leaked),
    }


def asn_path_diversity(prefix: Any, fetcher: Callable[..., FetchResult] = FETCH) -> dict[str, Any]:
    """Mede a diversidade de caminhos BGP para um prefixo (RIPEstat bgp-state).

    Conta caminhos distintos, o comprimento médio e os ASNs de primeiro
    salto: pouca diversidade (um só caminho ou um só vizinho) é um ponto
    único de falha para o prefixo.
    """
    network = _validate_prefix(prefix)
    text = str(network)
    data = _ripestat("bgp-state", {"resource": text}, fetcher)
    rows = data.get("bgp_state") or []
    paths: list[list[int]] = []
    seen: set[tuple[int, ...]] = set()
    first_hops: set[int] = set()
    lengths: list[int] = []
    for item in rows:
        if not isinstance(item, dict):
            continue
        raw_path = item.get("path") or []
        path: list[int] = []
        for hop in raw_path:
            try:
                path.append(_validate_asn(hop))
            except ValidationError:
                continue
        if not path:
            continue
        key = tuple(path)
        if key not in seen:
            seen.add(key)
            paths.append(path)
        first_hops.add(path[0])
        lengths.append(len(path))
    return {
        "prefix": text,
        "paths": paths,
        "path_count": len(paths),
        "unique_paths": len(seen),
        "first_hop_asns": sorted(first_hops),
        "first_hop_count": len(first_hops),
        "avg_path_length": (sum(lengths) / len(lengths)) if lengths else 0.0,
        "observations": len(rows),
    }


def _routing_history(prefix: str, fetcher: Callable[..., FetchResult]) -> list[dict[str, Any]]:
    """Eventos de roteamento de um prefixo (RIPEstat routing-history)."""
    data = _ripestat("routing-history", {"resource": prefix}, fetcher)
    raw = data.get("by_date", data.get("history", data.get("events", [])))
    events: list[dict[str, Any]] = []
    if isinstance(raw, dict):
        raw = [{"date": key, **value} if isinstance(value, dict) else {"date": key}
               for key, value in raw.items()]
    for item in raw or []:
        if not isinstance(item, dict):
            continue
        events.append({
            "date": str(item.get("date") or item.get("starttime") or ""),
            "announcements": int(item.get("announcements") or item.get("announced") or 0),
            "withdrawals": int(item.get("withdrawals") or item.get("withdrawn") or 0),
        })
    events.sort(key=lambda event: event["date"])
    return events


def asn_announcement_timeline(prefix: Any, fetcher: Callable[..., FetchResult] = FETCH) -> dict[str, Any]:
    """Monta a linha do tempo de anúncios e retiradas de um prefixo.

    Usa o routing-history do RIPEstat: por data, quantos anúncios e
    quantas retiradas foram observados, com totais e primeira/última
    data com atividade.
    """
    network = _validate_prefix(prefix)
    text = str(network)
    events = _routing_history(text, fetcher)
    total_ann = sum(event["announcements"] for event in events)
    total_wd = sum(event["withdrawals"] for event in events)
    return {
        "prefix": text,
        "events": events,
        "event_count": len(events),
        "total_announcements": total_ann,
        "total_withdrawals": total_wd,
        "first_seen": events[0]["date"] if events else None,
        "last_seen": events[-1]["date"] if events else None,
    }


def asn_withdrawal_detect(prefix: Any, fetcher: Callable[..., FetchResult] = FETCH) -> dict[str, Any]:
    """Detecta retiradas (withdrawals) de prefixo no routing-history."""
    network = _validate_prefix(prefix)
    text = str(network)
    events = _routing_history(text, fetcher)
    withdrawals = [event for event in events if event["withdrawals"] > 0]
    return {
        "prefix": text,
        "withdrawals": withdrawals,
        "withdrawal_events": len(withdrawals),
        "total_withdrawals": sum(event["withdrawals"] for event in withdrawals),
        "has_withdrawals": bool(withdrawals),
    }


def asn_new_prefix_detect(
    asn: Any, old_prefixes: Any, fetcher: Callable[..., FetchResult] = FETCH
) -> dict[str, Any]:
    """Detecta prefixos novos anunciados por um ASN.

    Compara os prefixos anunciados agora (RIPEstat) com uma lista
    anterior fornecida pelo operador (lista de strings CIDR) e devolve
    os novos, os removidos e os que permanecem.
    """
    number = _validate_asn(asn)
    if not isinstance(old_prefixes, (list, tuple, set)):
        raise ValidationError("old_prefixes deve ser uma lista de prefixos CIDR", field="old_prefixes")
    old: set[str] = set()
    for raw in old_prefixes:
        old.add(str(_validate_prefix(raw)))
    current = {item["prefix"] for item in _announced_prefixes(number, fetcher)}
    new = sorted(current - old)
    removed = sorted(old - current)
    return {
        "asn": number,
        "new_prefixes": new,
        "new_count": len(new),
        "removed_prefixes": removed,
        "removed_count": len(removed),
        "current": sorted(current),
        "current_count": len(current),
        "previous_count": len(old),
    }


# ---------------------------------------------------------------------------
# 22-25. Perfil de país, organização, irmãos e abuse


def asn_country_profile(asn: Any, fetcher: Callable[..., FetchResult] = FETCH) -> dict[str, Any]:
    """Traça o perfil de países dos prefixos de um ASN.

    Para cada prefixo anunciado (até 50), lê o atributo ``country`` do
    registro whois do RIPEstat e agrega a contagem por país. Prefixos
    sem país no whois caem em ``unknown``.
    """
    number = _validate_asn(asn)
    prefixes = _announced_prefixes(number, fetcher)[:_MAX_COUNTRY_PREFIXES]
    countries: dict[str, int] = {}
    unknown = 0
    for item in prefixes:
        data = _ripestat("whois", {"resource": item["prefix"]}, fetcher)
        country: str | None = None
        for record in data.get("records") or []:
            if not isinstance(record, dict):
                continue
            if str(record.get("key", "")).lower() == "country":
                value = str(record.get("value") or "").strip().upper()
                if value:
                    country = value
                    break
        if country:
            countries[country] = countries.get(country, 0) + 1
        else:
            unknown += 1
    total = len(prefixes)
    top = max(countries.items(), key=lambda pair: pair[1])[0] if countries else None
    return {
        "asn": number,
        "countries": dict(sorted(countries.items(), key=lambda pair: -pair[1])),
        "country_count": len(countries),
        "top_country": top,
        "unknown": unknown,
        "total_prefixes": total,
    }


def asn_organisation_link(asn: Any, fetcher: Callable[..., FetchResult] = FETCH) -> dict[str, Any]:
    """Liga um ASN à sua organização (RIPEstat/RDAP).

    Cruza o detentor informado pelo RIPEstat com as entidades do RDAP
    (só papéis organizacionais são preservados; dados pessoais de
    registrante são descartados).
    """
    number = _validate_asn(asn)
    info = asn_info_lookup(number, fetcher)
    rdap = _fetch_rdap_autnum(number, fetcher)
    entities: list[dict[str, Any]] = []
    organisation: str | None = None
    for entity in rdap.get("entities") or []:
        if not isinstance(entity, dict):
            continue
        roles = [str(role) for role in entity.get("roles") or [] if isinstance(role, str)]
        if not roles:
            continue
        name = _vcard_name(entity)
        if organisation is None and name and any(
            role in {"registrant", "administrative", "technical", "noc", "abuse"} for role in roles
        ):
            organisation = name
        entities.append({"roles": roles, "name": name, "handle": entity.get("handle")})
    return {
        "asn": number,
        "holder": info.get("holder"),
        "organisation": organisation or info.get("holder"),
        "rdap_handle": rdap.get("handle"),
        "rdap_name": rdap.get("name"),
        "entities": entities,
    }


def asn_sibling_asns(asn: Any, fetcher: Callable[..., FetchResult] = FETCH) -> dict[str, Any]:
    """Lista ASNs irmãos da mesma organização, segundo o PeeringDB.

    Resolve a rede do ASN, pega sua ``org_id`` e lista as demais redes
    dessa organização. Sem cadastro no PeeringDB, a lista vem vazia.
    """
    number = _validate_asn(asn)
    nets = _peeringdb(f"/net?asn={number}", fetcher)
    if not nets:
        return {"asn": number, "found": False, "organisation_id": None, "siblings": [], "count": 0}
    org_id = nets[0].get("org_id")
    siblings: list[int] = []
    if org_id is not None:
        for entry in _peeringdb(f"/net?org_id={org_id}", fetcher):
            raw = entry.get("asn")
            if isinstance(raw, int) and raw != number and raw not in siblings:
                siblings.append(raw)
    return {
        "asn": number,
        "found": True,
        "organisation_id": org_id,
        "organisation": nets[0].get("name"),
        "siblings": sorted(siblings),
        "count": len(siblings),
    }


def asn_abuse_contact(asn: Any, fetcher: Callable[..., FetchResult] = FETCH) -> dict[str, Any]:
    """Extrai o contato de abuse de um ASN via RDAP.

    Só o papel ``abuse`` é considerado: devolve os e-mails de abuse do
    vCard dessa entidade. Outros contatos (registrante, administrativo,
    técnico) são descartados, conforme a limitação LGPD do módulo.
    """
    number = _validate_asn(asn)
    rdap = _fetch_rdap_autnum(number, fetcher)
    emails: list[str] = []
    entities: list[dict[str, Any]] = []
    for entity in rdap.get("entities") or []:
        if not isinstance(entity, dict):
            continue
        roles = [str(role) for role in entity.get("roles") or [] if isinstance(role, str)]
        if "abuse" not in roles:
            continue
        found = _vcard_emails(entity)
        emails.extend(email for email in found if email not in emails)
        entities.append({"roles": roles, "name": _vcard_name(entity), "emails": found})
    return {
        "asn": number,
        "abuse_emails": emails,
        "abuse_email": emails[0] if emails else None,
        "found": bool(emails),
        "entities": entities,
    }


# ---------------------------------------------------------------------------
# 26-31. Reputação, nuvem, tier, IPv6 e sobreposição


def asn_reputation_hint(asn: Any) -> dict[str, Any]:
    """Heurística de reputação de ASN a partir de lista curada de ASNs com abuso conhecido.

    Função puramente offline: verifica se o ASN está numa lista curada
    de ASNs com relatos públicos recorrentes de abuso. O resultado é um
    indício (``listed``/``risk``), nunca um veredito — a lista pode
    estar desatualizada e não cobre ASNs fora dela.
    """
    number = _validate_asn(asn)
    entry = _KNOWN_ABUSE_ASNS.get(number)
    return {
        "asn": number,
        "listed": entry is not None,
        "risk": "high" if entry else "low",
        "org": entry["org"] if entry else None,
        "note": entry["note"] if entry else "ASN fora da lista curada de abuso conhecido",
        "source": "lista pública curada (pode estar desatualizada)",
    }


def asn_cloud_provider_map(asn: Any) -> dict[str, Any]:
    """Mapeia ASN para provedor de nuvem (tabela pública curada, offline)."""
    number = _validate_asn(asn)
    provider = _CLOUD_ASNS.get(number)
    return {
        "asn": number,
        "provider": provider,
        "known": provider is not None,
        "cloud": provider is not None,
    }


def asn_tier_classify(asn: Any, fetcher: Callable[..., FetchResult] = FETCH) -> dict[str, Any]:
    """Classifica o tier do ASN (Tier 1/2/3, eyeball, hosting).

    Heurística a partir de vizinhos BGP (RIPEstat asn-neighbours) e do
    tamanho do cone de clientes: Tier 1 não tem provedor de trânsito e
    tem cone grande; Tier 2 tem provedores e cone médio; Tier 3 tem cone
    pequeno. ASNs de nuvem mapeados viram ``hosting``/``cloud`` e ASNs
    com muitos vizinhos downstream e cone pequeno, ``eyeball``.
    """
    number = _validate_asn(asn)
    data = _ripestat("asn-neighbours", {"resource": f"AS{number}"}, fetcher)
    neighbours = data.get("neighbours") or []
    upstream = 0
    downstream = 0
    for item in neighbours:
        if not isinstance(item, dict):
            continue
        kind = str(item.get("type", "")).lower()
        if kind in {"left", "provider", "upstream"}:
            upstream += 1
        elif kind in {"right", "customer", "downstream", "peer"}:
            downstream += 1
    cone = asn_customer_cone(number, fetcher)
    cone_size = cone["cone_size"]
    cloud = _CLOUD_ASNS.get(number)
    if number in _TIER1_ASNS and upstream == 0:
        tier = "tier1"
        basis = "ASN na lista curada de Tier 1 e sem provedor de trânsito"
    elif cloud:
        tier = "hosting"
        basis = f"ASN mapeado para nuvem/hospedagem ({cloud})"
    elif upstream == 0 and cone_size >= 100:
        tier = "tier1"
        basis = "sem provedor de trânsito e cone de clientes grande"
    elif cone_size >= 20:
        tier = "tier2"
        basis = "cone de clientes médio e com provedor de trânsito"
    elif downstream >= 10 and cone_size < 20:
        tier = "eyeball"
        basis = "muitos vizinhos downstream e cone pequeno (provedor de acesso)"
    else:
        tier = "tier3"
        basis = "cone de clientes pequeno"
    return {
        "asn": number,
        "tier": tier,
        "basis": basis,
        "neighbour_count": len(neighbours),
        "upstream_count": upstream,
        "downstream_count": downstream,
        "cone_size": cone_size,
        "cloud_provider": cloud,
    }


def asn_ipv6_adoption(asn: Any, fetcher: Callable[..., FetchResult] = FETCH) -> dict[str, Any]:
    """Mede a adoção de IPv6 nos prefixos de um ASN (RIPEstat)."""
    number = _validate_asn(asn)
    prefixes = _announced_prefixes(number, fetcher)
    v4 = [item["prefix"] for item in prefixes if item["version"] == 4]
    v6 = [item["prefix"] for item in prefixes if item["version"] == 6]
    total = len(prefixes)
    return {
        "asn": number,
        "v4": len(v4),
        "v6": len(v6),
        "total": total,
        "ipv6_prefixes": v6,
        "ipv6_ratio": (len(v6) / total) if total else 0.0,
        "has_ipv6": bool(v6),
    }


def asn_prefix_overlap(
    asn_a: Any, asn_b: Any, fetcher: Callable[..., FetchResult] = FETCH
) -> dict[str, Any]:
    """Mede a sobreposição de prefixos entre dois ASNs.

    Compara os prefixos anunciados pelos dois ASNs: prefixos idênticos
    e pares onde um contém o outro (sobreposição parcial). Prefixos
    idênticos anunciados por dois ASNs são também um caso de MOAS.
    """
    number_a = _validate_asn(asn_a)
    number_b = _validate_asn(asn_b)
    if number_a == number_b:
        raise ValidationError("os dois ASNs devem ser diferentes", field="asn_b")
    prefixes_a = _announced_prefixes(number_a, fetcher)
    prefixes_b = _announced_prefixes(number_b, fetcher)
    set_a = {item["prefix"] for item in prefixes_a}
    set_b = {item["prefix"] for item in prefixes_b}
    common = sorted(set_a & set_b)
    overlapping: list[dict[str, str]] = []
    for item_a in prefixes_a:
        net_a = ipaddress.ip_network(item_a["prefix"])
        for item_b in prefixes_b:
            if item_a["prefix"] == item_b["prefix"]:
                continue
            net_b = ipaddress.ip_network(item_b["prefix"])
            if net_a.version != net_b.version:
                continue
            if net_a.subnet_of(net_b):
                overlapping.append({"prefix_a": item_a["prefix"], "prefix_b": item_b["prefix"], "relation": "a_within_b"})
            elif net_b.subnet_of(net_a):
                overlapping.append({"prefix_a": item_a["prefix"], "prefix_b": item_b["prefix"], "relation": "b_within_a"})
    return {
        "asn_a": number_a,
        "asn_b": number_b,
        "common": common,
        "common_count": len(common),
        "overlapping": overlapping,
        "overlap_count": len(common) + len(overlapping),
        "total_a": len(prefixes_a),
        "total_b": len(prefixes_b),
    }


def asn_prefix_origin_map(asn: Any, fetcher: Callable[..., FetchResult] = FETCH) -> dict[str, Any]:
    """Monta o mapa prefixo -> ASN de origem para os prefixos de um ASN.

    A origem é o próprio ASN investigado, conforme os prefixos
    anunciados no RIPEstat; o mapa serve para cruzar prefixos com
    outras fontes (RPKI, whois, BGP) sem nova consulta.
    """
    number = _validate_asn(asn)
    prefixes = _announced_prefixes(number, fetcher)
    origins = {item["prefix"]: number for item in prefixes}
    return {
        "asn": number,
        "origins": origins,
        "total": len(origins),
        "v4": sum(1 for item in prefixes if item["version"] == 4),
        "v6": sum(1 for item in prefixes if item["version"] == 6),
    }


__all__ = [
    "asn_info_lookup",
    "asn_prefix_list",
    "asn_prefix_count",
    "asn_customer_cone",
    "asn_customer_cone_size",
    "asn_peering_db_info",
    "asn_ixp_membership",
    "asn_routing_consistency",
    "asn_hijack_indicator",
    "asn_moas_detect",
    "asn_origin_change_detect",
    "asn_bogon_origin",
    "asn_rpki_status",
    "asn_roa_lookup",
    "asn_roa_coverage",
    "asn_rov_enforcement_hint",
    "asn_prefix_leak_detect",
    "asn_path_diversity",
    "asn_announcement_timeline",
    "asn_withdrawal_detect",
    "asn_new_prefix_detect",
    "asn_country_profile",
    "asn_organisation_link",
    "asn_sibling_asns",
    "asn_abuse_contact",
    "asn_reputation_hint",
    "asn_cloud_provider_map",
    "asn_tier_classify",
    "asn_ipv6_adoption",
    "asn_prefix_overlap",
    "asn_prefix_origin_map",
]
