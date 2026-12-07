"""Domínios e DNS (G4 da expansão OSINT do Garbeige).

Funções passivas sobre dados públicos de DNS e registro de domínios:
parse de SOA, cadeia DNSSEC, CNAME, classificação de TXT, detecção de
wildcard, glue de NS, idade e registrador via RDAP, análise de IPv6,
histórico na Wayback Machine e checagens do ápice da zona. As consultas
de rede usam DNS-over-HTTPS (Cloudflare), RDAP (rdap.org) e o CDX da
Wayback Machine, sempre através de ``garbage_intel.net.fetch``.

Limitação LGPD: só são usados dados de fontes públicas. Os registros
RDAP podem conter vCards de pessoas físicas (registrante, contato
administrativo e técnico); esses dados pessoais são descartados e nunca
retornam nas saídas — só papéis organizacionais (registrador, abuse,
revendedor, patrocinador) são preservados, e e-mails só do contato de
abuse. Nada aqui identifica pessoas, burla autenticação ou acessa dado
restrito.
"""

from __future__ import annotations

import ipaddress
import json
import re
import secrets
from datetime import date, datetime
from typing import Any, Callable
from urllib.parse import quote, urlencode

from .. import net
from ..errors import ValidationError
from ..net import FetchResult, NetworkError

FETCH: Callable[..., FetchResult] = net.fetch

DOH_URL = "https://cloudflare-dns.com/dns-query"
DOH_HOSTS = ("cloudflare-dns.com",)
RDAP_URL = "https://rdap.org"
RDAP_HOSTS = ("rdap.org",)
WAYBACK_CDX_URL = "https://web.archive.org/cdx/search/cdx"
WAYBACK_HOSTS = ("web.archive.org",)

DNS_TYPES = {
    "A": 1,
    "NS": 2,
    "CNAME": 5,
    "SOA": 6,
    "PTR": 12,
    "MX": 15,
    "TXT": 16,
    "AAAA": 28,
    "DS": 43,
    "DNSKEY": 48,
    "CAA": 257,
}

_MAX_CNAME_HOPS = 10
_MAX_WAYBACK_LIMIT = 1000

_LABEL_RE = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
_ORG_ROLES = {"registrar", "abuse", "reseller", "sponsor"}


def _validate_domain(value: Any) -> str:
    """Normaliza e valida um domínio; levanta ``ValidationError`` se inválido."""
    if not isinstance(value, str) or not value.strip():
        raise ValidationError("domínio vazio ou inválido", field="domain")
    domain = value.strip().rstrip(".").lower()
    if len(domain) > 253 or "." not in domain:
        raise ValidationError(f"domínio inválido: {value!r}", field="domain")
    try:
        ipaddress.ip_address(domain)
    except ValueError:
        pass
    else:
        raise ValidationError("esperava um domínio, não um endereço IP", field="domain")
    for label in domain.split("."):
        if not _LABEL_RE.fullmatch(label):
            raise ValidationError(f"domínio inválido: {value!r}", field="domain")
    return domain


def _fetch_json(
    url: str,
    hosts: tuple[str, ...],
    fetcher: Callable[..., FetchResult],
    *,
    headers: dict[str, str] | None = None,
    max_bytes: int = 2 * 1024 * 1024,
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


def _doh(name: str, record_type: str, fetcher: Callable[..., FetchResult]) -> dict[str, Any]:
    """Consulta DoH (formato dns-json) e devolve o corpo decodificado."""
    url = f"{DOH_URL}?name={quote(name, safe='')}&type={record_type}"
    data = _fetch_json(
        url,
        DOH_HOSTS,
        fetcher,
        headers={"Accept": "application/dns-json"},
    )
    if data is None:
        return {}
    if not isinstance(data, dict):
        raise NetworkError("o resolvedor DoH retornou uma resposta inválida")
    return data


def _answers(data: dict[str, Any], record_type: str) -> list[str]:
    """Extrai os valores ``data`` das respostas DoH do tipo pedido."""
    wanted = DNS_TYPES[record_type]
    return [
        str(item.get("data", "")).strip().rstrip(".")
        for item in data.get("Answer") or []
        if isinstance(item, dict) and item.get("type") == wanted and str(item.get("data", "")).strip()
    ]


def _doh_answers(name: str, record_type: str, fetcher: Callable[..., FetchResult]) -> list[str]:
    """Atalho: consulta DoH e devolve só os valores do tipo pedido."""
    return _answers(_doh(name, record_type, fetcher), record_type)


def _parse_rdap_date(value: Any) -> str | None:
    """Normaliza uma data de evento RDAP para ``AAAA-MM-DD`` (ou ``None``)."""
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return text[:10] if re.fullmatch(r"\d{4}-\d{2}-\d{2}.*", text) else None
    return parsed.date().isoformat()


def _fetch_rdap(domain: str, fetcher: Callable[..., FetchResult]) -> dict[str, Any]:
    """Busca o objeto RDAP do domínio (subindo para o domínio pai se preciso)."""
    labels = domain.split(".")
    data: Any = None
    while data is None and len(labels) >= 2:
        candidate = ".".join(labels)
        data = _fetch_json(
            f"{RDAP_URL}/domain/{quote(candidate)}",
            RDAP_HOSTS,
            fetcher,
            headers={"Accept": "application/rdap+json, application/json"},
        )
        labels = labels[1:]
    if not isinstance(data, dict):
        raise ValidationError(f"domínio não encontrado no RDAP: {domain}", field="domain")
    return data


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


# ---------------------------------------------------------------------------
# 1. SOA


def parse_soa(record: str | dict[str, Any]) -> dict[str, Any]:
    """Faz o parse de um registro SOA e analisa o serial.

    Aceita a string do registro (``mname rname serial refresh retry expire
    minimum``) ou um dicionário com essas chaves (também aceita
    ``primary_ns``/``responsible`` e uma chave ``data`` com a string).
    Quando o serial segue o formato de data ``AAAAMMDDnn``, ``serial_date``
    traz a data (``AAAA-MM-DD``) e ``serial_format`` é ``"date"``; senão o
    serial é sequencial e ``serial_date`` é ``None``.
    """
    if isinstance(record, dict):
        fields: dict[str, Any] = dict(record)
        if isinstance(fields.get("data"), str):
            return parse_soa(fields["data"])
        mname = fields.get("mname") or fields.get("primary_ns") or fields.get("primary")
        rname = fields.get("rname") or fields.get("responsible")
        values = [mname, rname, fields.get("serial"), fields.get("refresh"),
                  fields.get("retry"), fields.get("expire"), fields.get("minimum")]
        if any(value in (None, "") for value in values):
            raise ValidationError("registro SOA incompleto: faltam campos", field="record")
        parts = [str(value).strip() for value in values]
    elif isinstance(record, str):
        parts = record.strip().split()
        if len(parts) < 7:
            raise ValidationError(
                "registro SOA inválido: esperava 7 campos "
                "(mname rname serial refresh retry expire minimum)",
                field="record",
            )
        parts = parts[:7]
    else:
        raise ValidationError("registro SOA deve ser str ou dict", field="record")
    mname, rname = parts[0].rstrip("."), parts[1].rstrip(".")
    if not mname or not rname:
        raise ValidationError("registro SOA inválido: mname/rname vazios", field="record")
    try:
        serial = int(parts[2])
        refresh, retry, expire, minimum = (int(part) for part in parts[3:7])
    except ValueError as exc:
        raise ValidationError("registro SOA inválido: campos numéricos esperados", field="record") from exc
    if serial < 0 or refresh < 0 or retry < 0 or expire < 0 or minimum < 0:
        raise ValidationError("registro SOA inválido: valores negativos", field="record")
    serial_text = str(serial)
    serial_date: str | None = None
    serial_format = "sequential"
    if re.fullmatch(r"\d{10}", serial_text):
        year, month, day = int(serial_text[:4]), int(serial_text[4:6]), int(serial_text[6:8])
        try:
            serial_date = date(year, month, day).isoformat()
        except ValueError:
            serial_date = None
        else:
            serial_format = "date"
    return {
        "mname": mname,
        "rname": rname,
        "serial": serial,
        "serial_date": serial_date,
        "serial_format": serial_format,
        "refresh": refresh,
        "retry": retry,
        "expire": expire,
        "minimum": minimum,
    }


# ---------------------------------------------------------------------------
# 2. DNSSEC


def dnssec_chain_status(domain: str, fetcher: Callable[..., FetchResult] = FETCH) -> dict[str, Any]:
    """Verifica a cadeia DNSSEC de um domínio via DoH (DS + DNSKEY).

    Devolve os registros DS (delegação assinada no pai) e DNSKEY (chaves
    da zona) e se a cadeia está presente (DS e DNSKEY publicados). A
    ausência de um dos dois significa que a cadeia de confiança não pode
    ser completada a partir dos dados públicos.
    """
    domain = _validate_domain(domain)
    ds_records: list[dict[str, Any]] = []
    for answer in _doh_answers(domain, "DS", fetcher):
        parts = answer.split()
        if len(parts) >= 4 and parts[0].isdigit():
            ds_records.append({
                "key_tag": int(parts[0]),
                "algorithm": int(parts[1]) if parts[1].isdigit() else parts[1],
                "digest_type": int(parts[2]) if parts[2].isdigit() else parts[2],
                "digest": parts[3].lower(),
            })
    dnskey_records: list[dict[str, Any]] = []
    for answer in _doh_answers(domain, "DNSKEY", fetcher):
        parts = answer.split()
        if len(parts) >= 4 and parts[0].isdigit():
            flags = int(parts[0])
            dnskey_records.append({
                "flags": flags,
                "role": "KSK" if flags & 257 == 257 else ("ZSK" if flags & 256 else "unknown"),
                "protocol": int(parts[1]) if parts[1].isdigit() else parts[1],
                "algorithm": int(parts[2]) if parts[2].isdigit() else parts[2],
                "public_key": parts[3],
            })
    return {
        "domain": domain,
        "ds": ds_records,
        "dnskey": dnskey_records,
        "chain_present": bool(ds_records and dnskey_records),
        "signed": bool(ds_records and dnskey_records),
    }


# ---------------------------------------------------------------------------
# 3. CNAME


def cname_chain(domain: str, fetcher: Callable[..., FetchResult] = FETCH) -> list[str]:
    """Resolve a cadeia CNAME completa de um domínio via DoH.

    Segue cada alvo até um nome sem CNAME (ou até 10 saltos). Um laço
    interrompe a cadeia antes de repetir um nome. Sem CNAME, devolve
    uma lista vazia.
    """
    domain = _validate_domain(domain)
    chain: list[str] = []
    seen: set[str] = set()
    current = domain
    for _ in range(_MAX_CNAME_HOPS):
        targets = _doh_answers(current, "CNAME", fetcher)
        if not targets:
            break
        target = targets[0]
        if target in seen:
            break
        seen.add(target)
        chain.append(target)
        current = target
    return chain


# ---------------------------------------------------------------------------
# 4. TXT


_TXT_KINDS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("spf", re.compile(r"^v=spf1\b", re.IGNORECASE)),
    ("dmarc", re.compile(r"^v=dmarc1\b", re.IGNORECASE)),
    ("dkim", re.compile(r"^(v=dkim1|k=rsa)\b", re.IGNORECASE)),
    ("verification-google", re.compile(r"google-site-verification=", re.IGNORECASE)),
    ("verification-microsoft", re.compile(r"(ms=|microsoft-domain-verification=)", re.IGNORECASE)),
    ("verification-facebook", re.compile(r"facebook-domain-verification=", re.IGNORECASE)),
    ("verification-apple", re.compile(r"apple-domain-verification=", re.IGNORECASE)),
    ("verification-atlassian", re.compile(r"atlassian-domain-verification=", re.IGNORECASE)),
    ("verification-zoho", re.compile(r"zoho-verification=", re.IGNORECASE)),
    ("verification", re.compile(r"verif", re.IGNORECASE)),
)


def txt_classify(records: list[str]) -> list[dict[str, str]]:
    """Classifica registros TXT (SPF, DMARC, DKIM, verificações de posse...).

    Cada item devolve ``{"record": <texto original sem aspas>, "kind": ...}``,
    onde ``kind`` é ``spf``, ``dmarc``, ``dkim``, ``verification-<serviço>``,
    ``verification`` genérico ou ``other``.
    """
    if not isinstance(records, list):
        raise ValidationError("records deve ser uma lista de strings", field="records")
    classified: list[dict[str, str]] = []
    for record in records:
        if not isinstance(record, str):
            raise ValidationError("cada registro TXT deve ser uma string", field="records")
        text = record.strip().strip('"')
        kind = next((name for name, pattern in _TXT_KINDS if pattern.search(text)), "other")
        classified.append({"record": text, "kind": kind})
    return classified


# ---------------------------------------------------------------------------
# 5. Wildcard


def dns_wildcard_detect(domain: str, fetcher: Callable[..., FetchResult] = FETCH) -> dict[str, Any]:
    """Detecta wildcard DNS consultando um rótulo aleatório via DoH.

    Um nome inventado (``gbg-<hex>.<domínio>``) que resolve em A/AAAA
    prova que a zona responde a qualquer nome; com wildcard, "o
    subdomínio resolve" não prova que o serviço exista.
    """
    domain = _validate_domain(domain)
    probe = f"gbg-{secrets.token_hex(6)}.{domain}"
    addresses: list[str] = []
    for record_type in ("A", "AAAA"):
        addresses += _doh_answers(probe, record_type, fetcher)
    addresses = list(dict.fromkeys(addresses))
    return {
        "domain": domain,
        "wildcard": bool(addresses),
        "probe": probe,
        "addresses": addresses,
        "evidence": {"probe": probe, "addresses": addresses},
    }


# ---------------------------------------------------------------------------
# 6. NS + glue


def ns_glue_analysis(domain: str, fetcher: Callable[..., FetchResult] = FETCH) -> dict[str, Any]:
    """Analisa os NS de um domínio, seus glue records e a rede de cada um.

    Para cada nameserver, busca A/AAAA (glue). ``networks`` lista as redes
    distintas dos NS (``/24`` para IPv4, ``/48`` para IPv6): pouca
    diversidade de rede é um ponto único de falha. NS sem endereço são
    listados em ``glue_missing``.
    """
    domain = _validate_domain(domain)
    nameservers = _doh_answers(domain, "NS", fetcher)
    glue: dict[str, list[str]] = {}
    networks: set[str] = set()
    glue_missing: list[str] = []
    for ns in nameservers:
        addresses: list[str] = []
        for record_type in ("A", "AAAA"):
            addresses += _doh_answers(ns, record_type, fetcher)
        addresses = list(dict.fromkeys(addresses))
        glue[ns] = addresses
        if not addresses:
            glue_missing.append(ns)
        for address in addresses:
            try:
                parsed = ipaddress.ip_address(address)
            except ValueError:
                continue
            prefix = 24 if isinstance(parsed, ipaddress.IPv4Address) else 48
            networks.add(str(ipaddress.ip_network(f"{address}/{prefix}", strict=False)))
    in_bailiwick = [ns for ns in nameservers if ns == domain or ns.endswith("." + domain)]
    return {
        "domain": domain,
        "nameservers": nameservers,
        "glue": glue,
        "networks": sorted(networks),
        "network_count": len(networks),
        "glue_missing": glue_missing,
        "in_bailiwick": in_bailiwick,
        "out_of_bailiwick": [ns for ns in nameservers if ns not in in_bailiwick],
    }


# ---------------------------------------------------------------------------
# 7 e 8. RDAP


def domain_age_from_rdap(domain: str, fetcher: Callable[..., FetchResult] = FETCH) -> dict[str, Any]:
    """Idade do domínio a partir dos eventos RDAP (criação/atualização/expiração).

    ``age_days`` é contado da data de criação até hoje; sem evento de
    registro, é ``None``.
    """
    domain = _validate_domain(domain)
    data = _fetch_rdap(domain, fetcher)
    dates: dict[str, str | None] = {"created": None, "updated": None, "expires": None}
    action_map = {"registration": "created", "last changed": "updated", "expiration": "expires"}
    for event in data.get("events") or []:
        if not isinstance(event, dict):
            continue
        key = action_map.get(str(event.get("eventAction") or "").lower())
        if key and dates[key] is None:
            dates[key] = _parse_rdap_date(event.get("eventDate"))
    age_days: int | None = None
    if dates["created"]:
        try:
            created = date.fromisoformat(dates["created"])
        except ValueError:
            created = None
        if created is not None:
            age_days = (date.today() - created).days
    return {
        "domain": str(data.get("ldhName") or domain).lower().rstrip("."),
        "created": dates["created"],
        "updated": dates["updated"],
        "expires": dates["expires"],
        "age_days": age_days,
        "status": [str(item) for item in data.get("status") or [] if isinstance(item, str)],
    }


def registrar_profile(domain: str, fetcher: Callable[..., FetchResult] = FETCH) -> dict[str, Any]:
    """Registrador e contato de abuse de um domínio via RDAP.

    Só papéis organizacionais são preservados (registrador, abuse,
    revendedor, patrocinador); vCards de registrante e contatos
    administrativo/técnico são descartados, e só e-mails de abuse são
    devolvidos.
    """
    domain = _validate_domain(domain)
    data = _fetch_rdap(domain, fetcher)
    entities: list[dict[str, Any]] = []
    registrar: str | None = None
    abuse_email: str | None = None
    for entity in data.get("entities") or []:
        if not isinstance(entity, dict):
            continue
        roles = sorted({role for role in entity.get("roles") or [] if isinstance(role, str)} & _ORG_ROLES)
        if not roles:
            continue
        name = _vcard_name(entity)
        emails = _vcard_emails(entity) if "abuse" in roles else []
        if registrar is None and "registrar" in roles and name:
            registrar = name
        if abuse_email is None and emails:
            abuse_email = emails[0]
        entities.append({"roles": roles, "name": name, "emails": emails})
    return {
        "domain": str(data.get("ldhName") or domain).lower().rstrip("."),
        "registrar": registrar,
        "abuse_email": abuse_email,
        "entities": entities,
        "handle": data.get("handle"),
    }


# ---------------------------------------------------------------------------
# 9. IPv6


def _ipv6_scope(address: ipaddress.IPv6Address) -> str:
    """Classifica o alcance de um endereço IPv6."""
    if address.is_loopback:
        return "loopback"
    if address.is_link_local:
        return "link-local"
    if address.is_multicast:
        return "multicast"
    if address.is_unspecified:
        return "unspecified"
    if address.is_global:
        return "global"
    if address.is_private:
        return "private"
    if address.is_reserved:
        return "reserved"
    return "global"


def ipv6_analysis(domain: str, fetcher: Callable[..., FetchResult] = FETCH) -> list[dict[str, Any]]:
    """Analisa os endereços AAAA de um domínio: prefixo e alcance de cada um.

    Cada item traz o endereço, sua forma expandida, o prefixo ``/64`` da
    sub-rede e o alcance (``global``, ``private``, ``link-local`` etc.).
    Sem AAAA, devolve uma lista vazia.
    """
    domain = _validate_domain(domain)
    results: list[dict[str, Any]] = []
    for answer in _doh_answers(domain, "AAAA", fetcher):
        try:
            parsed = ipaddress.IPv6Address(answer)
        except ValueError:
            continue
        results.append({
            "address": parsed.compressed,
            "expanded": parsed.exploded,
            "prefix": str(ipaddress.IPv6Network(f"{answer}/64", strict=False)),
            "scope": _ipv6_scope(parsed),
            "global": bool(parsed.is_global),
        })
    return results


# ---------------------------------------------------------------------------
# 10. Histórico na Wayback Machine


def dns_history_wayback(
    domain: str,
    fetcher: Callable[..., FetchResult] = FETCH,
    limit: int = 200,
) -> list[dict[str, Any]]:
    """Lista capturas da Wayback Machine para URLs do domínio (API CDX).

    Devolve ``{"url", "timestamp", "status"}`` por captura distinta
    (``collapse=digest``), ordenadas por timestamp. Sem capturas, devolve
    uma lista vazia.
    """
    domain = _validate_domain(domain)
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= _MAX_WAYBACK_LIMIT:
        raise ValidationError("limit deve ser um inteiro entre 1 e 1000", field="limit")
    query = urlencode({
        "url": f"{domain}/*",
        "output": "json",
        "fl": "timestamp,original,statuscode",
        "collapse": "digest",
        "limit": str(limit),
    })
    data = _fetch_json(f"{WAYBACK_CDX_URL}?{query}", WAYBACK_HOSTS, fetcher, timeout=30.0)
    if not isinstance(data, list) or len(data) < 2 or not isinstance(data[0], list):
        return []
    header = [str(item) for item in data[0]]
    captures: list[dict[str, Any]] = []
    for row in data[1:]:
        if not isinstance(row, list) or len(row) != len(header):
            continue
        item = dict(zip(header, row))
        status_raw = str(item.get("statuscode") or "")
        captures.append({
            "url": str(item.get("original") or ""),
            "timestamp": str(item.get("timestamp") or ""),
            "status": int(status_raw) if status_raw.isdigit() else None,
        })
    captures.sort(key=lambda item: item["timestamp"])
    return captures


# ---------------------------------------------------------------------------
# 11. Ápice da zona


def zone_apex_checks(domain: str, fetcher: Callable[..., FetchResult] = FETCH) -> dict[str, list[str]]:
    """Checagens consolidadas do ápice da zona: A, AAAA, NS, SOA, MX e CAA."""
    domain = _validate_domain(domain)
    return {
        record_type: _doh_answers(domain, record_type, fetcher)
        for record_type in ("A", "AAAA", "NS", "SOA", "MX", "CAA")
    }


__all__ = [
    "parse_soa",
    "dnssec_chain_status",
    "cname_chain",
    "txt_classify",
    "dns_wildcard_detect",
    "ns_glue_analysis",
    "domain_age_from_rdap",
    "registrar_profile",
    "ipv6_analysis",
    "dns_history_wayback",
    "zone_apex_checks",
]
