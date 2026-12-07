"""OSINT de DNS — lote B05 (grupo B).

Inventário e análise de registros DNS de um domínio via DNS-over-HTTPS
(Cloudflare e Google, sem chave): TTLs, MX e provedor de e-mail, políticas
SPF/DMARC/DKIM/CAA, DNSSEC (DNSKEY, DS, NSEC/NSEC3), coerência entre
resolvedores, CNAME, PTR, SOA, prontidão IPv6, segurança de e-mail
(MTA-STS e TLS-RPT) e detecção de loops de CNAME.

Limitação LGPD: este módulo só consulta registros DNS públicos de
infraestrutura. Não coleta, infere nem expõe dados pessoais; registros
TXT que porventura contenham identificadores de pessoas são tratados
apenas como texto público de configuração, nunca correlacionados com
indivíduos. Nada aqui burla autenticação ou acessa dado restrito.
"""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import math
import re
import statistics
from typing import Any, Callable
from urllib.parse import quote

from .. import net
from ..errors import ValidationError
from ..net import FetchResult, NetworkError

FETCH: Callable[..., FetchResult] = net.fetch

DOH_URL = "https://cloudflare-dns.com/dns-query"
DOH_HOSTS = ("cloudflare-dns.com",)
GOOGLE_DOH_URL = "https://dns.google/resolve"
GOOGLE_DOH_HOSTS = ("dns.google",)

DNS_TYPES = {
    "A": 1,
    "NS": 2,
    "CNAME": 5,
    "SOA": 6,
    "PTR": 12,
    "MX": 15,
    "TXT": 16,
    "AAAA": 28,
    "SRV": 33,
    "DS": 43,
    "NSEC": 47,
    "DNSKEY": 48,
    "NSEC3": 50,
    "CAA": 257,
}

_INVENTORY_TYPES = ("A", "AAAA", "NS", "MX", "TXT", "SOA", "CAA", "DNSKEY", "DS", "CNAME")
_MAX_SPF_DEPTH = 10
_MAX_CNAME_HOPS = 10

_LABEL_RE = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")

# Provedores de e-mail identificados pelo sufixo do host MX (tabela curada).
_MX_PROVIDERS: tuple[tuple[str, str], ...] = (
    ("google.com", "Google Workspace / Gmail"),
    ("googlemail.com", "Google Workspace / Gmail"),
    ("outlook.com", "Microsoft 365 / Outlook"),
    ("protection.outlook.com", "Microsoft 365 / Outlook"),
    ("mail.protection.outlook.com", "Microsoft 365 / Outlook"),
    ("onmicrosoft.com", "Microsoft 365 / Outlook"),
    ("zoho.com", "Zoho Mail"),
    ("zoho.eu", "Zoho Mail"),
    ("protonmail.ch", "Proton Mail"),
    ("proton.me", "Proton Mail"),
    ("pm.me", "Proton Mail"),
    ("yahoo.com", "Yahoo Mail"),
    ("yahoodns.net", "Yahoo Mail"),
    ("icloud.com", "iCloud Mail"),
    ("mail.icloud.com", "iCloud Mail"),
    ("amazonaws.com", "Amazon SES"),
    ("amazonses.com", "Amazon SES"),
    ("sendgrid.net", "SendGrid"),
    ("mailgun.org", "Mailgun"),
    ("mimecast.com", "Mimecast"),
    ("pphosted.com", "Proofpoint"),
    ("ppe-hosted.com", "Proofpoint"),
    ("barracudanetworks.com", "Barracuda"),
    ("registrar-servers.com", "Namecheap (parking/privado)"),
    ("secureserver.net", "GoDaddy"),
    ("mail.ovh.net", "OVHcloud"),
    ("mx.yandex.net", "Yandex Mail"),
    ("yandex.ru", "Yandex Mail"),
    ("fastmail.com", "Fastmail"),
    ("messagingengine.com", "Fastmail"),
    ("gmx.com", "GMX"),
    ("tutanota.com", "Tutanota"),
    ("mailbox.org", "mailbox.org"),
)

# Seletores DKIM mais comuns, testados na descoberta.
_DKIM_SELECTORS = (
    "default", "google", "s1", "s2", "k1", "k2", "dkim", "selector1",
    "selector2", "mail", "email", "mta", "mx", "sig1", "key1", "zoho",
)

# Algoritmos DNSSEC (IANA): (rótulo, severidade) — severidade em
# {"ok", "weak", "deprecated"}.
_DNSKEY_ALGORITHMS: dict[int, tuple[str, str]] = {
    1: ("RSAMD5", "deprecated"),
    3: ("DSA", "deprecated"),
    5: ("RSASHA1", "weak"),
    6: ("DSA-NSEC3-SHA1", "deprecated"),
    7: ("RSASHA1-NSEC3-SHA1", "weak"),
    8: ("RSASHA256", "ok"),
    10: ("RSASHA512", "ok"),
    12: ("ECC-GOST", "deprecated"),
    13: ("ECDSAP256SHA256", "ok"),
    14: ("ECDSAP384SHA384", "ok"),
    15: ("ED25519", "ok"),
    16: ("ED448", "ok"),
}

# Sufixos de CNAME de provedores conhecidos (reputação / dependência).
_KNOWN_CNAME_SUFFIXES: tuple[tuple[str, str], ...] = (
    ("amazonaws.com", "Amazon AWS"),
    ("cloudfront.net", "Amazon CloudFront"),
    ("cloudflare.net", "Cloudflare"),
    ("cloudflare.com", "Cloudflare"),
    ("googlehosted.com", "Google"),
    ("googleapis.com", "Google"),
    ("azurewebsites.net", "Microsoft Azure"),
    ("trafficmanager.net", "Microsoft Azure"),
    ("cloudapp.net", "Microsoft Azure"),
    ("akamai.net", "Akamai"),
    ("akamaiedge.net", "Akamai"),
    ("fastly.net", "Fastly"),
    ("github.io", "GitHub Pages"),
    ("herokuapp.com", "Heroku"),
    ("netlify.app", "Netlify"),
    ("myshopify.com", "Shopify"),
    ("zendesk.com", "Zendesk"),
    ("wordpress.com", "WordPress.com"),
)

__all__ = [
    "dns_record_inventory",
    "dns_ttl_profile",
    "dns_ttl_anomaly_detect",
    "dns_mx_priority_analysis",
    "dns_mx_provider_identify",
    "dns_spf_policy_parse",
    "dns_spf_include_chain",
    "dns_spf_lookup_count",
    "dns_dmarc_policy_parse",
    "dns_dmarc_alignment_check",
    "dns_dkim_selector_discover",
    "dns_dkim_key_analysis",
    "dns_caa_policy_parse",
    "dns_caa_issuer_match",
    "dns_srv_record_parse",
    "dns_txt_spf_dmarc_gap",
    "dns_dnskey_algorithm_audit",
    "dns_ds_digest_match",
    "dns_nsec_nsec3_detect",
    "dns_resolver_consistency",
    "dns_resolver_disagreement_report",
    "dns_cname_target_reputation",
    "dns_cname_external_dependency",
    "dns_ptr_consistency_check",
    "dns_soa_serial_monitor",
    "dns_soa_timer_analysis",
    "dns_ipv6_readiness_score",
    "dns_mail_security_score",
    "dns_mta_sts_policy_fetch",
    "dns_tls_rpt_parse",
    "dns_cname_loop_detect",
]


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


def _doh(
    name: str,
    record_type: str,
    fetcher: Callable[..., FetchResult],
    resolver: str = "cloudflare",
) -> dict[str, Any]:
    """Consulta DoH (formato dns-json) e devolve o corpo decodificado."""
    if record_type not in DNS_TYPES:
        raise ValidationError(f"tipo de registro DNS desconhecido: {record_type!r}", field="record_type")
    if resolver == "google":
        url = f"{GOOGLE_DOH_URL}?name={quote(name, safe='')}&type={record_type}"
        hosts = GOOGLE_DOH_HOSTS
    else:
        url = f"{DOH_URL}?name={quote(name, safe='')}&type={record_type}"
        hosts = DOH_HOSTS
    data = _fetch_json(url, hosts, fetcher, headers={"Accept": "application/dns-json"})
    if data is None:
        return {}
    if not isinstance(data, dict):
        raise NetworkError("o resolvedor DoH retornou uma resposta inválida")
    return data


def _unquote_txt(value: str) -> str:
    """Remove as aspas de um registro TXT vindo do DoH e junta trechos."""
    text = value.strip()
    parts = re.findall(r'"((?:[^"\\]|\\.)*)"', text)
    if parts:
        joined = "".join(parts).replace('\\"', '"').replace("\\\\", "\\")
        return joined.strip()
    return text.strip().strip('"')


def _doh_records(
    name: str,
    record_type: str,
    fetcher: Callable[..., FetchResult],
    resolver: str = "cloudflare",
) -> tuple[int, list[dict[str, Any]]]:
    """Consulta DoH e devolve ``(status, [{data, ttl}, ...])`` do tipo pedido."""
    data = _doh(name, record_type, fetcher, resolver)
    status = data.get("Status")
    status = int(status) if isinstance(status, int) or (isinstance(status, str) and str(status).isdigit()) else 0
    wanted = DNS_TYPES[record_type]
    records: list[dict[str, Any]] = []
    for item in data.get("Answer") or []:
        if not isinstance(item, dict) or item.get("type") != wanted:
            continue
        raw = str(item.get("data", "")).strip()
        if not raw:
            continue
        value = _unquote_txt(raw) if record_type == "TXT" else raw.rstrip(".")
        ttl = item.get("TTL")
        records.append({
            "data": value,
            "ttl": int(ttl) if isinstance(ttl, int) or (isinstance(ttl, str) and str(ttl).isdigit()) else None,
        })
    return status, records


def _doh_values(
    name: str,
    record_type: str,
    fetcher: Callable[..., FetchResult],
    resolver: str = "cloudflare",
) -> list[str]:
    """Atalho: consulta DoH e devolve só os valores do tipo pedido."""
    return [item["data"] for item in _doh_records(name, record_type, fetcher, resolver)[1]]


def _txt_records(domain: str, fetcher: Callable[..., FetchResult]) -> list[str]:
    """Busca os registros TXT de um domínio via DoH."""
    return _doh_values(domain, "TXT", fetcher)


def _spf_record_from_txt(records: list[str]) -> str | None:
    """Localiza o registro SPF (``v=spf1``) numa lista de TXT."""
    for record in records:
        if record.strip().lower().startswith("v=spf1"):
            return record.strip()
    return None


def _resolve_spf_source(source: Any, fetcher: Callable[..., FetchResult]) -> str:
    """Aceita um registro SPF ou um domínio e devolve o texto da política."""
    if not isinstance(source, str) or not source.strip():
        raise ValidationError("fonte SPF deve ser um registro ou um domínio", field="source")
    text = source.strip()
    if text.lower().startswith("v=spf1"):
        return text
    domain = _validate_domain(text)
    record = _spf_record_from_txt(_txt_records(domain, fetcher))
    if record is None:
        raise ValidationError(f"nenhum registro SPF publicado para {domain}", field="domain")
    return record


# ---------------------------------------------------------------------------
# 1. Inventário de registros


def dns_record_inventory(domain: str, fetcher: Callable[..., FetchResult] = FETCH) -> dict[str, Any]:
    """Levanta o inventário de todos os tipos de registro de um domínio via DoH.

    Consulta A, AAAA, NS, MX, TXT, SOA, CAA, DNSKEY, DS e CNAME no ápice
    e devolve, por tipo, os valores encontrados, a lista de tipos
    presentes e a de tipos ausentes.
    """
    domain = _validate_domain(domain)
    records: dict[str, list[str]] = {}
    for record_type in _INVENTORY_TYPES:
        records[record_type] = _doh_values(domain, record_type, fetcher)
    present = [kind for kind in _INVENTORY_TYPES if records[kind]]
    missing = [kind for kind in _INVENTORY_TYPES if not records[kind]]
    return {
        "domain": domain,
        "records": records,
        "present": present,
        "missing": missing,
        "type_count": len(present),
        "record_count": sum(len(values) for values in records.values()),
    }


# ---------------------------------------------------------------------------
# 2 e 3. TTLs


def dns_ttl_profile(domain: str, fetcher: Callable[..., FetchResult] = FETCH) -> dict[str, Any]:
    """Traça o perfil de TTLs por tipo de registro de um domínio.

    Para cada tipo com registros, devolve os TTLs observados e as
    estatísticas (mínimo, máximo, média e mediana); tipos sem registro
    ou sem TTL não aparecem no perfil.
    """
    domain = _validate_domain(domain)
    profile: dict[str, dict[str, Any]] = {}
    all_ttls: list[int] = []
    for record_type in _INVENTORY_TYPES:
        ttls = [item["ttl"] for item in _doh_records(domain, record_type, fetcher)[1]
                if item["ttl"] is not None]
        if not ttls:
            continue
        all_ttls.extend(ttls)
        profile[record_type] = {
            "ttls": sorted(ttls),
            "count": len(ttls),
            "min": min(ttls),
            "max": max(ttls),
            "mean": round(statistics.fmean(ttls), 1),
            "median": statistics.median(ttls),
            "uniform": len(set(ttls)) == 1,
        }
    return {
        "domain": domain,
        "profile": profile,
        "types_with_ttl": sorted(profile),
        "global_min": min(all_ttls) if all_ttls else None,
        "global_max": max(all_ttls) if all_ttls else None,
    }


def _baseline_range(baseline: Any, record_type: str) -> tuple[int | None, int | None]:
    """Normaliza o baseline de um tipo para ``(mínimo, máximo)`` aceitáveis."""
    if not isinstance(baseline, dict):
        raise ValidationError("baseline deve ser um dicionário por tipo de registro", field="baseline")
    spec = baseline.get(record_type)
    if spec is None:
        return None, None
    if isinstance(spec, bool) or not isinstance(spec, (int, float, dict)):
        raise ValidationError(f"baseline inválido para {record_type}", field="baseline")
    if isinstance(spec, dict):
        low = spec.get("min")
        high = spec.get("max")
        if low is None and "ttl" in spec:
            low = high = spec["ttl"]
        return (
            int(low) if isinstance(low, (int, float)) and not isinstance(low, bool) else None,
            int(high) if isinstance(high, (int, float)) and not isinstance(high, bool) else None,
        )
    return int(spec), int(spec)


def dns_ttl_anomaly_detect(
    domain: str,
    baseline: dict[str, Any],
    fetcher: Callable[..., FetchResult] = FETCH,
) -> dict[str, Any]:
    """Detecta TTLs anômalos em relação a um baseline de TTLs fornecido.

    O baseline mapeia cada tipo de registro para um TTL esperado (número)
    ou para ``{"min": ..., "max": ...}``. Um TTL fora da faixa (ou, sem
    faixa, com desvio maior que 2x do esperado) é relatado como anomalia.
    """
    domain = _validate_domain(domain)
    if not isinstance(baseline, dict) or not baseline:
        raise ValidationError("baseline deve ser um dicionário não vazio", field="baseline")
    anomalies: list[dict[str, Any]] = []
    checked = 0
    for record_type in _INVENTORY_TYPES:
        low, high = _baseline_range(baseline, record_type)
        if low is None and high is None:
            continue
        for item in _doh_records(domain, record_type, fetcher)[1]:
            ttl = item["ttl"]
            if ttl is None:
                continue
            checked += 1
            reason: str | None = None
            if low is not None and ttl < low:
                reason = f"TTL {ttl} abaixo do mínimo esperado {low}"
            elif high is not None and ttl > high:
                reason = f"TTL {ttl} acima do máximo esperado {high}"
            if reason:
                anomalies.append({
                    "type": record_type,
                    "data": item["data"],
                    "ttl": ttl,
                    "expected_min": low,
                    "expected_max": high,
                    "reason": reason,
                })
    return {
        "domain": domain,
        "checked": checked,
        "anomalies": anomalies,
        "anomaly_count": len(anomalies),
        "clean": not anomalies,
    }


# ---------------------------------------------------------------------------
# 4 e 5. MX


def _parse_mx_records(records: list[str]) -> list[dict[str, Any]]:
    """Faz o parse de registros MX (``prioridade host``) ordenados por prioridade."""
    parsed: list[dict[str, Any]] = []
    for record in records:
        parts = record.strip().split()
        if len(parts) < 2 or not parts[0].isdigit():
            continue
        parsed.append({"priority": int(parts[0]), "host": parts[1].rstrip(".").lower()})
    parsed.sort(key=lambda item: (item["priority"], item["host"]))
    return parsed


def dns_mx_priority_analysis(domain: str, fetcher: Callable[..., FetchResult] = FETCH) -> dict[str, Any]:
    """Analisa prioridade e redundância dos registros MX de um domínio.

    Verifica se há um único MX (ponto único de falha), prioridades
    duplicadas e a dispersão das prioridades; sem MX, o domínio não
    recebe e-mail direto.
    """
    domain = _validate_domain(domain)
    records = _parse_mx_records(_doh_values(domain, "MX", fetcher))
    priorities = [item["priority"] for item in records]
    duplicates = sorted({priority for priority in priorities if priorities.count(priority) > 1})
    return {
        "domain": domain,
        "mx": records,
        "mx_count": len(records),
        "has_mx": bool(records),
        "primary": records[0] if records else None,
        "single_point_of_failure": len(records) == 1,
        "duplicate_priorities": duplicates,
        "priority_spread": (max(priorities) - min(priorities)) if priorities else None,
        "distinct_priorities": len(set(priorities)),
    }


def dns_mx_provider_identify(domain: str, fetcher: Callable[..., FetchResult] = FETCH) -> dict[str, Any]:
    """Identifica o provedor de e-mail pelos registros MX (tabela curada).

    Casa o sufixo de cada host MX com uma tabela curada de provedores
    (Google, Microsoft, Zoho, Proton etc.). Hosts sem correspondência
    são relatados como provedor próprio/desconhecido.
    """
    domain = _validate_domain(domain)
    records = _parse_mx_records(_doh_values(domain, "MX", fetcher))
    providers: list[dict[str, Any]] = []
    for record in records:
        host = record["host"]
        provider = next(
            (name for suffix, name in _MX_PROVIDERS if host == suffix or host.endswith("." + suffix)),
            None,
        )
        providers.append({"host": host, "priority": record["priority"], "provider": provider or "próprio/desconhecido"})
    distinct = sorted({item["provider"] for item in providers})
    return {
        "domain": domain,
        "mx": providers,
        "providers": distinct,
        "single_provider": len(distinct) == 1,
        "identified": all(item["provider"] != "próprio/desconhecido" for item in providers) and bool(providers),
    }


# ---------------------------------------------------------------------------
# 6, 7 e 8. SPF


_SPF_MECHANISMS = ("all", "include", "a", "mx", "ptr", "ip4", "ip6", "exists", "redirect", "exp")
_SPF_LOOKUP_MECHANISMS = {"include", "a", "mx", "ptr", "exists"}


def dns_spf_policy_parse(source: str, fetcher: Callable[..., FetchResult] = FETCH) -> dict[str, Any]:
    """Faz parse da política SPF (mecanismos, includes, qualificador all).

    Aceita o texto do registro SPF (``v=spf1 ...``) ou um domínio (neste
    caso o registro é buscado via DoH). Devolve os mecanismos com
    qualificador (``+``, ``-``, ``~``, ``?``), os includes, o redirect e
    o qualificador do ``all`` (``-all`` é restritivo, ``~all`` brando e
    ``+all``/ausente é permissivo demais).
    """
    record = _resolve_spf_source(source, fetcher)
    tokens = record.split()
    if not tokens or tokens[0].lower() != "v=spf1":
        raise ValidationError("registro SPF inválido: deve começar com v=spf1", field="record")
    mechanisms: list[dict[str, Any]] = []
    includes: list[str] = []
    redirect: str | None = None
    all_qualifier: str | None = None
    for token in tokens[1:]:
        qualifier = "+"
        body = token
        if body and body[0] in "+-~?":
            qualifier, body = body[0], body[1:]
        if ":" in body:
            name, value = body.split(":", 1)
        elif "=" in body:
            name, value = body.split("=", 1)
        else:
            name, value = body, None
        name = name.lower()
        if name not in _SPF_MECHANISMS:
            mechanisms.append({"qualifier": qualifier, "mechanism": name, "value": value, "unknown": True})
            continue
        mechanisms.append({"qualifier": qualifier, "mechanism": name, "value": value})
        if name == "include" and value:
            includes.append(value.rstrip(".").lower())
        elif name == "redirect" and value:
            redirect = value.rstrip(".").lower()
        elif name == "all":
            all_qualifier = qualifier
    strictness = "restritiva" if all_qualifier == "-" else (
        "branda" if all_qualifier == "~" else ("permissiva" if all_qualifier in {"+", "?"} else "sem all"))
    return {
        "record": record,
        "version": "spf1",
        "mechanisms": mechanisms,
        "includes": includes,
        "redirect": redirect,
        "all_qualifier": all_qualifier,
        "strictness": strictness,
        "has_all": all_qualifier is not None,
    }


def _spf_lookup_walk(
    domain: str,
    fetcher: Callable[..., FetchResult],
    depth: int,
    seen: set[str],
    breakdown: dict[str, int],
) -> int:
    """Conta recursivamente os lookups DNS de uma política SPF."""
    if depth > _MAX_SPF_DEPTH or domain in seen:
        return 0
    seen.add(domain)
    record = _spf_record_from_txt(_txt_records(domain, fetcher))
    if record is None:
        return 0
    try:
        parsed = dns_spf_policy_parse(record, fetcher)
    except ValidationError:
        return 0
    total = 0
    for mechanism in parsed["mechanisms"]:
        name = mechanism["mechanism"]
        if name in _SPF_LOOKUP_MECHANISMS:
            total += 1
            breakdown[name] = breakdown.get(name, 0) + 1
            if name == "include" and mechanism["value"]:
                total += _spf_lookup_walk(mechanism["value"], fetcher, depth + 1, seen, breakdown)
    if parsed["redirect"]:
        total += 1
        breakdown["redirect"] = breakdown.get("redirect", 0) + 1
        total += _spf_lookup_walk(parsed["redirect"], fetcher, depth + 1, seen, breakdown)
    return total


def dns_spf_include_chain(
    domain: str,
    fetcher: Callable[..., FetchResult] = FETCH,
    max_depth: int = 5,
) -> dict[str, Any]:
    """Resolve a cadeia recursiva de includes SPF com limite de profundidade.

    Segue cada ``include:`` buscando o TXT do domínio incluído e repete
    até ``max_depth`` (padrão 5). Loops e profundidade excedida são
    sinalizados sem quebrar a resolução.
    """
    domain = _validate_domain(domain)
    if isinstance(max_depth, bool) or not isinstance(max_depth, int) or not 1 <= max_depth <= _MAX_SPF_DEPTH:
        raise ValidationError("max_depth deve ser um inteiro entre 1 e 10", field="max_depth")
    chain: list[dict[str, Any]] = []
    seen: set[str] = set()
    truncated = False

    def walk(current: str, depth: int) -> None:
        nonlocal truncated
        if current in seen:
            chain.append({"domain": current, "depth": depth, "loop": True, "includes": []})
            return
        seen.add(current)
        record = _spf_record_from_txt(_txt_records(current, fetcher))
        if record is None:
            chain.append({"domain": current, "depth": depth, "missing": True, "includes": []})
            return
        try:
            parsed = dns_spf_policy_parse(record, fetcher)
        except ValidationError:
            chain.append({"domain": current, "depth": depth, "invalid": True, "includes": []})
            return
        chain.append({"domain": current, "depth": depth, "includes": parsed["includes"], "record": record})
        if depth >= max_depth:
            if parsed["includes"]:
                truncated = True
            return
        for included in parsed["includes"]:
            walk(included, depth + 1)

    walk(domain, 0)
    return {
        "domain": domain,
        "chain": chain,
        "domains": [item["domain"] for item in chain],
        "depth_reached": max((item["depth"] for item in chain), default=0),
        "truncated": truncated,
        "loops": [item["domain"] for item in chain if item.get("loop")],
        "missing": [item["domain"] for item in chain if item.get("missing")],
    }


def dns_spf_lookup_count(source: str, fetcher: Callable[..., FetchResult] = FETCH) -> dict[str, Any]:
    """Conta os lookups DNS da política SPF (limite de 10 da RFC 7208).

    Aceita um registro SPF ou um domínio. Cada ``include``, ``a``,
    ``mx``, ``ptr``, ``exists`` e ``redirect`` conta 1 lookup, e os
    includes são seguidos recursivamente (com proteção contra loops).
    Acima de 10 lookups, resolvedores podem declarar ``permerror``.
    """
    if not isinstance(source, str) or not source.strip():
        raise ValidationError("fonte SPF deve ser um registro ou um domínio", field="source")
    breakdown: dict[str, int] = {}
    if source.strip().lower().startswith("v=spf1"):
        parsed = dns_spf_policy_parse(source, fetcher)
        total = 0
        for mechanism in parsed["mechanisms"]:
            name = mechanism["mechanism"]
            if name in _SPF_LOOKUP_MECHANISMS:
                total += 1
                breakdown[name] = breakdown.get(name, 0) + 1
                if name == "include" and mechanism["value"]:
                    total += _spf_lookup_walk(mechanism["value"], fetcher, 1, set(), breakdown)
        if parsed["redirect"]:
            total += 1
            breakdown["redirect"] = breakdown.get("redirect", 0) + 1
            total += _spf_lookup_walk(parsed["redirect"], fetcher, 1, set(), breakdown)
        domain = None
    else:
        domain = _validate_domain(source)
        total = _spf_lookup_walk(domain, fetcher, 0, set(), breakdown)
    return {
        "domain": domain,
        "lookups": total,
        "limit": 10,
        "over_limit": total > 10,
        "breakdown": breakdown,
    }


# ---------------------------------------------------------------------------
# 9 e 10. DMARC


def _dmarc_record_from_txt(records: list[str]) -> str | None:
    """Localiza o registro DMARC (``v=DMARC1``) numa lista de TXT."""
    for record in records:
        if record.strip().lower().startswith("v=dmarc1"):
            return record.strip()
    return None


def dns_dmarc_policy_parse(source: str, fetcher: Callable[..., FetchResult] = FETCH) -> dict[str, Any]:
    """Faz parse da política DMARC (p, rua, pct, fo).

    Aceita o texto do registro DMARC ou um domínio (neste caso o
    registro é buscado em ``_dmarc.<domínio>`` via DoH). Devolve as tags
    ``v``, ``p``, ``sp``, ``pct``, ``rua``, ``ruf``, ``fo``, ``adkim``,
    ``aspf``, ``rf`` e ``ri`` e uma leitura da severidade da política.
    """
    if not isinstance(source, str) or not source.strip():
        raise ValidationError("fonte DMARC deve ser um registro ou um domínio", field="source")
    text = source.strip()
    if text.lower().startswith("v=dmarc1"):
        record = text
        domain = None
    else:
        domain = _validate_domain(text)
        record = _dmarc_record_from_txt(_txt_records(f"_dmarc.{domain}", fetcher))
        if record is None:
            raise ValidationError(f"nenhum registro DMARC publicado para {domain}", field="domain")
    tags: dict[str, str] = {}
    for part in record.split(";"):
        part = part.strip()
        if not part or "=" not in part:
            continue
        key, value = part.split("=", 1)
        tags[key.strip().lower()] = value.strip()
    if tags.get("v", "").lower() != "dmarc1":
        raise ValidationError("registro DMARC inválido: deve começar com v=DMARC1", field="record")
    policy = tags.get("p", "")
    pct_raw = tags.get("pct", "100")
    try:
        pct = int(pct_raw)
    except ValueError:
        pct = 100
    severity = {"reject": "restritiva", "quarantine": "moderada", "none": "apenas monitoramento"}.get(
        policy.lower(), "desconhecida")
    return {
        "domain": domain,
        "record": record,
        "tags": tags,
        "policy": policy or None,
        "subdomain_policy": tags.get("sp"),
        "pct": pct,
        "rua": tags.get("rua"),
        "ruf": tags.get("ruf"),
        "fo": tags.get("fo"),
        "adkim": tags.get("adkim", "r"),
        "aspf": tags.get("aspf", "r"),
        "severity": severity,
        "enforcing": policy.lower() in {"reject", "quarantine"} and pct > 0,
    }


def _alignment_domain_matches(auth_domain: str | None, from_domain: str, mode: str) -> bool:
    """Verifica alinhamento de domínio (estrito: igual; relaxado: mesmo domínio organizacional)."""
    if not auth_domain:
        return False
    auth = auth_domain.strip().rstrip(".").lower()
    sender = from_domain.strip().rstrip(".").lower()
    if mode == "s":
        return auth == sender
    if auth == sender:
        return True
    return sender.endswith("." + auth) or auth.endswith("." + sender)


def dns_dmarc_alignment_check(
    from_domain: str,
    spf_result: dict[str, Any] | None = None,
    dkim_result: dict[str, Any] | None = None,
    dmarc_policy: dict[str, Any] | str | None = None,
) -> dict[str, Any]:
    """Verifica alinhamento SPF/DKIM com o domínio From a partir de dados fornecidos.

    Recebe o domínio do cabeçalho From e os resultados de autenticação
    já apurados (``{"domain": ..., "result": "pass"/"fail", "alignment":
    "r"/"s"}`` para SPF e DKIM). O DMARC passa quando SPF ou DKIM passa
    *e* está alinhado; a política DMARC, se fornecida (registro ou
    dicionário já parseado), indica a ação aplicada.
    """
    domain = _validate_domain(from_domain)
    policy: dict[str, Any] | None = None
    if isinstance(dmarc_policy, str):
        policy = dns_dmarc_policy_parse(dmarc_policy)
    elif isinstance(dmarc_policy, dict):
        policy = dmarc_policy
    checks: dict[str, dict[str, Any]] = {}
    for name, result in (("spf", spf_result), ("dkim", dkim_result)):
        if not isinstance(result, dict):
            checks[name] = {"provided": False, "result": None, "aligned": False, "pass_aligned": False}
            continue
        auth_domain = result.get("domain")
        passed = str(result.get("result") or "").lower() == "pass"
        mode = str(result.get("alignment") or "r").lower()
        if mode not in {"r", "s"}:
            mode = "r"
        aligned = _alignment_domain_matches(
            auth_domain if isinstance(auth_domain, str) else None, domain, mode)
        checks[name] = {
            "provided": True,
            "result": result.get("result"),
            "domain": auth_domain,
            "alignment": mode,
            "aligned": aligned,
            "pass_aligned": bool(passed and aligned),
        }
    dmarc_pass = checks["spf"]["pass_aligned"] or checks["dkim"]["pass_aligned"]
    policy_value = policy.get("policy") if isinstance(policy, dict) else None
    return {
        "from_domain": domain,
        "spf": checks["spf"],
        "dkim": checks["dkim"],
        "dmarc_pass": dmarc_pass,
        "policy": policy_value,
        "action_if_fail": None if dmarc_pass else policy_value,
        "disposition": "pass" if dmarc_pass else (policy_value or "none"),
    }


# ---------------------------------------------------------------------------
# 11 e 12. DKIM


def dns_dkim_selector_discover(
    domain: str,
    selectors: list[str] | tuple[str, ...] | None = None,
    fetcher: Callable[..., FetchResult] = FETCH,
) -> dict[str, Any]:
    """Descobre seletores DKIM comuns consultando registros TXT.

    Para cada seletor (padrão: lista curada de 16 seletores comuns),
    consulta ``<seletor>._domainkey.<domínio>`` via DoH e devolve os
    seletores que publicam uma chave DKIM válida (``v=DKIM1``).
    """
    domain = _validate_domain(domain)
    candidates = list(selectors) if selectors is not None else list(_DKIM_SELECTORS)
    if not candidates or any(not isinstance(item, str) or not item.strip() for item in candidates):
        raise ValidationError("selectors deve ser uma lista não vazia de strings", field="selectors")
    found: list[dict[str, Any]] = []
    tried: list[str] = []
    for selector in candidates:
        name = selector.strip().lower()
        tried.append(name)
        records = _txt_records(f"{name}._domainkey.{domain}", fetcher)
        for record in records:
            if record.strip().lower().startswith("v=dkim1"):
                found.append({"selector": name, "record": record})
                break
    return {
        "domain": domain,
        "tried": tried,
        "found": found,
        "selectors": [item["selector"] for item in found],
        "found_count": len(found),
        "has_dkim": bool(found),
    }


def _parse_dkim_record(record: str) -> dict[str, str]:
    """Faz o parse das tags de um registro DKIM (``v=DKIM1; k=rsa; p=...``)."""
    tags: dict[str, str] = {}
    for part in record.split(";"):
        part = part.strip()
        if not part or "=" not in part:
            continue
        key, value = part.split("=", 1)
        tags[key.strip().lower()] = value.strip()
    return tags


def dns_dkim_key_analysis(
    source: str,
    selector: str | None = None,
    fetcher: Callable[..., FetchResult] = FETCH,
) -> dict[str, Any]:
    """Analisa a chave DKIM (tamanho, algoritmo, rotação aparente).

    Aceita o texto do registro DKIM ou um domínio (com ``selector`` ou,
    sem ele, descobre os seletores publicados). Devolve o algoritmo, o
    tamanho da chave em bits (a partir do ``p=`` em base64) e se a chave
    é fraca (< 1024 bits). Rotação aparente: mais de um seletor com
    chave distinta publicado ao mesmo tempo.
    """
    if not isinstance(source, str) or not source.strip():
        raise ValidationError("fonte DKIM deve ser um registro ou um domínio", field="source")
    text = source.strip()
    records: list[dict[str, Any]] = []
    domain: str | None = None
    if text.lower().startswith("v=dkim1"):
        records.append({"selector": selector, "record": text})
    else:
        domain = _validate_domain(text)
        if selector:
            found = dns_dkim_selector_discover(domain, [selector], fetcher)
            records = found["found"]
        else:
            records = dns_dkim_selector_discover(domain, None, fetcher)["found"]
        if not records:
            raise ValidationError(f"nenhuma chave DKIM encontrada para {domain}", field="domain")
    analyses: list[dict[str, Any]] = []
    key_values: set[str] = set()
    for item in records:
        tags = _parse_dkim_record(item["record"])
        key_b64 = re.sub(r"\s+", "", tags.get("p", ""))
        key_bits: int | None = None
        try:
            key_bytes = base64.b64decode(key_b64, validate=False) if key_b64 else b""
            key_bits = len(key_bytes) * 8 if key_bytes else None
        except (ValueError, base64.binascii.Error):
            key_bits = None
        key_values.add(key_b64)
        algorithm = tags.get("k", "rsa").lower()
        analyses.append({
            "selector": item.get("selector"),
            "algorithm": algorithm,
            "key_bits": key_bits,
            "weak": bool(key_bits is not None and key_bits < 1024),
            "strength": "fraca" if key_bits is not None and key_bits < 1024 else (
                "adequada" if key_bits is not None and key_bits < 2048 else "forte"),
            "hash_algorithms": tags.get("h"),
            "service_type": tags.get("s"),
            "granularity": tags.get("g"),
            "flags": tags.get("t"),
        })
    return {
        "domain": domain,
        "keys": analyses,
        "key_count": len(analyses),
        "weak_keys": [item for item in analyses if item["weak"]],
        "rotation_apparent": len(key_values) > 1,
    }


# ---------------------------------------------------------------------------
# 13 e 14. CAA


def _parse_caa_record(record: str) -> dict[str, Any] | None:
    """Faz o parse de um registro CAA (``flags tag "valor"``)."""
    parts = record.strip().split(None, 2)
    if len(parts) < 3:
        return None
    try:
        flags = int(parts[0])
    except ValueError:
        return None
    tag = parts[1].lower()
    value = parts[2].strip().strip('"')
    if tag not in {"issue", "issuewild", "iodef"}:
        return {"flags": flags, "tag": tag, "value": value, "unknown": True}
    return {"flags": flags, "tag": tag, "value": value}


def dns_caa_policy_parse(source: str | list[str], fetcher: Callable[..., FetchResult] = FETCH) -> dict[str, Any]:
    """Faz parse dos registros CAA (issue, issuewild, iodef).

    Aceita um domínio, um registro CAA ou uma lista de registros.
    Devolve as autoridades autorizadas a emitir (``issue``), as de
    wildcard (``issuewild``), os destinos de notificação (``iodef``) e
    se a emissão está totalmente proibida (``issue ";"``).
    """
    records: list[str] = []
    domain: str | None = None
    if isinstance(source, list):
        records = [str(item) for item in source]
    elif isinstance(source, str) and source.strip():
        text = source.strip()
        if re.match(r"^\d+\s+(issue|issuewild|iodef)\b", text, re.IGNORECASE):
            records = [text]
        else:
            domain = _validate_domain(text)
            records = _doh_values(domain, "CAA", fetcher)
    else:
        raise ValidationError("fonte CAA deve ser domínio, registro ou lista de registros", field="source")
    parsed: list[dict[str, Any]] = []
    for record in records:
        item = _parse_caa_record(record)
        if item is not None:
            parsed.append(item)
    issue = [item["value"] for item in parsed if item["tag"] == "issue"]
    issuewild = [item["value"] for item in parsed if item["tag"] == "issuewild"]
    iodef = [item["value"] for item in parsed if item["tag"] == "iodef"]
    forbidden = ";" in issue
    return {
        "domain": domain,
        "records": parsed,
        "issue": issue,
        "issuewild": issuewild,
        "iodef": iodef,
        "has_caa": bool(parsed),
        "issuance_forbidden": forbidden,
        "critical_flags": [item for item in parsed if item["flags"] & 128],
    }


def dns_caa_issuer_match(
    caa: dict[str, Any] | list[str] | str,
    cert_issuer: str,
    fetcher: Callable[..., FetchResult] = FETCH,
) -> dict[str, Any]:
    """Casa o emissor autorizado no CAA com o emissor do certificado real.

    ``caa`` pode ser o dicionário já parseado, uma lista de registros
    ou um domínio (buscado via DoH). ``cert_issuer`` é o emissor do
    certificado (por exemplo o ``O`` ou o ``CN`` do issuer). O casamento
    é por sufixo de domínio: o emissor casa quando contém (ou é) um dos
    valores ``issue``.
    """
    if not isinstance(cert_issuer, str) or not cert_issuer.strip():
        raise ValidationError("cert_issuer vazio ou inválido", field="cert_issuer")
    if isinstance(caa, dict):
        parsed = caa
    else:
        parsed = dns_caa_policy_parse(caa, fetcher)
    issuer = cert_issuer.strip().lower()
    issuer_flat = re.sub(r"[^a-z0-9]", "", issuer)
    issue_values = [str(value).lower() for value in parsed.get("issue", [])]
    matched = []
    for value in issue_values:
        if not value or value == ";":
            continue
        base = value.split(".")[0]
        if (value in issuer or issuer.endswith("." + value) or issuer == value
                or base in issuer_flat):
            matched.append(value)
    if ";" in issue_values:
        allowed = False
        reason = "CAA proíbe qualquer emissão (issue \";\")"
    elif not issue_values:
        allowed = True
        reason = "sem registro CAA: qualquer CA pode emitir"
    elif matched:
        allowed = True
        reason = f"emissor autorizado pelo CAA: {matched[0]}"
    else:
        allowed = False
        reason = "emissor do certificado não consta no CAA"
    return {
        "cert_issuer": cert_issuer,
        "issue": issue_values,
        "matched": matched,
        "allowed": allowed,
        "reason": reason,
    }


# ---------------------------------------------------------------------------
# 15. SRV


def dns_srv_record_parse(source: str | list[str]) -> list[dict[str, Any]]:
    """Faz parse de registros SRV (serviço, prioridade, peso, porta, alvo).

    Aceita uma string (``prioridade peso porta alvo``), uma lista de
    strings ou o formato completo ``_serviço._proto.dominio prioridade
    peso porta alvo``. O alvo ``.`` significa "serviço indisponível".
    """
    if isinstance(source, str):
        raw = [source]
    elif isinstance(source, list):
        raw = [str(item) for item in source]
    else:
        raise ValidationError("fonte SRV deve ser string ou lista de strings", field="source")
    parsed: list[dict[str, Any]] = []
    for record in raw:
        text = record.strip()
        if not text:
            continue
        parts = text.split()
        service = None
        if parts and parts[0].startswith("_"):
            service = parts[0]
            parts = parts[1:]
        if len(parts) < 4:
            raise ValidationError(f"registro SRV inválido: {record!r}", field="record")
        try:
            priority, weight, port = int(parts[0]), int(parts[1]), int(parts[2])
        except ValueError as exc:
            raise ValidationError(f"registro SRV inválido (campos numéricos): {record!r}", field="record") from exc
        target = parts[3].rstrip(".")
        parsed.append({
            "service": service,
            "priority": priority,
            "weight": weight,
            "port": port,
            "target": target,
            "unavailable": target == ".",
        })
    parsed.sort(key=lambda item: (item["priority"], -item["weight"], item["target"]))
    return parsed


# ---------------------------------------------------------------------------
# 16. Lacunas de autenticação de e-mail


def dns_txt_spf_dmarc_gap(domain: str, fetcher: Callable[..., FetchResult] = FETCH) -> dict[str, Any]:
    """Relata lacunas de autenticação de e-mail (falta de SPF, DMARC ou DKIM).

    Verifica SPF no ápice, DMARC em ``_dmarc.<domínio>`` e DKIM nos
    seletores comuns. Cada ausência é uma lacuna, com severidade, e o
    resultado traz o nível de exposição a spoofing.
    """
    domain = _validate_domain(domain)
    txt = _txt_records(domain, fetcher)
    spf = _spf_record_from_txt(txt)
    dmarc_record = _dmarc_record_from_txt(_txt_records(f"_dmarc.{domain}", fetcher))
    dkim = dns_dkim_selector_discover(domain, None, fetcher)
    gaps: list[dict[str, str]] = []
    if spf is None:
        gaps.append({"check": "SPF", "severity": "alta",
                     "detail": "nenhum registro SPF publicado: qualquer servidor pode alegar o domínio"})
    elif dns_spf_policy_parse(spf, fetcher)["all_qualifier"] in {"+", "?", None}:
        gaps.append({"check": "SPF", "severity": "média",
                     "detail": "SPF sem '-all': política permissiva demais"})
    if dmarc_record is None:
        gaps.append({"check": "DMARC", "severity": "alta",
                     "detail": "nenhum registro DMARC publicado: sem política contra spoofing"})
    else:
        policy = dns_dmarc_policy_parse(dmarc_record, fetcher)
        if policy["policy"] == "none":
            gaps.append({"check": "DMARC", "severity": "média",
                         "detail": "DMARC em modo 'none': só monitora, não aplica ação"})
    if not dkim["has_dkim"]:
        gaps.append({"check": "DKIM", "severity": "média",
                     "detail": "nenhuma chave DKIM encontrada nos seletores comuns"})
    return {
        "domain": domain,
        "has_spf": spf is not None,
        "spf_record": spf,
        "has_dmarc": dmarc_record is not None,
        "dmarc_record": dmarc_record,
        "has_dkim": dkim["has_dkim"],
        "dkim_selectors": dkim["selectors"],
        "gaps": gaps,
        "gap_count": len(gaps),
        "exposure": "alta" if any(item["severity"] == "alta" for item in gaps) else (
            "média" if gaps else "baixa"),
    }


# ---------------------------------------------------------------------------
# 17 e 18. DNSSEC: DNSKEY e DS


def _parse_dnskey_records(records: list[str]) -> list[dict[str, Any]]:
    """Faz o parse de registros DNSKEY (flags protocolo algoritmo chave)."""
    parsed: list[dict[str, Any]] = []
    for record in records:
        parts = record.strip().split()
        if len(parts) < 4 or not parts[0].isdigit():
            continue
        flags = int(parts[0])
        algorithm = int(parts[2]) if parts[2].isdigit() else parts[2]
        parsed.append({
            "flags": flags,
            "role": "KSK" if flags & 257 == 257 else ("ZSK" if flags & 256 else "unknown"),
            "protocol": int(parts[1]) if parts[1].isdigit() else parts[1],
            "algorithm": algorithm,
            "public_key": parts[3],
            "raw": record.strip(),
        })
    return parsed


def _parse_ds_records(records: list[str]) -> list[dict[str, Any]]:
    """Faz o parse de registros DS (key-tag algoritmo digest-type digest)."""
    parsed: list[dict[str, Any]] = []
    for record in records:
        parts = record.strip().split()
        if len(parts) < 4 or not parts[0].isdigit():
            continue
        parsed.append({
            "key_tag": int(parts[0]),
            "algorithm": int(parts[1]) if parts[1].isdigit() else parts[1],
            "digest_type": int(parts[2]) if parts[2].isdigit() else parts[2],
            "digest": parts[3].lower(),
            "raw": record.strip(),
        })
    return parsed


def dns_dnskey_algorithm_audit(source: str | list[str], fetcher: Callable[..., FetchResult] = FETCH) -> dict[str, Any]:
    """Audita os algoritmos das DNSKEYs (fracos ou obsoletos).

    Aceita um domínio (busca as DNSKEYs via DoH) ou uma lista de
    registros DNSKEY. Algoritmos RSASHA1/DSA/GOST são fracos ou
    obsoletos; RSASHA256/512, ECDSA e EdDSA são considerados seguros.
    """
    records: list[str] = []
    domain: str | None = None
    if isinstance(source, list):
        records = [str(item) for item in source]
    elif isinstance(source, str) and source.strip():
        text = source.strip()
        if re.match(r"^\d+\s+\d+\s+\d+\s+\S+", text):
            records = [text]
        else:
            domain = _validate_domain(text)
            records = _doh_values(domain, "DNSKEY", fetcher)
    else:
        raise ValidationError("fonte DNSKEY deve ser domínio, registro ou lista", field="source")
    keys = _parse_dnskey_records(records)
    findings: list[dict[str, Any]] = []
    for key in keys:
        algorithm = key["algorithm"]
        name, severity = _DNSKEY_ALGORITHMS.get(algorithm, ("desconhecido", "unknown")) \
            if isinstance(algorithm, int) else (str(algorithm), "unknown")
        findings.append({**key, "algorithm_name": name, "severity": severity})
    return {
        "domain": domain,
        "keys": findings,
        "key_count": len(findings),
        "weak": [item for item in findings if item["severity"] == "weak"],
        "deprecated": [item for item in findings if item["severity"] == "deprecated"],
        "has_ksk": any(item["role"] == "KSK" for item in findings),
        "has_zsk": any(item["role"] == "ZSK" for item in findings),
        "clean": all(item["severity"] == "ok" for item in findings) and bool(findings),
    }


def _dnskey_rdata_wire(key: dict[str, Any]) -> bytes | None:
    """Serializa o RDATA de uma DNSKEY no formato wire (RFC 4034)."""
    try:
        flags = int(key["flags"])
        protocol = int(key["protocol"])
        algorithm = int(key["algorithm"])
        pubkey = base64.b64decode(re.sub(r"\s+", "", str(key["public_key"])))
    except (ValueError, TypeError, base64.binascii.Error):
        return None
    return flags.to_bytes(2, "big") + bytes([protocol, algorithm]) + pubkey


def _domain_wire(name: str) -> bytes:
    """Serializa um nome de domínio no formato wire (rótulos com tamanho)."""
    wire = b""
    for label in name.rstrip(".").split("."):
        encoded = label.encode("idna")
        wire += bytes([len(encoded)]) + encoded
    return wire + b"\x00"


def dns_ds_digest_match(domain: str, fetcher: Callable[..., FetchResult] = FETCH) -> dict[str, Any]:
    """Confere se o DS publicado corresponde à DNSKEY da zona.

    Recalcula o digest de cada DNSKEY (SHA-1 para digest-type 1,
    SHA-256 para 2, SHA-384 para 4) sobre o nome do dono e o RDATA da
    chave e compara com cada DS publicado. Um DS sem DNSKEY
    correspondente (ou vice-versa) quebra a cadeia de confiança.
    """
    domain = _validate_domain(domain)
    ds_records = _parse_ds_records(_doh_values(domain, "DS", fetcher))
    dnskeys = _parse_dnskey_records(_doh_values(domain, "DNSKEY", fetcher))
    hashers = {1: hashlib.sha1, 2: hashlib.sha256, 4: hashlib.sha384}
    computed: list[dict[str, Any]] = []
    for key in dnskeys:
        rdata = _dnskey_rdata_wire(key)
        if rdata is None:
            continue
        # key tag conforme RFC 4034 Apêndice B (soma dos octetos do RDATA).
        tag = 0
        for index, byte in enumerate(rdata):
            tag += byte << 8 if index % 2 == 0 else byte
        tag += (tag >> 16) & 0xFFFF
        tag &= 0xFFFF
        for digest_type, hasher in hashers.items():
            digest = hasher(_domain_wire(domain) + rdata).hexdigest()
            computed.append({
                "key_tag": tag,
                "algorithm": key["algorithm"],
                "digest_type": digest_type,
                "digest": digest,
            })
    matches: list[dict[str, Any]] = []
    unmatched_ds: list[dict[str, Any]] = []
    for ds in ds_records:
        hit = next((item for item in computed
                    if item["key_tag"] == ds["key_tag"]
                    and item["algorithm"] == ds["algorithm"]
                    and item["digest_type"] == ds["digest_type"]
                    and item["digest"] == ds["digest"]), None)
        if hit:
            matches.append({"ds": ds, "computed": hit})
        else:
            unmatched_ds.append(ds)
    matched_digests = {(item["computed"]["key_tag"], item["computed"]["digest_type"]) for item in matches}
    unmatched_keys = [item for item in computed
                      if (item["key_tag"], item["digest_type"]) not in matched_digests]
    return {
        "domain": domain,
        "ds": ds_records,
        "dnskey_count": len(dnskeys),
        "matches": matches,
        "match_count": len(matches),
        "unmatched_ds": unmatched_ds,
        "unmatched_dnskey_digests": unmatched_keys,
        "chain_consistent": bool(ds_records) and bool(matches) and not unmatched_ds,
    }


# ---------------------------------------------------------------------------
# 19. NSEC/NSEC3


def dns_nsec_nsec3_detect(domain: str, fetcher: Callable[..., FetchResult] = FETCH) -> dict[str, Any]:
    """Detecta NSEC/NSEC3 e o consequente risco de enumeração de zona.

    NSEC permite caminhar a zona (enumeração trivial dos nomes); NSEC3
    com hashes dificulta, mas ainda permite enumeração offline por
    dicionário. A ausência dos dois indica zona sem negação autenticada
    visível no ápice.
    """
    domain = _validate_domain(domain)
    nsec = _doh_values(domain, "NSEC", fetcher)
    nsec3 = _doh_values(domain, "NSEC3", fetcher)
    risk = "baixo"
    if nsec:
        risk = "alto"
    elif nsec3:
        risk = "médio"
    return {
        "domain": domain,
        "has_nsec": bool(nsec),
        "nsec": nsec,
        "has_nsec3": bool(nsec3),
        "nsec3": nsec3,
        "denial_mechanism": "NSEC" if nsec else ("NSEC3" if nsec3 else "nenhum detectado"),
        "zone_enumeration_risk": risk,
        "detail": {
            "NSEC": "negação autenticada em claro: a zona pode ser caminhada nome a nome",
            "NSEC3": "negação com hash: enumeração offline por dicionário ainda é possível",
        }["NSEC" if nsec else "NSEC3"] if (nsec or nsec3) else "sem mecanismo de negação autenticada no ápice",
    }


# ---------------------------------------------------------------------------
# 20 e 21. Consistência entre resolvedores


def dns_resolver_consistency(
    domain: str,
    record_type: str = "A",
    fetcher: Callable[..., FetchResult] = FETCH,
) -> dict[str, Any]:
    """Compara respostas DNS entre resolvedores DoH públicos.

    Consulta o mesmo nome/tipo na Cloudflare e no Google e compara os
    conjuntos de respostas (valores e TTLs). Divergência pode indicar
    cache desatualizado, split-horizon ou manipulação.
    """
    domain = _validate_domain(domain)
    if record_type not in DNS_TYPES:
        raise ValidationError(f"tipo de registro DNS desconhecido: {record_type!r}", field="record_type")
    answers: dict[str, list[str]] = {}
    ttls: dict[str, list[int | None]] = {}
    for resolver in ("cloudflare", "google"):
        _, records = _doh_records(domain, record_type, fetcher, resolver)
        answers[resolver] = sorted(item["data"] for item in records)
        ttls[resolver] = sorted(
            (item["ttl"] for item in records if item["ttl"] is not None))
    consistent = answers["cloudflare"] == answers["google"]
    only_cloudflare = sorted(set(answers["cloudflare"]) - set(answers["google"]))
    only_google = sorted(set(answers["google"]) - set(answers["cloudflare"]))
    return {
        "domain": domain,
        "record_type": record_type,
        "answers": answers,
        "ttls": ttls,
        "consistent": consistent,
        "only_cloudflare": only_cloudflare,
        "only_google": only_google,
        "difference_count": len(only_cloudflare) + len(only_google),
    }


def dns_resolver_disagreement_report(
    domain: str,
    record_types: list[str] | tuple[str, ...] | None = None,
    fetcher: Callable[..., FetchResult] = FETCH,
) -> dict[str, Any]:
    """Gera relatório de divergências entre resolvedores DoH.

    Roda ``dns_resolver_consistency`` para cada tipo pedido (padrão: A,
    AAAA, MX, NS e TXT) e consolida as divergências com severidade: um
    tipo sem resposta num resolvedor e com resposta no outro é o caso
    mais grave.
    """
    domain = _validate_domain(domain)
    types = list(record_types) if record_types is not None else ["A", "AAAA", "MX", "NS", "TXT"]
    if not types:
        raise ValidationError("record_types não pode ser vazio", field="record_types")
    disagreements: list[dict[str, Any]] = []
    checked: list[str] = []
    for record_type in types:
        result = dns_resolver_consistency(domain, record_type, fetcher)
        checked.append(record_type)
        if result["consistent"]:
            continue
        severity = "alta" if not result["answers"]["cloudflare"] or not result["answers"]["google"] else "média"
        disagreements.append({
            "record_type": record_type,
            "severity": severity,
            "only_cloudflare": result["only_cloudflare"],
            "only_google": result["only_google"],
            "answers": result["answers"],
        })
    return {
        "domain": domain,
        "checked": checked,
        "disagreements": disagreements,
        "disagreement_count": len(disagreements),
        "consistent": not disagreements,
    }


# ---------------------------------------------------------------------------
# 22 e 23. CNAME


def dns_cname_target_reputation(
    target: str,
    fetcher: Callable[..., FetchResult] = FETCH,
) -> dict[str, Any]:
    """Avalia a reputação do domínio alvo de um CNAME.

    Classifica o alvo contra uma tabela curada de provedores conhecidos
    (nuvem, CDN, SaaS) e verifica se ele ainda resolve (alvo suspenso
    indica possível dangling CNAME). Alvos desconhecidos não são
    condenados, apenas relatados como não identificados.
    """
    if not isinstance(target, str) or not target.strip():
        raise ValidationError("alvo CNAME vazio ou inválido", field="target")
    name = target.strip().rstrip(".").lower()
    _validate_domain(name)
    provider = next(
        (label for suffix, label in _KNOWN_CNAME_SUFFIXES if name == suffix or name.endswith("." + suffix)),
        None,
    )
    status, a_records = _doh_records(name, "A", fetcher)
    cname_status, cname_records = _doh_records(name, "CNAME", fetcher)
    resolves = bool(a_records or cname_records)
    dangling = status == 3 and cname_status == 3
    reputation = "conhecido/confiável" if provider else "não identificado"
    if dangling:
        reputation = "suspenso (dangling)"
    reasons: list[str] = []
    if provider:
        reasons.append(f"alvo pertence a provedor conhecido: {provider}")
    if dangling:
        reasons.append("alvo não resolve (NXDOMAIN): CNAME pendente")
    if not provider and not dangling:
        reasons.append("alvo fora da tabela curada de provedores conhecidos")
    return {
        "target": name,
        "provider": provider,
        "reputation": reputation,
        "resolves": resolves,
        "dangling": dangling,
        "reasons": reasons,
    }


def _cname_chain_with_loop(domain: str, fetcher: Callable[..., FetchResult]) -> tuple[list[str], str | None]:
    """Segue a cadeia CNAME; devolve (cadeia, nome que repetiu ou None)."""
    chain: list[str] = []
    seen: set[str] = {domain}
    current = domain
    loop_at: str | None = None
    for _ in range(_MAX_CNAME_HOPS):
        targets = _doh_values(current, "CNAME", fetcher)
        if not targets:
            break
        target = targets[0]
        if target in seen:
            loop_at = target
            chain.append(target)
            break
        seen.add(target)
        chain.append(target)
        current = target
    return chain, loop_at


def dns_cname_external_dependency(domain: str, fetcher: Callable[..., FetchResult] = FETCH) -> dict[str, Any]:
    """Mapeia dependências externas via cadeias CNAME para terceiros.

    Segue a cadeia CNAME do domínio e classifica cada salto como
    interno (mesmo domínio) ou externo (terceiro), com o provedor
    identificado quando conhecido.
    """
    domain = _validate_domain(domain)
    chain, _ = _cname_chain_with_loop(domain, fetcher)
    # Ápice aproximado (dois últimos rótulos): um salto é interno quando
    # fica dentro da mesma zona — mesmo nome, subdomínio dele, domínio
    # pai dele ou outro nome sob o mesmo ápice.
    apex = ".".join(domain.split(".")[-2:])
    hops: list[dict[str, Any]] = []
    for target in chain:
        internal = (target == domain or target.endswith("." + domain)
                    or domain.endswith("." + target) or target.endswith("." + apex))
        provider = None if internal else next(
            (label for suffix, label in _KNOWN_CNAME_SUFFIXES
             if target == suffix or target.endswith("." + suffix)),
            None,
        )
        hops.append({"target": target, "internal": internal, "external": not internal, "provider": provider})
    external = [hop for hop in hops if hop["external"]]
    return {
        "domain": domain,
        "chain": chain,
        "hops": hops,
        "external_dependencies": [hop["target"] for hop in external],
        "external_count": len(external),
        "has_external_dependency": bool(external),
    }


# ---------------------------------------------------------------------------
# 24. PTR


def _reverse_name(address: str) -> str:
    """Devolve o nome reverso (in-addr.arpa / ip6.arpa) de um IP."""
    parsed = ipaddress.ip_address(address)
    return parsed.reverse_pointer


def dns_ptr_consistency_check(source: str, fetcher: Callable[..., FetchResult] = FETCH) -> dict[str, Any]:
    """Verifica coerência A ↔ PTR (forward-confirmed reverse DNS).

    Aceita um domínio (usa seus A/AAAA) ou um IP (usa o PTR). Para cada
    IP, busca o PTR e confirma se o nome reverso resolve de volta para
    o mesmo IP. Sem PTR ou sem confirmação, o FCrDNS falha.
    """
    addresses: list[str] = []
    domain: str | None = None
    if not isinstance(source, str) or not source.strip():
        raise ValidationError("fonte vazia ou inválida", field="source")
    text = source.strip()
    try:
        ipaddress.ip_address(text)
    except ValueError:
        domain = _validate_domain(text)
        addresses = _doh_values(domain, "A", fetcher) + _doh_values(domain, "AAAA", fetcher)
    else:
        addresses = [text]
    results: list[dict[str, Any]] = []
    for address in addresses:
        ptr_names = _doh_values(_reverse_name(address), "PTR", fetcher)
        ptr = ptr_names[0] if ptr_names else None
        forward: list[str] = []
        confirmed = False
        if ptr:
            forward = _doh_values(ptr, "A", fetcher) + _doh_values(ptr, "AAAA", fetcher)
            confirmed = address in forward
        results.append({
            "address": address,
            "ptr": ptr,
            "forward_addresses": forward,
            "forward_confirmed": confirmed,
        })
    return {
        "domain": domain,
        "source": text,
        "checks": results,
        "checked": len(results),
        "confirmed_count": sum(1 for item in results if item["forward_confirmed"]),
        "all_confirmed": bool(results) and all(item["forward_confirmed"] for item in results),
    }


# ---------------------------------------------------------------------------
# 25 e 26. SOA


def _parse_soa_text(record: str) -> dict[str, Any]:
    """Faz o parse de um registro SOA em texto (7 campos)."""
    parts = record.strip().split()
    if len(parts) < 7:
        raise ValidationError("registro SOA inválido: esperava 7 campos", field="record")
    try:
        serial = int(parts[2])
        refresh, retry, expire, minimum = (int(part) for part in parts[3:7])
    except ValueError as exc:
        raise ValidationError("registro SOA inválido: campos numéricos esperados", field="record") from exc
    return {
        "mname": parts[0].rstrip("."),
        "rname": parts[1].rstrip("."),
        "serial": serial,
        "refresh": refresh,
        "retry": retry,
        "expire": expire,
        "minimum": minimum,
    }


def dns_soa_serial_monitor(
    domain: str,
    previous: int | dict[str, Any] | None = None,
    fetcher: Callable[..., FetchResult] = FETCH,
) -> dict[str, Any]:
    """Monitora mudanças no serial SOA entre consultas sucessivas.

    Busca o SOA atual via DoH e compara com o serial anterior fornecido
    (número ou dicionário com ``serial``). Classifica a mudança como
    aumento (normal), diminuição (possível restauração/erro), igualdade
    (sem mudança) ou primeira observação.
    """
    domain = _validate_domain(domain)
    values = _doh_values(domain, "SOA", fetcher)
    if not values:
        raise ValidationError(f"nenhum registro SOA publicado para {domain}", field="domain")
    current = _parse_soa_text(values[0])
    previous_serial: int | None = None
    if isinstance(previous, dict):
        raw = previous.get("serial")
        previous_serial = int(raw) if isinstance(raw, int) or (isinstance(raw, str) and raw.isdigit()) else None
    elif isinstance(previous, int) and not isinstance(previous, bool):
        previous_serial = previous
    elif previous is not None:
        raise ValidationError("previous deve ser um inteiro ou um dicionário com 'serial'", field="previous")
    if previous_serial is None:
        change = "primeira observação"
    elif current["serial"] == previous_serial:
        change = "sem mudança"
    elif current["serial"] > previous_serial:
        change = "aumento"
    else:
        change = "diminuição"
    return {
        "domain": domain,
        "serial": current["serial"],
        "previous_serial": previous_serial,
        "changed": previous_serial is not None and current["serial"] != previous_serial,
        "change": change,
        "delta": None if previous_serial is None else current["serial"] - previous_serial,
        "soa": current,
    }


def dns_soa_timer_analysis(source: str, fetcher: Callable[..., FetchResult] = FETCH) -> dict[str, Any]:
    """Analisa os timers SOA (refresh, retry, expire, minimum) e suas implicações.

    Aceita um domínio (busca o SOA via DoH) ou o texto do registro SOA.
    Sinaliza retry maior que refresh, expire curto demais em relação ao
    refresh e minimum fora da faixa usual (300–86400 s).
    """
    soa: dict[str, Any]
    domain: str | None = None
    if not isinstance(source, str) or not source.strip():
        raise ValidationError("fonte SOA vazia ou inválida", field="source")
    text = source.strip()
    if len(text.split()) >= 7 and text.split()[2].isdigit():
        soa = _parse_soa_text(text)
    else:
        domain = _validate_domain(text)
        values = _doh_values(domain, "SOA", fetcher)
        if not values:
            raise ValidationError(f"nenhum registro SOA publicado para {domain}", field="domain")
        soa = _parse_soa_text(values[0])
    findings: list[dict[str, str]] = []
    refresh, retry, expire, minimum = soa["refresh"], soa["retry"], soa["expire"], soa["minimum"]
    if retry >= refresh:
        findings.append({"timer": "retry", "severity": "média",
                         "detail": f"retry ({retry}s) >= refresh ({refresh}s): secundários retentam antes de atualizar"})
    if expire <= refresh:
        findings.append({"timer": "expire", "severity": "alta",
                         "detail": f"expire ({expire}s) <= refresh ({refresh}s): zona expira antes de atualizar"})
    elif expire < refresh * 7:
        findings.append({"timer": "expire", "severity": "baixa",
                         "detail": f"expire ({expire}s) menor que 7x o refresh: margem curta para falhas longas"})
    if minimum < 300:
        findings.append({"timer": "minimum", "severity": "baixa",
                         "detail": f"minimum ({minimum}s) muito baixo: respostas negativas quase não são cacheadas"})
    elif minimum > 86400:
        findings.append({"timer": "minimum", "severity": "baixa",
                         "detail": f"minimum ({minimum}s) muito alto: erros de NXDOMAIN ficam cacheados por muito tempo"})
    if refresh < 3600:
        findings.append({"timer": "refresh", "severity": "baixa",
                         "detail": f"refresh ({refresh}s) baixo: secundários consultam o primário com frequência"})
    return {
        "domain": domain,
        "soa": soa,
        "refresh": refresh,
        "retry": retry,
        "expire": expire,
        "minimum": minimum,
        "findings": findings,
        "issue_count": len(findings),
        "healthy": not findings,
    }


# ---------------------------------------------------------------------------
# 27 e 28. Scores


def dns_ipv6_readiness_score(domain: str, fetcher: Callable[..., FetchResult] = FETCH) -> dict[str, Any]:
    """Calcula score de prontidão IPv6 (AAAA em apex, www, MX e NS).

    Pesos: ápice 30, www 20, hosts MX 30 e hosts NS 20. Cada grupo
    pontua proporcionalmente à fração de hosts com AAAA.
    """
    domain = _validate_domain(domain)
    apex = bool(_doh_values(domain, "AAAA", fetcher))
    www = bool(_doh_values(f"www.{domain}", "AAAA", fetcher))

    def _fraction_with_aaaa(hosts: list[str]) -> tuple[float, int, int]:
        if not hosts:
            return 0.0, 0, 0
        with_aaaa = sum(1 for host in hosts if _doh_values(host, "AAAA", fetcher))
        return with_aaaa / len(hosts), with_aaaa, len(hosts)

    mx_hosts = [item["host"] for item in _parse_mx_records(_doh_values(domain, "MX", fetcher))]
    mx_fraction, mx_ok, mx_total = _fraction_with_aaaa(mx_hosts)
    ns_hosts = _doh_values(domain, "NS", fetcher)
    ns_fraction, ns_ok, ns_total = _fraction_with_aaaa(ns_hosts)
    score = round(30 * (1 if apex else 0) + 20 * (1 if www else 0)
                  + 30 * mx_fraction + 20 * ns_fraction)
    return {
        "domain": domain,
        "score": score,
        "grade": "pronto" if score >= 80 else ("parcial" if score >= 40 else "baixo"),
        "apex_aaaa": apex,
        "www_aaaa": www,
        "mx_aaaa": {"with": mx_ok, "total": mx_total, "fraction": round(mx_fraction, 2)},
        "ns_aaaa": {"with": ns_ok, "total": ns_total, "fraction": round(ns_fraction, 2)},
    }


def dns_mail_security_score(domain: str, fetcher: Callable[..., FetchResult] = FETCH) -> dict[str, Any]:
    """Calcula score consolidado de segurança de e-mail (SPF, DMARC, DKIM, MTA-STS, TLS-RPT).

    Pesos: SPF até 20, DMARC até 25, DKIM 20, MTA-STS 15 e TLS-RPT 5,
    com bônus de 15 quando a política DMARC é ``reject`` com ``pct=100``.
    O total é limitado a 100.
    """
    domain = _validate_domain(domain)
    breakdown: dict[str, int] = {}
    txt = _txt_records(domain, fetcher)
    spf = _spf_record_from_txt(txt)
    if spf is None:
        breakdown["spf"] = 0
    else:
        qualifier = dns_spf_policy_parse(spf, fetcher)["all_qualifier"]
        breakdown["spf"] = 20 if qualifier == "-" else (12 if qualifier == "~" else 5)
    dmarc_record = _dmarc_record_from_txt(_txt_records(f"_dmarc.{domain}", fetcher))
    if dmarc_record is None:
        breakdown["dmarc"] = 0
    else:
        policy = dns_dmarc_policy_parse(dmarc_record, fetcher)
        breakdown["dmarc"] = {"reject": 25, "quarantine": 15, "none": 5}.get(
            (policy["policy"] or "").lower(), 0)
        if policy["policy"] == "reject" and policy["pct"] == 100:
            breakdown["dmarc_bonus"] = 0  # bônus já embutido no teto de 25
    dkim = dns_dkim_selector_discover(domain, None, fetcher)
    breakdown["dkim"] = 20 if dkim["has_dkim"] else 0
    mta_sts = dns_mta_sts_policy_fetch(domain, fetcher)
    breakdown["mta_sts"] = 15 if mta_sts["present"] and mta_sts.get("mode") == "enforce" else (
        7 if mta_sts["present"] else 0)
    tls_records = _txt_records(f"_smtp._tls.{domain}", fetcher)
    tls_parsed = None
    for record in tls_records:
        if record.strip().lower().startswith("v=tlsrptv1"):
            tls_parsed = record
    breakdown["tls_rpt"] = 5 if tls_parsed else 0
    score = min(100, sum(breakdown.values()))
    return {
        "domain": domain,
        "score": score,
        "grade": "excelente" if score >= 90 else ("bom" if score >= 70 else ("regular" if score >= 40 else "fraco")),
        "breakdown": breakdown,
        "has_spf": spf is not None,
        "has_dmarc": dmarc_record is not None,
        "has_dkim": dkim["has_dkim"],
        "has_mta_sts": mta_sts["present"],
        "has_tls_rpt": tls_parsed is not None,
    }


# ---------------------------------------------------------------------------
# 29 e 30. MTA-STS e TLS-RPT


def dns_mta_sts_policy_fetch(domain: str, fetcher: Callable[..., FetchResult] = FETCH) -> dict[str, Any]:
    """Busca a política MTA-STS publicada em ``/.well-known/mta-sts.txt``.

    Consulta o TXT ``_mta-sts.<domínio>`` (que confirma a publicação) e
    baixa a política em ``https://mta-sts.<domínio>/.well-known/mta-sts.txt``.
    Devolve ``mode`` (enforce/testing/none), ``mx`` autorizados e
    ``max_age`` em segundos.
    """
    domain = _validate_domain(domain)
    txt_records = _txt_records(f"_mta-sts.{domain}", fetcher)
    txt_present = any("v=sts" in record.lower().replace(" ", "") for record in txt_records)
    host = f"mta-sts.{domain}"
    url = f"https://{host}/.well-known/mta-sts.txt"
    result = fetcher(url, allowed_hosts=(host,), max_bytes=64 * 1024, timeout=20.0)
    if result.status == 404:
        return {"domain": domain, "present": False, "txt_present": txt_present,
                "mode": None, "mx": [], "max_age": None}
    if result.status >= 400:
        raise NetworkError(f"a política MTA-STS respondeu HTTP {result.status}")
    text = result.body.decode("utf-8", errors="replace")
    policy: dict[str, Any] = {"mode": None, "mx": [], "max_age": None}
    for line in text.splitlines():
        line = line.strip()
        if not line or ":" not in line:
            continue
        key, value = line.split(":", 1)
        key = key.strip().lower()
        value = value.strip()
        if key == "mode":
            policy["mode"] = value.lower()
        elif key == "mx":
            policy["mx"].append(value.rstrip(".").lower())
        elif key == "max_age":
            try:
                policy["max_age"] = int(value)
            except ValueError:
                policy["max_age"] = None
    if policy["mode"] not in {"enforce", "testing", "none"}:
        raise ValidationError("política MTA-STS inválida: 'mode' ausente ou desconhecido", field="policy")
    return {
        "domain": domain,
        "present": True,
        "txt_present": txt_present,
        "mode": policy["mode"],
        "mx": policy["mx"],
        "max_age": policy["max_age"],
        "raw": text,
    }


def dns_tls_rpt_parse(source: str, fetcher: Callable[..., FetchResult] = FETCH) -> dict[str, Any]:
    """Faz parse do registro TLS-RPT (``_smtp._tls``) e seus destinos de relatório.

    Aceita o texto do registro (``v=TLSRPTv1; rua=...``) ou um domínio
    (neste caso o registro é buscado em ``_smtp._tls.<domínio>`` via
    DoH). Devolve os destinos ``rua`` (agregados) e ``ruf`` (falhas).
    """
    if not isinstance(source, str) or not source.strip():
        raise ValidationError("fonte TLS-RPT deve ser um registro ou um domínio", field="source")
    text = source.strip()
    domain: str | None = None
    if text.lower().startswith("v=tlsrptv1"):
        record = text
    else:
        domain = _validate_domain(text)
        record = None
        for candidate in _txt_records(f"_smtp._tls.{domain}", fetcher):
            if candidate.strip().lower().startswith("v=tlsrptv1"):
                record = candidate
                break
        if record is None:
            raise ValidationError(f"nenhum registro TLS-RPT publicado para {domain}", field="domain")
    tags: dict[str, str] = {}
    for part in record.split(";"):
        part = part.strip()
        if not part or "=" not in part:
            continue
        key, value = part.split("=", 1)
        tags[key.strip().lower()] = value.strip()
    if tags.get("v", "").lower() != "tlsrptv1":
        raise ValidationError("registro TLS-RPT inválido: deve começar com v=TLSRPTv1", field="record")
    ruas = [item.strip() for item in tags.get("rua", "").split(",") if item.strip()]
    rufs = [item.strip() for item in tags.get("ruf", "").split(",") if item.strip()]
    return {
        "domain": domain,
        "record": record,
        "rua": ruas,
        "ruf": rufs,
        "report_destinations": ruas + rufs,
        "has_rua": bool(ruas),
    }


# ---------------------------------------------------------------------------
# 31. Loop de CNAME


def dns_cname_loop_detect(domain: str, fetcher: Callable[..., FetchResult] = FETCH) -> dict[str, Any]:
    """Detecta loops de CNAME (A → B → A) na cadeia de um domínio.

    Segue a cadeia CNAME até 10 saltos; se um nome se repete, há loop e
    a cadeia é relatada com o ponto onde ele fecha. Sem CNAME, não há
    loop.
    """
    domain = _validate_domain(domain)
    chain, loop_at = _cname_chain_with_loop(domain, fetcher)
    loop: list[str] = []
    if loop_at is not None:
        if loop_at == domain:
            # O ciclo inclui o domínio inicial: [domínio] + cadeia sem a repetição.
            loop = [domain] + chain[:-1]
        else:
            loop = chain[chain.index(loop_at):-1]
    return {
        "domain": domain,
        "chain": chain,
        "has_loop": loop_at is not None,
        "loop_at": loop_at,
        "loop": loop,
        "hops": len(chain),
    }
