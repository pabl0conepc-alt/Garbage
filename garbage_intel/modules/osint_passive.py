"""DNS passivo e infraestrutura compartilhada (lote B03, grupo B).

Funções passivas sobre dados de DNS passivo *fornecidos* pelo operador
(nenhuma função deste módulo coleta DNS passivo por conta própria) e
sobre infraestrutura compartilhada entre domínios (IP, ASN, NS, MX,
certificado, registrador, SOA). As consultas de rede usam DNS-over-HTTPS
(Cloudflare), crt.sh, RDAP (rdap.org) e RIPEstat, sempre através de
``garbage_intel.net.fetch`` com ``allowed_hosts`` explícito e ``FETCH``
injetável no nível do módulo.

Limitação LGPD: só são usados dados de fontes públicas. Os registros
RDAP podem conter vCards de pessoas físicas; esses dados pessoais são
descartados e nunca retornam nas saídas — só papéis organizacionais
(registrador, abuse) são preservados. Nada aqui identifica pessoas,
burla autenticação ou acessa dado restrito. Os scores (fast-flux, DGA,
bulletproof) são indícios estatísticos sobre infraestrutura, não
vereditos sobre pessoas ou organizações.
"""

from __future__ import annotations

import csv
import hashlib
import io
import ipaddress
import json
import math
import re
import statistics
from datetime import date, datetime, timedelta
from typing import Any, Callable
from urllib.parse import quote

from .. import net
from ..errors import ValidationError
from ..net import FetchResult, NetworkError

FETCH: Callable[..., FetchResult] = net.fetch

DOH_URL = "https://cloudflare-dns.com/dns-query"
DOH_HOSTS = ("cloudflare-dns.com",)
CRTSH_URL = "https://crt.sh/"
CRTSH_HOSTS = ("crt.sh",)
RDAP_URL = "https://rdap.org"
RDAP_HOSTS = ("rdap.org",)
RIPESTAT_URL = "https://stat.ripe.net/data/as-overview/data.json"
RIPESTAT_HOSTS = ("stat.ripe.net",)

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

_MAX_RECORDS = 100_000
_MAX_CANDIDATES = 500
_MAX_DAYS = 366 * 20

_LABEL_RE = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
_VOWELS = set("aeiou")

# Provedores conhecidos por sufixo de host (NS / MX / SOA).
_NS_PROVIDERS: tuple[tuple[str, str], ...] = (
    ("cloudflare", "Cloudflare"),
    ("googledomains", "Google Domains"),
    ("google", "Google"),
    ("amazonaws", "Amazon Route 53"),
    ("azure-dns", "Microsoft Azure DNS"),
    ("azure", "Microsoft Azure"),
    ("digitalocean", "DigitalOcean"),
    ("akamai", "Akamai"),
    ("nsone", "NS1"),
    ("dnsimple", "DNSimple"),
    ("hetzner", "Hetzner"),
    ("ovh", "OVH"),
    ("godaddy", "GoDaddy"),
    ("namecheap", "Namecheap"),
    ("linode", "Linode"),
    ("vultr", "Vultr"),
    ("registrar-servers", "Namecheap"),
    ("ultradns", "UltraDNS"),
    ("dynect", "Oracle Dyn"),
    ("oraclecloud", "Oracle Cloud"),
    ("alibaba", "Alibaba Cloud"),
    ("tencent", "Tencent Cloud"),
    ("cloudns", "ClouDNS"),
)

_MX_PROVIDERS: tuple[tuple[str, str], ...] = (
    ("aspmx.l.google.com", "Google Workspace"),
    ("googlemail.com", "Google Workspace"),
    ("google.com", "Google Workspace"),
    ("outlook.com", "Microsoft 365"),
    ("microsoft.com", "Microsoft 365"),
    ("protection.outlook.com", "Microsoft 365"),
    ("yandex", "Yandex Mail"),
    ("zoho", "Zoho Mail"),
    ("protonmail", "Proton Mail"),
    ("proton.me", "Proton Mail"),
    ("icloud.com", "iCloud Mail"),
    ("apple.com", "iCloud Mail"),
    ("fastmail", "Fastmail"),
    ("tutanota", "Tuta Mail"),
    ("mailbox.org", "mailbox.org"),
    ("gmx", "GMX"),
    ("web.de", "WEB.DE"),
    ("qq.com", "Tencent QQ Mail"),
    ("163.com", "NetEase Mail"),
    ("126.com", "NetEase Mail"),
    ("amazonaws.com", "Amazon SES"),
    ("sendgrid", "SendGrid"),
    ("mailgun", "Mailgun"),
    ("mimecast", "Mimecast"),
    ("proofpoint", "Proofpoint"),
    ("barracuda", "Barracuda"),
)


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
        if label == "*":
            continue
        if not _LABEL_RE.fullmatch(label):
            raise ValidationError(f"domínio inválido: {value!r}", field="domain")
    return domain


def _validate_ip(value: Any) -> str:
    """Normaliza e valida um endereço IP; levanta ``ValidationError`` se inválido."""
    if not isinstance(value, str) or not value.strip():
        raise ValidationError("IP vazio ou inválido", field="ip")
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError as exc:
        raise ValidationError(f"IP inválido: {value!r}", field="ip") from exc


def _parse_date(value: Any, field: str = "date") -> date | None:
    """Converte ``AAAA-MM-DD`` ou ISO 8601 em ``date`` (``None`` se vazio)."""
    if value is None or value == "":
        return None
    if isinstance(value, datetime):
        return value.date()
    if isinstance(value, date):
        return value
    if not isinstance(value, str):
        raise ValidationError(f"data inválida em {field}: {value!r}", field=field)
    text = value.strip()
    try:
        return datetime.fromisoformat(text.replace("Z", "+00:00")).date()
    except ValueError:
        pass
    try:
        return date.fromisoformat(text[:10])
    except ValueError as exc:
        raise ValidationError(f"data inválida em {field}: {value!r}", field=field) from exc


def _validate_period(period: str) -> str:
    """Valida o período de agregação (``day``, ``week`` ou ``month``)."""
    if period not in {"day", "week", "month"}:
        raise ValidationError(
            "period deve ser 'day', 'week' ou 'month'", field="period"
        )
    return period


def _bucket(day: date, period: str) -> str:
    """Devolve o rótulo do balde temporal de uma data."""
    if period == "day":
        return day.isoformat()
    if period == "week":
        monday = day - timedelta(days=day.weekday())
        return monday.isoformat()
    return f"{day.year:04d}-{day.month:02d}"


def _entropy(text: str) -> float:
    """Entropia de Shannon (bits por caractere) de uma string."""
    if not text:
        return 0.0
    counts: dict[str, int] = {}
    for char in text:
        counts[char] = counts.get(char, 0) + 1
    total = len(text)
    return -sum(
        (count / total) * math.log2(count / total) for count in counts.values()
    )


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
        url, DOH_HOSTS, fetcher, headers={"Accept": "application/dns-json"}
    )
    if data is None:
        return {}
    if not isinstance(data, dict):
        raise NetworkError("o resolvedor DoH retornou uma resposta inválida")
    return data


def _doh_answers(data: dict[str, Any], record_type: str) -> list[dict[str, Any]]:
    """Extrai as respostas DoH do tipo pedido (valor, TTL)."""
    wanted = DNS_TYPES[record_type]
    out: list[dict[str, Any]] = []
    for item in data.get("Answer") or []:
        if not isinstance(item, dict) or item.get("type") != wanted:
            continue
        value = str(item.get("data", "")).strip().rstrip(".")
        if not value:
            continue
        ttl = item.get("TTL")
        out.append({"value": value, "ttl": int(ttl) if isinstance(ttl, int) else None})
    return out


def _doh_values(name: str, record_type: str, fetcher: Callable[..., FetchResult]) -> list[str]:
    """Atalho: consulta DoH e devolve só os valores do tipo pedido."""
    return [item["value"] for item in _doh_answers(_doh(name, record_type, fetcher), record_type)]


def _validate_candidates(candidates: Any) -> list[str]:
    """Valida uma lista de domínios candidatos; levanta ``ValidationError``."""
    if not isinstance(candidates, list):
        raise ValidationError("candidates deve ser uma lista de domínios", field="candidates")
    if len(candidates) > _MAX_CANDIDATES:
        raise ValidationError(
            f"candidates excede o limite de {_MAX_CANDIDATES}", field="candidates"
        )
    return [_validate_domain(item) for item in candidates]


def _provider_for(host: str, table: tuple[tuple[str, str], ...]) -> str | None:
    """Devolve o provedor conhecido cujo sufixo casa com ``host``.

    Casa quando os rótulos do sufixo aparecem como sequência contígua
    de rótulos do host (``ns1.cloudflare.com`` casa com ``cloudflare``;
    ``aspmx.l.google.com`` casa com ``aspmx.l.google.com``).
    """
    tokens = [part for part in re.split(r"[^a-z0-9]+", host.lower()) if part]
    for suffix, provider in table:
        suffix_tokens = suffix.split(".")
        for index in range(len(tokens) - len(suffix_tokens) + 1):
            if tokens[index:index + len(suffix_tokens)] == suffix_tokens:
                return provider
    return None


# ---------------------------------------------------------------------------
# Normalização dos registros de DNS passivo
#
# Formato aceito por registro (dict): ``domain`` (ou ``qname``/``name``),
# ``type`` (ou ``rtype``/``record_type``), ``value`` (ou ``rdata``/``answer``/
# ``data``), ``first_seen`` (ou ``first``/``timestamp``), ``last_seen``
# (ou ``last``/``timestamp``), ``ttl`` e ``count`` opcionais. ``timestamp``
# sozinho vale como primeira e última observação.
# ---------------------------------------------------------------------------

_RECORD_KEYS = {
    "domain": ("domain", "qname", "name"),
    "type": ("type", "rtype", "record_type"),
    "value": ("value", "rdata", "answer", "data"),
    "first_seen": ("first_seen", "first", "timestamp"),
    "last_seen": ("last_seen", "last", "timestamp"),
    "ttl": ("ttl",),
    "count": ("count", "observations"),
}


def _pick(record: dict[str, Any], field: str) -> Any:
    """Devolve o primeiro valor presente de ``field`` nas chaves aceitas."""
    for key in _RECORD_KEYS[field]:
        if key in record and record[key] not in (None, ""):
            return record[key]
    return None


def _normalize_records(records: Any) -> list[dict[str, Any]]:
    """Normaliza e valida uma lista de registros de DNS passivo."""
    if not isinstance(records, list):
        raise ValidationError("records deve ser uma lista de registros", field="records")
    if len(records) > _MAX_RECORDS:
        raise ValidationError(
            f"records excede o limite de {_MAX_RECORDS}", field="records"
        )
    normalized: list[dict[str, Any]] = []
    for index, record in enumerate(records):
        if not isinstance(record, dict):
            raise ValidationError(
                f"registro {index} deve ser um dict", field="records"
            )
        domain = _pick(record, "domain")
        rtype = _pick(record, "type")
        value = _pick(record, "value")
        if not isinstance(domain, str) or not domain.strip():
            raise ValidationError(f"registro {index} sem domínio", field="records")
        if not isinstance(rtype, str) or not rtype.strip():
            raise ValidationError(f"registro {index} sem tipo", field="records")
        if not isinstance(value, str) or not value.strip():
            raise ValidationError(f"registro {index} sem valor", field="records")
        rtype = rtype.strip().upper()
        if rtype not in DNS_TYPES:
            raise ValidationError(
                f"registro {index} com tipo desconhecido: {rtype!r}", field="records"
            )
        first = _parse_date(_pick(record, "first_seen"), "first_seen")
        last = _parse_date(_pick(record, "last_seen"), "last_seen")
        if first is None and last is None:
            raise ValidationError(
                f"registro {index} sem first_seen/last_seen", field="records"
            )
        first = first or last
        last = last or first
        assert first is not None and last is not None
        if last < first:
            raise ValidationError(
                f"registro {index} com last_seen anterior a first_seen", field="records"
            )
        ttl_raw = _pick(record, "ttl")
        ttl: int | None = None
        if ttl_raw is not None:
            if isinstance(ttl_raw, bool) or not isinstance(ttl_raw, int) or ttl_raw < 0:
                raise ValidationError(f"registro {index} com TTL inválido", field="records")
            ttl = ttl_raw
        count_raw = _pick(record, "count")
        count = 1
        if count_raw is not None:
            if isinstance(count_raw, bool) or not isinstance(count_raw, int) or count_raw < 1:
                raise ValidationError(
                    f"registro {index} com count inválido", field="records"
                )
            count = count_raw
        normalized.append({
            "domain": _validate_domain(domain),
            "type": rtype,
            "value": value.strip().rstrip("."),
            "first_seen": first,
            "last_seen": last,
            "ttl": ttl,
            "count": count,
        })
    return normalized


def _is_subdomain_of(name: str, domain: str) -> bool:
    """``True`` se ``name`` é o próprio domínio ou um subdomínio dele."""
    return name == domain or name.endswith("." + domain)


def _key(record: dict[str, Any]) -> tuple[str, str, str]:
    """Chave de identidade de um registro: (domínio, tipo, valor)."""
    return (record["domain"], record["type"], record["value"])


# ---------------------------------------------------------------------------
# DNS passivo (dados fornecidos)
# ---------------------------------------------------------------------------


def passive_dns_timeline(
    records: list[dict[str, Any]],
    domain: str | None = None,
    record_type: str | None = None,
) -> list[dict[str, Any]]:
    """Monta a linha do tempo de resoluções a partir dos dados passivos.

    Cada evento traz ``date`` (first_seen), ``domain``, ``type``,
    ``value``, ``ttl`` e ``last_seen``, ordenados por data. Com
    ``domain``, inclui o domínio e seus subdomínios; com
    ``record_type``, filtra o tipo (``A``, ``AAAA``, ``NS`` etc.).
    """
    data = _normalize_records(records)
    if domain is not None:
        domain = _validate_domain(domain)
    if record_type is not None:
        record_type = record_type.strip().upper()
        if record_type not in DNS_TYPES:
            raise ValidationError(f"tipo desconhecido: {record_type!r}", field="record_type")
    events = [
        {
            "date": item["first_seen"].isoformat(),
            "domain": item["domain"],
            "type": item["type"],
            "value": item["value"],
            "ttl": item["ttl"],
            "last_seen": item["last_seen"].isoformat(),
            "count": item["count"],
        }
        for item in data
        if (domain is None or _is_subdomain_of(item["domain"], domain))
        and (record_type is None or item["type"] == record_type)
    ]
    events.sort(key=lambda event: (event["date"], event["domain"], event["type"], event["value"]))
    return events


def passive_dns_first_seen(records: list[dict[str, Any]], target: str) -> str | None:
    """Determina a primeira aparição de um domínio ou IP nos dados passivos.

    Se ``target`` é um IP, busca valores A/AAAA iguais a ele; se é um
    domínio, busca registros desse domínio. Devolve a data ISO ou
    ``None`` quando o alvo não aparece.
    """
    data = _normalize_records(records)
    if not isinstance(target, str) or not target.strip():
        raise ValidationError("target vazio ou inválido", field="target")
    target = target.strip().lower()
    try:
        ipaddress.ip_address(target)
        is_ip = True
    except ValueError:
        is_ip = False
    seen: list[date] = []
    for item in data:
        if is_ip:
            if item["type"] in {"A", "AAAA"} and item["value"].lower() == target:
                seen.append(item["first_seen"])
        elif item["domain"] == target:
            seen.append(item["first_seen"])
    return min(seen).isoformat() if seen else None


def passive_dns_last_seen(records: list[dict[str, Any]], target: str) -> str | None:
    """Determina a última aparição de um domínio ou IP nos dados passivos.

    Mesma lógica de ``passive_dns_first_seen``, mas com a última data
    observada. Devolve a data ISO ou ``None`` quando o alvo não aparece.
    """
    data = _normalize_records(records)
    if not isinstance(target, str) or not target.strip():
        raise ValidationError("target vazio ou inválido", field="target")
    target = target.strip().lower()
    try:
        ipaddress.ip_address(target)
        is_ip = True
    except ValueError:
        is_ip = False
    seen: list[date] = []
    for item in data:
        if is_ip:
            if item["type"] in {"A", "AAAA"} and item["value"].lower() == target:
                seen.append(item["last_seen"])
        elif item["domain"] == target:
            seen.append(item["last_seen"])
    return max(seen).isoformat() if seen else None


def passive_dns_ip_history(records: list[dict[str, Any]], domain: str) -> list[dict[str, Any]]:
    """Levanta o histórico de IPs de um domínio nos dados passivos.

    Cada item traz ``ip``, ``first_seen``, ``last_seen`` e ``count`` de
    observações, ordenado pela primeira aparição.
    """
    data = _normalize_records(records)
    domain = _validate_domain(domain)
    history: dict[str, dict[str, Any]] = {}
    for item in data:
        if item["domain"] != domain or item["type"] not in {"A", "AAAA"}:
            continue
        entry = history.setdefault(item["value"], {
            "ip": item["value"],
            "first_seen": item["first_seen"],
            "last_seen": item["last_seen"],
            "count": 0,
        })
        entry["first_seen"] = min(entry["first_seen"], item["first_seen"])
        entry["last_seen"] = max(entry["last_seen"], item["last_seen"])
        entry["count"] += item["count"]
    out = sorted(history.values(), key=lambda entry: (entry["first_seen"], entry["ip"]))
    for entry in out:
        entry["first_seen"] = entry["first_seen"].isoformat()
        entry["last_seen"] = entry["last_seen"].isoformat()
    return out


def passive_dns_domain_history(records: list[dict[str, Any]], ip: str) -> list[dict[str, Any]]:
    """Levanta o histórico de domínios resolvidos para um IP.

    É a co-hospedagem histórica: cada item traz ``domain``,
    ``first_seen`` e ``last_seen``, ordenado pela primeira aparição.
    """
    data = _normalize_records(records)
    ip = _validate_ip(ip)
    history: dict[str, dict[str, Any]] = {}
    for item in data:
        if item["type"] not in {"A", "AAAA"} or item["value"] != ip:
            continue
        entry = history.setdefault(item["domain"], {
            "domain": item["domain"],
            "first_seen": item["first_seen"],
            "last_seen": item["last_seen"],
            "count": 0,
        })
        entry["first_seen"] = min(entry["first_seen"], item["first_seen"])
        entry["last_seen"] = max(entry["last_seen"], item["last_seen"])
        entry["count"] += item["count"]
    out = sorted(history.values(), key=lambda entry: (entry["first_seen"], entry["domain"]))
    for entry in out:
        entry["first_seen"] = entry["first_seen"].isoformat()
        entry["last_seen"] = entry["last_seen"].isoformat()
    return out


def passive_dns_record_count(
    records: list[dict[str, Any]], period: str = "month"
) -> dict[str, dict[str, int]]:
    """Conta registros por tipo ao longo do tempo nos dados passivos.

    Devolve ``{período: {tipo: quantidade}}`` com o período em
    ``day``/``week``/``month`` (balde da ``first_seen``).
    """
    data = _normalize_records(records)
    _validate_period(period)
    counts: dict[str, dict[str, int]] = {}
    for item in data:
        bucket = counts.setdefault(_bucket(item["first_seen"], period), {})
        bucket[item["type"]] = bucket.get(item["type"], 0) + item["count"]
    return dict(sorted(counts.items()))


def passive_dns_churn_rate(
    records: list[dict[str, Any]], domain: str, period: str = "month"
) -> list[dict[str, Any]]:
    """Calcula a taxa de rotatividade de IPs de um domínio por período.

    Para cada período, ``ips`` são os IPs ativos (observação que cobre
    o período), ``new_ips`` os que aparecem pela primeira vez nele e
    ``churn_rate`` é ``new_ips / ips`` (0 a 1).
    """
    data = _normalize_records(records)
    domain = _validate_domain(domain)
    _validate_period(period)
    ips = passive_dns_ip_history(records, domain)
    if not ips:
        return []
    parsed = [
        (entry["ip"], date.fromisoformat(entry["first_seen"]), date.fromisoformat(entry["last_seen"]))
        for entry in ips
    ]
    buckets: dict[str, tuple[date, date]] = {}
    for _, first, last in parsed:
        cursor = first
        while cursor <= last:
            label = _bucket(cursor, period)
            if label not in buckets:
                if period == "day":
                    start, end = cursor, cursor
                elif period == "week":
                    start = cursor - timedelta(days=cursor.weekday())
                    end = start + timedelta(days=6)
                else:
                    start = cursor.replace(day=1)
                    end = (start.replace(day=28) + timedelta(days=4)).replace(day=1) - timedelta(days=1)
                buckets[label] = (start, end)
            cursor = buckets[label][1] + timedelta(days=1)
    out: list[dict[str, Any]] = []
    for label in sorted(buckets):
        start, end = buckets[label]
        active = {ip for ip, first, last in parsed if first <= end and last >= start}
        new = {ip for ip, first, _ in parsed if start <= first <= end}
        out.append({
            "period": label,
            "ips": len(active),
            "new_ips": len(new),
            "churn_rate": round(len(new) / len(active), 4) if active else 0.0,
        })
    return out


def passive_dns_fast_flux_score(records: list[dict[str, Any]], domain: str) -> dict[str, Any]:
    """Calcula score de fast-flux de um domínio (0 a 100).

    Combina quantidade de IPs distintos, diversidade de redes /24 (ou
    /48 para IPv6), TTL médio baixo e rotação (IPs novos por dia).
    Acima de 70 o indício é alto; abaixo de 30, baixo. É um indício
    estatístico, não uma prova de malícia.
    """
    data = _normalize_records(records)
    domain = _validate_domain(domain)
    history = passive_dns_ip_history(records, domain)
    if not history:
        return {
            "domain": domain, "score": 0, "level": "baixo", "ip_count": 0,
            "network_count": 0, "avg_ttl": None, "ips_per_day": 0.0,
        }
    networks: set[str] = set()
    for entry in history:
        try:
            parsed = ipaddress.ip_address(entry["ip"])
        except ValueError:
            continue
        prefix = 24 if isinstance(parsed, ipaddress.IPv4Address) else 48
        networks.add(str(ipaddress.ip_network(f"{entry['ip']}/{prefix}", strict=False)))
    ttls = [
        item["ttl"] for item in data
        if item["domain"] == domain and item["type"] in {"A", "AAAA"} and item["ttl"] is not None
    ]
    avg_ttl = round(statistics.fmean(ttls), 1) if ttls else None
    first = min(date.fromisoformat(e["first_seen"]) for e in history)
    last = max(date.fromisoformat(e["last_seen"]) for e in history)
    span_days = max(1, (last - first).days + 1)
    ips_per_day = round(len(history) / span_days, 2)
    score = 0.0
    score += min(40.0, len(history) * 2.0)
    score += min(20.0, len(networks) * 2.0)
    if avg_ttl is not None:
        score += 25.0 if avg_ttl <= 60 else (15.0 if avg_ttl <= 300 else (5.0 if avg_ttl <= 3600 else 0.0))
    score += 15.0 if ips_per_day >= 5 else (8.0 if ips_per_day >= 2 else 0.0)
    total = min(100, int(round(score)))
    level = "alto" if total >= 70 else ("moderado" if total >= 30 else "baixo")
    return {
        "domain": domain,
        "score": total,
        "level": level,
        "ip_count": len(history),
        "network_count": len(networks),
        "avg_ttl": avg_ttl,
        "ips_per_day": ips_per_day,
    }


def passive_dns_dga_hint(records: list[dict[str, Any]], domain: str) -> dict[str, Any]:
    """Aponta indício de DGA em um domínio (entropia e volume de subdomínios).

    Analisa os rótulos dos subdomínios observados: entropia média alta
    e baixa proporção de vogais sugerem nomes gerados por algoritmo.
    Score 0 a 100; acima de 70 o indício é alto.
    """
    data = _normalize_records(records)
    domain = _validate_domain(domain)
    labels: list[str] = []
    for item in data:
        if item["domain"] == domain or not item["domain"].endswith("." + domain):
            continue
        prefix = item["domain"][: -(len(domain) + 1)]
        labels.extend(part for part in prefix.split(".") if part)
    if not labels:
        return {
            "domain": domain, "score": 0, "level": "baixo", "subdomain_count": 0,
            "avg_entropy": 0.0, "avg_label_length": 0.0, "vowel_ratio": 0.0,
        }
    entropies = [_entropy(label) for label in labels]
    avg_entropy = round(statistics.fmean(entropies), 2)
    avg_length = round(statistics.fmean(len(label) for label in labels), 2)
    letters = "".join(labels)
    vowel_ratio = round(
        sum(1 for char in letters if char in _VOWELS) / max(1, len(letters)), 3
    )
    score = 0.0
    score += 40.0 if avg_entropy >= 4.0 else (20.0 if avg_entropy >= 3.5 else 0.0)
    score += 25.0 if vowel_ratio < 0.25 else (10.0 if vowel_ratio < 0.35 else 0.0)
    score += 20.0 if len(labels) >= 50 else (10.0 if len(labels) >= 10 else 0.0)
    score += 15.0 if avg_length >= 12 else (5.0 if avg_length >= 8 else 0.0)
    total = min(100, int(round(score)))
    level = "alto" if total >= 70 else ("moderado" if total >= 30 else "baixo")
    return {
        "domain": domain,
        "score": total,
        "level": level,
        "subdomain_count": len(labels),
        "avg_entropy": avg_entropy,
        "avg_label_length": avg_length,
        "vowel_ratio": vowel_ratio,
    }


def passive_dns_subdomain_burst(
    records: list[dict[str, Any]],
    domain: str,
    window_days: int = 7,
    threshold: int = 5,
) -> list[dict[str, Any]]:
    """Detecta rajadas de subdomínios novos de um domínio em um período.

    Agrupa as primeiras aparições de subdomínios em janelas de
    ``window_days`` dias; janelas com ao menos ``threshold`` subdomínios
    novos são devolvidas com a lista deles.
    """
    data = _normalize_records(records)
    domain = _validate_domain(domain)
    if isinstance(window_days, bool) or not isinstance(window_days, int) or window_days < 1:
        raise ValidationError("window_days deve ser um inteiro >= 1", field="window_days")
    if isinstance(threshold, bool) or not isinstance(threshold, int) or threshold < 1:
        raise ValidationError("threshold deve ser um inteiro >= 1", field="threshold")
    first_seen: dict[str, date] = {}
    for item in data:
        if item["domain"] == domain or not item["domain"].endswith("." + domain):
            continue
        current = first_seen.get(item["domain"])
        if current is None or item["first_seen"] < current:
            first_seen[item["domain"]] = item["first_seen"]
    if not first_seen:
        return []
    start = min(first_seen.values())
    end = max(first_seen.values())
    bursts: list[dict[str, Any]] = []
    cursor = start
    while cursor <= end:
        window_end = cursor + timedelta(days=window_days - 1)
        names = sorted(
            name for name, seen in first_seen.items() if cursor <= seen <= window_end
        )
        if len(names) >= threshold:
            bursts.append({
                "window_start": cursor.isoformat(),
                "window_end": window_end.isoformat(),
                "count": len(names),
                "new_subdomains": names,
            })
        cursor = window_end + timedelta(days=1)
    return bursts


def passive_dns_cohosted_domains(records: list[dict[str, Any]], domain: str) -> list[str]:
    """Lista domínios co-hospedados no mesmo IP segundo os dados passivos.

    Domínios (fora da própria árvore do domínio) que já resolveram
    para algum IP do domínio pedido.
    """
    data = _normalize_records(records)
    domain = _validate_domain(domain)
    ips = {
        item["value"] for item in data
        if item["domain"] == domain and item["type"] in {"A", "AAAA"}
    }
    if not ips:
        return []
    cohosted = {
        item["domain"] for item in data
        if item["type"] in {"A", "AAAA"} and item["value"] in ips
        and not _is_subdomain_of(item["domain"], domain)
    }
    return sorted(cohosted)


def passive_dns_shared_ip_graph(records: list[dict[str, Any]]) -> dict[str, Any]:
    """Constrói o grafo IP ↔ domínio a partir dos dados passivos.

    Nós são ``ip:<endereço>`` e ``domain:<domínio>``; arestas ligam cada
    domínio aos IPs para os quais já resolveu (A/AAAA), com
    ``first_seen`` e ``last_seen`` da observação.
    """
    data = _normalize_records(records)
    nodes: dict[str, dict[str, str]] = {}
    edges: list[dict[str, Any]] = []
    seen_edges: set[tuple[str, str]] = set()
    for item in data:
        if item["type"] not in {"A", "AAAA"}:
            continue
        domain_id = f"domain:{item['domain']}"
        ip_id = f"ip:{item['value']}"
        nodes.setdefault(domain_id, {"id": domain_id, "kind": "domain", "label": item["domain"]})
        nodes.setdefault(ip_id, {"id": ip_id, "kind": "ip", "label": item["value"]})
        if (domain_id, ip_id) in seen_edges:
            continue
        seen_edges.add((domain_id, ip_id))
        edges.append({
            "source": domain_id,
            "target": ip_id,
            "type": item["type"],
            "first_seen": item["first_seen"].isoformat(),
            "last_seen": item["last_seen"].isoformat(),
        })
    return {
        "nodes": [nodes[key] for key in sorted(nodes)],
        "edges": edges,
    }


def passive_dns_orphan_ip_detect(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Detecta IPs órfãos (sem nenhum domínio ativo nos dados).

    Um IP é órfão quando, para todos os domínios que já resolveram
    para ele, a última observação do IP é anterior à última atividade
    do domínio — ou seja, o domínio seguiu ativo em outro IP e
    abandonou este.
    """
    data = _normalize_records(records)
    domain_latest: dict[str, date] = {}
    ip_latest: dict[str, date] = {}
    ip_domains: dict[str, set[str]] = {}
    for item in data:
        if item["type"] not in {"A", "AAAA"}:
            continue
        domain_latest[item["domain"]] = max(
            domain_latest.get(item["domain"], item["last_seen"]), item["last_seen"]
        )
        ip_latest[item["value"]] = max(
            ip_latest.get(item["value"], item["last_seen"]), item["last_seen"]
        )
        ip_domains.setdefault(item["value"], set()).add(item["domain"])
    orphans: list[dict[str, Any]] = []
    for ip in sorted(ip_latest):
        domains = ip_domains[ip]
        if all(ip_latest[ip] < domain_latest[domain] for domain in domains):
            orphans.append({
                "ip": ip,
                "last_seen": ip_latest[ip].isoformat(),
                "former_domains": sorted(domains),
            })
    return orphans


def passive_dns_ttl_history(
    records: list[dict[str, Any]], domain: str, record_type: str | None = None
) -> list[dict[str, Any]]:
    """Mostra a evolução dos TTLs de um domínio ao longo do tempo.

    Cada item traz ``date`` (first_seen), ``type``, ``value`` e ``ttl``,
    ordenado por data. Com ``record_type``, filtra o tipo.
    """
    data = _normalize_records(records)
    domain = _validate_domain(domain)
    if record_type is not None:
        record_type = record_type.strip().upper()
        if record_type not in DNS_TYPES:
            raise ValidationError(f"tipo desconhecido: {record_type!r}", field="record_type")
    out = [
        {
            "date": item["first_seen"].isoformat(),
            "type": item["type"],
            "value": item["value"],
            "ttl": item["ttl"],
        }
        for item in data
        if item["domain"] == domain
        and item["ttl"] is not None
        and (record_type is None or item["type"] == record_type)
    ]
    out.sort(key=lambda entry: (entry["date"], entry["type"], entry["value"]))
    return out


def _history_by_value(
    records: list[dict[str, Any]], domain: str, record_type: str, key: str
) -> list[dict[str, Any]]:
    """Agrupa registros de um tipo por valor, com first/last_seen."""
    data = _normalize_records(records)
    domain = _validate_domain(domain)
    grouped: dict[str, dict[str, Any]] = {}
    for item in data:
        if item["domain"] != domain or item["type"] != record_type:
            continue
        entry = grouped.setdefault(item["value"], {
            key: item["value"],
            "first_seen": item["first_seen"],
            "last_seen": item["last_seen"],
            "count": 0,
        })
        entry["first_seen"] = min(entry["first_seen"], item["first_seen"])
        entry["last_seen"] = max(entry["last_seen"], item["last_seen"])
        entry["count"] += item["count"]
    out = sorted(grouped.values(), key=lambda entry: (entry["first_seen"], entry[key]))
    for entry in out:
        entry["first_seen"] = entry["first_seen"].isoformat()
        entry["last_seen"] = entry["last_seen"].isoformat()
    return out


def passive_dns_ns_history(records: list[dict[str, Any]], domain: str) -> list[dict[str, Any]]:
    """Mostra o histórico de nameservers de um domínio.

    Cada item traz ``nameserver``, ``first_seen`` e ``last_seen``.
    """
    return _history_by_value(records, domain, "NS", "nameserver")


def passive_dns_mx_history(records: list[dict[str, Any]], domain: str) -> list[dict[str, Any]]:
    """Mostra o histórico de MX de um domínio.

    Cada item traz ``mx`` (valor cru do registro, com preferência),
    ``first_seen`` e ``last_seen``.
    """
    return _history_by_value(records, domain, "MX", "mx")


def passive_dns_cname_history(records: list[dict[str, Any]], domain: str) -> list[dict[str, Any]]:
    """Mostra o histórico de CNAMEs de um domínio.

    Cada item traz ``cname`` (alvo), ``first_seen`` e ``last_seen``.
    """
    return _history_by_value(records, domain, "CNAME", "cname")


def passive_dns_wildcard_history(records: list[dict[str, Any]], domain: str) -> dict[str, Any]:
    """Registra quando um wildcard surgiu no DNS passivo de um domínio.

    Procura registros ``*.domínio``; devolve se há wildcard, a primeira
    aparição e os registros encontrados.
    """
    data = _normalize_records(records)
    domain = _validate_domain(domain)
    found = [
        item for item in data
        if item["domain"] == f"*.{domain}" or item["domain"].endswith(f".*.{domain}")
        or (item["domain"].startswith("*.") and item["domain"][2:] == domain)
    ]
    if not found:
        return {"domain": domain, "wildcard": False, "first_seen": None, "records": []}
    first = min(item["first_seen"] for item in found)
    return {
        "domain": domain,
        "wildcard": True,
        "first_seen": first.isoformat(),
        "records": [
            {
                "type": item["type"],
                "value": item["value"],
                "first_seen": item["first_seen"].isoformat(),
                "last_seen": item["last_seen"].isoformat(),
            }
            for item in sorted(found, key=lambda entry: entry["first_seen"])
        ],
    }


def _merged_intervals(records: list[dict[str, Any]], domain: str) -> list[tuple[date, date]]:
    """Intervalos de atividade A/AAAA de um domínio, fundindo sobreposições."""
    data = _normalize_records(records)
    domain = _validate_domain(domain)
    intervals = sorted(
        (item["first_seen"], item["last_seen"])
        for item in data
        if item["domain"] == domain and item["type"] in {"A", "AAAA"}
    )
    merged: list[list[date]] = []
    for start, end in intervals:
        if merged and start <= merged[-1][1] + timedelta(days=1):
            merged[-1][1] = max(merged[-1][1], end)
        else:
            merged.append([start, end])
    return [(start, end) for start, end in merged]


def passive_dns_resurrection_detect(
    records: list[dict[str, Any]], domain: str, gap_days: int = 90
) -> list[dict[str, Any]]:
    """Detecta domínio que volta a resolver após período de inatividade.

    Compara os intervalos de atividade A/AAAA: lacunas maiores que
    ``gap_days`` dias entre o fim de um intervalo e o início do
    próximo são ressurreições.
    """
    if isinstance(gap_days, bool) or not isinstance(gap_days, int) or gap_days < 1:
        raise ValidationError("gap_days deve ser um inteiro >= 1", field="gap_days")
    intervals = _merged_intervals(records, domain)
    out: list[dict[str, Any]] = []
    for (_, prev_end), (next_start, _) in zip(intervals, intervals[1:]):
        gap = (next_start - prev_end).days - 1
        if gap >= gap_days:
            out.append({
                "inactive_from": (prev_end + timedelta(days=1)).isoformat(),
                "inactive_until": (next_start - timedelta(days=1)).isoformat(),
                "gap_days": gap,
                "resumed_on": next_start.isoformat(),
            })
    return out


def passive_dns_dormancy_period(records: list[dict[str, Any]], domain: str) -> list[dict[str, Any]]:
    """Calcula os períodos de dormência de um domínio nos dados passivos.

    Todas as lacunas entre intervalos de atividade A/AAAA (qualquer
    tamanho), com início, fim e duração em dias.
    """
    intervals = _merged_intervals(records, domain)
    out: list[dict[str, Any]] = []
    for (_, prev_end), (next_start, _) in zip(intervals, intervals[1:]):
        gap = (next_start - prev_end).days - 1
        if gap > 0:
            out.append({
                "dormant_from": (prev_end + timedelta(days=1)).isoformat(),
                "dormant_until": (next_start - timedelta(days=1)).isoformat(),
                "gap_days": gap,
            })
    return out


def _crtsh_certs(domain: str, fetcher: Callable[..., FetchResult]) -> list[dict[str, Any]]:
    """Busca os certificados de um domínio no crt.sh (JSON público)."""
    url = f"{CRTSH_URL}?q={quote(domain, safe='')}&output=json"
    data = _fetch_json(url, CRTSH_HOSTS, fetcher, timeout=30.0)
    if data is None:
        return []
    if not isinstance(data, list):
        raise NetworkError("o crt.sh retornou uma resposta inválida")
    return [item for item in data if isinstance(item, dict)]


def _crtsh_domains(certs: list[dict[str, Any]]) -> list[str]:
    """Extrai os domínios distintos (SANs) de uma lista de certificados crt.sh."""
    domains: set[str] = set()
    for cert in certs:
        raw = str(cert.get("name_value") or "")
        for name in raw.splitlines():
            name = name.strip().lower().rstrip(".")
            if name and not name.startswith("*."):
                domains.add(name)
            elif name.startswith("*."):
                domains.add(name[2:])
    return sorted(domains)


def _crtsh_first_date(certs: list[dict[str, Any]]) -> date | None:
    """Menor ``not_before`` entre os certificados (ou ``None``)."""
    dates = [
        _parse_date(cert.get("not_before"), "not_before")
        for cert in certs
    ]
    dates = [item for item in dates if item is not None]
    return min(dates) if dates else None


def passive_dns_age_at_first_cert(
    domain: str,
    records: list[dict[str, Any]],
    fetcher: Callable[..., FetchResult] = FETCH,
) -> dict[str, Any]:
    """Cruza a idade do domínio na primeira emissão de certificado (CT).

    ``first_seen`` vem dos dados passivos; ``first_cert`` é o menor
    ``not_before`` do crt.sh. ``age_days`` é a diferença entre eles
    (``None`` se faltar um dos dois).
    """
    domain = _validate_domain(domain)
    first_seen = passive_dns_first_seen(records, domain)
    certs = _crtsh_certs(domain, fetcher)
    first_cert = _crtsh_first_date(certs)
    age_days: int | None = None
    if first_seen and first_cert:
        age_days = (first_cert - date.fromisoformat(first_seen)).days
    return {
        "domain": domain,
        "first_seen": first_seen,
        "first_cert": first_cert.isoformat() if first_cert else None,
        "age_days": age_days,
        "cert_count": len(certs),
    }


def passive_dns_source_agreement(
    records_a: list[dict[str, Any]], records_b: list[dict[str, Any]]
) -> dict[str, Any]:
    """Mede a concordância entre duas fontes de DNS passivo fornecidas.

    Compara os conjuntos de (domínio, tipo, valor): ``agreement`` é o
    índice de Jaccard entre as fontes (0 a 1).
    """
    keys_a = {_key(item) for item in _normalize_records(records_a)}
    keys_b = {_key(item) for item in _normalize_records(records_b)}
    common = keys_a & keys_b
    union = keys_a | keys_b
    return {
        "agreement": round(len(common) / len(union), 4) if union else 1.0,
        "common": len(common),
        "only_a": len(keys_a - keys_b),
        "only_b": len(keys_b - keys_a),
        "total_a": len(keys_a),
        "total_b": len(keys_b),
    }


def passive_dns_volume_profile(
    records: list[dict[str, Any]], period: str = "month"
) -> dict[str, int]:
    """Traça o perfil de volume de resoluções por período.

    Devolve ``{período: quantidade de observações}`` (balde da
    ``first_seen``), ponderado pelo ``count`` de cada registro.
    """
    data = _normalize_records(records)
    _validate_period(period)
    profile: dict[str, int] = {}
    for item in data:
        label = _bucket(item["first_seen"], period)
        profile[label] = profile.get(label, 0) + item["count"]
    return dict(sorted(profile.items()))


def passive_dns_anomaly_window(
    records: list[dict[str, Any]], period: str = "week", sigma: float = 2.0
) -> list[dict[str, Any]]:
    """Identifica janelas anômalas (picos de mudança) nos dados passivos.

    Períodos cujo volume se afasta da média por mais de ``sigma``
    desvios-padrão (para cima ou para baixo). Precisa de ao menos 3
    períodos com dados; com menos, devolve lista vazia.
    """
    if isinstance(sigma, bool) or not isinstance(sigma, (int, float)) or sigma <= 0:
        raise ValidationError("sigma deve ser um número > 0", field="sigma")
    profile = passive_dns_volume_profile(records, period)
    counts = list(profile.values())
    if len(counts) < 3:
        return []
    mean = statistics.fmean(counts)
    stdev = statistics.pstdev(counts)
    if stdev == 0:
        return []
    out: list[dict[str, Any]] = []
    for label, count in sorted(profile.items()):
        z = (count - mean) / stdev
        if abs(z) >= sigma:
            out.append({
                "period": label,
                "count": count,
                "mean": round(mean, 2),
                "z": round(z, 2),
                "direction": "pico" if z > 0 else "queda",
            })
    return out


def passive_dns_export_timeline(
    records: list[dict[str, Any]], domain: str | None = None, fmt: str = "json"
) -> str:
    """Exporta a linha do tempo passiva em formato estruturado (JSON/CSV).

    ``fmt`` é ``"json"`` (lista de eventos) ou ``"csv"`` (colunas
    date,domain,type,value,ttl,last_seen,count).
    """
    if fmt not in {"json", "csv"}:
        raise ValidationError("fmt deve ser 'json' ou 'csv'", field="fmt")
    events = passive_dns_timeline(records, domain=domain)
    if fmt == "json":
        return json.dumps(events, ensure_ascii=False, indent=2)
    buffer = io.StringIO()
    writer = csv.DictWriter(
        buffer,
        fieldnames=["date", "domain", "type", "value", "ttl", "last_seen", "count"],
    )
    writer.writeheader()
    for event in events:
        writer.writerow({key: "" if event[key] is None else event[key] for key in writer.fieldnames or []})
    return buffer.getvalue()


def passive_dns_mx_provider_history(
    records: list[dict[str, Any]], domain: str
) -> list[dict[str, Any]]:
    """Mostra o histórico de provedores de e-mail (MX) de um domínio.

    Agrupa os MX por provedor conhecido (Google Workspace, Microsoft
    365, Zoho etc., pelo sufixo do host); MX sem provedor conhecido
    ficam como ``"desconhecido"``.
    """
    data = _normalize_records(records)
    domain = _validate_domain(domain)
    grouped: dict[str, dict[str, Any]] = {}
    for item in data:
        if item["domain"] != domain or item["type"] != "MX":
            continue
        exchange = item["value"].split()[-1].rstrip(".")
        provider = _provider_for(exchange, _MX_PROVIDERS) or "desconhecido"
        entry = grouped.setdefault(provider, {
            "provider": provider,
            "exchanges": set(),
            "first_seen": item["first_seen"],
            "last_seen": item["last_seen"],
        })
        entry["exchanges"].add(exchange)
        entry["first_seen"] = min(entry["first_seen"], item["first_seen"])
        entry["last_seen"] = max(entry["last_seen"], item["last_seen"])
    out = []
    for entry in sorted(grouped.values(), key=lambda item: item["first_seen"]):
        out.append({
            "provider": entry["provider"],
            "exchanges": sorted(entry["exchanges"]),
            "first_seen": entry["first_seen"].isoformat(),
            "last_seen": entry["last_seen"].isoformat(),
        })
    return out


def passive_dns_soa_history(records: list[dict[str, Any]], domain: str) -> list[dict[str, Any]]:
    """Mostra o histórico de SOA (mname) de um domínio.

    Cada item traz ``mname``, ``serial`` (quando parseável),
    ``first_seen`` e ``last_seen``.
    """
    data = _normalize_records(records)
    domain = _validate_domain(domain)
    grouped: dict[str, dict[str, Any]] = {}
    for item in data:
        if item["domain"] != domain or item["type"] != "SOA":
            continue
        parts = item["value"].split()
        mname = parts[0].rstrip(".") if parts else item["value"]
        serial: int | None = None
        if len(parts) >= 3 and parts[2].isdigit():
            serial = int(parts[2])
        key = (mname, serial)
        entry = grouped.setdefault(key, {
            "mname": mname,
            "serial": serial,
            "first_seen": item["first_seen"],
            "last_seen": item["last_seen"],
            "count": 0,
        })
        entry["first_seen"] = min(entry["first_seen"], item["first_seen"])
        entry["last_seen"] = max(entry["last_seen"], item["last_seen"])
        entry["count"] += item["count"]
    out = sorted(grouped.values(), key=lambda entry: (entry["first_seen"], entry["mname"]))
    for entry in out:
        entry["first_seen"] = entry["first_seen"].isoformat()
        entry["last_seen"] = entry["last_seen"].isoformat()
    return out


# ---------------------------------------------------------------------------
# Infraestrutura compartilhada
# ---------------------------------------------------------------------------


def infra_shared_ip_domains(records: list[dict[str, Any]], ip: str) -> list[str]:
    """Lista domínios no mesmo IP a partir de dados passivos fornecidos."""
    data = _normalize_records(records)
    ip = _validate_ip(ip)
    return sorted({
        item["domain"] for item in data
        if item["type"] in {"A", "AAAA"} and item["value"] == ip
    })


def _parse_asn(value: Any) -> int:
    """Normaliza um ASN (``1234`` ou ``"AS1234"``) para inteiro."""
    if isinstance(value, bool):
        raise ValidationError("ASN inválido", field="asn")
    if isinstance(value, int):
        asn = value
    elif isinstance(value, str) and re.fullmatch(r"(?i)as?\d+", value.strip()):
        asn = int(re.sub(r"(?i)^as?", "", value.strip()))
    else:
        raise ValidationError(f"ASN inválido: {value!r}", field="asn")
    if not 0 < asn <= 4294967295:
        raise ValidationError(f"ASN fora do intervalo: {asn}", field="asn")
    return asn


def _ripestat_holder(asn: int, fetcher: Callable[..., FetchResult]) -> str | None:
    """Busca o titular de um ASN no RIPEstat; ``None`` se indisponível."""
    try:
        data = _fetch_json(
            f"{RIPESTAT_URL}?resource=AS{asn}", RIPESTAT_HOSTS, fetcher
        )
    except NetworkError:
        return None
    if not isinstance(data, dict):
        return None
    inner = data.get("data")
    if not isinstance(inner, dict):
        return None
    holder = inner.get("holder")
    return holder.strip() if isinstance(holder, str) and holder.strip() else None


def infra_shared_asn_domains(
    records: list[dict[str, Any]],
    asn: Any,
    fetcher: Callable[..., FetchResult] = FETCH,
) -> dict[str, Any]:
    """Lista domínios no mesmo ASN a partir de dados fornecidos.

    ``records`` são dicts com ``domain`` e ``asn`` (o ASN pode vir de
    enriquecimento prévio dos dados passivos). O titular do ASN é
    buscado no RIPEstat quando disponível; falha de rede não impede a
    listagem (``holder`` fica ``None``).
    """
    asn = _parse_asn(asn)
    if not isinstance(records, list):
        raise ValidationError("records deve ser uma lista", field="records")
    domains: set[str] = set()
    for index, record in enumerate(records):
        if not isinstance(record, dict):
            raise ValidationError(f"registro {index} deve ser um dict", field="records")
        domain = record.get("domain")
        raw_asn = record.get("asn")
        if domain is None or raw_asn is None:
            continue
        try:
            record_asn = _parse_asn(raw_asn)
        except ValidationError:
            continue
        if record_asn == asn:
            domains.add(_validate_domain(domain))
    return {
        "asn": asn,
        "holder": _ripestat_holder(asn, fetcher),
        "domains": sorted(domains),
        "count": len(domains),
    }


def infra_shared_ns_domains(
    domain: str,
    candidates: list[str],
    fetcher: Callable[..., FetchResult] = FETCH,
) -> list[str]:
    """Lista domínios que compartilham os mesmos nameservers.

    Busca os NS do domínio via DoH e os de cada candidato; devolve os
    candidatos com ao menos um NS em comum.
    """
    domain = _validate_domain(domain)
    candidates = _validate_candidates(candidates)
    base = set(_doh_values(domain, "NS", fetcher))
    if not base:
        return []
    shared = [
        candidate for candidate in candidates
        if candidate != domain and base & set(_doh_values(candidate, "NS", fetcher))
    ]
    return sorted(shared)


def infra_shared_mx_domains(
    domain: str,
    candidates: list[str],
    fetcher: Callable[..., FetchResult] = FETCH,
) -> list[str]:
    """Lista domínios que compartilham o mesmo MX.

    Busca os MX do domínio via DoH e os de cada candidato; devolve os
    candidatos com ao menos um servidor MX em comum (comparando o host,
    sem a preferência).
    """
    domain = _validate_domain(domain)
    candidates = _validate_candidates(candidates)

    def hosts(name: str) -> set[str]:
        return {
            value.split()[-1].rstrip(".")
            for value in _doh_values(name, "MX", fetcher)
        }

    base = hosts(domain)
    if not base:
        return []
    return sorted(
        candidate for candidate in candidates
        if candidate != domain and base & hosts(candidate)
    )


def infra_shared_cert_domains(
    domain: str, fetcher: Callable[..., FetchResult] = FETCH
) -> list[str]:
    """Lista domínios no mesmo certificado (sobreposição de SANs).

    Consulta o crt.sh e devolve os demais domínios que aparecem nos
    mesmos certificados do domínio pedido.
    """
    domain = _validate_domain(domain)
    certs = _crtsh_certs(domain, fetcher)
    domains = _crtsh_domains(certs)
    return [name for name in domains if name != domain]


def _rdap_registrar(domain: str, fetcher: Callable[..., FetchResult]) -> tuple[str | None, str | None]:
    """Devolve (registrador, data de criação) de um domínio via RDAP.

    Só papéis organizacionais são considerados; vCards de pessoas
    físicas são ignorados.
    """
    data = _fetch_json(
        f"{RDAP_URL}/domain/{quote(domain)}",
        RDAP_HOSTS,
        fetcher,
        headers={"Accept": "application/rdap+json, application/json"},
    )
    if data is None:
        return None, None
    if not isinstance(data, dict):
        raise NetworkError("o RDAP retornou uma resposta inválida")
    registrar: str | None = None
    for entity in data.get("entities") or []:
        if not isinstance(entity, dict) or "registrar" not in (entity.get("roles") or []):
            continue
        card = entity.get("vcardArray")
        if isinstance(card, list) and len(card) >= 2 and isinstance(card[1], list):
            for item in card[1]:
                if isinstance(item, list) and len(item) >= 4 and item[0] in {"fn", "org"}:
                    if isinstance(item[3], str) and item[3].strip():
                        registrar = item[3].strip()
                        break
        if registrar:
            break
    created: str | None = None
    for event in data.get("events") or []:
        if isinstance(event, dict) and str(event.get("eventAction") or "").lower() == "registration":
            parsed = _parse_date(event.get("eventDate"), "eventDate")
            created = parsed.isoformat() if parsed else None
            break
    return registrar, created


def infra_shared_registrar_domains(
    domain: str,
    candidates: list[str],
    fetcher: Callable[..., FetchResult] = FETCH,
) -> list[str]:
    """Lista domínios do mesmo registrador criados na mesma data.

    Compara o registrador e a data de criação (RDAP) do domínio com os
    de cada candidato.
    """
    domain = _validate_domain(domain)
    candidates = _validate_candidates(candidates)
    registrar, created = _rdap_registrar(domain, fetcher)
    if not registrar or not created:
        return []
    shared = []
    for candidate in candidates:
        if candidate == domain:
            continue
        other_registrar, other_created = _rdap_registrar(candidate, fetcher)
        if other_registrar == registrar and other_created == created:
            shared.append(candidate)
    return sorted(shared)


def infra_shared_soa_domains(
    domain: str,
    candidates: list[str],
    fetcher: Callable[..., FetchResult] = FETCH,
) -> list[str]:
    """Lista domínios com o mesmo SOA (mname/rname).

    Busca o SOA do domínio via DoH e o de cada candidato; devolve os
    candidatos cujo SOA tem o mesmo mname.
    """
    domain = _validate_domain(domain)
    candidates = _validate_candidates(candidates)

    def mname(name: str) -> str | None:
        values = _doh_values(name, "SOA", fetcher)
        if not values:
            return None
        parts = values[0].split()
        return parts[0].rstrip(".") if parts else None

    base = mname(domain)
    if not base:
        return []
    return sorted(
        candidate for candidate in candidates
        if candidate != domain and mname(candidate) == base
    )


def _validate_fingerprint_input(domains: Any) -> list[dict[str, Any]]:
    """Valida a lista de domínios com sinais de infra para clustering."""
    if not isinstance(domains, list):
        raise ValidationError("domains deve ser uma lista", field="domains")
    out: list[dict[str, Any]] = []
    for index, entry in enumerate(domains):
        if not isinstance(entry, dict) or "domain" not in entry:
            raise ValidationError(
                f"item {index} deve ser um dict com 'domain'", field="domains"
            )
        ns = entry.get("ns") or []
        mx = entry.get("mx") or []
        cert = entry.get("cert_sans") or entry.get("cert") or []
        if not isinstance(ns, list) or not isinstance(mx, list) or not isinstance(cert, list):
            raise ValidationError(
                f"item {index}: ns/mx/cert_sans devem ser listas", field="domains"
            )
        asn = entry.get("asn")
        if asn is not None:
            asn = _parse_asn(asn)
        out.append({
            "domain": _validate_domain(entry["domain"]),
            "ns": sorted({str(item).strip().rstrip(".").lower() for item in ns if str(item).strip()}),
            "mx": sorted({str(item).strip().rstrip(".").lower() for item in mx if str(item).strip()}),
            "asn": asn,
            "cert_sans": sorted({str(item).strip().rstrip(".").lower() for item in cert if str(item).strip()}),
        })
    return out


def _fingerprint_key(entry: dict[str, Any]) -> tuple[tuple[str, ...], tuple[str, ...], int | None]:
    """Chave de fingerprint de infra: (NS, MX, ASN)."""
    return (tuple(entry["ns"]), tuple(entry["mx"]), entry["asn"])


def infra_fingerprint_cluster(domains: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Agrupa domínios por fingerprint de infra (NS + MX + ASN + cert).

    Domínios com o mesmo conjunto de NS, MX e ASN caem no mesmo
    cluster; a sobreposição de SANs de certificado é reportada dentro
    de cada cluster.
    """
    entries = _validate_fingerprint_input(domains)
    clusters: dict[tuple[tuple[str, ...], tuple[str, ...], int | None], list[dict[str, Any]]] = {}
    for entry in entries:
        clusters.setdefault(_fingerprint_key(entry), []).append(entry)
    out: list[dict[str, Any]] = []
    for key, members in clusters.items():
        sans: set[str] = set()
        for member in members:
            sans.update(member["cert_sans"])
        out.append({
            "fingerprint": {"ns": list(key[0]), "mx": list(key[1]), "asn": key[2]},
            "domains": sorted(member["domain"] for member in members),
            "size": len(members),
            "shared_cert_sans": sorted(sans),
        })
    out.sort(key=lambda cluster: (-cluster["size"], cluster["domains"][0] if cluster["domains"] else ""))
    return out


def infra_cluster_score(domain: str, cluster: list[dict[str, Any]]) -> dict[str, Any]:
    """Calcula score de pertencimento de um domínio a um cluster de infra.

    Compara os sinais do domínio (NS, MX, ASN, SANs) com o fingerprint
    modal do cluster: score é a fração de sinais presentes no cluster
    (0 a 1), com a lista de sinais compartilhados.
    """
    domain = _validate_domain(domain)
    members = _validate_fingerprint_input(cluster)
    if not members:
        raise ValidationError("cluster vazio", field="cluster")
    target = next((item for item in members if item["domain"] == domain), None)
    if target is None:
        raise ValidationError(f"domínio {domain} não está no cluster", field="domain")
    others = [item for item in members if item["domain"] != domain]
    if not others:
        return {
            "domain": domain, "score": 1.0, "level": "alto",
            "shared": ["ns", "mx", "asn", "cert"], "cluster_size": 1,
        }
    modal_ns = max((tuple(item["ns"]) for item in others), key=lambda value: sum(1 for item in others if tuple(item["ns"]) == value))
    modal_mx = max((tuple(item["mx"]) for item in others), key=lambda value: sum(1 for item in others if tuple(item["mx"]) == value))
    modal_asn = max((item["asn"] for item in others), key=lambda value: sum(1 for item in others if item["asn"] == value))
    shared_sans = set.intersection(*(set(item["cert_sans"]) for item in others)) if others else set()
    shared: list[str] = []
    checks = [
        ("ns", bool(target["ns"]) and tuple(target["ns"]) == modal_ns),
        ("mx", bool(target["mx"]) and tuple(target["mx"]) == modal_mx),
        ("asn", target["asn"] is not None and target["asn"] == modal_asn),
        ("cert", bool(set(target["cert_sans"]) & shared_sans)),
    ]
    for name, matched in checks:
        if matched:
            shared.append(name)
    score = round(len(shared) / len(checks), 2)
    level = "alto" if score >= 0.75 else ("moderado" if score >= 0.5 else "baixo")
    return {
        "domain": domain,
        "score": score,
        "level": level,
        "shared": shared,
        "cluster_size": len(members),
    }


def infra_cluster_timeline(
    records: list[dict[str, Any]], domains: list[str], period: str = "month"
) -> list[dict[str, Any]]:
    """Mostra a evolução de um cluster de infra ao longo do tempo.

    Para cada período, lista os domínios do cluster com observações
    passivas nele e a quantidade de registros.
    """
    data = _normalize_records(records)
    _validate_period(period)
    wanted = {_validate_domain(item) for item in domains} if isinstance(domains, list) else set()
    if not wanted:
        raise ValidationError("domains vazio", field="domains")
    buckets: dict[str, dict[str, Any]] = {}
    for item in data:
        if item["domain"] not in wanted:
            continue
        label = _bucket(item["first_seen"], period)
        entry = buckets.setdefault(label, {"period": label, "domains": set(), "records": 0})
        entry["domains"].add(item["domain"])
        entry["records"] += item["count"]
    out = []
    for label in sorted(buckets):
        entry = buckets[label]
        out.append({
            "period": label,
            "domains": sorted(entry["domains"]),
            "domain_count": len(entry["domains"]),
            "records": entry["records"],
        })
    return out


def infra_related_domain_graph(domains: list[dict[str, Any]]) -> dict[str, Any]:
    """Constrói grafo de domínios relacionados por múltiplos sinais.

    Arestas ligam domínios que compartilham NS, MX, ASN ou SANs de
    certificado; o peso é a quantidade de sinais compartilhados e
    ``signals`` lista quais são.
    """
    entries = _validate_fingerprint_input(domains)
    nodes = [{"id": entry["domain"], "kind": "domain", "label": entry["domain"]} for entry in entries]
    edges: list[dict[str, Any]] = []
    for index, left in enumerate(entries):
        for right in entries[index + 1:]:
            signals: list[str] = []
            if left["ns"] and left["ns"] == right["ns"]:
                signals.append("ns")
            if left["mx"] and left["mx"] == right["mx"]:
                signals.append("mx")
            if left["asn"] is not None and left["asn"] == right["asn"]:
                signals.append("asn")
            if set(left["cert_sans"]) & set(right["cert_sans"]):
                signals.append("cert")
            if signals:
                edges.append({
                    "source": left["domain"],
                    "target": right["domain"],
                    "signals": signals,
                    "weight": len(signals),
                })
    return {"nodes": nodes, "edges": edges}


def infra_organisation_cluster(entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Agrupa domínios por organização titular (RDAP).

    ``entries`` são dicts com ``domain`` e ``org`` (organização do
    registrante conforme o RDAP, sem dados pessoais). Organizações
    vazias caem no grupo ``"desconhecida"``.
    """
    if not isinstance(entries, list):
        raise ValidationError("entries deve ser uma lista", field="entries")
    groups: dict[str, list[str]] = {}
    for index, entry in enumerate(entries):
        if not isinstance(entry, dict) or "domain" not in entry:
            raise ValidationError(
                f"item {index} deve ser um dict com 'domain'", field="entries"
            )
        org = entry.get("org")
        org = org.strip() if isinstance(org, str) and org.strip() else "desconhecida"
        groups.setdefault(org.lower(), []).append(_validate_domain(entry["domain"]))
    out = [
        {"organisation": org, "domains": sorted(domains), "size": len(domains)}
        for org, domains in groups.items()
    ]
    out.sort(key=lambda group: (-group["size"], group["organisation"]))
    return out


def infra_bulletproof_hint(
    asn: Any,
    fetcher: Callable[..., FetchResult] = FETCH,
    signals: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Aponta indício de hospedagem bulletproof (ASN, reputação, país).

    Score 0 a 100 a partir de sinais fornecidos (quantidade de
    domínios no ASN, fast-flux, denúncias de abuso, fração de domínios
    de vida curta) e do titular do ASN (RIPEstat). País não é usado
    como sinal. É um indício, não uma acusação.
    """
    asn = _parse_asn(asn)
    signals = signals or {}
    if not isinstance(signals, dict):
        raise ValidationError("signals deve ser um dict", field="signals")
    holder = _ripestat_holder(asn, fetcher)
    score = 0.0
    reasons: list[str] = []
    domain_count = signals.get("domain_count")
    if isinstance(domain_count, int) and domain_count >= 1000:
        score += 20.0
        reasons.append(f"ASN hospeda {domain_count} domínios")
    flux = signals.get("fast_flux_score")
    if isinstance(flux, (int, float)) and flux >= 70:
        score += 25.0
        reasons.append(f"fast-flux alto no ASN (score {flux})")
    abuse = signals.get("abuse_reports")
    if isinstance(abuse, int) and abuse >= 10:
        score += 25.0
        reasons.append(f"{abuse} denúncias de abuso associadas")
    short_lived = signals.get("short_lived_share")
    if isinstance(short_lived, (int, float)) and short_lived >= 0.5:
        score += 20.0
        reasons.append(f"{short_lived:.0%} dos domínios são de vida curta")
    if holder:
        lowered = holder.lower()
        if "bulletproof" in lowered or "bullet-proof" in lowered:
            score += 10.0
            reasons.append("titular do ASN se apresenta como bulletproof")
    total = min(100, int(round(score)))
    level = "alto" if total >= 70 else ("moderado" if total >= 30 else "baixo")
    return {
        "asn": asn,
        "holder": holder,
        "score": total,
        "level": level,
        "reasons": reasons,
    }


def infra_fast_flux_network(
    records: list[dict[str, Any]], domains: list[str] | None = None
) -> dict[str, Any]:
    """Identifica rede fast-flux em conjunto de domínios.

    Calcula o score de fast-flux de cada domínio (ou de todos os
    domínios dos dados) e resume a rede: quantos domínios têm indício
    alto e a média dos scores.
    """
    data = _normalize_records(records)
    if domains is not None:
        wanted = {_validate_domain(item) for item in domains}
    else:
        wanted = {item["domain"] for item in data}
    per_domain: list[dict[str, Any]] = []
    for domain in sorted(wanted):
        result = passive_dns_fast_flux_score(records, domain)
        per_domain.append({
            "domain": domain,
            "score": result["score"],
            "level": result["level"],
            "ip_count": result["ip_count"],
        })
    high = [item for item in per_domain if item["level"] == "alto"]
    avg = round(statistics.fmean([item["score"] for item in per_domain]), 1) if per_domain else 0.0
    return {
        "domains": per_domain,
        "domain_count": len(per_domain),
        "high_flux_count": len(high),
        "avg_score": avg,
        "network_flux": len(high) >= 2 and avg >= 50,
    }


def infra_dga_domain_cluster(domains: list[str]) -> list[dict[str, Any]]:
    """Agrupa domínios com padrão DGA (entropia alta, estrutura similar).

    Considera só o primeiro rótulo de cada domínio: entropia >= 3.5 e
    proporção de vogais < 0.35 indicam geração algorítmica. Os
    suspeitos são agrupados por faixa de comprimento do rótulo.
    """
    if not isinstance(domains, list):
        raise ValidationError("domains deve ser uma lista de domínios", field="domains")
    suspects: list[dict[str, Any]] = []
    for item in domains:
        domain = _validate_domain(item)
        label = domain.split(".")[0]
        entropy = _entropy(label)
        letters = [char for char in label if char.isalpha()]
        vowel_ratio = (
            sum(1 for char in letters if char in _VOWELS) / len(letters)
            if letters else 0.0
        )
        if entropy >= 3.5 and vowel_ratio < 0.35:
            suspects.append({
                "domain": domain,
                "label": label,
                "entropy": round(entropy, 2),
                "length": len(label),
            })
    groups: dict[int, list[dict[str, Any]]] = {}
    for suspect in suspects:
        groups.setdefault(suspect["length"] // 4, []).append(suspect)
    out = []
    for bucket, members in sorted(groups.items()):
        out.append({
            "length_bucket": f"{bucket * 4}-{bucket * 4 + 3}",
            "domains": sorted(member["domain"] for member in members),
            "size": len(members),
            "avg_entropy": round(statistics.fmean(m["entropy"] for m in members), 2),
            "hint": "dga",
        })
    return out


def infra_cdn_shared_front(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Detecta front compartilhado de CDN (mesmo IP, SNI distinto).

    ``records`` são dicts com ``ip`` e ``sni`` (ou ``domain``). IPs com
    2 ou mais SNIs distintos são frentes compartilhadas.
    """
    if not isinstance(records, list):
        raise ValidationError("records deve ser uma lista", field="records")
    by_ip: dict[str, set[str]] = {}
    for index, record in enumerate(records):
        if not isinstance(record, dict):
            raise ValidationError(f"registro {index} deve ser um dict", field="records")
        ip = _validate_ip(record.get("ip"))
        sni = record.get("sni") or record.get("domain")
        if not isinstance(sni, str) or not sni.strip():
            raise ValidationError(f"registro {index} sem sni/domain", field="records")
        by_ip.setdefault(ip, set()).add(_validate_domain(sni))
    out = [
        {"ip": ip, "sni": sorted(names), "count": len(names)}
        for ip, names in sorted(by_ip.items()) if len(names) >= 2
    ]
    return out


def infra_reverse_ip_history(records: list[dict[str, Any]], ip: str) -> list[dict[str, Any]]:
    """Levanta o histórico reverso de um IP (domínios que já estiveram nele)."""
    return passive_dns_domain_history(records, ip)


def infra_ip_reuse_detect(records: list[dict[str, Any]], ip: str) -> dict[str, Any]:
    """Detecta reuso de IP por domínios distintos ao longo do tempo.

    Devolve os domínios que já resolveram para o IP, com first/last
    seen, e ``reuse`` (``True`` com 2 ou mais domínios distintos).
    """
    ip = _validate_ip(ip)
    history = passive_dns_domain_history(records, ip)
    return {
        "ip": ip,
        "domains": history,
        "domain_count": len(history),
        "reuse": len(history) >= 2,
    }


def infra_nameserver_reuse(
    domain: str,
    candidates: list[str],
    fetcher: Callable[..., FetchResult] = FETCH,
) -> list[dict[str, Any]]:
    """Detecta reuso de nameserver entre domínios aparentemente não relacionados.

    Para cada candidato, lista os NS compartilhados com o domínio
    pedido; candidatos sem NS em comum não aparecem.
    """
    domain = _validate_domain(domain)
    candidates = _validate_candidates(candidates)
    base = set(_doh_values(domain, "NS", fetcher))
    out: list[dict[str, Any]] = []
    for candidate in candidates:
        if candidate == domain:
            continue
        shared = sorted(base & set(_doh_values(candidate, "NS", fetcher)))
        if shared:
            out.append({"domain": candidate, "shared_ns": shared})
    return out


def infra_mx_reuse(
    domain: str,
    candidates: list[str],
    fetcher: Callable[..., FetchResult] = FETCH,
) -> list[dict[str, Any]]:
    """Detecta reuso de MX entre domínios aparentemente não relacionados.

    Para cada candidato, lista os servidores MX compartilhados com o
    domínio pedido (comparando o host, sem a preferência).
    """
    domain = _validate_domain(domain)
    candidates = _validate_candidates(candidates)

    def hosts(name: str) -> set[str]:
        return {
            value.split()[-1].rstrip(".")
            for value in _doh_values(name, "MX", fetcher)
        }

    base = hosts(domain)
    out: list[dict[str, Any]] = []
    for candidate in candidates:
        if candidate == domain:
            continue
        shared = sorted(base & hosts(candidate))
        if shared:
            out.append({"domain": candidate, "shared_mx": shared})
    return out


def infra_cert_reuse(
    domain: str,
    candidates: list[str],
    fetcher: Callable[..., FetchResult] = FETCH,
) -> list[dict[str, Any]]:
    """Detecta reuso de certificado entre domínios.

    Compara os IDs de certificado do crt.sh do domínio pedido com os
    de cada candidato; devolve os candidatos com certificados em comum.
    """
    domain = _validate_domain(domain)
    candidates = _validate_candidates(candidates)
    base_ids = {
        cert.get("id") for cert in _crtsh_certs(domain, fetcher)
        if isinstance(cert.get("id"), int)
    }
    if not base_ids:
        return []
    out: list[dict[str, Any]] = []
    for candidate in candidates:
        if candidate == domain:
            continue
        other_ids = {
            cert.get("id") for cert in _crtsh_certs(candidate, fetcher)
            if isinstance(cert.get("id"), int)
        }
        shared = sorted(base_ids & other_ids)
        if shared:
            out.append({"domain": candidate, "shared_cert_ids": shared})
    return out


def infra_soa_serial_sync(
    domains: list[str], fetcher: Callable[..., FetchResult] = FETCH
) -> list[dict[str, Any]]:
    """Detecta sincronia de serial SOA (mesma zona ou operador).

    Busca o SOA de cada domínio via DoH e agrupa por serial; grupos
    com 2 ou mais domínios no mesmo serial (e mesmo mname) indicam
    operação conjunta da zona.
    """
    domains = _validate_candidates(domains)
    groups: dict[tuple[str, int], list[str]] = {}
    for domain in domains:
        values = _doh_values(domain, "SOA", fetcher)
        if not values:
            continue
        parts = values[0].split()
        if len(parts) < 3 or not parts[2].isdigit():
            continue
        groups.setdefault((parts[0].rstrip("."), int(parts[2])), []).append(domain)
    out = [
        {"mname": mname, "serial": serial, "domains": sorted(members), "size": len(members)}
        for (mname, serial), members in groups.items() if len(members) >= 2
    ]
    out.sort(key=lambda group: (-group["size"], group["serial"]))
    return out


def infra_ttl_fingerprint(
    domain: str, fetcher: Callable[..., FetchResult] = FETCH
) -> dict[str, Any]:
    """Gera fingerprint de infra a partir dos TTLs dos registros.

    Coleta os TTLs de A, AAAA, NS, MX e SOA via DoH; o fingerprint é
    o SHA-256 (primeiros 16 hex) da representação canônica ordenada
    ``tipo=ttl``. TTLs iguais entre domínios sugerem o mesmo operador
    ou o mesmo painel de DNS.
    """
    domain = _validate_domain(domain)
    ttls: dict[str, list[int | None]] = {}
    for record_type in ("A", "AAAA", "NS", "MX", "SOA"):
        answers = _doh_answers(_doh(domain, record_type, fetcher), record_type)
        ttls[record_type] = [answer["ttl"] for answer in answers]
    canonical = ";".join(
        f"{record_type}={','.join(str(ttl) if ttl is not None else '?' for ttl in sorted(ttls[record_type], key=str))}"
        for record_type in sorted(ttls)
    )
    return {
        "domain": domain,
        "ttls": ttls,
        "fingerprint": hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16],
    }


def infra_dns_response_fingerprint(
    domain: str, fetcher: Callable[..., FetchResult] = FETCH
) -> dict[str, Any]:
    """Gera fingerprint pelo comportamento das respostas DNS.

    Observa a resposta DoH de A: flags (AD/CD/RA/TC), status, ordem
    das respostas e TTLs. O fingerprint é o SHA-256 (primeiros 16 hex)
    da representação canônica desses campos.
    """
    domain = _validate_domain(domain)
    data = _doh(domain, "A", fetcher)
    answers = _doh_answers(data, "A")
    flags = {
        name: bool(data.get(name))
        for name in ("AD", "CD", "RA", "TC")
    }
    status = data.get("Status")
    status = int(status) if isinstance(status, int) else None
    canonical = json.dumps({
        "flags": flags,
        "status": status,
        "answers": [(answer["value"], answer["ttl"]) for answer in answers],
    }, sort_keys=True)
    return {
        "domain": domain,
        "status": status,
        "flags": flags,
        "answers": [answer["value"] for answer in answers],
        "ttls": [answer["ttl"] for answer in answers],
        "fingerprint": hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16],
    }


def infra_operator_guess(signals: dict[str, Any]) -> dict[str, Any]:
    """Infere o operador provável a partir de sinais combinados de infra.

    ``signals`` aceita ``ns`` (lista), ``mx`` (lista), ``asn_holder``
    (str), ``soa_mname`` (str) e ``cert_org`` (str). Cada sinal casa
    com a tabela de provedores conhecidos; o operador com mais sinais
    vence. ``confidence`` é ``alta`` (3+ sinais), ``média`` (2) ou
    ``baixa`` (0-1).
    """
    if not isinstance(signals, dict):
        raise ValidationError("signals deve ser um dict", field="signals")
    votes: dict[str, list[str]] = {}
    ns_list = signals.get("ns") or []
    mx_list = signals.get("mx") or []
    if not isinstance(ns_list, list) or not isinstance(mx_list, list):
        raise ValidationError("signals['ns'] e signals['mx'] devem ser listas", field="signals")
    for host in ns_list:
        provider = _provider_for(str(host), _NS_PROVIDERS)
        if provider:
            votes.setdefault(provider, []).append(f"ns:{host}")
    for host in mx_list:
        exchange = str(host).split()[-1]
        provider = _provider_for(exchange, _MX_PROVIDERS)
        if provider:
            votes.setdefault(provider, []).append(f"mx:{exchange}")
    for field in ("asn_holder", "soa_mname", "cert_org"):
        value = signals.get(field)
        if isinstance(value, str) and value.strip():
            provider = _provider_for(value.strip(), _NS_PROVIDERS) or _provider_for(
                value.strip(), _MX_PROVIDERS
            )
            if provider:
                votes.setdefault(provider, []).append(f"{field}:{value.strip()}")
    if not votes:
        return {
            "operator": None, "confidence": "baixa", "evidence": [],
            "votes": {},
        }
    operator = max(votes, key=lambda name: len(votes[name]))
    evidence = votes[operator]
    confidence = "alta" if len(evidence) >= 3 else ("média" if len(evidence) == 2 else "baixa")
    return {
        "operator": operator,
        "confidence": confidence,
        "evidence": evidence,
        "votes": {name: len(items) for name, items in votes.items()},
    }


def infra_dns_operator_cluster(
    domains: list[str], fetcher: Callable[..., FetchResult] = FETCH
) -> list[dict[str, Any]]:
    """Agrupa domínios por operador de DNS (NS compartilhado + fingerprint de TTL).

    Para cada domínio, busca NS e fingerprint de TTL via DoH; domínios
    com o mesmo conjunto de NS e o mesmo fingerprint de TTL caem no
    mesmo cluster, com o operador inferido dos NS.
    """
    domains = _validate_candidates(domains)
    clusters: dict[tuple[tuple[str, ...], str], list[str]] = {}
    for domain in domains:
        ns = tuple(sorted(_doh_values(domain, "NS", fetcher)))
        fingerprint = infra_ttl_fingerprint(domain, fetcher)["fingerprint"]
        clusters.setdefault((ns, fingerprint), []).append(domain)
    out: list[dict[str, Any]] = []
    for (ns, fingerprint), members in clusters.items():
        guess = infra_operator_guess({"ns": list(ns)})
        out.append({
            "nameservers": list(ns),
            "ttl_fingerprint": fingerprint,
            "operator": guess["operator"],
            "domains": sorted(members),
            "size": len(members),
        })
    out.sort(key=lambda cluster: (-cluster["size"], cluster["domains"][0] if cluster["domains"] else ""))
    return out


def infra_email_provider_cluster(
    domains: list[str], fetcher: Callable[..., FetchResult] = FETCH
) -> list[dict[str, Any]]:
    """Agrupa domínios por provedor de e-mail (MX compartilhado).

    Busca o MX de cada domínio via DoH, mapeia o host para o provedor
    conhecido e agrupa; MX sem provedor conhecido ficam no grupo
    ``"desconhecido"``.
    """
    domains = _validate_candidates(domains)
    clusters: dict[str, list[str]] = {}
    for domain in domains:
        providers: set[str] = set()
        for value in _doh_values(domain, "MX", fetcher):
            exchange = value.split()[-1].rstrip(".")
            providers.add(_provider_for(exchange, _MX_PROVIDERS) or "desconhecido")
        for provider in providers or {"sem-mx"}:
            clusters.setdefault(provider, []).append(domain)
    out = [
        {"provider": provider, "domains": sorted(members), "size": len(members)}
        for provider, members in clusters.items()
    ]
    out.sort(key=lambda cluster: (-cluster["size"], cluster["provider"]))
    return out


__all__ = [
    "passive_dns_timeline",
    "passive_dns_first_seen",
    "passive_dns_last_seen",
    "passive_dns_ip_history",
    "passive_dns_domain_history",
    "passive_dns_record_count",
    "passive_dns_churn_rate",
    "passive_dns_fast_flux_score",
    "passive_dns_dga_hint",
    "passive_dns_subdomain_burst",
    "passive_dns_cohosted_domains",
    "passive_dns_shared_ip_graph",
    "passive_dns_orphan_ip_detect",
    "passive_dns_ttl_history",
    "passive_dns_ns_history",
    "passive_dns_mx_history",
    "passive_dns_cname_history",
    "passive_dns_wildcard_history",
    "passive_dns_resurrection_detect",
    "passive_dns_dormancy_period",
    "passive_dns_age_at_first_cert",
    "passive_dns_source_agreement",
    "passive_dns_volume_profile",
    "passive_dns_anomaly_window",
    "passive_dns_export_timeline",
    "passive_dns_mx_provider_history",
    "passive_dns_soa_history",
    "infra_shared_ip_domains",
    "infra_shared_asn_domains",
    "infra_shared_ns_domains",
    "infra_shared_mx_domains",
    "infra_shared_cert_domains",
    "infra_shared_registrar_domains",
    "infra_shared_soa_domains",
    "infra_fingerprint_cluster",
    "infra_cluster_score",
    "infra_cluster_timeline",
    "infra_related_domain_graph",
    "infra_organisation_cluster",
    "infra_bulletproof_hint",
    "infra_fast_flux_network",
    "infra_dga_domain_cluster",
    "infra_cdn_shared_front",
    "infra_reverse_ip_history",
    "infra_ip_reuse_detect",
    "infra_nameserver_reuse",
    "infra_mx_reuse",
    "infra_cert_reuse",
    "infra_soa_serial_sync",
    "infra_ttl_fingerprint",
    "infra_dns_response_fingerprint",
    "infra_operator_guess",
    "infra_dns_operator_cluster",
    "infra_email_provider_cluster",
]
