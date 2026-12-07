"""Fontes OSINT de infraestrutura — domínios, DNS, WHOIS, IPs, ASN e reputação.

Conectores passivos para as áreas 4 (domínios/DNS/WHOIS) e 5 (IPs/ASN/
reputação) do levantamento de fontes OSINT: RapidDNS, DNSDumpster,
ViewDNS.info, Robtex, SecurityTrails, WhoisXML API, DNSlytics, AnubisDB,
Chaos (ProjectDiscovery), Shodan InternetDB, GreyNoise, ipinfo Lite,
ipapi.co, IP2Location.io, ipgeolocation.io, freeipapi.com, ipwhois.io,
DB-IP, IPQualityScore, BGPView, FindIP, IP2Location LITE e MaxMind
GeoLite2.

Limitação LGPD: este módulo só consulta fontes públicas de
infraestrutura — domínios, registros DNS, WHOIS, endereços IP, prefixos
e ASNs — e nunca trata dado pessoal. A geolocalização aqui é
aproximada, no nível da rede, e nunca identifica uma pessoa. Nada de
doxxing, nada de dado restrito e nada que burle autenticação. As bases
locais (IP2Location LITE, GeoLite2 e o dataset do Chaos) são arquivos
fornecidos pelo próprio operador; o módulo nunca baixa nada sozinho.
Chaves de API só entram por variável de ambiente e nunca são fixadas
no código.
"""

from __future__ import annotations

import bisect
import csv
import ipaddress
import json
import os
import re
from html.parser import HTMLParser
from typing import Any, Callable
from urllib.parse import quote, urlencode

from .. import net
from ..errors import ValidationError
from ..net import FetchResult, NetworkError

FETCH: Callable[..., FetchResult] = net.fetch

__all__ = [
    "FETCH",
    "anubisdb_subdomains",
    "bgpview_asn",
    "bgpview_ip",
    "bgpview_prefix",
    "chaos_dataset_url",
    "chaos_subdomains_from_file",
    "dbip_geo",
    "dnsdumpster_lookup",
    "dnslytics_dns",
    "dnslytics_whois",
    "findip",
    "freeipapi",
    "greynoise_ip",
    "ip2location_io",
    "ip2location_lite_lookup",
    "ipapi_co",
    "ipgeolocation_io",
    "ipinfo_lite",
    "ipqualityscore_email",
    "ipqualityscore_ip",
    "ipwhois_io",
    "maxmind_geolite2_lookup",
    "rapiddns_dns_records",
    "rapiddns_subdomains",
    "robtex_ip_query",
    "robtex_pdns_forward",
    "robtex_pdns_reverse",
    "securitytrails_dns_history",
    "securitytrails_subdomains",
    "securitytrails_whois",
    "shodan_internetdb",
    "viewdns_dns_records",
    "viewdns_ip_history",
    "viewdns_reverse_ip",
    "viewdns_whois",
    "whoisxml_dns_lookup",
    "whoisxml_whois",
]

_LABEL = re.compile(r"\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
_HOST = re.compile(r"\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*\Z")
_IPV4 = re.compile(r"\A(?:\d{1,3}\.){3}\d{1,3}\Z")
_EMAIL = re.compile(r"\A[^@\s]+@[^@\s]+\.[^@\s]+\Z")
_CSRF = re.compile(r"""name=["']csrfmiddlewaretoken["'][^>]*value=["']([^"']+)["']""")
_CSRF_COOKIE = re.compile(r"csrftoken=([^;]+)")
_RECORD_TYPES = {"A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "PTR", "SRV", "CAA", "DS", "DNSKEY"}
_TIMEOUT = 20.0

# URL pública do índice de datasets do Chaos (ProjectDiscovery).
CHAOS_INDEX_URL = "https://chaos-data.projectdiscovery.io/index.json"


# ---------------------------------------------------------------------------
# Validação de entrada local (erro local -> ValidationError)


def _validate_domain(value: str) -> str:
    """Normaliza e valida um domínio; devolve minúsculo sem ponto final."""
    if not isinstance(value, str) or not value.strip():
        raise ValidationError("domínio vazio ou inválido")
    cleaned = value.strip().lower().rstrip(".")
    if len(cleaned) > 253 or "." not in cleaned:
        raise ValidationError(f"domínio inválido: {value!r}")
    if any(not _LABEL.match(label) for label in cleaned.split(".")):
        raise ValidationError(f"domínio inválido: {value!r}")
    return cleaned


def _validate_host(value: str) -> str:
    """Normaliza e valida um nome de host (domínio ou subdomínio)."""
    if not isinstance(value, str) or not value.strip():
        raise ValidationError("host vazio ou inválido")
    cleaned = value.strip().lower().rstrip(".")
    if len(cleaned) > 253 or not _HOST.match(cleaned):
        raise ValidationError(f"host inválido: {value!r}")
    return cleaned


def _validate_ip(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """Valida um endereço IP e devolve o objeto ``ipaddress``."""
    if not isinstance(value, str) or not value.strip():
        raise ValidationError("endereço IP vazio ou inválido")
    try:
        return ipaddress.ip_address(value.strip())
    except ValueError as exc:
        raise ValidationError(f"endereço IP inválido: {value!r}") from exc


def _validate_ipv4(value: str) -> ipaddress.IPv4Address:
    """Valida um endereço IPv4 (bases locais LITE só cobrem IPv4)."""
    address = _validate_ip(value)
    if not isinstance(address, ipaddress.IPv4Address):
        raise ValidationError(f"a base local só cobre IPv4: {value!r}")
    return address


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


def _validate_email(value: str) -> str:
    """Valida um endereço de e-mail (só formato, sem consulta)."""
    if not isinstance(value, str) or not _EMAIL.match(value.strip()):
        raise ValidationError(f"e-mail inválido: {value!r}")
    return value.strip()


def _validate_prefix(value: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network:
    """Valida um prefixo CIDR."""
    if not isinstance(value, str) or not value.strip():
        raise ValidationError("prefixo vazio ou inválido")
    try:
        return ipaddress.ip_network(value.strip(), strict=False)
    except ValueError as exc:
        raise ValidationError(f"prefixo inválido: {value!r}") from exc


def _validate_file(path: str, what: str) -> str:
    """Valida um caminho de arquivo local; erro claro se não existir."""
    if not isinstance(path, str) or not path.strip():
        raise ValidationError(f"caminho do arquivo ({what}) vazio ou inválido")
    cleaned = path.strip()
    if not os.path.isfile(cleaned):
        raise ValidationError(f"arquivo não encontrado ({what}): {cleaned}")
    return cleaned


# ---------------------------------------------------------------------------
# Retorno padrão e rate limit


def _ok(source: str, **data: Any) -> dict[str, Any]:
    """Monta o retorno de sucesso: ``source``, ``ok`` e os dados."""
    out: dict[str, Any] = {"source": source, "ok": True}
    out.update(data)
    return out


def _fail(source: str, err: dict[str, Any]) -> dict[str, Any]:
    """Monta o retorno de erro remoto: ``source``, ``ok`` e ``error``."""
    out: dict[str, Any] = {"source": source, "ok": False}
    out.update(err)
    return out


def _header(result: FetchResult, name: str) -> str | None:
    """Lê um cabeçalho de resposta sem depender da caixa do nome."""
    wanted = name.lower()
    for key, value in result.headers.items():
        if key.lower() == wanted:
            return value
    return None


def _parse_retry_after(result: FetchResult) -> int | None:
    """Lê ``Retry-After`` em segundos; ``None`` se ausente ou inválido."""
    raw = _header(result, "retry-after")
    if raw is None:
        return None
    raw = raw.strip()
    if raw.isdigit():
        return int(raw)
    return None


def _attach_rate_limit(out: dict[str, Any], result: FetchResult) -> None:
    """Anexa o limite da fonte ao retorno quando a fonte o informa."""
    info: dict[str, Any] = {}
    remaining = _header(result, "x-ratelimit-remaining")
    if remaining is not None and remaining.strip().isdigit():
        info["remaining"] = int(remaining.strip())
    reset = _header(result, "x-ratelimit-reset")
    if reset is not None and reset.strip():
        info["reset"] = reset.strip()
    retry = _parse_retry_after(result)
    if retry is not None:
        info["retry_after"] = retry
    if info:
        out["rate_limit"] = info


def _resolve_fetcher(fetcher: Callable[..., FetchResult] | None) -> Callable[..., FetchResult]:
    """Devolve o fetcher informado ou o ``FETCH`` do módulo (mockável)."""
    return FETCH if fetcher is None else fetcher


def _api_key(env_name: str) -> str | None:
    """Lê uma chave de API do ambiente; ``None`` quando ausente."""
    key = os.environ.get(env_name)
    return key.strip() if key and key.strip() else None


def _require_key(env_name: str, source: str) -> tuple[str | None, dict[str, Any] | None]:
    """Devolve ``(chave, None)`` ou ``(None, erro ok=False)`` sem a chave."""
    key = _api_key(env_name)
    if key is None:
        return None, _fail(
            source,
            {"error": f"chave de API ausente: defina a variável de ambiente {env_name}"},
        )
    return key, None


# ---------------------------------------------------------------------------
# Transporte: erros remotos nunca levantam exceção


def _fetch(
    url: str,
    *,
    hosts: tuple[str, ...],
    fetcher: Callable[..., FetchResult],
    method: str = "GET",
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
    timeout: float = _TIMEOUT,
    keep_all_headers: bool = False,
) -> tuple[FetchResult | None, dict[str, Any] | None]:
    """Chama o fetcher e devolve ``(resultado, None)`` ou ``(None, erro)``.

    HTTP 429 vira erro com ``rate_limited`` e ``retry_after`` (quando a
    fonte informa); 404 e outros erros HTTP viram erro com ``status``;
    falha de transporte (timeout, rede) vira erro sem ``status``.
    """
    try:
        result = fetcher(
            url,
            method=method,
            headers=headers or {},
            body=body,
            allowed_hosts=hosts,
            timeout=timeout,
            keep_all_headers=keep_all_headers,
        )
    except NetworkError as exc:
        return None, {"error": f"erro de rede: {exc}"}
    except Exception as exc:  # noqa: BLE001 - conector não pode quebrar o chamador
        return None, {"error": f"erro de rede: {exc}"}
    if result.status == 429:
        retry = _parse_retry_after(result)
        message = "a fonte limitou a requisição (HTTP 429)"
        if retry is not None:
            message += f"; tente novamente após {retry} s"
        return None, {
            "error": message,
            "status": 429,
            "rate_limited": True,
            "retry_after": retry,
        }
    if result.status == 404:
        return None, {"error": "não encontrado na fonte (HTTP 404)", "status": 404}
    if result.status >= 400:
        return None, {"error": f"a fonte respondeu HTTP {result.status}", "status": result.status}
    return result, None


def _fetch_json(
    url: str,
    *,
    hosts: tuple[str, ...],
    fetcher: Callable[..., FetchResult],
    headers: dict[str, str] | None = None,
    timeout: float = _TIMEOUT,
) -> tuple[Any, FetchResult | None, dict[str, Any] | None]:
    """GET JSON; devolve ``(payload, resultado, None)`` ou ``(None, None, erro)``."""
    result, err = _fetch(url, hosts=hosts, fetcher=fetcher, headers=headers, timeout=timeout)
    if err is not None:
        return None, None, err
    try:
        payload = json.loads(result.body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None, None, {"error": "a fonte devolveu JSON inválido"}
    return payload, result, None


def _fetch_text(
    url: str,
    *,
    hosts: tuple[str, ...],
    fetcher: Callable[..., FetchResult],
    method: str = "GET",
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
    timeout: float = _TIMEOUT,
    keep_all_headers: bool = False,
) -> tuple[str | None, FetchResult | None, dict[str, Any] | None]:
    """GET/POST de texto/HTML; devolve ``(texto, resultado, None)`` ou erro."""
    result, err = _fetch(
        url,
        hosts=hosts,
        fetcher=fetcher,
        method=method,
        headers=headers,
        body=body,
        timeout=timeout,
        keep_all_headers=keep_all_headers,
    )
    if err is not None:
        return None, None, err
    return result.body.decode("utf-8", errors="replace"), result, None


def _str(payload: Any, *keys: str, default: str = "") -> str:
    """Lê o primeiro campo presente como string (ou ``default``)."""
    if not isinstance(payload, dict):
        return default
    for key in keys:
        value = payload.get(key)
        if value is None:
            continue
        return str(value)
    return default


def _parse_json_lines(text: str) -> list[dict[str, Any]]:
    """Decodifica JSON-lines tolerando linhas inválidas (Robtex)."""
    items: list[dict[str, Any]] = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict):
            items.append(obj)
    return items


# ---------------------------------------------------------------------------
# Parse tolerante de HTML (stdlib): se o layout mudar, ok=False, nunca quebra


class _TableParser(HTMLParser):
    """Extrai todas as tabelas HTML como listas de linhas de células."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.tables: list[list[list[str]]] = []
        self._table: list[list[str]] | None = None
        self._row: list[str] | None = None
        self._cell: list[str] | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == "table":
            self._table = []
            self.tables.append(self._table)
        elif tag == "tr" and self._table is not None:
            self._row = []
            self._table.append(self._row)
        elif tag in ("td", "th") and self._row is not None:
            self._cell = []
        elif tag == "br" and self._cell is not None:
            self._cell.append("\n")

    def handle_endtag(self, tag: str) -> None:
        if tag in ("td", "th") and self._cell is not None and self._row is not None:
            text = re.sub(r"\s+", " ", "".join(self._cell)).strip()
            self._row.append(text)
            self._cell = None
        elif tag == "tr":
            self._row = None
        elif tag == "table":
            self._table = None

    def handle_data(self, data: str) -> None:
        if self._cell is not None:
            self._cell.append(data)


class _PreParser(HTMLParser):
    """Extrai o texto dos blocos ``<pre>`` de uma página."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.blocks: list[str] = []
        self._current: list[str] | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == "pre":
            self._current = []

    def handle_endtag(self, tag: str) -> None:
        if tag == "pre" and self._current is not None:
            text = "".join(self._current).strip()
            if text:
                self.blocks.append(text)
            self._current = None

    def handle_data(self, data: str) -> None:
        if self._current is not None:
            self._current.append(data)


def _tables(html: str) -> list[list[list[str]]]:
    """Extrai as tabelas de um HTML; lista vazia se não houver tabela."""
    parser = _TableParser()
    try:
        parser.feed(html)
        parser.close()
    except Exception:  # noqa: BLE001 - HTML quebrado não pode quebrar o conector
        return []
    return parser.tables


def _dedupe(items: list[str]) -> list[str]:
    """Remove duplicatas preservando a ordem da primeira ocorrência."""
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out

# ---------------------------------------------------------------------------
# RapidDNS — subdomínios e DNS passivo (HTML, grátis, sem chave)


def rapiddns_subdomains(
    domain: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Subdomínios de um domínio via RapidDNS (DNS passivo, HTML).

    Lê a tabela da página de subdomínios e devolve os hosts que
    terminam no domínio consultado. Sem chave e sem limite declarado.
    """
    fetch = _resolve_fetcher(fetcher)
    base = _validate_domain(domain)
    text, result, err = _fetch_text(
        f"https://rapiddns.io/subdomain/{base}?full=1",
        hosts=("rapiddns.io",),
        fetcher=fetch,
    )
    if err is not None:
        return _fail("rapiddns", err)
    found: list[str] = []
    for table in _tables(text):
        for row in table:
            for cell in row:
                cleaned = cell.strip().lower().rstrip(".")
                if cleaned and (cleaned == base or cleaned.endswith("." + base)):
                    if _HOST.match(cleaned):
                        found.append(cleaned)
    if not found:
        return _fail(
            "rapiddns",
            {"error": "a página não trouxe subdomínios (o layout pode ter mudado)"},
        )
    out = _ok("rapiddns", domain=base, subdomains=_dedupe(found))
    _attach_rate_limit(out, result)
    return out


def rapiddns_dns_records(
    domain: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Registros DNS de um domínio via RapidDNS (HTML).

    Lê a tabela de registros da página e devolve ``[{type, value}]``.
    Linhas sem tipo de registro conhecido são ignoradas.
    """
    fetch = _resolve_fetcher(fetcher)
    base = _validate_domain(domain)
    text, result, err = _fetch_text(
        f"https://rapiddns.io/s/{base}?full=1",
        hosts=("rapiddns.io",),
        fetcher=fetch,
    )
    if err is not None:
        return _fail("rapiddns", err)
    records: list[dict[str, str]] = []
    for table in _tables(text):
        for row in table:
            if len(row) < 2:
                continue
            rtype = row[0].strip().upper()
            if rtype not in _RECORD_TYPES:
                continue
            value = row[1].strip()
            if value:
                records.append({"type": rtype, "value": value})
    if not records:
        return _fail(
            "rapiddns",
            {"error": "a página não trouxe registros DNS (o layout pode ter mudado)"},
        )
    out = _ok("rapiddns", domain=base, records=records)
    _attach_rate_limit(out, result)
    return out


# ---------------------------------------------------------------------------
# DNSDumpster — DNS passivo, subdomínios e mapa de infra (HTML, grátis)


def dnsdumpster_lookup(
    domain: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """DNS passivo e subdomínios via DNSDumpster (HTML, sem chave).

    Busca o token CSRF da página inicial e envia o domínio por POST
    (com o cookie ``csrftoken`` quando a resposta o traz). Devolve os
    registros ``host -> IP`` encontrados nas tabelas do resultado. Se o
    site recusar o POST (CSRF), devolve ``ok=False`` com o motivo.
    """
    fetch = _resolve_fetcher(fetcher)
    base = _validate_domain(domain)
    text, result, err = _fetch_text(
        "https://dnsdumpster.com/",
        hosts=("dnsdumpster.com",),
        fetcher=fetch,
        keep_all_headers=True,
    )
    if err is not None:
        return _fail("dnsdumpster", err)
    token = _CSRF.search(text or "")
    if not token:
        return _fail(
            "dnsdumpster",
            {"error": "não foi possível obter o token CSRF (o layout pode ter mudado)"},
        )
    headers = {"Content-Type": "application/x-www-form-urlencoded"}
    cookie = _header(result, "set-cookie")
    if cookie:
        match = _CSRF_COOKIE.search(cookie)
        if match:
            headers["Cookie"] = f"csrftoken={match.group(1)}"
    body = urlencode(
        {
            "csrfmiddlewaretoken": token.group(1),
            "targetip": base,
            "user": "free",
        }
    ).encode("utf-8")
    text, result, err = _fetch_text(
        "https://dnsdumpster.com/",
        hosts=("dnsdumpster.com",),
        fetcher=fetch,
        method="POST",
        headers=headers,
        body=body,
    )
    if err is not None:
        return _fail("dnsdumpster", err)
    records: list[dict[str, str]] = []
    for table in _tables(text):
        for row in table:
            host = ""
            ip = ""
            for cell in row:
                cleaned = cell.strip().lower().rstrip(".")
                if _IPV4.match(cell.strip()) and not ip:
                    ip = cell.strip()
                elif _HOST.match(cleaned) and (cleaned == base or cleaned.endswith("." + base)):
                    host = cleaned
            if host and ip:
                records.append({"host": host, "ip": ip})
    if not records:
        return _fail(
            "dnsdumpster",
            {"error": "a página não trouxe registros (o layout pode ter mudado ou o POST foi recusado)"},
        )
    out = _ok("dnsdumpster", domain=base, records=records)
    _attach_rate_limit(out, result)
    return out


# ---------------------------------------------------------------------------
# ViewDNS.info — WHOIS, DNS, IP history e reverse IP (HTML, grátis)


def _viewdns_page(
    path: str,
    fetcher: Callable[..., FetchResult],
) -> tuple[str | None, FetchResult | None, dict[str, Any] | None]:
    """GET numa página do ViewDNS.info."""
    return _fetch_text(
        f"https://viewdns.info{path}",
        hosts=("viewdns.info",),
        fetcher=fetcher,
    )


def viewdns_whois(
    domain: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """WHOIS de um domínio via ViewDNS.info (HTML, sem chave).

    O texto do WHOIS vem do bloco ``<pre>`` da página de resultado.
    """
    fetch = _resolve_fetcher(fetcher)
    base = _validate_domain(domain)
    text, result, err = _viewdns_page(f"/whois/?domain={quote(base, safe='')}", fetch)
    if err is not None:
        return _fail("viewdns", err)
    parser = _PreParser()
    try:
        parser.feed(text)
        parser.close()
    except Exception:  # noqa: BLE001 - HTML quebrado não pode quebrar o conector
        parser.blocks = []
    whois = "\n\n".join(parser.blocks).strip()
    if not whois:
        return _fail(
            "viewdns",
            {"error": "a página não trouxe o WHOIS (o layout pode ter mudado)"},
        )
    out = _ok("viewdns", domain=base, whois=whois)
    _attach_rate_limit(out, result)
    return out


def viewdns_dns_records(
    domain: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Registros DNS de um domínio via ViewDNS.info (HTML, sem chave)."""
    fetch = _resolve_fetcher(fetcher)
    base = _validate_domain(domain)
    text, result, err = _viewdns_page(f"/dnsrecord/?domain={quote(base, safe='')}", fetch)
    if err is not None:
        return _fail("viewdns", err)
    records: list[dict[str, str]] = []
    for table in _tables(text):
        for row in table:
            if len(row) < 2:
                continue
            rtype = row[0].strip().upper()
            if rtype in ("TYPE", "RECORD", "DNS RECORD"):
                continue
            value = row[1].strip()
            if rtype and value:
                records.append({"type": rtype, "value": value})
    if not records:
        return _fail(
            "viewdns",
            {"error": "a página não trouxe registros DNS (o layout pode ter mudado)"},
        )
    out = _ok("viewdns", domain=base, records=records)
    _attach_rate_limit(out, result)
    return out


def viewdns_reverse_ip(
    ip: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Domínios hospedados no mesmo IP via ViewDNS.info (HTML, sem chave)."""
    fetch = _resolve_fetcher(fetcher)
    address = _validate_ip(ip)
    text, result, err = _viewdns_page(
        f"/reverseip/?host={quote(str(address), safe='')}&t=1", fetch
    )
    if err is not None:
        return _fail("viewdns", err)
    domains: list[str] = []
    for table in _tables(text):
        for row in table:
            for cell in row:
                cleaned = cell.strip().lower().rstrip(".")
                if cleaned and "." in cleaned and _HOST.match(cleaned):
                    domains.append(cleaned)
    if not domains:
        return _fail(
            "viewdns",
            {"error": "a página não trouxe domínios (o layout pode ter mudado)"},
        )
    out = _ok("viewdns", ip=str(address), domains=_dedupe(domains))
    _attach_rate_limit(out, result)
    return out


def viewdns_ip_history(
    domain: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Histórico de IPs de um domínio via ViewDNS.info (HTML, sem chave).

    Cada entrada traz IP, localização, responsável e última vez visto,
    quando a tabela da página informa esses campos.
    """
    fetch = _resolve_fetcher(fetcher)
    base = _validate_domain(domain)
    text, result, err = _viewdns_page(f"/iphistory/?domain={quote(base, safe='')}", fetch)
    if err is not None:
        return _fail("viewdns", err)
    entries: list[dict[str, str]] = []
    for table in _tables(text):
        for row in table:
            if not row or not _IPV4.match(row[0].strip()):
                continue
            entry: dict[str, str] = {"ip": row[0].strip()}
            if len(row) > 1 and row[1].strip():
                entry["location"] = row[1].strip()
            if len(row) > 2 and row[2].strip():
                entry["owner"] = row[2].strip()
            if len(row) > 3 and row[3].strip():
                entry["last_seen"] = row[3].strip()
            entries.append(entry)
    if not entries:
        return _fail(
            "viewdns",
            {"error": "a página não trouxe histórico de IPs (o layout pode ter mudado)"},
        )
    out = _ok("viewdns", domain=base, history=entries)
    _attach_rate_limit(out, result)
    return out


# ---------------------------------------------------------------------------
# Robtex — DNS passivo, WHOIS, reverse IP e ASN (API gratuita, sem chave)


def _robtex_pdns(
    kind: str,
    target: str,
    fetcher: Callable[..., FetchResult],
) -> tuple[list[dict[str, Any]] | None, FetchResult | None, dict[str, Any] | None]:
    """Consulta o DNS passivo do Robtex (JSON-lines, API gratuita)."""
    text, result, err = _fetch_text(
        f"https://freeapi.robtex.com/pdns/{kind}/{quote(target, safe='')}",
        hosts=("freeapi.robtex.com",),
        fetcher=fetcher,
    )
    if err is not None:
        return None, None, err
    return _parse_json_lines(text or ""), result, None


def robtex_pdns_forward(
    domain: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Registros DNS passivos de um domínio via Robtex (sem chave).

    Devolve ``[{name, type, data, first_seen, last_seen}]`` a partir do
    feed JSON-lines do DNS passivo.
    """
    fetch = _resolve_fetcher(fetcher)
    base = _validate_domain(domain)
    items, result, err = _robtex_pdns("forward", base, fetch)
    if err is not None:
        return _fail("robtex", err)
    records = [
        {
            "name": _str(item, "rrname"),
            "type": _str(item, "rrtype"),
            "data": _str(item, "rrdata"),
            "first_seen": _str(item, "time_first"),
            "last_seen": _str(item, "time_last"),
        }
        for item in items
        if _str(item, "rrname") and _str(item, "rrdata")
    ]
    out = _ok("robtex", domain=base, records=records)
    _attach_rate_limit(out, result)
    return out


def robtex_pdns_reverse(
    ip: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Nomes observados apontando para um IP via Robtex (sem chave).

    Devolve ``[{name, type, data, first_seen, last_seen}]`` do DNS
    passivo reverso.
    """
    fetch = _resolve_fetcher(fetcher)
    address = _validate_ip(ip)
    items, result, err = _robtex_pdns("reverse", str(address), fetch)
    if err is not None:
        return _fail("robtex", err)
    records = [
        {
            "name": _str(item, "rrname"),
            "type": _str(item, "rrtype"),
            "data": _str(item, "rrdata"),
            "first_seen": _str(item, "time_first"),
            "last_seen": _str(item, "time_last"),
        }
        for item in items
        if _str(item, "rrname") and _str(item, "rrdata")
    ]
    out = _ok("robtex", ip=str(address), records=records)
    _attach_rate_limit(out, result)
    return out


def robtex_ip_query(
    ip: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """ASN, país e cidade de um IP via Robtex (sem chave)."""
    fetch = _resolve_fetcher(fetcher)
    address = _validate_ip(ip)
    payload, result, err = _fetch_json(
        f"https://freeapi.robtex.com/ipquery/{address}",
        hosts=("freeapi.robtex.com",),
        fetcher=fetch,
    )
    if err is not None:
        return _fail("robtex", err)
    if not isinstance(payload, dict):
        return _fail("robtex", {"error": "a fonte devolveu uma resposta inesperada"})
    out = _ok(
        "robtex",
        ip=str(address),
        asn=payload.get("as"),
        as_name=_str(payload, "asname"),
        country=_str(payload, "country"),
        city=_str(payload, "city"),
        data=payload,
    )
    _attach_rate_limit(out, result)
    return out

# ---------------------------------------------------------------------------
# SecurityTrails — DNS histórico, subdomínios e WHOIS (chave gratuita)


def _securitytrails(
    path: str,
    fetcher: Callable[..., FetchResult],
) -> tuple[Any, FetchResult | None, dict[str, Any] | None]:
    """GET na API da SecurityTrails; sem chave devolve erro ``ok=False``."""
    key, key_err = _require_key("SECURITYTRAILS_API_KEY", "securitytrails")
    if key_err is not None:
        return None, None, key_err
    return _fetch_json(
        f"https://api.securitytrails.com/v1{path}",
        hosts=("api.securitytrails.com",),
        fetcher=fetcher,
        headers={"APIKEY": key, "Accept": "application/json"},
    )


def securitytrails_subdomains(
    domain: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Subdomínios de um domínio via SecurityTrails (50 consultas/mês).

    Chave gratuita em ``SECURITYTRAILS_API_KEY``.
    """
    fetch = _resolve_fetcher(fetcher)
    base = _validate_domain(domain)
    payload, result, err = _securitytrails(f"/domain/{base}/subdomains", fetch)
    if err is not None:
        return _fail("securitytrails", err)
    if not isinstance(payload, dict) or not isinstance(payload.get("subdomains"), list):
        return _fail("securitytrails", {"error": "a fonte devolveu uma resposta inesperada"})
    subdomains = [
        f"{str(item).strip().lower()}.{base}"
        for item in payload["subdomains"]
        if isinstance(item, str) and item.strip()
    ]
    out = _ok("securitytrails", domain=base, subdomains=_dedupe(subdomains))
    _attach_rate_limit(out, result)
    return out


def securitytrails_dns_history(
    domain: str,
    record_type: str = "a",
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Histórico de DNS de um domínio via SecurityTrails.

    ``record_type`` é o tipo de registro (``a``, ``aaaa``, ``mx``,
    ``ns``, ``txt``, ``soa``...). Devolve os registros com primeira e
    última vez vistos.
    """
    fetch = _resolve_fetcher(fetcher)
    base = _validate_domain(domain)
    rtype = record_type.strip().lower() if isinstance(record_type, str) else ""
    if rtype not in {"a", "aaaa", "mx", "ns", "txt", "soa", "cname"}:
        raise ValidationError(f"tipo de registro inválido: {record_type!r}")
    payload, result, err = _securitytrails(f"/history/{base}/dns/{rtype}", fetch)
    if err is not None:
        return _fail("securitytrails", err)
    if not isinstance(payload, dict) or not isinstance(payload.get("records"), list):
        return _fail("securitytrails", {"error": "a fonte devolveu uma resposta inesperada"})
    records = [
        {
            "type": _str(item, "type"),
            "values": item.get("values") if isinstance(item.get("values"), list) else [],
            "first_seen": _str(item, "first_seen"),
            "last_seen": _str(item, "last_seen"),
        }
        for item in payload["records"]
        if isinstance(item, dict)
    ]
    out = _ok("securitytrails", domain=base, record_type=rtype, records=records)
    _attach_rate_limit(out, result)
    return out


def securitytrails_whois(
    domain: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """WHOIS atual de um domínio via SecurityTrails (chave gratuita)."""
    fetch = _resolve_fetcher(fetcher)
    base = _validate_domain(domain)
    payload, result, err = _securitytrails(f"/domain/{base}/whois", fetch)
    if err is not None:
        return _fail("securitytrails", err)
    if not isinstance(payload, dict):
        return _fail("securitytrails", {"error": "a fonte devolveu uma resposta inesperada"})
    out = _ok(
        "securitytrails",
        domain=base,
        registrar=_str(payload, "registrarName"),
        created=_str(payload, "createdDate"),
        expires=_str(payload, "expiresDate"),
        whois=payload,
    )
    _attach_rate_limit(out, result)
    return out


# ---------------------------------------------------------------------------
# WhoisXML API — WHOIS atual e DNS (chave gratuita)


def _whoisxml(
    path: str,
    fetcher: Callable[..., FetchResult],
) -> tuple[Any, FetchResult | None, dict[str, Any] | None]:
    """GET na API da WhoisXML; sem chave devolve erro ``ok=False``."""
    key, key_err = _require_key("WHOISXML_API_KEY", "whoisxml")
    if key_err is not None:
        return None, None, key_err
    return _fetch_json(
        f"https://www.whoisxmlapi.com/whoisserver/{path}&apiKey={quote(key, safe='')}&outputFormat=JSON",
        hosts=("www.whoisxmlapi.com",),
        fetcher=fetcher,
    )


def whoisxml_whois(
    domain: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """WHOIS atual de um domínio via WhoisXML API (chave gratuita)."""
    fetch = _resolve_fetcher(fetcher)
    base = _validate_domain(domain)
    payload, result, err = _whoisxml(f"WhoisService?domainName={quote(base, safe='')}", fetch)
    if err is not None:
        return _fail("whoisxml", err)
    if not isinstance(payload, dict) or not isinstance(payload.get("WhoisRecord"), dict):
        return _fail("whoisxml", {"error": "a fonte devolveu uma resposta inesperada"})
    record = payload["WhoisRecord"]
    out = _ok(
        "whoisxml",
        domain=base,
        registrar=_str(record, "registrarName"),
        created=_str(record, "createdDate"),
        expires=_str(record, "expiresDate"),
        whois=record,
    )
    _attach_rate_limit(out, result)
    return out


def whoisxml_dns_lookup(
    domain: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Registros DNS de um domínio via WhoisXML API (chave gratuita)."""
    fetch = _resolve_fetcher(fetcher)
    base = _validate_domain(domain)
    payload, result, err = _whoisxml(f"DNSService?domainName={quote(base, safe='')}&type=_all", fetch)
    if err is not None:
        return _fail("whoisxml", err)
    if not isinstance(payload, dict):
        return _fail("whoisxml", {"error": "a fonte devolveu uma resposta inesperada"})
    data = payload.get("DNSData")
    records = data.get("dnsRecords") if isinstance(data, dict) else None
    if not isinstance(records, list):
        return _fail("whoisxml", {"error": "a fonte devolveu uma resposta inesperada"})
    out = _ok("whoisxml", domain=base, records=records)
    _attach_rate_limit(out, result)
    return out


# ---------------------------------------------------------------------------
# DNSlytics — DNS, WHOIS, IP e reputação (chave gratuita)


def _dnslytics(
    path: str,
    fetcher: Callable[..., FetchResult],
) -> tuple[Any, FetchResult | None, dict[str, Any] | None]:
    """GET na API da DNSlytics; sem chave devolve erro ``ok=False``."""
    key, key_err = _require_key("DNSLYTICS_API_KEY", "dnslytics")
    if key_err is not None:
        return None, None, key_err
    return _fetch_json(
        f"https://api.dnslytics.com/v1/{path}?key={quote(key, safe='')}",
        hosts=("api.dnslytics.com",),
        fetcher=fetcher,
    )


def dnslytics_whois(
    domain: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """WHOIS de um domínio via DNSlytics (chave gratuita)."""
    fetch = _resolve_fetcher(fetcher)
    base = _validate_domain(domain)
    payload, result, err = _dnslytics(f"whois/{base}", fetch)
    if err is not None:
        return _fail("dnslytics", err)
    out = _ok("dnslytics", domain=base, data=payload)
    _attach_rate_limit(out, result)
    return out


def dnslytics_dns(
    domain: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Registros DNS de um domínio via DNSlytics (chave gratuita)."""
    fetch = _resolve_fetcher(fetcher)
    base = _validate_domain(domain)
    payload, result, err = _dnslytics(f"dns/{base}", fetch)
    if err is not None:
        return _fail("dnslytics", err)
    out = _ok("dnslytics", domain=base, data=payload)
    _attach_rate_limit(out, result)
    return out


# ---------------------------------------------------------------------------
# AnubisDB — subdomínios via CT e DNS (grátis, sem chave)


def anubisdb_subdomains(
    domain: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Subdomínios de um domínio via AnubisDB (grátis, sem chave)."""
    fetch = _resolve_fetcher(fetcher)
    base = _validate_domain(domain)
    payload, result, err = _fetch_json(
        f"https://jonlu.ca/anubisdb/subdomains/{base}",
        hosts=("jonlu.ca",),
        fetcher=fetch,
    )
    if err is not None:
        return _fail("anubisdb", err)
    if not isinstance(payload, dict) or not isinstance(payload.get("subdomains"), list):
        return _fail("anubisdb", {"error": "a fonte devolveu uma resposta inesperada"})
    subdomains = [
        str(item).strip().lower().rstrip(".")
        for item in payload["subdomains"]
        if isinstance(item, str) and item.strip()
    ]
    subdomains = [item for item in subdomains if item == base or item.endswith("." + base)]
    out = _ok("anubisdb", domain=base, subdomains=_dedupe(subdomains))
    _attach_rate_limit(out, result)
    return out


# ---------------------------------------------------------------------------
# Chaos (ProjectDiscovery) — dataset público de subdomínios (local)


def chaos_dataset_url(domain: str | None = None) -> dict[str, Any]:
    """URL do dataset público de subdomínios do Chaos (sem rede, sem chave).

    Sem argumento devolve a URL do índice de datasets; com um domínio,
    devolve também a URL do arquivo daquele domínio. O operador baixa o
    arquivo e consulta localmente com ``chaos_subdomains_from_file``.
    """
    if domain is not None:
        base = _validate_domain(domain)
        return _ok(
            "chaos",
            domain=base,
            dataset_url=CHAOS_INDEX_URL,
            domain_dataset_url=f"https://chaos-data.projectdiscovery.io/{base}.json",
        )
    return _ok("chaos", dataset_url=CHAOS_INDEX_URL)


def chaos_subdomains_from_file(
    path: str,
    domain: str | None = None,
) -> dict[str, Any]:
    """Subdomínios a partir de um arquivo de dataset do Chaos (local).

    Aceita JSON (lista de subdomínios ou objeto com ``subdomains``) e
    texto simples (um subdomínio por linha). Nada de rede: o arquivo é
    do operador. Arquivo ausente ou ilegível levanta ``ValidationError``.
    """
    cleaned = _validate_file(path, "dataset do Chaos")
    base = _validate_domain(domain) if domain is not None else None
    try:
        with open(cleaned, "r", encoding="utf-8") as handle:
            raw = handle.read()
    except OSError as exc:
        raise ValidationError(f"não foi possível ler o arquivo do dataset: {exc}") from exc
    found: list[str] = []
    parsed = None
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError:
        parsed = None
    if isinstance(parsed, list):
        candidates = parsed
    elif isinstance(parsed, dict):
        for key in ("subdomains", "data", "results"):
            if isinstance(parsed.get(key), list):
                candidates = parsed[key]
                break
        else:
            candidates = list(parsed.keys())
    else:
        candidates = [line.strip() for line in raw.splitlines()]
    for item in candidates:
        if not isinstance(item, str):
            continue
        cleaned_item = item.strip().lower().rstrip(".")
        if not cleaned_item or not _HOST.match(cleaned_item):
            continue
        if base is not None and not (cleaned_item == base or cleaned_item.endswith("." + base)):
            continue
        found.append(cleaned_item)
    return _ok("chaos", dataset=cleaned, subdomains=_dedupe(found))


# ---------------------------------------------------------------------------
# Shodan InternetDB — portas, serviços, hostnames e CVEs (grátis, sem chave)


def shodan_internetdb(
    ip: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Portas, serviços, hostnames e CVEs de um IP via Shodan InternetDB.

    Grátis, sem chave e sem limite declarado (uso não comercial). Um
    404 significa que o IP não tem dados no InternetDB.
    """
    fetch = _resolve_fetcher(fetcher)
    address = _validate_ip(ip)
    payload, result, err = _fetch_json(
        f"https://internetdb.shodan.io/{address}",
        hosts=("internetdb.shodan.io",),
        fetcher=fetch,
    )
    if err is not None:
        if err.get("status") == 404:
            return _fail(
                "shodan_internetdb",
                {"error": "IP sem dados no InternetDB (HTTP 404)", "status": 404},
            )
        return _fail("shodan_internetdb", err)
    if not isinstance(payload, dict):
        return _fail("shodan_internetdb", {"error": "a fonte devolveu uma resposta inesperada"})
    out = _ok(
        "shodan_internetdb",
        ip=str(address),
        ports=payload.get("ports") if isinstance(payload.get("ports"), list) else [],
        hostnames=payload.get("hostnames") if isinstance(payload.get("hostnames"), list) else [],
        cpes=payload.get("cpes") if isinstance(payload.get("cpes"), list) else [],
        tags=payload.get("tags") if isinstance(payload.get("tags"), list) else [],
        vulns=payload.get("vulns") if isinstance(payload.get("vulns"), list) else [],
    )
    _attach_rate_limit(out, result)
    return out


# ---------------------------------------------------------------------------
# GreyNoise Community — IP é ruído, benigno ou ameaça (50/dia, sem chave)


def greynoise_ip(
    ip: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Classificação de um IP via GreyNoise Community (50/dia, sem chave).

    ``noise`` indica scan em massa; ``riot`` indica serviço benigno
    conhecido; ``classification`` é ``benign``, ``malicious`` ou
    ``unknown``. Um 404 significa que o IP não foi observado.
    """
    fetch = _resolve_fetcher(fetcher)
    address = _validate_ip(ip)
    payload, result, err = _fetch_json(
        f"https://api.greynoise.io/v3/community/{address}",
        hosts=("api.greynoise.io",),
        fetcher=fetch,
    )
    if err is not None:
        if err.get("status") == 404:
            return _fail(
                "greynoise",
                {"error": "IP não observado pelo GreyNoise (HTTP 404)", "status": 404},
            )
        return _fail("greynoise", err)
    if not isinstance(payload, dict):
        return _fail("greynoise", {"error": "a fonte devolveu uma resposta inesperada"})
    out = _ok(
        "greynoise",
        ip=str(address),
        noise=bool(payload.get("noise")),
        riot=bool(payload.get("riot")),
        classification=_str(payload, "classification") or None,
        name=_str(payload, "name") or None,
        last_seen=_str(payload, "last_seen") or None,
        link=_str(payload, "link") or None,
    )
    _attach_rate_limit(out, result)
    return out


# ---------------------------------------------------------------------------
# ipinfo Lite — país, continente e ASN (ilimitado, sem chave)


def ipinfo_lite(
    ip: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """País, continente e ASN de um IP via ipinfo Lite (sem chave).

    Plano Lite: ilimitado, mas só devolve país/continente/ASN e exige
    atribuição ao ipinfo.
    """
    fetch = _resolve_fetcher(fetcher)
    address = _validate_ip(ip)
    payload, result, err = _fetch_json(
        f"https://ipinfo.io/lite/{address}",
        hosts=("ipinfo.io",),
        fetcher=fetch,
    )
    if err is not None:
        return _fail("ipinfo", err)
    if not isinstance(payload, dict):
        return _fail("ipinfo", {"error": "a fonte devolveu uma resposta inesperada"})
    out = _ok(
        "ipinfo",
        ip=str(address),
        country_code=_str(payload, "country_code") or None,
        country=_str(payload, "country") or None,
        continent_code=_str(payload, "continent_code") or None,
        continent=_str(payload, "continent") or None,
        asn=_str(payload, "asn") or None,
        as_name=_str(payload, "as_name") or None,
        as_domain=_str(payload, "as_domain") or None,
    )
    _attach_rate_limit(out, result)
    return out


# ---------------------------------------------------------------------------
# ipapi.co — geolocalização, ASN e org (1.000/dia, sem chave)


def ipapi_co(
    ip: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Geolocalização, ASN e organização de um IP via ipapi.co (sem chave)."""
    fetch = _resolve_fetcher(fetcher)
    address = _validate_ip(ip)
    payload, result, err = _fetch_json(
        f"https://ipapi.co/{address}/json/",
        hosts=("ipapi.co",),
        fetcher=fetch,
    )
    if err is not None:
        return _fail("ipapi_co", err)
    if not isinstance(payload, dict):
        return _fail("ipapi_co", {"error": "a fonte devolveu uma resposta inesperada"})
    if payload.get("error"):
        return _fail("ipapi_co", {"error": f"ipapi.co: {_str(payload, 'reason', default='erro desconhecido')}"})
    out = _ok(
        "ipapi_co",
        ip=str(address),
        country=_str(payload, "country_name") or None,
        country_code=_str(payload, "country_code") or None,
        region=_str(payload, "region") or None,
        city=_str(payload, "city") or None,
        latitude=payload.get("latitude"),
        longitude=payload.get("longitude"),
        asn=_str(payload, "asn") or None,
        org=_str(payload, "org") or None,
    )
    _attach_rate_limit(out, result)
    return out


# ---------------------------------------------------------------------------
# IP2Location.io — geo, ASN, ISP e proxy (50k/mês, chave gratuita)


def ip2location_io(
    ip: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Geo, ASN, ISP e proxy de um IP via IP2Location.io.

    Chave gratuita em ``IP2LOCATION_API_KEY`` (50k consultas/mês).
    """
    fetch = _resolve_fetcher(fetcher)
    address = _validate_ip(ip)
    key, key_err = _require_key("IP2LOCATION_API_KEY", "ip2location_io")
    if key_err is not None:
        return key_err
    query = urlencode({"key": key, "ip": str(address), "format": "json"})
    payload, result, err = _fetch_json(
        f"https://api.ip2location.io/?{query}",
        hosts=("api.ip2location.io",),
        fetcher=fetch,
    )
    if err is not None:
        return _fail("ip2location_io", err)
    if not isinstance(payload, dict):
        return _fail("ip2location_io", {"error": "a fonte devolveu uma resposta inesperada"})
    if payload.get("error"):
        message = payload["error"]
        detail = _str(message, "error_message") if isinstance(message, dict) else str(message)
        return _fail("ip2location_io", {"error": f"IP2Location.io: {detail}"})
    out = _ok(
        "ip2location_io",
        ip=str(address),
        country_code=_str(payload, "country_code") or None,
        country_name=_str(payload, "country_name") or None,
        region_name=_str(payload, "region_name") or None,
        city_name=_str(payload, "city_name") or None,
        latitude=payload.get("latitude"),
        longitude=payload.get("longitude"),
        zip_code=_str(payload, "zip_code") or None,
        time_zone=_str(payload, "time_zone") or None,
        asn=_str(payload, "asn") or None,
        as_name=_str(payload, "as") or None,
        isp=_str(payload, "isp") or None,
        is_proxy=payload.get("is_proxy"),
    )
    _attach_rate_limit(out, result)
    return out


# ---------------------------------------------------------------------------
# ipgeolocation.io — geo, ASN, fuso e moeda (1.000 créditos/dia, chave)


def ipgeolocation_io(
    ip: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Geo, ASN, fuso e moeda de um IP via ipgeolocation.io.

    Chave gratuita em ``IPGEOLOCATION_API_KEY`` (1.000 créditos/dia).
    """
    fetch = _resolve_fetcher(fetcher)
    address = _validate_ip(ip)
    key, key_err = _require_key("IPGEOLOCATION_API_KEY", "ipgeolocation_io")
    if key_err is not None:
        return key_err
    query = urlencode({"apiKey": key, "ip": str(address)})
    payload, result, err = _fetch_json(
        f"https://api.ipgeolocation.io/ipgeo?{query}",
        hosts=("api.ipgeolocation.io",),
        fetcher=fetch,
    )
    if err is not None:
        return _fail("ipgeolocation_io", err)
    if not isinstance(payload, dict):
        return _fail("ipgeolocation_io", {"error": "a fonte devolveu uma resposta inesperada"})
    if payload.get("message"):
        return _fail("ipgeolocation_io", {"error": f"ipgeolocation.io: {_str(payload, 'message')}"})
    out = _ok(
        "ipgeolocation_io",
        ip=str(address),
        country_code=_str(payload, "country_code2") or None,
        country_name=_str(payload, "country_name") or None,
        city=_str(payload, "city") or None,
        latitude=_str(payload, "latitude") or None,
        longitude=_str(payload, "longitude") or None,
        isp=_str(payload, "isp") or None,
        asn=_str(payload, "asn") or None,
        organization=_str(payload, "organization") or None,
        time_zone=_str(payload.get("time_zone", {}), "name") or None,
        currency=_str(payload.get("currency", {}), "code") or None,
    )
    _attach_rate_limit(out, result)
    return out


# ---------------------------------------------------------------------------
# freeipapi.com — geo, ASN e proxy (60/min, sem chave)


def freeipapi(
    ip: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Geo, ASN e proxy de um IP via freeipapi.com (sem chave, 60/min)."""
    fetch = _resolve_fetcher(fetcher)
    address = _validate_ip(ip)
    payload, result, err = _fetch_json(
        f"https://freeipapi.com/api/json/{address}",
        hosts=("freeipapi.com",),
        fetcher=fetch,
    )
    if err is not None:
        return _fail("freeipapi", err)
    if not isinstance(payload, dict):
        return _fail("freeipapi", {"error": "a fonte devolveu uma resposta inesperada"})
    out = _ok(
        "freeipapi",
        ip=str(address),
        country_name=_str(payload, "countryName") or None,
        country_code=_str(payload, "countryCode") or None,
        city_name=_str(payload, "cityName") or None,
        latitude=payload.get("latitude"),
        longitude=payload.get("longitude"),
        asn=_str(payload, "asn") or None,
        asn_organization=_str(payload, "asnOrganization") or None,
        is_proxy=payload.get("isProxy"),
    )
    _attach_rate_limit(out, result)
    return out


# ---------------------------------------------------------------------------
# ipwhois.io — geo, ASN, org, ISP e fuso (1.000/dia, sem chave)


def ipwhois_io(
    ip: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Geo, ASN, org, ISP e fuso de um IP via ipwhois.io (sem chave)."""
    fetch = _resolve_fetcher(fetcher)
    address = _validate_ip(ip)
    payload, result, err = _fetch_json(
        f"https://ipwhois.io/{address}",
        hosts=("ipwhois.io",),
        fetcher=fetch,
    )
    if err is not None:
        return _fail("ipwhois", err)
    if not isinstance(payload, dict):
        return _fail("ipwhois", {"error": "a fonte devolveu uma resposta inesperada"})
    if payload.get("success") is False:
        return _fail("ipwhois", {"error": f"ipwhois.io: {_str(payload, 'message', default='consulta sem sucesso')}"})
    out = _ok(
        "ipwhois",
        ip=str(address),
        country=_str(payload, "country") or None,
        country_code=_str(payload, "country_code") or None,
        region=_str(payload, "region") or None,
        city=_str(payload, "city") or None,
        latitude=payload.get("latitude"),
        longitude=payload.get("longitude"),
        asn=_str(payload, "asn") or None,
        org=_str(payload, "org") or None,
        isp=_str(payload, "isp") or None,
        timezone=_str(payload.get("timezone", {}), "id") or None,
    )
    _attach_rate_limit(out, result)
    return out


# ---------------------------------------------------------------------------
# DB-IP — geolocalização por IP (500/dia, sem chave)


def dbip_geo(
    ip: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Geolocalização de um IP via DB-IP (sem chave, 500/dia)."""
    fetch = _resolve_fetcher(fetcher)
    address = _validate_ip(ip)
    payload, result, err = _fetch_json(
        f"https://api.db-ip.com/v2/free/{address}",
        hosts=("api.db-ip.com",),
        fetcher=fetch,
    )
    if err is not None:
        return _fail("dbip", err)
    if not isinstance(payload, dict):
        return _fail("dbip", {"error": "a fonte devolveu uma resposta inesperada"})
    if payload.get("error"):
        return _fail("dbip", {"error": f"DB-IP: {_str(payload, 'error')}"})
    out = _ok(
        "dbip",
        ip=str(address),
        country_code=_str(payload, "countryCode") or None,
        country_name=_str(payload, "countryName") or None,
        state=_str(payload, "stateProv") or None,
        city=_str(payload, "city") or None,
    )
    _attach_rate_limit(out, result)
    return out


# ---------------------------------------------------------------------------
# IPQualityScore — proxy/VPN/Tor, fraud score e e-mail (1.000/mês, chave)


def _ipqualityscore(
    kind: str,
    target: str,
    fetcher: Callable[..., FetchResult],
) -> tuple[Any, FetchResult | None, dict[str, Any] | None]:
    """GET na API da IPQualityScore; sem chave devolve erro ``ok=False``."""
    key, key_err = _require_key("IPQUALITYSCORE_API_KEY", "ipqualityscore")
    if key_err is not None:
        return None, None, key_err
    url = f"https://ipqualityscore.com/api/json/{kind}/{quote(key, safe='')}/{quote(target, safe='')}"
    if kind == "ip":
        url += "?strictness=0"
    return _fetch_json(url, hosts=("ipqualityscore.com",), fetcher=fetcher)


def ipqualityscore_ip(
    ip: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Proxy/VPN/Tor e fraud score de um IP via IPQualityScore.

    Chave gratuita em ``IPQUALITYSCORE_API_KEY`` (1.000 consultas/mês).
    """
    fetch = _resolve_fetcher(fetcher)
    address = _validate_ip(ip)
    payload, result, err = _ipqualityscore("ip", str(address), fetch)
    if err is not None:
        return _fail("ipqualityscore", err)
    if not isinstance(payload, dict):
        return _fail("ipqualityscore", {"error": "a fonte devolveu uma resposta inesperada"})
    if payload.get("success") is False:
        return _fail("ipqualityscore", {"error": f"IPQualityScore: {_str(payload, 'message', default='consulta sem sucesso')}"})
    out = _ok(
        "ipqualityscore",
        ip=str(address),
        fraud_score=payload.get("fraud_score"),
        proxy=bool(payload.get("proxy")),
        vpn=bool(payload.get("vpn")),
        tor=bool(payload.get("tor")),
        active_vpn=bool(payload.get("active_vpn")),
        bot_status=bool(payload.get("bot_status")),
        is_crawler=bool(payload.get("is_crawler")),
        recent_abuse=bool(payload.get("recent_abuse")),
        mobile=bool(payload.get("mobile")),
        country_code=_str(payload, "country_code") or None,
        region=_str(payload, "region") or None,
        city=_str(payload, "city") or None,
        isp=_str(payload, "ISP") or None,
        asn=_str(payload, "ASN") or None,
        organization=_str(payload, "organization") or None,
    )
    _attach_rate_limit(out, result)
    return out


def ipqualityscore_email(
    email: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Reputação de um e-mail via IPQualityScore (chave gratuita).

    Diz se o e-mail é válido, descartável e qual o fraud score, sem
    expor conteúdo de terceiros. Só o formato é validado localmente.
    """
    fetch = _resolve_fetcher(fetcher)
    cleaned = _validate_email(email)
    payload, result, err = _ipqualityscore("email", cleaned, fetch)
    if err is not None:
        return _fail("ipqualityscore", err)
    if not isinstance(payload, dict):
        return _fail("ipqualityscore", {"error": "a fonte devolveu uma resposta inesperada"})
    if payload.get("success") is False:
        return _fail("ipqualityscore", {"error": f"IPQualityScore: {_str(payload, 'message', default='consulta sem sucesso')}"})
    out = _ok(
        "ipqualityscore",
        email=cleaned,
        valid=bool(payload.get("valid")),
        disposable=bool(payload.get("disposable")),
        fraud_score=payload.get("fraud_score"),
        recent_abuse=bool(payload.get("recent_abuse")),
        smtp_score=payload.get("smtp_score"),
        overall_score=payload.get("overall_score"),
        dns_valid=bool(payload.get("dns_valid")),
    )
    _attach_rate_limit(out, result)
    return out

# ---------------------------------------------------------------------------
# BGPView — IP, prefixo, ASN, IX e vizinhança BGP (grátis, sem chave)


def _bgpview(
    path: str,
    fetcher: Callable[..., FetchResult],
) -> tuple[dict[str, Any] | None, FetchResult | None, dict[str, Any] | None]:
    """GET na API do BGPView; ``status`` diferente de ``ok`` vira erro."""
    payload, result, err = _fetch_json(
        f"https://api.bgpview.io{path}",
        hosts=("api.bgpview.io",),
        fetcher=fetcher,
    )
    if err is not None:
        return None, None, err
    if not isinstance(payload, dict):
        return None, None, {"error": "a fonte devolveu uma resposta inesperada"}
    if payload.get("status") != "ok":
        detail = _str(payload, "status_message", default="resposta sem sucesso")
        return None, None, {"error": f"BGPView: {detail}"}
    data = payload.get("data")
    if not isinstance(data, dict):
        return None, None, {"error": "a fonte devolveu uma resposta inesperada"}
    return data, result, None


def bgpview_ip(
    ip: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Prefixos, alocação RIR e PTR de um IP via BGPView (sem chave)."""
    fetch = _resolve_fetcher(fetcher)
    address = _validate_ip(ip)
    data, result, err = _bgpview(f"/ip/{address}", fetch)
    if err is not None:
        return _fail("bgpview", err)
    out = _ok(
        "bgpview",
        ip=str(address),
        prefixes=data.get("prefixes") if isinstance(data.get("prefixes"), list) else [],
        rir_allocation=data.get("rir_allocation") if isinstance(data.get("rir_allocation"), dict) else {},
        ptr_record=_str(data, "ptr_record") or None,
        rir_name=_str(data, "rir_name") or None,
    )
    _attach_rate_limit(out, result)
    return out


def bgpview_asn(
    asn: str | int,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Detalhes, prefixos e vizinhos de um ASN via BGPView (sem chave)."""
    fetch = _resolve_fetcher(fetcher)
    number = _parse_asn(asn)
    data, result, err = _bgpview(f"/asn/{number}", fetch)
    if err is not None:
        return _fail("bgpview", err)
    out = _ok(
        "bgpview",
        asn=number,
        name=_str(data, "name") or None,
        description=_str(data, "description") or None,
        rir_name=_str(data, "rir_name") or None,
        prefixes=data.get("prefixes") if isinstance(data.get("prefixes"), list) else [],
        peers=data.get("peers") if isinstance(data.get("peers"), list) else [],
        upstreams=data.get("upstreams") if isinstance(data.get("upstreams"), list) else [],
        downstreams=data.get("downstreams") if isinstance(data.get("downstreams"), list) else [],
    )
    _attach_rate_limit(out, result)
    return out


def bgpview_prefix(
    prefix: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """ASNs de origem e RIR de um prefixo via BGPView (sem chave)."""
    fetch = _resolve_fetcher(fetcher)
    network = _validate_prefix(prefix)
    data, result, err = _bgpview(f"/prefix/{network}", fetch)
    if err is not None:
        return _fail("bgpview", err)
    out = _ok(
        "bgpview",
        prefix=str(network),
        rir_name=_str(data, "rir_name") or None,
        asns=data.get("asns") if isinstance(data.get("asns"), list) else [],
    )
    _attach_rate_limit(out, result)
    return out


# ---------------------------------------------------------------------------
# FindIP — geo, ISP, ASN e tipo de conexão (chave gratuita)


def findip(
    ip: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Geo, ISP, ASN e tipo de conexão de um IP via FindIP.

    Chave gratuita em ``FINDIP_API_KEY``.
    """
    fetch = _resolve_fetcher(fetcher)
    address = _validate_ip(ip)
    key, key_err = _require_key("FINDIP_API_KEY", "findip")
    if key_err is not None:
        return key_err
    query = urlencode({"token": key})
    payload, result, err = _fetch_json(
        f"https://api.findip.net/{address}/?{query}",
        hosts=("api.findip.net",),
        fetcher=fetch,
    )
    if err is not None:
        return _fail("findip", err)
    if not isinstance(payload, dict):
        return _fail("findip", {"error": "a fonte devolveu uma resposta inesperada"})
    if payload.get("error"):
        return _fail("findip", {"error": f"FindIP: {_str(payload, 'error')}"})
    out = _ok(
        "findip",
        ip=str(address),
        country=_str(payload, "country") or None,
        country_code=_str(payload, "country_code") or None,
        city=_str(payload, "city") or None,
        latitude=payload.get("latitude"),
        longitude=payload.get("longitude"),
        postal_code=_str(payload, "postal_code") or None,
        time_zone=_str(payload, "time_zone") or None,
        isp=_str(payload, "isp") or None,
        organization=_str(payload, "organization") or None,
        asn=_str(payload, "asn") or None,
        connection_type=_str(payload, "connection_type") or None,
    )
    _attach_rate_limit(out, result)
    return out


# ---------------------------------------------------------------------------
# Bases locais: IP2Location LITE e MaxMind GeoLite2 (consulta offline)


def _ip_to_int(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> int:
    """Converte um IP para inteiro (para busca binária em faixas)."""
    return int(address)


def _range_bound(value: str) -> int | None:
    """Lê um limite de faixa como inteiro ou IPv4 pontuado; ``None`` se inválido."""
    text = value.strip()
    if not text:
        return None
    if "." in text:
        try:
            return int(ipaddress.IPv4Address(text))
        except ValueError:
            return None
    if text.isdigit():
        return int(text)
    return None


def ip2location_lite_lookup(ip: str, path: str) -> dict[str, Any]:
    """País de um IP na base local IP2Location LITE (CSV, sem rede).

    ``path`` é o arquivo CSV da base do operador (formato DB1:
    ``ip_from,ip_to,country_code,country_name``; os limites aceitam
    inteiro ou IPv4 pontuado). Só cobre IPv4. Arquivo ausente levanta
    ``ValidationError``. IP fora de todas as faixas devolve
    ``found=False`` com país ``None``.
    """
    address = _validate_ipv4(ip)
    cleaned = _validate_file(path, "base IP2Location LITE")
    starts: list[int] = []
    ends: list[int] = []
    codes: list[str] = []
    names: list[str] = []
    try:
        with open(cleaned, "r", encoding="utf-8", newline="") as handle:
            for row in csv.reader(handle):
                if len(row) < 4:
                    continue
                start = _range_bound(row[0])
                end = _range_bound(row[1])
                if start is None or end is None or end < start:
                    continue
                starts.append(start)
                ends.append(end)
                codes.append(row[2].strip())
                names.append(row[3].strip())
    except OSError as exc:
        raise ValidationError(f"não foi possível ler a base IP2Location LITE: {exc}") from exc
    order = sorted(range(len(starts)), key=lambda index: starts[index])
    starts = [starts[index] for index in order]
    ends = [ends[index] for index in order]
    codes = [codes[index] for index in order]
    names = [names[index] for index in order]
    target = _ip_to_int(address)
    index = bisect.bisect_right(starts, target) - 1
    if index < 0 or target > ends[index]:
        return _ok(
            "ip2location_lite",
            ip=str(address),
            found=False,
            country_code=None,
            country_name=None,
        )
    return _ok(
        "ip2location_lite",
        ip=str(address),
        found=True,
        country_code=codes[index] or None,
        country_name=names[index] or None,
    )


def maxmind_geolite2_lookup(
    ip: str,
    blocks_path: str,
    locations_path: str | None = None,
) -> dict[str, Any]:
    """País de um IP na base local MaxMind GeoLite2 (CSV, sem rede).

    ``blocks_path`` é o CSV de blocos (``network,geoname_id,...``) e
    ``locations_path`` é o CSV de localidades (``geoname_id,
    country_iso_code,country_name,...``), ambos do operador, no formato
    dos arquivos CSV do GeoLite2. O formato binário MMDB não é lido
    (só biblioteca padrão). Arquivo ausente levanta ``ValidationError``.
    A rede mais específica que contém o IP vence. IP fora de todas as
    redes devolve ``found=False``.
    """
    address = _validate_ip(ip)
    blocks_file = _validate_file(blocks_path, "blocos GeoLite2")
    locations: dict[str, dict[str, str]] = {}
    if locations_path is not None:
        locations_file = _validate_file(locations_path, "localidades GeoLite2")
        try:
            with open(locations_file, "r", encoding="utf-8", newline="") as handle:
                for row in csv.DictReader(handle):
                    geoname_id = (row.get("geoname_id") or "").strip()
                    if geoname_id:
                        locations[geoname_id] = {
                            "country_code": (row.get("country_iso_code") or "").strip(),
                            "country_name": (row.get("country_name") or "").strip(),
                            "continent_code": (row.get("continent_code") or "").strip(),
                        }
        except OSError as exc:
            raise ValidationError(f"não foi possível ler as localidades GeoLite2: {exc}") from exc
    # Índice (versão, prefixo, rede mascarada) -> geoname_id, para casar
    # do prefixo mais longo ao mais curto sem varrer a base inteira.
    index: dict[tuple[int, int, int], tuple[str, str]] = {}
    try:
        with open(blocks_file, "r", encoding="utf-8", newline="") as handle:
            reader = csv.DictReader(handle)
            if reader.fieldnames is None or "network" not in reader.fieldnames:
                raise ValidationError("o CSV de blocos GeoLite2 não tem a coluna 'network'")
            for row in reader:
                network_text = (row.get("network") or "").strip()
                geoname_id = (row.get("geoname_id") or "").strip()
                if not network_text or not geoname_id:
                    continue
                try:
                    network = ipaddress.ip_network(network_text, strict=False)
                except ValueError:
                    continue
                key = (network.version, network.prefixlen, int(network.network_address))
                index.setdefault(key, (geoname_id, str(network)))
    except OSError as exc:
        raise ValidationError(f"não foi possível ler os blocos GeoLite2: {exc}") from exc
    target = int(address)
    for prefixlen in range(address.max_prefixlen, -1, -1):
        if prefixlen == 0:
            masked = 0
        else:
            masked = target & (((1 << prefixlen) - 1) << (address.max_prefixlen - prefixlen))
        key = (address.version, prefixlen, masked)
        hit = index.get(key)
        if hit is None:
            continue
        geoname_id, network_text = hit
        location = locations.get(geoname_id, {})
        return _ok(
            "maxmind_geolite2",
            ip=str(address),
            found=True,
            network=network_text,
            geoname_id=geoname_id,
            country_code=location.get("country_code") or None,
            country_name=location.get("country_name") or None,
            continent_code=location.get("continent_code") or None,
        )
    return _ok(
        "maxmind_geolite2",
        ip=str(address),
        found=False,
        network=None,
        geoname_id=None,
        country_code=None,
        country_name=None,
        continent_code=None,
    )


# ---------------------------------------------------------------------------
# Catálogo de fontes


SOURCES: dict[str, dict[str, Any]] = {
    "rapiddns": {
        "name": "RapidDNS",
        "url": "https://rapiddns.io",
        "needs_key": False,
        "free_tier": "grátis, sem chave",
        "functions": ["rapiddns_subdomains", "rapiddns_dns_records"],
    },
    "dnsdumpster": {
        "name": "DNSDumpster",
        "url": "https://dnsdumpster.com",
        "needs_key": False,
        "free_tier": "grátis, sem chave",
        "functions": ["dnsdumpster_lookup"],
    },
    "viewdns": {
        "name": "ViewDNS.info",
        "url": "https://viewdns.info",
        "needs_key": False,
        "free_tier": "grátis, sem chave",
        "functions": [
            "viewdns_whois",
            "viewdns_dns_records",
            "viewdns_reverse_ip",
            "viewdns_ip_history",
        ],
    },
    "robtex": {
        "name": "Robtex",
        "url": "https://www.robtex.com",
        "needs_key": False,
        "free_tier": "grátis, sem chave (API gratuita)",
        "functions": ["robtex_pdns_forward", "robtex_pdns_reverse", "robtex_ip_query"],
    },
    "securitytrails": {
        "name": "SecurityTrails",
        "url": "https://securitytrails.com",
        "needs_key": True,
        "free_tier": "50 consultas/mês (SECURITYTRAILS_API_KEY)",
        "functions": [
            "securitytrails_subdomains",
            "securitytrails_dns_history",
            "securitytrails_whois",
        ],
    },
    "whoisxml": {
        "name": "WhoisXML API",
        "url": "https://whoisxmlapi.com",
        "needs_key": True,
        "free_tier": "free tier (WHOISXML_API_KEY)",
        "functions": ["whoisxml_whois", "whoisxml_dns_lookup"],
    },
    "dnslytics": {
        "name": "DNSlytics",
        "url": "https://dnslytics.com",
        "needs_key": True,
        "free_tier": "free tier (DNSLYTICS_API_KEY)",
        "functions": ["dnslytics_whois", "dnslytics_dns"],
    },
    "anubisdb": {
        "name": "AnubisDB",
        "url": "https://anubisdb.org",
        "needs_key": False,
        "free_tier": "grátis, sem chave",
        "functions": ["anubisdb_subdomains"],
    },
    "chaos": {
        "name": "Chaos (ProjectDiscovery)",
        "url": "https://chaos.projectdiscovery.io",
        "needs_key": False,
        "free_tier": "grátis, datasets públicos (consulta local)",
        "functions": ["chaos_dataset_url", "chaos_subdomains_from_file"],
    },
    "shodan_internetdb": {
        "name": "Shodan InternetDB",
        "url": "https://internetdb.shodan.io",
        "needs_key": False,
        "free_tier": "grátis, sem chave (uso não comercial)",
        "functions": ["shodan_internetdb"],
    },
    "greynoise": {
        "name": "GreyNoise Community",
        "url": "https://www.greynoise.io",
        "needs_key": False,
        "free_tier": "50/dia sem chave",
        "functions": ["greynoise_ip"],
    },
    "ipinfo": {
        "name": "ipinfo Lite",
        "url": "https://ipinfo.io",
        "needs_key": False,
        "free_tier": "ilimitado, sem chave (exige atribuição)",
        "functions": ["ipinfo_lite"],
    },
    "ipapi_co": {
        "name": "ipapi.co",
        "url": "https://ipapi.co",
        "needs_key": False,
        "free_tier": "1.000/dia sem chave",
        "functions": ["ipapi_co"],
    },
    "ip2location_io": {
        "name": "IP2Location.io",
        "url": "https://www.ip2location.io",
        "needs_key": True,
        "free_tier": "50k/mês (IP2LOCATION_API_KEY)",
        "functions": ["ip2location_io"],
    },
    "ipgeolocation_io": {
        "name": "ipgeolocation.io",
        "url": "https://ipgeolocation.io",
        "needs_key": True,
        "free_tier": "1.000 créditos/dia (IPGEOLOCATION_API_KEY)",
        "functions": ["ipgeolocation_io"],
    },
    "freeipapi": {
        "name": "freeipapi.com",
        "url": "https://freeipapi.com",
        "needs_key": False,
        "free_tier": "60/min sem chave",
        "functions": ["freeipapi"],
    },
    "ipwhois": {
        "name": "ipwhois.io",
        "url": "https://ipwhois.io",
        "needs_key": False,
        "free_tier": "1.000/dia sem chave",
        "functions": ["ipwhois_io"],
    },
    "dbip": {
        "name": "DB-IP",
        "url": "https://db-ip.com",
        "needs_key": False,
        "free_tier": "500/dia sem chave",
        "functions": ["dbip_geo"],
    },
    "ipqualityscore": {
        "name": "IPQualityScore",
        "url": "https://www.ipqualityscore.com",
        "needs_key": True,
        "free_tier": "1.000/mês (IPQUALITYSCORE_API_KEY)",
        "functions": ["ipqualityscore_ip", "ipqualityscore_email"],
    },
    "bgpview": {
        "name": "BGPView",
        "url": "https://bgpview.io",
        "needs_key": False,
        "free_tier": "grátis, sem chave",
        "functions": ["bgpview_ip", "bgpview_asn", "bgpview_prefix"],
    },
    "findip": {
        "name": "FindIP",
        "url": "https://findip.net",
        "needs_key": True,
        "free_tier": "chave gratuita (FINDIP_API_KEY)",
        "functions": ["findip"],
    },
    "ip2location_lite": {
        "name": "IP2Location LITE",
        "url": "https://lite.ip2location.com",
        "needs_key": False,
        "free_tier": "grátis, base para download (consulta local)",
        "functions": ["ip2location_lite_lookup"],
    },
    "maxmind_geolite2": {
        "name": "MaxMind GeoLite2",
        "url": "https://www.maxmind.com",
        "needs_key": False,
        "free_tier": "grátis, base CSV para download (consulta local)",
        "functions": ["maxmind_geolite2_lookup"],
    },
}
