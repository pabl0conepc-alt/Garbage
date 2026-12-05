"""Connectors added for the OSINT Investigation area.

* ``dns-hygiene`` (domain, URL): SOA, CNAME, wildcard DNS and dangling CNAMEs
  through the same DNS-over-HTTPS resolver as ``dns-doh``. A dangling CNAME
  (its target does not exist) is flagged as a *possible* subdomain takeover
  risk; nothing is registered, claimed or probed.
* ``rpki`` (IPv4, IPv6, CIDR): RPKI route-origin validation of the announced
  prefix and its origin AS from RIPEstat (``prefix-overview`` and
  ``rpki-validation``).
* ``reverse-dns`` (IPv4, IPv6): PTR record through the DoH resolver.
* ``ip-geo`` (IPv4, IPv6): approximate country (and city when known) of the
  network from RIPEstat ``maxmind-geo-lite``, with an uncertainty radius. It
  locates infrastructure, never a person.
* ``gravatar`` (e-mail): whether a Gravatar avatar exists for the SHA-256 of
  the address (``?d=404``); the profile is not read.
* ``hibp-breaches`` (e-mail, key ``hibp`` from the environment): names and
  dates of the breaches Have I Been Pwned lists for the address, nothing else.
* ``org-pages`` (domain, URL; contacts the target like a visitor): the home
  page and at most two of the institutional pages it links (contact,
  privacy), read for links to institutional pages, official profiles and the
  contacts the organisation publishes. A profile counts as official only
  because the official site links to it. No path is guessed, no form is
  sent, no profile is opened, personal profiles (LinkedIn /in/) are skipped.
"""

from __future__ import annotations

import html
import re
import secrets
from typing import Any
from urllib.parse import quote, urlencode, urljoin, urlsplit

from ..intel import Connector, ConnectorContext, Finding, register_connector
from .. import net as _net
from ..net import FetchResult, NetworkError, NetworkPolicyError
from . import intel_connectors as dns
from . import intel_open_connectors as open_sources
from . import intel_target_connectors as target

GRAVATAR_FETCH = _net.fetch

# ---------------------------------------------------------------------------
# DNS hygiene

DNS_RCODES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 5: "REFUSED"}
# Services where a CNAME to a missing resource has been publicly documented as
# claimable by someone else. A match only raises the risk wording; the
# finding is always "possible", never a confirmed takeover.
TAKEOVER_PRONE_SUFFIXES = (
    "s3.amazonaws.com", "s3-website", "elasticbeanstalk.com", "cloudapp.net", "cloudapp.azure.com",
    "azurewebsites.net", "trafficmanager.net", "blob.core.windows.net", "azureedge.net",
    "herokuapp.com", "herokudns.com", "github.io", "bitbucket.io", "netlify.app", "surge.sh",
    "pantheonsite.io", "ghost.io", "readthedocs.io", "myshopify.com", "zendesk.com",
    "unbouncepages.com", "wordpress.com", "fly.dev", "webflow.io",
)


def _doh(name: str, record_type: str) -> tuple[dict[str, Any], FetchResult]:
    url = f"{dns.DOH_URL}?name={quote(name, safe='')}&type={record_type}"
    data, result = dns._get_json(url, hosts=dns.DOH_HOSTS, headers={"Accept": "application/dns-json"})
    return (data if isinstance(data, dict) else {}), result


def _answers(data: dict[str, Any], wanted: int) -> list[str]:
    return [
        str(item.get("data", "")).strip().rstrip(".")
        for item in data.get("Answer") or []
        if isinstance(item, dict) and item.get("type") == wanted and str(item.get("data", "")).strip()
    ]


def _host(context: ConnectorContext) -> str:
    if context.query_type == "domain":
        return context.query_value
    if context.query_type == "url":
        host = (urlsplit(context.query_value).hostname or "").rstrip(".")
        return "" if re.fullmatch(r"[\d.:]+", host) else host
    return ""


def _cname_check(name: str) -> list[Finding]:
    data, result = _doh(name, "CNAME")
    targets = _answers(data, 5)
    if not targets:
        return []
    findings = []
    for cname in targets[:3]:
        finding_data: dict[str, Any] = {"name": name, "target": cname}
        resolved, resolved_result = _doh(cname, "A")
        status = int(resolved.get("Status", -1)) if str(resolved.get("Status", "")).lstrip("-").isdigit() else -1
        finding_data["target_status"] = DNS_RCODES.get(status, str(status))
        findings.append(Finding("dns-cname", f"{name} → {cname}", finding_data, result.final_url, result.sha256))
        if status == 3:
            prone = next((suffix for suffix in TAKEOVER_PRONE_SUFFIXES if cname == suffix or cname.endswith("." + suffix) or suffix in cname), "")
            findings.append(Finding(
                "dangling-cname", name,
                {
                    "target": cname,
                    "service": prone,
                    "risk": "possible",
                    "meaning": (
                        "O CNAME aponta para um nome que não existe (NXDOMAIN). "
                        + (f"O destino é de um serviço ({prone}) em que esse caso já foi documentado como passível de tomada do subdomínio. "
                           if prone else "")
                        + "Risco possível, não confirmado; nada foi testado ou registrado."
                    ),
                },
                resolved_result.final_url, resolved_result.sha256,
            ))
    return findings


def _dns_hygiene(context: ConnectorContext) -> list[Finding]:
    host = _host(context)
    if not host:
        return []
    findings: list[Finding] = []
    soa, result = _doh(host, "SOA")
    soa_answers = _answers(soa, 6)
    if soa_answers:
        parts = soa_answers[0].split()
        data = {"record": "SOA", "name": host}
        if len(parts) >= 7:
            data.update(primary_ns=parts[0].rstrip("."), responsible=parts[1].rstrip("."), serial=parts[2],
                        refresh=parts[3], retry=parts[4], expire=parts[5], minimum=parts[6])
        findings.append(Finding("dns-soa", soa_answers[0][:300], data, result.final_url, result.sha256))
    else:
        rcode = DNS_RCODES.get(int(soa.get("Status", -1)) if isinstance(soa.get("Status"), int) else -1, "sem resposta")
        findings.append(Finding("dns-soa", "sem SOA próprio", {"name": host, "status": rcode,
                                                               "meaning": "O nome não é a raiz de uma zona (ou não existe)."},
                                result.final_url, result.sha256))
    # One random label tells whether the zone answers every name (wildcard);
    # with a wildcard, "the subdomain resolves" proves nothing.
    probe = f"gbg-{secrets.token_hex(6)}.{host}"
    wildcard_addresses: list[str] = []
    for record_type, code in (("A", 1), ("AAAA", 28)):
        data, probe_result = _doh(probe, record_type)
        wildcard_addresses += _answers(data, code)
    findings.append(Finding(
        "dns-wildcard", "sim" if wildcard_addresses else "não",
        {"probe": probe, "addresses": wildcard_addresses[:10],
         "meaning": ("A zona responde a qualquer nome: subdomínio que resolve não prova que exista um serviço."
                     if wildcard_addresses else "Um nome inventado não resolve: a zona não tem curinga para A/AAAA.")},
        probe_result.final_url, probe_result.sha256,
    ))
    names = [host] + ([f"www.{host}"] if not host.startswith("www.") and context.query_type == "domain" else [])
    for name in names:
        findings += _cname_check(name)
    return findings


# ---------------------------------------------------------------------------
# RPKI

RPKI_MEANING = {
    "valid": "Um ROA autoriza este AS a anunciar o prefixo.",
    "invalid_asn": "Existe ROA para o prefixo, mas para outro AS: o anúncio pode ser sequestro ou erro de configuração.",
    "invalid_length": "Existe ROA para este AS, mas o prefixo anunciado é mais específico do que o permitido.",
    "invalid": "O anúncio contradiz os ROAs publicados.",
    "unknown": "Não há ROA cobrindo o prefixo: a origem não pode ser validada por RPKI.",
}


def _ripestat(name: str, **params: str) -> tuple[dict[str, Any], FetchResult]:
    query = urlencode({**params, "sourceapp": open_sources.SOURCE_APP})
    data, result = open_sources.request_json(f"{open_sources.RIPESTAT}/{name}/data.json?{query}", hosts=("stat.ripe.net",))
    return ((data or {}).get("data") or {}), result


def _rpki(context: ConnectorContext) -> list[Finding]:
    overview, result = _ripestat("prefix-overview", resource=context.query_value)
    prefix = str(overview.get("resource") or "")[:50]
    origins = [item for item in overview.get("asns") or [] if isinstance(item, dict) and item.get("asn")]
    if not prefix or not origins:
        return [Finding("rpki", "sem anúncio", {"meaning": "Nenhum prefixo anunciado cobre este recurso; não há o que validar."},
                        result.final_url, result.sha256)]
    findings = []
    for origin in origins[:4]:
        asn = str(origin["asn"])
        data, validation = _ripestat("rpki-validation", resource=f"AS{asn}", prefix=prefix)
        status = str(data.get("status") or "unknown").lower()
        roas = [
            {"origin": str(item.get("origin", ""))[:12], "prefix": str(item.get("prefix", ""))[:50],
             "max_length": item.get("max_length"), "validity": str(item.get("validity", ""))[:20]}
            for item in (data.get("validating_roas") or [])[:10] if isinstance(item, dict)
        ]
        findings.append(Finding(
            "rpki", f"{status} · AS{asn} {prefix}",
            {"status": status, "asn": f"AS{asn}", "prefix": prefix, "roas": roas,
             "validator": str(data.get("validator") or "")[:40], "meaning": RPKI_MEANING.get(status, RPKI_MEANING["invalid"])},
            validation.final_url, validation.sha256,
        ))
    return findings


# ---------------------------------------------------------------------------
# Reverse DNS and approximate geolocation of infrastructure


def _ptr_name(address: str) -> str:
    import ipaddress

    return ipaddress.ip_address(address).reverse_pointer


def _reverse_dns(context: ConnectorContext) -> list[Finding]:
    data, result = _doh(_ptr_name(context.query_value), "PTR")
    names = [item for item in _answers(data, 12)][:10]
    if not names:
        return []
    return [Finding("ptr", name, {"meaning": "Nome reverso publicado por quem controla o bloco; não prova quem usa o IP."},
                    result.final_url, result.sha256) for name in names]


# MaxMind GeoLite answers with the country's centroid when it only knows the
# country; a radius makes that uncertainty visible on the map.
COUNTRY_RADIUS_KM = 1000
CITY_RADIUS_KM = 100


def _ip_geo(context: ConnectorContext) -> list[Finding]:
    data, result = _ripestat("maxmind-geo-lite", resource=context.query_value)
    findings = []
    for located in (data.get("located_resources") or [])[:2]:
        for location in (located.get("locations") or [])[:3] if isinstance(located, dict) else []:
            if not isinstance(location, dict) or not re.fullmatch(r"[A-Za-z]{2}", str(location.get("country") or "")):
                # GeoLite answers "?" at 0,0 for anycast or unknown space:
                # no location is better than a wrong one.
                continue
            if location.get("latitude") in (0, None) and location.get("longitude") in (0, None):
                continue
            city = str(location.get("city") or "")[:80]
            radius = CITY_RADIUS_KM if city else COUNTRY_RADIUS_KM
            value = f"{location['country']}" + (f" · {city}" if city else "")
            findings.append(Finding("geolocation", value, {
                "country": str(location["country"])[:2], "city": city,
                "latitude": location.get("latitude"), "longitude": location.get("longitude"),
                "accuracy": "cidade" if city else "país", "radius_km": radius,
                "covered_percentage": location.get("covered_percentage"),
                "meaning": ("Localização aproximada da rede (base GeoLite), com margem de cerca de "
                            f"{radius} km. Não é o endereço físico de nenhuma pessoa."),
            }, result.final_url, result.sha256))
    return findings


# ---------------------------------------------------------------------------
# E-mail: Gravatar existence and HIBP breach names


def _gravatar(context: ConnectorContext) -> list[Finding]:
    import hashlib

    digest = hashlib.sha256(context.query_value.strip().lower().encode("utf-8")).hexdigest()
    url = f"https://gravatar.com/avatar/{digest}?d=404&s=1"
    result = GRAVATAR_FETCH(url, allowed_hosts=("gravatar.com", "www.gravatar.com", "secure.gravatar.com"),
                            max_bytes=64 * 1024, timeout=10.0)
    if result.status == 404:
        return [Finding("gravatar", "não", {"meaning": "Nenhum avatar Gravatar para este endereço."}, url, "")]
    if result.status == 429:
        raise NetworkError("the source rate-limited this request (HTTP 429)")
    if result.status != 200:
        raise NetworkError(f"the source answered HTTP {result.status}")
    return [Finding("gravatar", "sim", {
        "meaning": "Existe avatar Gravatar para este endereço. O perfil não foi lido; a existência não identifica o titular.",
        "hash": "sha256",
    }, url, result.sha256)]


def _hibp_breaches(context: ConnectorContext) -> list[Finding]:
    url = f"https://haveibeenpwned.com/api/v3/breachedaccount/{quote(context.query_value, safe='')}?truncateResponse=false"
    data, result = open_sources.request_json(url, hosts=("haveibeenpwned.com",), headers={"hibp-api-key": context.api_key})
    if not isinstance(data, list) or not data:
        return [Finding("breach", "nenhum", {"meaning": "O endereço não aparece em nenhum incidente carregado no HIBP."},
                        "https://haveibeenpwned.com/", "")]
    findings = []
    for item in data[:200]:
        if isinstance(item, dict) and (item.get("Title") or item.get("Name")):
            findings.append(Finding("breach", str(item.get("Title") or item.get("Name"))[:120], {
                "breach_date": str(item.get("BreachDate") or "")[:10],
                "meaning": "Só o nome e a data do incidente; nenhum dado vazado é obtido.",
            }, "https://haveibeenpwned.com/", result.sha256))
    return findings


# ---------------------------------------------------------------------------
# Institutional pages, official profiles and published contacts

MAX_PAGE_BYTES = 1024 * 1024
MAX_EXTRA_PAGES = 2
PAGE_KINDS = (
    ("contact", re.compile(r"contat|contact|fale[-_ ]?conosco|atendimento|sac\b|ouvidoria", re.IGNORECASE)),
    ("about", re.compile(r"sobre|about|quem[-_ ]somos|institucional|a[-_ ]empresa|company", re.IGNORECASE)),
    ("press", re.compile(r"imprensa|press|newsroom|sala[-_ ]de[-_ ]imprensa|noticias|news", re.IGNORECASE)),
    ("privacy", re.compile(r"privacidade|privacy|lgpd|prote[cç][aã]o[-_ ]de[-_ ]dados|cookies|dpo|encarregado", re.IGNORECASE)),
    ("security", re.compile(r"seguran[cç]a|security|vulnerab|bug[-_ ]?bounty|security\.txt|divulga[cç][aã]o", re.IGNORECASE)),
)
PROFILE_HOSTS = (
    ("linkedin", re.compile(r"^(?:[a-z]{2,3}\.)?linkedin\.com$"), re.compile(r"^/(company|school|showcase)/[^/]+")),
    ("instagram", re.compile(r"^(?:www\.)?instagram\.com$"), re.compile(r"^/[A-Za-z0-9_.]{2,30}/?$")),
    ("facebook", re.compile(r"^(?:www\.|m\.|pt-br\.)?facebook\.com$"), re.compile(r"^/[A-Za-z0-9.\-]{2,60}/?$")),
    ("x", re.compile(r"^(?:www\.)?(?:x|twitter)\.com$"), re.compile(r"^/[A-Za-z0-9_]{1,15}/?$")),
    ("youtube", re.compile(r"^(?:www\.)?youtube\.com$"), re.compile(r"^/(?:@[A-Za-z0-9_.\-]{2,60}|c/[^/]+|channel/[^/]+|user/[^/]+)/?$")),
    ("github", re.compile(r"^(?:www\.)?github\.com$"), re.compile(r"^/[A-Za-z0-9\-]{1,39}/?$")),
    ("tiktok", re.compile(r"^(?:www\.)?tiktok\.com$"), re.compile(r"^/@[A-Za-z0-9_.]{2,24}/?$")),
    ("threads", re.compile(r"^(?:www\.)?threads\.net$"), re.compile(r"^/@[A-Za-z0-9_.]{2,30}/?$")),
)
# Links that lead to a share dialog or a policy page, not to an account.
_NOT_PROFILES = re.compile(r"^/(sharer|share|intent|home|login|signup|policies|privacy|legal|about|help|hashtag|watch|explore)\b", re.IGNORECASE)
_ANCHOR = re.compile(r"<a\b([^>]*)>(.*?)</a>", re.IGNORECASE | re.DOTALL)
_HREF = re.compile(r"""\bhref\s*=\s*("([^"]*)"|'([^']*)'|([^\s>]+))""", re.IGNORECASE)
_TAGS = re.compile(r"<[^>]+>")
_SCRIPT_STYLE = re.compile(r"<(script|style|noscript)\b.*?</\1>", re.IGNORECASE | re.DOTALL)
_EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]+\.[A-Za-z]{2,24}\b")
_SERVICE_NUMBER = re.compile(r"(?<!\d)(0800|0300|0303|4004|4003|4002|3003|3004|4020|4007)[\s.-]?\d{3,4}[\s.-]?\d{0,4}(?!\d)")


def registrable(host: str) -> str:
    from ..sniper.extract import registrable as base

    return base(host)


def _links(body: bytes, base_url: str) -> list[tuple[str, str]]:
    text = body.decode("utf-8", errors="replace")
    links = []
    for attributes, inner in _ANCHOR.findall(text):
        match = _HREF.search(attributes)
        if not match:
            continue
        href = html.unescape(next(group for group in match.groups()[1:] if group is not None) or "").strip()
        if not href or href.startswith(("#", "javascript:", "data:")):
            continue
        label = " ".join(html.unescape(_TAGS.sub(" ", inner)).split())[:120]
        absolute = href if href.lower().startswith(("mailto:", "tel:")) else urljoin(base_url, href)
        links.append((absolute[:1000], label))
    return links[:2000]


def _visible_text(body: bytes) -> str:
    text = body.decode("utf-8", errors="replace")
    return " ".join(html.unescape(_TAGS.sub(" ", _SCRIPT_STYLE.sub(" ", text))).split())[:200000]


def _profile(url: str) -> tuple[str, str] | None:
    parts = urlsplit(url)
    host = (parts.hostname or "").lower()
    path = parts.path or "/"
    if _NOT_PROFILES.match(path):
        return None
    for platform, host_pattern, path_pattern in PROFILE_HOSTS:
        if host_pattern.fullmatch(host) and path_pattern.match(path):
            clean = f"https://{host}{path.rstrip('/')}"
            return platform, clean
    return None


def _page_kind(url: str, label: str) -> str:
    path = urlsplit(url).path
    for kind, pattern in PAGE_KINDS:
        if pattern.search(path) or pattern.search(label):
            return kind
    return ""


def _fetch(url: str) -> FetchResult | None:
    try:
        result = target.FETCH(url, max_bytes=MAX_PAGE_BYTES, timeout=15.0)
    except (NetworkError, NetworkPolicyError):
        return None
    content_type = result.headers.get("content-type", "").lower()
    if result.status >= 400 or ("html" not in content_type and content_type):
        return None
    return result


def _org_pages(context: ConnectorContext) -> list[Finding]:
    start = target._start_url(context)
    home = _fetch(start)
    if home is None:
        raise NetworkError("the home page did not answer with HTML")
    site = (urlsplit(home.final_url).hostname or "").lower()
    own = registrable(site)
    findings: list[Finding] = []
    seen: set[tuple[str, str]] = set()

    def add(result_type: str, value: str, data: dict[str, Any], page: FetchResult) -> None:
        key = (result_type, value.lower())
        if key in seen:
            return
        seen.add(key)
        findings.append(Finding(result_type, value, {**data, "found_on": page.final_url}, page.final_url, page.sha256))

    def read(page: FetchResult) -> list[tuple[str, str]]:
        extra: list[tuple[str, str]] = []
        for url, label in _links(page.body, page.final_url):
            lower = url.lower()
            if lower.startswith("mailto:"):
                address = lower[7:].split("?", 1)[0].strip()
                if _EMAIL.fullmatch(address):
                    add("published-email", address, {"how": "link mailto: na página oficial", "own_domain": registrable(address.rsplit("@", 1)[1]) == own}, page)
                continue
            if lower.startswith("tel:"):
                number = re.sub(r"[^\d+]", "", url[4:])[:20]
                if len(re.sub(r"\D", "", number)) >= 8:
                    add("published-phone", number, {"how": "link tel: na página oficial"}, page)
                continue
            host = (urlsplit(url).hostname or "").lower()
            if not host:
                continue
            profile = _profile(url)
            if profile:
                platform, clean = profile
                add("official-profile", clean, {
                    "platform": platform, "anchor": label,
                    "verification": "confirmado por link no site oficial",
                    "meaning": "O site oficial aponta para este perfil; o conteúdo do perfil não foi lido.",
                }, page)
                continue
            if registrable(host) == own:
                kind = _page_kind(url, label)
                if kind:
                    add("institutional-page", url.split("#", 1)[0], {"kind": kind, "anchor": label}, page)
                    if kind in ("contact", "privacy"):
                        extra.append((url.split("#", 1)[0], kind))
        text = _visible_text(page.body)
        for address in _EMAIL.findall(text)[:50]:
            add("published-email", address.lower(), {"how": "texto da página oficial", "own_domain": registrable(address.rsplit("@", 1)[1].lower()) == own}, page)
        for match in _SERVICE_NUMBER.finditer(text):
            add("published-phone", re.sub(r"[^\d]", "", match.group(0)), {"how": "número de atendimento no texto da página oficial"}, page)
        return extra

    follow = read(home)
    visited = {home.final_url}
    for url, _kind in follow:
        if len(visited) > MAX_EXTRA_PAGES:
            break
        if url in visited or (urlsplit(url).hostname or "").lower() != site:
            continue  # only pages on the same host as the home page
        visited.add(url)
        page = _fetch(url)
        if page is not None and (urlsplit(page.final_url).hostname or "").lower() == site:
            read(page)
    findings.insert(0, Finding(
        "org-pages-summary", f"{len(visited)} página(s) lidas",
        {"pages": sorted(visited), "profiles": sum(1 for item in findings if item.result_type == "official-profile"),
         "meaning": "Só páginas ligadas a partir da página inicial, no mesmo host; nenhum caminho foi adivinhado."},
        home.final_url, home.sha256,
    ))
    return findings


register_connector(Connector(
    "dns-hygiene", "DNS: SOA, curinga e CNAME órfão",
    "SOA, wildcard DNS (one random label) and CNAMEs whose target does not exist (possible subdomain takeover risk, never tested) through Cloudflare's public resolver.",
    ("domain", "url"), _dns_hygiene, network=True, rate_per_minute=20, ttl_seconds=3600, source_url=dns.DOH_URL,
))
register_connector(Connector(
    "rpki", "RPKI (RIPEstat)",
    "RPKI route-origin validation of the announced prefix and origin AS covering an IP or block, from RIPEstat.",
    ("ipv4", "ipv6", "cidr"), _rpki, network=True, rate_per_minute=30, ttl_seconds=6 * 3600,
    source_url="https://stat.ripe.net/",
))
register_connector(Connector(
    "org-pages", "Páginas institucionais e perfis oficiais",
    "Reads the home page and up to two linked contact/privacy pages for institutional pages, social profiles the site links to (official by that link) and the contacts it publishes. No path is guessed.",
    ("domain", "url"), _org_pages, network=True, contacts_target=True, rate_per_minute=10, ttl_seconds=24 * 3600,
))
register_connector(Connector(
    "reverse-dns", "DNS reverso (PTR)",
    "PTR record of an IP through Cloudflare's public resolver.",
    ("ipv4", "ipv6"), _reverse_dns, network=True, rate_per_minute=60, ttl_seconds=3600, source_url=dns.DOH_URL,
))
register_connector(Connector(
    "ip-geo", "Geolocalização aproximada (RIPEstat / GeoLite)",
    "Approximate country (and city when known) of the network an IP belongs to, with an uncertainty radius. Infrastructure only.",
    ("ipv4", "ipv6"), _ip_geo, network=True, rate_per_minute=30, ttl_seconds=24 * 3600,
    source_url="https://stat.ripe.net/docs/data_api#maxmind-geo-lite",
))
register_connector(Connector(
    "gravatar", "Gravatar (existência)",
    "Whether a Gravatar avatar exists for the SHA-256 of the address; the profile is not read.",
    ("email",), _gravatar, network=True, rate_per_minute=30, ttl_seconds=24 * 3600, source_url="https://gravatar.com/",
))
register_connector(Connector(
    "hibp-breaches", "Have I Been Pwned (nome e data)",
    "Names and dates of the breaches Have I Been Pwned lists for the address. Needs your own key (GARBAGE_HIBP_API_KEY).",
    ("email",), _hibp_breaches, network=True, requires_key=True, key_id="hibp", rate_per_minute=10,
    ttl_seconds=24 * 3600, source_url="https://haveibeenpwned.com/API/v3",
))
