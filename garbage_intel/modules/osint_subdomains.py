"""Subdomínios (OSINT passivo, grupo G7).

Enumeração e análise de subdomínios a partir de fontes públicas: wordlist do
operador, DNS-over-HTTPS (Cloudflare), lista CDX da Wayback Machine e probe
HTTP do vhost. Nada aqui contacta infraestrutura restrita nem burla
autenticação; os probes HTTP só pedem a página pública do próprio alvo.

Limitação LGPD: este módulo só trabalha com nomes de host públicos. Ele não
coleta, infere nem expõe dados pessoais; subdomínios que porventura contenham
nomes de pessoas só são tratados como identificadores públicos de
infraestrutura, nunca como dado pessoal a ser correlacionado com indivíduos.
"""

from __future__ import annotations

import json
import re
from typing import Any, Callable
from urllib.parse import quote, urlsplit

from .. import net
from ..errors import ValidationError
from ..net import FetchResult, NetworkError

FETCH: Callable[..., FetchResult] = net.fetch

__all__ = [
    "subdomain_permutations",
    "subdomain_resolve_batch",
    "subdomain_takeover_signatures",
    "subdomain_takeover_check",
    "subdomain_from_wayback",
    "subdomain_wordlist_default",
    "subdomain_dedupe_normalize",
    "subdomain_vhost_check",
]

DOH_URL = "https://cloudflare-dns.com/dns-query"
DOH_HOSTS = ("cloudflare-dns.com",)
WAYBACK_CDX_URL = "https://web.archive.org/cdx/search/cdx"
WAYBACK_HOSTS = ("web.archive.org",)

MAX_BATCH = 500
MAX_WORDS = 1000
MAX_WAYBACK_HOSTS = 5000

_LABEL = re.compile(r"\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
_TITLE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
_TAG = re.compile(r"<[^>]+>")
_WS = re.compile(r"\s+")

# Sufixos de CNAME conhecidos por permitirem takeover quando o recurso de
# destino foi apagado sem remover o registro DNS. Lista curada a partir dos
# fingerprints públicos usados por ferramentas de detecção de takeover.
_TAKEOVER_SUFFIXES: tuple[tuple[str, str, str], ...] = (
    ("s3.amazonaws.com", "Amazon S3", "high"),
    ("s3-website", "Amazon S3", "high"),
    ("cloudfront.net", "Amazon CloudFront", "high"),
    ("elasticbeanstalk.com", "AWS Elastic Beanstalk", "high"),
    ("github.io", "GitHub Pages", "high"),
    ("herokuapp.com", "Heroku", "high"),
    ("herokudns.com", "Heroku", "high"),
    ("azurewebsites.net", "Azure App Service", "high"),
    ("trafficmanager.net", "Azure Traffic Manager", "high"),
    ("cloudapp.net", "Azure Cloud Service", "high"),
    ("blob.core.windows.net", "Azure Blob Storage", "high"),
    ("azureedge.net", "Azure CDN", "medium"),
    ("wordpress.com", "WordPress.com", "medium"),
    ("myshopify.com", "Shopify", "high"),
    ("pantheonsite.io", "Pantheon", "high"),
    ("netlify.app", "Netlify", "high"),
    ("surge.sh", "Surge.sh", "high"),
    ("bitbucket.io", "Bitbucket Pages", "high"),
    ("gitlab.io", "GitLab Pages", "high"),
    ("ghost.io", "Ghost", "medium"),
    ("zendesk.com", "Zendesk", "medium"),
    ("freshdesk.com", "Freshdesk", "medium"),
    ("cargocollective.com", "Cargo Collective", "medium"),
    ("tumblr.com", "Tumblr", "medium"),
    ("squarespace.com", "Squarespace", "medium"),
    ("unbouncepages.com", "Unbounce", "medium"),
    ("landbot.io", "Landbot", "medium"),
    ("statuspage.io", "Atlassian Statuspage", "medium"),
    ("helpscoutdocs.com", "Help Scout", "medium"),
    ("intercom.help", "Intercom", "medium"),
    ("readme.io", "ReadMe", "medium"),
    ("launchrock.com", "Launchrock", "medium"),
)

_DEFAULT_WORDLIST: tuple[str, ...] = (
    "www", "mail", "api", "dev", "staging", "test", "admin", "blog", "shop",
    "app", "ftp", "smtp", "imap", "pop", "pop3", "ns1", "ns2", "vpn",
    "secure", "login", "portal", "dashboard", "cdn", "static", "media",
    "images", "docs", "support", "help", "status", "git", "jira",
    "confluence", "wiki", "intranet", "webmail", "remote", "cloud",
    "database", "db", "mysql", "backup", "beta", "alpha", "demo", "internal",
    "auth", "sso", "oauth", "files", "upload", "download", "search", "news",
    "forum", "chat", "crm", "erp", "billing", "pay", "store", "mobile",
    "m", "beta2", "qa", "prod", "monitor", "grafana", "kibana", "jenkins",
    "ci", "cdn2", "assets", "video", "stream", "web", "site", "home",
    "old", "new", "v1", "v2", "api2", "gateway", "proxy", "cache", "dns",
    "mx", "webmail2", "cpanel", "whm", "plesk", "server", "host",
)


def _validate_domain(domain: str) -> str:
    """Normaliza e valida um domínio; devolve minúsculo sem ponto final."""
    if not isinstance(domain, str) or not domain.strip():
        raise ValidationError("domain must be a non-empty string")
    cleaned = domain.strip().lower().rstrip(".")
    if len(cleaned) > 253 or "." not in cleaned:
        raise ValidationError(f"invalid domain: {domain!r}")
    for label in cleaned.split("."):
        if not _LABEL.match(label):
            raise ValidationError(f"invalid domain: {domain!r}")
    return cleaned


def _validate_host(host: str) -> str:
    """Normaliza e valida um nome de host (domínio ou subdomínio)."""
    if not isinstance(host, str) or not host.strip():
        raise ValidationError("host must be a non-empty string")
    cleaned = host.strip().lower().rstrip(".")
    if len(cleaned) > 253:
        raise ValidationError(f"invalid host: {host!r}")
    for label in cleaned.split("."):
        if not _LABEL.match(label):
            raise ValidationError(f"invalid host: {host!r}")
    return cleaned


def _clean_word(word: str) -> str | None:
    """Normaliza uma palavra da wordlist; ``None`` se for inválida."""
    if not isinstance(word, str):
        return None
    cleaned = word.strip().lower().strip(".")
    if not cleaned or len(cleaned) > 253:
        return None
    if any(not _LABEL.match(label) for label in cleaned.split(".")):
        return None
    return cleaned


def _resolve_fetcher(fetcher: Callable[..., FetchResult] | None) -> Callable[..., FetchResult]:
    """Devolve o fetcher informado ou o ``FETCH`` do módulo (mockável)."""
    return FETCH if fetcher is None else fetcher


def _doh(
    name: str,
    record_type: str,
    fetcher: Callable[..., FetchResult],
) -> tuple[list[str], int]:
    """Consulta DoH e devolve ``(respostas, status_dns)``.

    ``status_dns`` é o campo ``Status`` da resposta DNS-JSON (0 = sem erro,
    3 = NXDOMAIN). Erros HTTP viram :class:`NetworkError`.
    """
    url = f"{DOH_URL}?name={quote(name, safe='')}&type={record_type}"
    result = fetcher(
        url,
        headers={"Accept": "application/dns-json"},
        allowed_hosts=DOH_HOSTS,
        max_bytes=2 * 1024 * 1024,
        timeout=15.0,
    )
    if result.status == 429:
        raise NetworkError("the source rate-limited this request (HTTP 429)")
    if result.status >= 400:
        raise NetworkError(f"the source answered HTTP {result.status}")
    try:
        data = json.loads(result.body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise NetworkError("the source returned invalid JSON") from exc
    if not isinstance(data, dict):
        raise NetworkError("the source returned an unexpected DNS response")
    wanted = {"A": 1, "AAAA": 28, "CNAME": 5}.get(record_type)
    answers = [
        str(item.get("data", "")).strip().rstrip(".")
        for item in data.get("Answer") or []
        if isinstance(item, dict) and item.get("type") == wanted
    ]
    status = data.get("Status")
    return [answer for answer in answers if answer], int(status) if isinstance(status, int) else 0


# ---------------------------------------------------------------------------
# 1. Permutações a partir da wordlist do operador


def subdomain_permutations(domain: str, words: list[str]) -> list[str]:
    """Gera candidatos a subdomínio com a wordlist do operador.

    Cada palavra vira ``palavra.dominio`` (palavras com ponto, como
    ``api.v2``, geram um nível a mais). Palavras inválidas são ignoradas,
    duplicatas são removidas preservando a ordem.
    """
    base = _validate_domain(domain)
    if not isinstance(words, list):
        raise ValidationError("words must be a list of strings")
    if len(words) > MAX_WORDS:
        raise ValidationError(f"words must have at most {MAX_WORDS} entries")
    seen: set[str] = set()
    out: list[str] = []
    for word in words:
        cleaned = _clean_word(word)
        if cleaned is None:
            continue
        candidate = f"{cleaned}.{base}"
        if candidate not in seen:
            seen.add(candidate)
            out.append(candidate)
    return out


# ---------------------------------------------------------------------------
# 2. Resolução em lote via DoH


def subdomain_resolve_batch(
    candidates: list[str],
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, list[str] | None]:
    """Resolve candidatos em lote via DNS-over-HTTPS (Cloudflare).

    Devolve ``{host: [ips...]}`` para os que resolvem e ``{host: None}``
    para NXDOMAIN, erro de rede ou resposta inválida de um único host — a
    falha de um candidato nunca aborta o lote. No máximo ``MAX_BATCH``
    candidatos por chamada.
    """
    fetch = _resolve_fetcher(fetcher)
    if not isinstance(candidates, list):
        raise ValidationError("candidates must be a list of strings")
    if not candidates:
        raise ValidationError("candidates must not be empty")
    if len(candidates) > MAX_BATCH:
        raise ValidationError(f"candidates must have at most {MAX_BATCH} entries")
    normalized = subdomain_dedupe_normalize(candidates)
    results: dict[str, list[str] | None] = {}
    for host in normalized:
        try:
            answers_a, _status = _doh(host, "A", fetch)
            answers_aaaa, _status6 = _doh(host, "AAAA", fetch)
            answers = answers_a + answers_aaaa
            results[host] = answers if answers else None
        except (NetworkError, ValueError):
            results[host] = None
    return results


# ---------------------------------------------------------------------------
# 3. Assinaturas de takeover por CNAME


def subdomain_takeover_signatures(cname: str) -> list[dict[str, str]]:
    """Casa um CNAME com as assinaturas conhecidas de takeover.

    Devolve ``[{service, suffix, confidence}]``; lista vazia quando o alvo
    não é um serviço conhecido por takeover. A correspondência é por sufixo
    do nome do alvo (ex.: ``site.github.io`` casa com ``github.io``).
    """
    if not isinstance(cname, str) or not cname.strip():
        raise ValidationError("cname must be a non-empty string")
    target = cname.strip().lower().rstrip(".")
    matches: list[dict[str, str]] = []
    for suffix, service, confidence in _TAKEOVER_SUFFIXES:
        if target == suffix or target.endswith("." + suffix):
            matches.append({"service": service, "suffix": suffix, "confidence": confidence})
        elif suffix.startswith("s3-website") and "s3-website" in target:
            matches.append({"service": service, "suffix": suffix, "confidence": confidence})
    # O sufixo mais específico (mais longo) é o mais informativo.
    matches.sort(key=lambda item: len(item["suffix"]), reverse=True)
    return matches


# ---------------------------------------------------------------------------
# 4. Checagem de takeover: CNAME + NXDOMAIN + assinatura


def subdomain_takeover_check(
    domain: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Verifica indício de takeover de subdomínio.

    Busca o CNAME do host, casa o alvo com as assinaturas conhecidas e
    verifica se o alvo responde (NXDOMAIN = recurso provavelmente apagado).
    ``vulnerable`` só é verdadeiro quando há assinatura conhecida **e** o
    alvo não resolve — um CNAME para serviço ativo não é vulnerável.
    """
    fetch = _resolve_fetcher(fetcher)
    host = _validate_host(domain)
    cnames, _status = _doh(host, "CNAME", fetch)
    cname = cnames[0] if cnames else None
    evidence: dict[str, Any] = {"host": host, "cname": cname, "signatures": [], "target_resolves": None, "target_nxdomain": False}
    if cname is None:
        evidence["reason"] = "no CNAME record"
        return {"vulnerable": False, "evidence": evidence}
    signatures = subdomain_takeover_signatures(cname)
    evidence["signatures"] = signatures
    if not signatures:
        evidence["reason"] = "CNAME target is not a known takeover-prone service"
        return {"vulnerable": False, "evidence": evidence}
    try:
        target_answers, target_status = _doh(cname, "A", fetch)
        evidence["target_resolves"] = bool(target_answers)
        evidence["target_nxdomain"] = target_status == 3
        # NXDOMAIN explícito (Status 3) ou ausência de resposta A.
        dangling = target_status == 3 or not target_answers
    except NetworkError:
        evidence["target_resolves"] = None
        evidence["target_nxdomain"] = False
        dangling = False
        evidence["reason"] = "could not resolve CNAME target"
    vulnerable = bool(signatures) and dangling
    if vulnerable:
        evidence["reason"] = "CNAME points to a known service and the target does not resolve (dangling)"
    elif "reason" not in evidence:
        evidence["reason"] = "CNAME target still resolves"
    return {"vulnerable": vulnerable, "evidence": evidence}


# ---------------------------------------------------------------------------
# 5. Hosts a partir da Wayback Machine (CDX)


def subdomain_from_wayback(
    domain: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> list[str]:
    """Lista subdomínios observados na lista CDX da Wayback Machine.

    Consulta ``*.dominio/*`` no índice CDX e extrai os hosts únicos das
    URLs arquivadas, normalizados e sem duplicatas.
    """
    fetch = _resolve_fetcher(fetcher)
    base = _validate_domain(domain)
    query = f"url=*.{quote(base, safe='')}%2F*&output=json&fl=original&collapse=urlkey&limit={MAX_WAYBACK_HOSTS}"
    result = fetch(
        f"{WAYBACK_CDX_URL}?{query}",
        headers={"Accept": "application/json"},
        allowed_hosts=WAYBACK_HOSTS,
        max_bytes=4 * 1024 * 1024,
        timeout=20.0,
    )
    if result.status == 429:
        raise NetworkError("the source rate-limited this request (HTTP 429)")
    if result.status >= 400:
        raise NetworkError(f"the source answered HTTP {result.status}")
    try:
        data = json.loads(result.body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise NetworkError("the source returned invalid JSON") from exc
    if not isinstance(data, list):
        raise NetworkError("the source returned an unexpected CDX response")
    hosts: list[str] = []
    for row in data:
        if isinstance(row, list):
            if not row or row[0] == "original":
                continue
            raw_url = str(row[0])
        elif isinstance(row, dict):
            raw_url = str(row.get("original") or row.get("url") or "")
        else:
            continue
        parsed = urlsplit(raw_url if "://" in raw_url else f"https://{raw_url}")
        host = (parsed.hostname or "").lower().rstrip(".")
        if host and (host == base or host.endswith("." + base)):
            hosts.append(host)
    return subdomain_dedupe_normalize(hosts)


# ---------------------------------------------------------------------------
# 6. Wordlist curada embutida


def subdomain_wordlist_default() -> list[str]:
    """Devolve a wordlist curada embutida (www, mail, api, dev...).

    Lista pública e genérica de rótulos comuns de subdomínio; uma cópia
    nova a cada chamada, para o chamador poder alterá-la sem efeito global.
    """
    return list(_DEFAULT_WORDLIST)


# ---------------------------------------------------------------------------
# 7. Normalização e dedupe


def subdomain_dedupe_normalize(hosts: list[str]) -> list[str]:
    """Normaliza e remove duplicatas de uma lista de hosts.

    Minúsculas, remove ponto final, prefixo curinga ``*.`` e esquema de URL
    (``https://``), descarta entradas vazias ou inválidas e preserva a
    ordem da primeira ocorrência.
    """
    if not isinstance(hosts, list):
        raise ValidationError("hosts must be a list of strings")
    seen: set[str] = set()
    out: list[str] = []
    for raw in hosts:
        if not isinstance(raw, str):
            continue
        value = raw.strip()
        if not value:
            continue
        if "://" in value:
            parsed = urlsplit(value)
            value = parsed.hostname or value
        value = value.strip().lower().rstrip(".")
        while value.startswith("*."):
            value = value[2:]
        value = value.lstrip(".")
        if not value or any(not _LABEL.match(label) for label in value.split(".")):
            continue
        if value not in seen:
            seen.add(value)
            out.append(value)
    return out


# ---------------------------------------------------------------------------
# 8. Probe HTTP do vhost


def subdomain_vhost_check(
    host: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Faz probe HTTP do vhost e devolve status, título e servidor.

    Uma única requisição GET à página pública ``https://host/``; o título
    vem da tag ``<title>`` e o servidor do cabeçalho ``Server``. Erros de
    transporte viram :class:`NetworkError`; respostas HTTP (inclusive 404)
    são devolvidas normalmente.
    """
    fetch = _resolve_fetcher(fetcher)
    cleaned = _validate_host(host)
    url = f"https://{cleaned}/"
    result = fetch(
        url,
        headers={"Accept": "text/html,application/xhtml+xml", "User-Agent": "garbage-intel/1.0"},
        allowed_hosts=(cleaned,),
        max_bytes=2 * 1024 * 1024,
        timeout=15.0,
    )
    title = ""
    match = _TITLE.search(result.body.decode("utf-8", errors="replace"))
    if match:
        title = _WS.sub(" ", _TAG.sub("", match.group(1))).strip()[:200]
    server = ""
    for key, value in result.headers.items():
        if key.lower() == "server":
            server = value.strip()[:200]
            break
    return {
        "host": cleaned,
        "status": result.status,
        "title": title,
        "server": server,
        "final_url": result.final_url,
    }
