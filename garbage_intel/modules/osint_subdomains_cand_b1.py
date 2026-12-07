"""OSINT de subdomínios — lote B05 (grupo B).

Enumeração e análise de subdomínios a partir de fontes públicas:
Certificate Transparency (crt.sh), DNS passivo fornecido pelo operador,
DNS-over-HTTPS (Cloudflare, sem chave), mutações de rótulos, classificação
de ambiente e serviço, agrupamento por IP/CNAME, risco de takeover,
snapshots e diffs, cobertura de certificados, detecção de nuvem/SaaS por
tabelas curadas e análise léxica dos rótulos (entropia, padrões numéricos,
indícios geográficos e de idioma, typosquat).

Limitação LGPD: este módulo só trabalha com nomes de host públicos. Ele
não coleta, infere nem expõe dados pessoais; subdomínios que porventura
contenham nomes de pessoas só são tratados como identificadores públicos
de infraestrutura, nunca como dado pessoal a ser correlacionado com
indivíduos. Nada aqui burla autenticação ou acessa dado restrito.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
import secrets
from collections import Counter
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

DNS_TYPES = {
    "A": 1,
    "AAAA": 28,
    "CNAME": 5,
    "MX": 15,
    "TXT": 16,
    "NS": 2,
}

_MAX_CANDIDATES = 10000
_MAX_WORDLIST = 5000
_MAX_LABELS = 10000

_LABEL_RE = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
_DIGITS_RE = re.compile(r"\d+")

# Sufixos de CNAME de serviços de nuvem/SaaS conhecidos por permitirem
# takeover quando o recurso de destino foi apagado (tabela curada).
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
    ("wixsite.com", "Wix", "medium"),
    ("readme.io", "ReadMe", "medium"),
    ("statuspage.io", "Atlassian Statuspage", "medium"),
    ("helpjuice.com", "Helpjuice", "medium"),
    ("desk.com", "Salesforce Desk", "medium"),
    ("smartling.com", "Smartling", "medium"),
)

# Sufixos de CNAME por provedor de nuvem (detecção de hospedagem).
_CLOUD_SUFFIXES: tuple[tuple[str, str, str], ...] = (
    ("amazonaws.com", "Amazon AWS", "cloud"),
    ("cloudfront.net", "Amazon CloudFront", "cdn"),
    ("s3.amazonaws.com", "Amazon S3", "storage"),
    ("elasticbeanstalk.com", "AWS Elastic Beanstalk", "paas"),
    ("cloudapp.net", "Microsoft Azure", "cloud"),
    ("azurewebsites.net", "Microsoft Azure", "paas"),
    ("trafficmanager.net", "Microsoft Azure", "traffic"),
    ("blob.core.windows.net", "Microsoft Azure", "storage"),
    ("azureedge.net", "Microsoft Azure", "cdn"),
    ("googleapis.com", "Google Cloud", "cloud"),
    ("googlehosted.com", "Google Cloud", "cloud"),
    ("appspot.com", "Google App Engine", "paas"),
    ("cloudflare.net", "Cloudflare", "cdn"),
    ("akamai.net", "Akamai", "cdn"),
    ("akamaiedge.net", "Akamai", "cdn"),
    ("fastly.net", "Fastly", "cdn"),
    ("digitaloceanspaces.com", "DigitalOcean", "storage"),
    ("ondigitalocean.app", "DigitalOcean", "paas"),
    ("herokuapp.com", "Heroku", "paas"),
    ("github.io", "GitHub Pages", "hosting"),
    ("netlify.app", "Netlify", "hosting"),
    ("vercel.app", "Vercel", "hosting"),
    ("pages.dev", "Cloudflare Pages", "hosting"),
)

# Sufixos de CNAME por SaaS (fingerprint de serviço).
_SAAS_SUFFIXES: tuple[tuple[str, str], ...] = (
    ("zendesk.com", "Zendesk"),
    ("freshdesk.com", "Freshdesk"),
    ("myshopify.com", "Shopify"),
    ("squarespace.com", "Squarespace"),
    ("wixsite.com", "Wix"),
    ("wordpress.com", "WordPress.com"),
    ("ghost.io", "Ghost"),
    ("hubspot.com", "HubSpot"),
    ("hs-sites.com", "HubSpot"),
    ("intercom.com", "Intercom"),
    ("helpscout.com", "Help Scout"),
    ("mailchimp.com", "Mailchimp"),
    ("sendgrid.net", "SendGrid"),
    ("kajabi.com", "Kajabi"),
    ("teachable.com", "Teachable"),
    ("thinkific.com", "Thinkific"),
    ("readme.io", "ReadMe"),
    ("statuspage.io", "Atlassian Statuspage"),
    ("atlassian.net", "Atlassian"),
    ("salesforce.com", "Salesforce"),
    ("force.com", "Salesforce"),
    ("pipedrive.com", "Pipedrive"),
    ("notion.site", "Notion"),
    ("webflow.io", "Webflow"),
    ("carrd.co", "Carrd"),
    ("tumblr.com", "Tumblr"),
    ("blogger.com", "Blogger"),
    ("typeform.com", "Typeform"),
    ("surveymonkey.com", "SurveyMonkey"),
    ("calendly.com", "Calendly"),
    ("drift.com", "Drift"),
)

_ENV_KEYWORDS: tuple[tuple[str, str], ...] = (
    ("dev", "development"),
    ("develop", "development"),
    ("development", "development"),
    ("staging", "staging"),
    ("stage", "staging"),
    ("stg", "staging"),
    ("prod", "production"),
    ("production", "production"),
    ("live", "production"),
    ("test", "test"),
    ("testing", "test"),
    ("qa", "test"),
    ("uat", "test"),
    ("demo", "demo"),
    ("beta", "beta"),
    ("alpha", "beta"),
    ("internal", "internal"),
    ("intranet", "internal"),
    ("homolog", "staging"),
    ("hml", "staging"),
)

_SERVICE_KEYWORDS: tuple[tuple[str, str], ...] = (
    ("mail", "email"),
    ("smtp", "email"),
    ("pop", "email"),
    ("imap", "email"),
    ("webmail", "email"),
    ("vpn", "vpn"),
    ("api", "api"),
    ("git", "git"),
    ("gitlab", "git"),
    ("github", "git"),
    ("www", "web"),
    ("web", "web"),
    ("app", "app"),
    ("ftp", "ftp"),
    ("sftp", "ftp"),
    ("db", "database"),
    ("database", "database"),
    ("sql", "database"),
    ("mysql", "database"),
    ("postgres", "database"),
    ("mongo", "database"),
    ("redis", "cache"),
    ("cache", "cache"),
    ("ssh", "ssh"),
    ("dns", "dns"),
    ("ns", "dns"),
    ("cdn", "cdn"),
    ("blog", "blog"),
    ("shop", "ecommerce"),
    ("store", "ecommerce"),
    ("admin", "admin"),
    ("panel", "admin"),
    ("monitor", "monitoring"),
    ("status", "monitoring"),
    ("metrics", "monitoring"),
    ("jenkins", "ci"),
    ("ci", "ci"),
    ("docs", "docs"),
    ("support", "support"),
    ("help", "support"),
    ("login", "auth"),
    ("auth", "auth"),
    ("sso", "auth"),
    ("crm", "crm"),
    ("erp", "erp"),
    ("backup", "backup"),
    ("proxy", "proxy"),
    ("gateway", "gateway"),
    ("chat", "chat"),
    ("forum", "forum"),
    ("wiki", "wiki"),
    ("files", "storage"),
    ("storage", "storage"),
    ("media", "media"),
    ("static", "static"),
    ("assets", "static"),
)

_GEO_HINTS: tuple[tuple[str, str, str], ...] = (
    ("us-east", "Estados Unidos (leste)", "us"),
    ("us-west", "Estados Unidos (oeste)", "us"),
    ("us-central", "Estados Unidos (central)", "us"),
    ("eu-west", "Europa (oeste)", "eu"),
    ("eu-central", "Europa (central)", "eu"),
    ("eu-north", "Europa (norte)", "eu"),
    ("ap-south", "Ásia-Pacífico (sul)", "ap"),
    ("ap-northeast", "Ásia-Pacífico (nordeste)", "ap"),
    ("ap-southeast", "Ásia-Pacífico (sudeste)", "ap"),
    ("sa-east", "América do Sul (leste)", "sa"),
    ("sa-east-1", "São Paulo, Brasil", "br"),
    ("br", "Brasil", "br"),
    ("brazil", "Brasil", "br"),
    ("sao", "São Paulo, Brasil", "br"),
    ("sp", "São Paulo, Brasil", "br"),
    ("rio", "Rio de Janeiro, Brasil", "br"),
    ("rj", "Rio de Janeiro, Brasil", "br"),
    ("us", "Estados Unidos", "us"),
    ("uk", "Reino Unido", "uk"),
    ("de", "Alemanha", "de"),
    ("fr", "França", "fr"),
    ("es", "Espanha", "es"),
    ("it", "Itália", "it"),
    ("jp", "Japão", "jp"),
    ("au", "Austrália", "au"),
    ("ca", "Canadá", "ca"),
    ("mx", "México", "mx"),
    ("ar", "Argentina", "ar"),
    ("cl", "Chile", "cl"),
    ("co", "Colômbia", "co"),
    ("pt", "Portugal", "pt"),
)

_LANGUAGE_WORDS: dict[str, tuple[str, ...]] = {
    "pt": ("painel", "contato", "suporte", "loja", "ajuda", "conta", "entrar",
           "sair", "inicio", "pagina", "sistema", "interno", "financeiro",
           "vendas", "cliente", "usuario", "senha", "cadastro", "servicos"),
    "en": ("support", "help", "login", "account", "shop", "blog", "mail",
           "web", "dashboard", "portal", "billing", "sales", "customer",
           "user", "password", "signup", "services", "home", "about"),
    "es": ("ayuda", "soporte", "tienda", "cuenta", "correo", "inicio",
           "pagina", "sistema", "ventas", "cliente", "usuario", "registro",
           "servicios", "contacto", "panel"),
}

_KEYBOARD_NEIGHBORS: dict[str, str] = {
    "q": "wa", "w": "qeas", "e": "wrds", "r": "etdf", "t": "ryfg", "y": "tugh",
    "u": "yijh", "i": "uojk", "o": "ipkl", "p": "ol",
    "a": "qwsz", "s": "awedxz", "d": "serfcx", "f": "drtgcv", "g": "ftyhbv",
    "h": "gyujnb", "j": "huikmn", "k": "jiolm", "l": "kop",
    "z": "asx", "x": "zsdc", "c": "xdfv", "v": "cfgb", "b": "vghn",
    "n": "bhjm", "m": "njk",
}

__all__ = [
    "subdomain_ct_correlate",
    "subdomain_dns_passive_enumerate",
    "subdomain_label_mutation",
    "subdomain_environment_guess",
    "subdomain_service_guess",
    "subdomain_ip_cluster",
    "subdomain_cname_cluster",
    "subdomain_takeover_risk_score",
    "subdomain_cname_target_alive",
    "subdomain_nxdomain_rate",
    "subdomain_wildcard_scope",
    "subdomain_depth_distribution",
    "subdomain_new_detect",
    "subdomain_removed_detect",
    "subdomain_snapshot_summary",
    "subdomain_cert_coverage",
    "subdomain_cloud_service_detect",
    "subdomain_saas_fingerprint",
    "subdomain_dns_record_profile",
    "subdomain_wordlist_rank",
    "subdomain_common_labels",
    "subdomain_label_entropy",
    "subdomain_numeric_pattern",
    "subdomain_geo_hint",
    "subdomain_language_detect",
    "subdomain_typosquat_variants",
    "subdomain_http_redirect_map",
    "subdomain_takeover_evidence_bundle",
    "subdomain_enum_source_merge",
    "subdomain_enum_coverage_score",
    "subdomain_enum_wordlist_coverage",
]


def _validate_domain(value: Any) -> str:
    """Normaliza e valida um domínio; levanta ``ValidationError`` se inválido."""
    if not isinstance(value, str) or not value.strip():
        raise ValidationError("domínio vazio ou inválido", field="domain")
    domain = value.strip().rstrip(".").lower()
    if len(domain) > 253 or "." not in domain:
        raise ValidationError(f"domínio inválido: {value!r}", field="domain")
    for label in domain.split("."):
        if not _LABEL_RE.fullmatch(label):
            raise ValidationError(f"domínio inválido: {value!r}", field="domain")
    return domain


def _validate_subdomain(value: Any, domain: str | None = None) -> str:
    """Normaliza e valida um subdomínio (opcionalmente dentro de ``domain``)."""
    if not isinstance(value, str) or not value.strip():
        raise ValidationError("subdomínio vazio ou inválido", field="subdomain")
    name = value.strip().rstrip(".").lower()
    if len(name) > 253:
        raise ValidationError(f"subdomínio inválido: {value!r}", field="subdomain")
    for label in name.split("."):
        if not _LABEL_RE.fullmatch(label):
            raise ValidationError(f"subdomínio inválido: {value!r}", field="subdomain")
    if domain is not None and name != domain and not name.endswith("." + domain):
        raise ValidationError(f"subdomínio {name!r} fora do domínio {domain}", field="subdomain")
    return name


def _normalize_name_list(values: Any, field: str, limit: int = _MAX_LABELS) -> list[str]:
    """Normaliza uma lista de nomes de host (strings) com limite de tamanho."""
    if not isinstance(values, (list, tuple)):
        raise ValidationError(f"{field} deve ser uma lista de strings", field=field)
    if len(values) > limit:
        raise ValidationError(f"{field} excede o limite de {limit} itens", field=field)
    normalized: list[str] = []
    for value in values:
        if not isinstance(value, str) or not value.strip():
            raise ValidationError(f"cada item de {field} deve ser uma string não vazia", field=field)
        normalized.append(value.strip().rstrip(".").lower())
    return normalized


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
) -> dict[str, Any]:
    """Consulta DoH (formato dns-json) e devolve o corpo decodificado."""
    if record_type not in DNS_TYPES:
        raise ValidationError(f"tipo de registro DNS desconhecido: {record_type!r}", field="record_type")
    url = f"{DOH_URL}?name={quote(name, safe='')}&type={record_type}"
    data = _fetch_json(url, DOH_HOSTS, fetcher, headers={"Accept": "application/dns-json"})
    if data is None:
        return {}
    if not isinstance(data, dict):
        raise NetworkError("o resolvedor DoH retornou uma resposta inválida")
    return data


def _doh_status_values(
    name: str,
    record_type: str,
    fetcher: Callable[..., FetchResult],
) -> tuple[int, list[str]]:
    """Consulta DoH e devolve ``(status, [valores])`` do tipo pedido."""
    data = _doh(name, record_type, fetcher)
    status = data.get("Status")
    status = int(status) if isinstance(status, int) or (isinstance(status, str) and str(status).isdigit()) else 0
    wanted = DNS_TYPES[record_type]
    values = [
        str(item.get("data", "")).strip().rstrip(".")
        for item in data.get("Answer") or []
        if isinstance(item, dict) and item.get("type") == wanted and str(item.get("data", "")).strip()
    ]
    return status, values


def _labels_of(name: str, domain: str | None = None) -> list[str]:
    """Devolve os rótulos de um nome (sem o sufixo do domínio, se dado)."""
    labels = name.split(".")
    if domain:
        suffix = domain.split(".")
        if labels[-len(suffix):] == suffix:
            labels = labels[:-len(suffix)]
    return labels


def _first_label(name: str, domain: str | None = None) -> str:
    """Devolve o primeiro rótulo de um subdomínio."""
    labels = _labels_of(name, domain)
    return labels[0] if labels else name


def _takeover_signature(target: str) -> tuple[str, str] | None:
    """Casa um alvo CNAME com a tabela curada de takeover (serviço, severidade)."""
    for suffix, service, severity in _TAKEOVER_SUFFIXES:
        if target == suffix or target.endswith("." + suffix) or suffix in target:
            return service, severity
    return None


def _crtsh_subdomains(domain: str, fetcher: Callable[..., FetchResult]) -> set[str]:
    """Busca subdomínios de um domínio no crt.sh (Certificate Transparency)."""
    url = f"{CRTSH_URL}?q=%25.{quote(domain, safe='')}&output=json"
    data = _fetch_json(url, CRTSH_HOSTS, fetcher, timeout=30.0)
    found: set[str] = set()
    if not isinstance(data, list):
        return found
    for entry in data:
        if not isinstance(entry, dict):
            continue
        for name in str(entry.get("name_value") or "").splitlines():
            name = name.strip().rstrip(".").lower()
            if name.startswith("*."):
                name = name[2:]
            if name and (name == domain or name.endswith("." + domain)):
                found.add(name)
    return found


# ---------------------------------------------------------------------------
# 1 e 2. Correlação CT / DNS passivo


def _entry_name(entry: Any) -> str | None:
    """Extrai o nome de host de uma entrada (string ou dict com name/subdomain)."""
    if isinstance(entry, str):
        return entry.strip().rstrip(".").lower() or None
    if isinstance(entry, dict):
        for key in ("name", "subdomain", "hostname", "host"):
            value = entry.get(key)
            if isinstance(value, str) and value.strip():
                return value.strip().rstrip(".").lower()
    return None


def subdomain_ct_correlate(
    domain: str,
    ct_entries: list[Any],
    passive_entries: list[Any],
) -> dict[str, Any]:
    """Correlaciona subdomínios entre CT e DNS passivo (multi-fonte, com proveniência).

    Recebe as entradas já coletadas de Certificate Transparency e de DNS
    passivo (strings ou dicts com ``name``) e devolve os subdomínios
    presentes só no CT, só no DNS passivo e nos dois, com a proveniência
    de cada um.
    """
    domain = _validate_domain(domain)
    if not isinstance(ct_entries, list) or not isinstance(passive_entries, list):
        raise ValidationError("ct_entries e passive_entries devem ser listas", field="entries")
    ct_names = {name for entry in ct_entries if (name := _entry_name(entry))
                and (name == domain or name.endswith("." + domain))}
    passive_names = {name for entry in passive_entries if (name := _entry_name(entry))
                     and (name == domain or name.endswith("." + domain))}
    both = sorted(ct_names & passive_names)
    only_ct = sorted(ct_names - passive_names)
    only_passive = sorted(passive_names - ct_names)
    provenance = {name: ["ct", "passive"] for name in both}
    provenance.update({name: ["ct"] for name in only_ct})
    provenance.update({name: ["passive"] for name in only_passive})
    return {
        "domain": domain,
        "ct_only": only_ct,
        "passive_only": only_passive,
        "both": both,
        "all": sorted(ct_names | passive_names),
        "provenance": provenance,
        "ct_count": len(ct_names),
        "passive_count": len(passive_names),
        "overlap": len(both),
        "overlap_ratio": round(len(both) / len(ct_names | passive_names), 3) if ct_names | passive_names else 0.0,
    }


def subdomain_dns_passive_enumerate(
    records: list[dict[str, Any]],
    domain: str,
) -> dict[str, Any]:
    """Enumera subdomínios a partir de dados de DNS passivo fornecidos.

    Recebe registros de DNS passivo (dicts com ``name`` e ``type``/``rrtype``)
    e devolve os subdomínios do domínio, agrupados por tipo de registro
    e com a contagem de observações por nome.
    """
    domain = _validate_domain(domain)
    if not isinstance(records, list):
        raise ValidationError("records deve ser uma lista de dicionários", field="records")
    if len(records) > _MAX_CANDIDATES:
        raise ValidationError(f"records excede o limite de {_MAX_CANDIDATES} itens", field="records")
    by_name: dict[str, dict[str, Any]] = {}
    for record in records:
        if not isinstance(record, dict):
            raise ValidationError("cada registro de DNS passivo deve ser um dicionário", field="records")
        name = _entry_name(record)
        if not name or (name != domain and not name.endswith("." + domain)):
            continue
        record_type = str(record.get("type") or record.get("rrtype") or "unknown").upper()
        entry = by_name.setdefault(name, {"name": name, "types": set(), "observations": 0})
        entry["types"].add(record_type)
        entry["observations"] += 1
    subdomains = sorted(by_name)
    return {
        "domain": domain,
        "subdomains": subdomains,
        "count": len(subdomains),
        "by_type": {
            record_type: sorted(name for name, entry in by_name.items() if record_type in entry["types"])
            for record_type in sorted({item for entry in by_name.values() for item in entry["types"]})
        },
        "observations": {name: by_name[name]["observations"] for name in subdomains},
    }


# ---------------------------------------------------------------------------
# 3, 4 e 5. Mutações e classificação de rótulos


_ENV_WORDS = ("dev", "staging", "stage", "stg", "prod", "test", "qa", "uat", "demo", "beta", "homolog", "hml")


def subdomain_label_mutation(label: str, domain: str | None = None) -> list[str]:
    """Gera mutações de rótulos (prefixos/sufixos numéricos, ambientes dev/staging).

    A partir de um rótulo (ou subdomínio completo), gera variantes com
    sufixos numéricos (``web2``, ``web01``), prefixos numéricos e
    ambientes (``web-dev``, ``dev-web``). Sem o domínio, devolve só os
    rótulos; com ele, devolve os nomes completos.
    """
    if not isinstance(label, str) or not label.strip():
        raise ValidationError("label vazio ou inválido", field="label")
    base = label.strip().rstrip(".").lower()
    if domain is not None:
        domain = _validate_domain(domain)
        base = _first_label(base, domain)
    if not _LABEL_RE.fullmatch(base):
        raise ValidationError(f"rótulo inválido: {label!r}", field="label")
    mutated: set[str] = set()
    for number in ("0", "1", "2", "3", "01", "02", "001"):
        mutated.add(f"{base}{number}")
        mutated.add(f"{base}-{number}")
        mutated.add(f"{number}-{base}")
    for word in _ENV_WORDS:
        mutated.add(f"{base}-{word}")
        mutated.add(f"{word}-{base}")
    mutated.add(f"{base}-v2")
    mutated.add(f"{base}2")
    mutated.discard(base)
    labels = sorted(mutated)
    if domain is None:
        return labels
    return [f"{item}.{domain}" for item in labels]


def subdomain_environment_guess(subdomain: str, domain: str | None = None) -> dict[str, Any]:
    """Classifica o ambiente provável de um subdomínio (dev, staging, prod, test).

    Casa os rótulos com palavras-chave de ambiente (dev, staging, prod,
    test, demo, beta, internal). Sem correspondência, o ambiente é
    ``unknown`` — subdomínios sem marcador não provam produção.
    """
    name = _validate_subdomain(subdomain, domain)
    labels = _labels_of(name, domain)
    environment = "unknown"
    evidence: list[str] = []
    for label in labels:
        for keyword, env in _ENV_KEYWORDS:
            if label == keyword or label.startswith(keyword + "-") or label.endswith("-" + keyword):
                environment = env
                evidence.append(label)
                break
        if environment != "unknown":
            break
    return {
        "subdomain": name,
        "environment": environment,
        "confidence": "alta" if evidence else "baixa",
        "evidence": evidence,
        "labels": labels,
    }


def subdomain_service_guess(subdomain: str, domain: str | None = None) -> dict[str, Any]:
    """Infere o serviço provável pelo rótulo (mail, vpn, api, git...).

    Casa o primeiro rótulo (e os demais, como evidência secundária) com
    uma tabela curada de serviços. Sem correspondência, o serviço é
    ``unknown``.
    """
    name = _validate_subdomain(subdomain, domain)
    labels = _labels_of(name, domain)
    service = "unknown"
    evidence: list[str] = []
    for label in labels:
        for keyword, guess in _SERVICE_KEYWORDS:
            if label == keyword or label.startswith(keyword) or label.endswith(keyword):
                service = guess
                evidence.append(label)
                break
        if service != "unknown":
            break
    return {
        "subdomain": name,
        "service": service,
        "confidence": "alta" if evidence else "baixa",
        "evidence": evidence,
        "labels": labels,
    }


# ---------------------------------------------------------------------------
# 6, 7, 8, 9, 10 e 11. Resolução e clusters


def subdomain_ip_cluster(
    subdomains: list[str],
    fetcher: Callable[..., FetchResult] = FETCH,
) -> dict[str, Any]:
    """Agrupa subdomínios por IP de resolução.

    Resolve o A de cada subdomínio via DoH e agrupa os que compartilham
    o mesmo IP — um indício de hospedagem compartilhada ou de
    infraestrutura comum. Subdomínios sem A vão para ``unresolved``.
    """
    names = _normalize_name_list(subdomains, "subdomains")
    clusters: dict[str, list[str]] = {}
    unresolved: list[str] = []
    for name in names:
        _, addresses = _doh_status_values(name, "A", fetcher)
        if not addresses:
            unresolved.append(name)
            continue
        for address in addresses:
            clusters.setdefault(address, []).append(name)
    shared = {ip: sorted(hosts) for ip, hosts in clusters.items() if len(hosts) > 1}
    return {
        "clusters": {ip: sorted(hosts) for ip, hosts in sorted(clusters.items())},
        "shared_ips": shared,
        "shared_ip_count": len(shared),
        "unresolved": sorted(unresolved),
        "resolved": len(names) - len(unresolved),
        "total": len(names),
    }


def subdomain_cname_cluster(
    subdomains: list[str],
    fetcher: Callable[..., FetchResult] = FETCH,
) -> dict[str, Any]:
    """Agrupa subdomínios por alvo CNAME.

    Subdomínios que apontam para o mesmo alvo tendem a pertencer ao
    mesmo serviço/terceiro. Subdomínios sem CNAME vão para
    ``without_cname``.
    """
    names = _normalize_name_list(subdomains, "subdomains")
    clusters: dict[str, list[str]] = {}
    without_cname: list[str] = []
    for name in names:
        _, targets = _doh_status_values(name, "CNAME", fetcher)
        if not targets:
            without_cname.append(name)
            continue
        clusters.setdefault(targets[0], []).append(name)
    return {
        "clusters": {target: sorted(hosts) for target, hosts in sorted(clusters.items())},
        "cluster_count": len(clusters),
        "without_cname": sorted(without_cname),
        "total": len(names),
    }


def subdomain_takeover_risk_score(
    subdomain: str,
    fetcher: Callable[..., FetchResult] = FETCH,
) -> dict[str, Any]:
    """Calcula score de risco de takeover (CNAME pendente + NXDOMAIN + assinatura).

    Um CNAME para um serviço conhecido de hospedagem cujo alvo não
    resolve mais (NXDOMAIN) é o sinal clássico de takeover: o recurso
    foi apagado sem remover o DNS. Score 0–100: 90+ alto, 40–89 médio,
    abaixo disso baixo.
    """
    name = _validate_subdomain(subdomain)
    _, targets = _doh_status_values(name, "CNAME", fetcher)
    evidence: list[str] = []
    score = 0
    service = None
    severity = None
    target = targets[0] if targets else None
    nxdomain = False
    if target is None:
        evidence.append("sem CNAME: takeover por CNAME pendente não se aplica")
    else:
        signature = _takeover_signature(target)
        if signature:
            service, severity = signature
            evidence.append(f"alvo CNAME casa com assinatura de takeover: {service} (severidade {severity})")
            score += 40 if severity == "high" else 25
        else:
            evidence.append("alvo CNAME fora da tabela de assinaturas de takeover")
        status_a, _ = _doh_status_values(target, "A", fetcher)
        status_cname, _ = _doh_status_values(target, "CNAME", fetcher)
        nxdomain = status_a == 3 and status_cname == 3
        if nxdomain:
            evidence.append("alvo do CNAME não resolve (NXDOMAIN): recurso possivelmente apagado")
            score += 50
        else:
            evidence.append("alvo do CNAME ainda resolve")
    level = "alto" if score >= 90 else ("médio" if score >= 40 else "baixo")
    return {
        "subdomain": name,
        "cname_target": target,
        "service": service,
        "nxdomain": nxdomain,
        "score": score,
        "level": level,
        "evidence": evidence,
    }


def subdomain_cname_target_alive(
    target: str,
    fetcher: Callable[..., FetchResult] = FETCH,
) -> dict[str, Any]:
    """Verifica se o alvo de um CNAME ainda resolve via DoH.

    Consulta A e CNAME do alvo: resposta com registros significa vivo;
    NXDOMAIN nos dois significa morto; qualquer outro status é
    indeterminado.
    """
    name = _validate_domain(target)
    status_a, a_records = _doh_status_values(name, "A", fetcher)
    status_cname, cname_records = _doh_status_values(name, "CNAME", fetcher)
    if a_records or cname_records:
        alive, state = True, "vivo"
    elif status_a == 3 and status_cname == 3:
        alive, state = False, "morto (NXDOMAIN)"
    else:
        alive, state = False, "indeterminado"
    return {
        "target": name,
        "alive": alive,
        "state": state,
        "a_records": a_records,
        "cname_records": cname_records,
        "status_a": status_a,
        "status_cname": status_cname,
    }


def subdomain_nxdomain_rate(
    candidates: list[str],
    fetcher: Callable[..., FetchResult] = FETCH,
) -> dict[str, Any]:
    """Mede a taxa de NXDOMAIN entre candidatos resolvidos.

    Para cada candidato, uma consulta A via DoH: status 3 (NXDOMAIN)
    conta como inexistente. A taxa alta indica wordlist fraca ou
    domínio com poucos subdomínios reais.
    """
    names = _normalize_name_list(candidates, "candidates")
    if not names:
        raise ValidationError("candidates não pode ser vazio", field="candidates")
    nxdomain: list[str] = []
    resolved: list[str] = []
    for name in names:
        status, _ = _doh_status_values(name, "A", fetcher)
        if status == 3:
            nxdomain.append(name)
        else:
            resolved.append(name)
    return {
        "total": len(names),
        "nxdomain": sorted(nxdomain),
        "nxdomain_count": len(nxdomain),
        "resolved": sorted(resolved),
        "resolved_count": len(resolved),
        "nxdomain_rate": round(len(nxdomain) / len(names), 3),
    }


def subdomain_wildcard_scope(
    domain: str,
    fetcher: Callable[..., FetchResult] = FETCH,
    probes: int = 3,
) -> dict[str, Any]:
    """Determina o escopo do wildcard (quais rótulos ele cobre).

    Sonda nomes aleatórios em profundidade 1 (``gbg-<hex>.<domínio>``) e
    profundidade 2 (``gbg-<hex>.www.<domínio>``). Se todos os probes de
    uma profundidade resolvem, há wildcard naquela profundidade.
    """
    domain = _validate_domain(domain)
    if isinstance(probes, bool) or not isinstance(probes, int) or not 1 <= probes <= 10:
        raise ValidationError("probes deve ser um inteiro entre 1 e 10", field="probes")
    scopes: dict[str, Any] = {}
    for depth, suffix in ((1, domain), (2, f"www.{domain}")):
        results: list[dict[str, Any]] = []
        for _ in range(probes):
            probe = f"gbg-{secrets.token_hex(6)}.{suffix}"
            _, addresses = _doh_status_values(probe, "A", fetcher)
            results.append({"probe": probe, "resolves": bool(addresses), "addresses": addresses})
        scopes[f"depth_{depth}"] = {
            "wildcard": bool(results) and all(item["resolves"] for item in results),
            "probes": results,
        }
    wildcard_depths = [depth for depth in (1, 2) if scopes[f"depth_{depth}"]["wildcard"]]
    return {
        "domain": domain,
        "scopes": scopes,
        "wildcard": bool(wildcard_depths),
        "wildcard_depths": wildcard_depths,
        "scope": ("wildcard total" if wildcard_depths == [1, 2] else
                  ("wildcard em profundidade 1" if wildcard_depths == [1] else
                   ("wildcard em profundidade 2" if wildcard_depths == [2] else "sem wildcard"))),
    }


# ---------------------------------------------------------------------------
# 12, 13, 14 e 15. Distribuição, diffs e snapshot


def subdomain_depth_distribution(
    subdomains: list[str],
    domain: str | None = None,
) -> dict[str, Any]:
    """Traça a distribuição de profundidade dos subdomínios.

    Profundidade é o número de rótulos além do domínio (``a.exemplo.com``
    tem profundidade 1, ``a.b.exemplo.com`` tem 2). Sem domínio, conta
    os rótulos além dos dois últimos.
    """
    names = _normalize_name_list(subdomains, "subdomains")
    if domain is not None:
        domain = _validate_domain(domain)
    counts: Counter[int] = Counter()
    by_depth: dict[int, list[str]] = {}
    for name in names:
        depth = len(_labels_of(name, domain)) if domain else max(len(name.split(".")) - 2, 0)
        counts[depth] += 1
        by_depth.setdefault(depth, []).append(name)
    return {
        "distribution": {str(depth): counts[depth] for depth in sorted(counts)},
        "by_depth": {str(depth): sorted(hosts) for depth, hosts in sorted(by_depth.items())},
        "max_depth": max(counts) if counts else 0,
        "total": len(names),
    }


def subdomain_new_detect(previous: list[str], current: list[str]) -> dict[str, Any]:
    """Detecta subdomínios novos em relação a um snapshot anterior."""
    old = set(_normalize_name_list(previous, "previous"))
    new = set(_normalize_name_list(current, "current"))
    added = sorted(new - old)
    return {
        "new": added,
        "new_count": len(added),
        "previous_count": len(old),
        "current_count": len(new),
        "unchanged": sorted(new & old),
    }


def subdomain_removed_detect(previous: list[str], current: list[str]) -> dict[str, Any]:
    """Detecta subdomínios removidos em relação a um snapshot anterior."""
    old = set(_normalize_name_list(previous, "previous"))
    new = set(_normalize_name_list(current, "current"))
    removed = sorted(old - new)
    return {
        "removed": removed,
        "removed_count": len(removed),
        "previous_count": len(old),
        "current_count": len(new),
        "unchanged": sorted(new & old),
    }


def subdomain_snapshot_summary(
    subdomains: list[str],
    domain: str | None = None,
) -> dict[str, Any]:
    """Gera resumo estatístico de um snapshot de subdomínios.

    Conta únicos, profundidade (mínima, máxima, média), ambientes,
    serviços e os rótulos mais comuns.
    """
    names = sorted(set(_normalize_name_list(subdomains, "subdomains")))
    if domain is not None:
        domain = _validate_domain(domain)
    depths = [len(_labels_of(name, domain)) if domain else max(len(name.split(".")) - 2, 0)
              for name in names]
    environments: Counter[str] = Counter()
    services: Counter[str] = Counter()
    labels: Counter[str] = Counter()
    for name in names:
        environments[subdomain_environment_guess(name, domain)["environment"]] += 1
        services[subdomain_service_guess(name, domain)["service"]] += 1
        for label in _labels_of(name, domain):
            labels[label] += 1
    return {
        "total": len(names),
        "unique": len(names),
        "depth": {
            "min": min(depths) if depths else 0,
            "max": max(depths) if depths else 0,
            "mean": round(sum(depths) / len(depths), 2) if depths else 0.0,
            "distribution": {str(depth): count for depth, count in sorted(Counter(depths).items())},
        },
        "environments": dict(environments),
        "services": dict(services),
        "top_labels": [{"label": label, "count": count} for label, count in labels.most_common(10)],
    }


# ---------------------------------------------------------------------------
# 16, 17, 18 e 19. Certificados, nuvem, SaaS e perfil DNS


def subdomain_cert_coverage(
    subdomains: list[str],
    domain: str,
    fetcher: Callable[..., FetchResult] = FETCH,
) -> dict[str, Any]:
    """Mede a cobertura de certificados por subdomínio via CT.

    Busca os nomes do domínio no crt.sh e verifica quais subdomínios
    aparecem em certificados (um certificado wildcard cobre os filhos
    diretos). Devolve cobertos, descobertos e a taxa de cobertura.
    """
    names = _normalize_name_list(subdomains, "subdomains")
    domain = _validate_domain(domain)
    cert_names = _crtsh_subdomains(domain, fetcher)
    covered: list[str] = []
    uncovered: list[str] = []
    for name in names:
        if name in cert_names:
            covered.append(name)
        elif any(name.endswith("." + parent) and name.count(".") == parent.count(".") + 1
                 for parent in cert_names):
            covered.append(name)  # coberto por wildcard de um ancestral direto
        else:
            uncovered.append(name)
    wildcard_covers = sorted({name for name in cert_names if name == domain or name.endswith("." + domain)})
    return {
        "domain": domain,
        "covered": sorted(covered),
        "uncovered": sorted(uncovered),
        "covered_count": len(covered),
        "total": len(names),
        "coverage": round(len(covered) / len(names), 3) if names else 0.0,
        "cert_names": sorted(cert_names),
        "wildcard_covers": wildcard_covers,
    }


def subdomain_cloud_service_detect(
    subdomain: str,
    fetcher: Callable[..., FetchResult] = FETCH,
    cname: str | None = None,
) -> dict[str, Any]:
    """Detecta serviço de nuvem por CNAME/IP (S3, Azure, GCP).

    Usa o CNAME do subdomínio (fornecido ou resolvido via DoH) e casa o
    alvo com uma tabela curada de sufixos de nuvem/CDN. Sem CNAME, não
    há evidência de nuvem por este caminho.
    """
    name = _validate_subdomain(subdomain)
    target = cname.strip().rstrip(".").lower() if isinstance(cname, str) and cname.strip() else None
    if target is None:
        _, targets = _doh_status_values(name, "CNAME", fetcher)
        target = targets[0] if targets else None
    detected: list[dict[str, str]] = []
    if target:
        for suffix, provider, kind in _CLOUD_SUFFIXES:
            if target == suffix or target.endswith("." + suffix) or suffix in target:
                detected.append({"provider": provider, "kind": kind, "matched_suffix": suffix})
                break
    return {
        "subdomain": name,
        "cname_target": target,
        "cloud": bool(detected),
        "detections": detected,
        "provider": detected[0]["provider"] if detected else None,
        "kind": detected[0]["kind"] if detected else None,
    }


def subdomain_saas_fingerprint(cname_target: str) -> dict[str, Any]:
    """Identifica SaaS pelo CNAME (Zendesk, Shopify, etc.).

    Função pura: casa o alvo do CNAME com uma tabela curada de sufixos
    de SaaS. Sem correspondência, o serviço é ``unknown``.
    """
    if not isinstance(cname_target, str) or not cname_target.strip():
        raise ValidationError("cname_target vazio ou inválido", field="cname_target")
    target = cname_target.strip().rstrip(".").lower()
    service = next(
        (name for suffix, name in _SAAS_SUFFIXES if target == suffix or target.endswith("." + suffix)),
        None,
    )
    return {
        "cname_target": target,
        "saas": service,
        "identified": service is not None,
    }


def subdomain_dns_record_profile(
    subdomain: str,
    fetcher: Callable[..., FetchResult] = FETCH,
) -> dict[str, Any]:
    """Traça o perfil de registros DNS por subdomínio (A, CNAME, MX, TXT).

    Consulta A, AAAA, CNAME, MX e TXT via DoH e classifica o perfil:
    ``cname`` (aponta para outro nome), ``direct`` (tem A/AAAA),
    ``mail`` (tem MX) ou ``empty`` (sem registros).
    """
    name = _validate_subdomain(subdomain)
    records: dict[str, list[str]] = {}
    for record_type in ("A", "AAAA", "CNAME", "MX", "TXT"):
        _, records[record_type] = _doh_status_values(name, record_type, fetcher)
    if records["CNAME"]:
        profile = "cname"
    elif records["A"] or records["AAAA"]:
        profile = "direct"
    elif records["MX"]:
        profile = "mail"
    elif records["TXT"]:
        profile = "txt-only"
    else:
        profile = "empty"
    return {
        "subdomain": name,
        "records": records,
        "present": sorted(kind for kind, values in records.items() if values),
        "profile": profile,
        "has_a": bool(records["A"]),
        "has_aaaa": bool(records["AAAA"]),
        "has_cname": bool(records["CNAME"]),
        "has_mx": bool(records["MX"]),
        "has_txt": bool(records["TXT"]),
    }


# ---------------------------------------------------------------------------
# 20 e 21. Wordlist e rótulos comuns


def subdomain_wordlist_rank(wordlist: list[str], corpus: list[str]) -> list[dict[str, Any]]:
    """Ranqueia uma wordlist por probabilidade a partir de frequência de rótulos.

    Conta quantas vezes cada palavra da wordlist aparece como rótulo no
    corpus de subdomínios fornecido e ordena por frequência (as mais
    prováveis primeiro). Palavras ausentes ficam com frequência zero.
    """
    if not isinstance(wordlist, list) or not wordlist:
        raise ValidationError("wordlist deve ser uma lista não vazia", field="wordlist")
    if len(wordlist) > _MAX_WORDLIST:
        raise ValidationError(f"wordlist excede o limite de {_MAX_WORDLIST} itens", field="wordlist")
    names = _normalize_name_list(corpus, "corpus")
    label_counts: Counter[str] = Counter()
    for name in names:
        for label in name.split("."):
            label_counts[label] += 1
    ranked = [
        {"word": str(word).strip().lower(), "count": label_counts.get(str(word).strip().lower(), 0)}
        for word in wordlist
    ]
    ranked.sort(key=lambda item: (-item["count"], item["word"]))
    total = sum(label_counts.values())
    for item in ranked:
        item["frequency"] = round(item["count"] / total, 4) if total else 0.0
    return ranked


def subdomain_common_labels(
    subdomains: list[str],
    top_n: int = 10,
    domain: str | None = None,
) -> list[dict[str, Any]]:
    """Aponta os rótulos mais comuns num corpus de subdomínios fornecido."""
    names = _normalize_name_list(subdomains, "subdomains")
    if isinstance(top_n, bool) or not isinstance(top_n, int) or not 1 <= top_n <= 100:
        raise ValidationError("top_n deve ser um inteiro entre 1 e 100", field="top_n")
    if domain is not None:
        domain = _validate_domain(domain)
    counts: Counter[str] = Counter()
    for name in names:
        for label in _labels_of(name, domain):
            counts[label] += 1
    return [
        {"label": label, "count": count}
        for label, count in counts.most_common(top_n)
    ]


# ---------------------------------------------------------------------------
# 22, 23, 24 e 25. Análise léxica dos rótulos


def subdomain_label_entropy(label: str) -> dict[str, Any]:
    """Calcula a entropia dos rótulos (indício de nomes gerados/DGA).

    Entropia de Shannon dos caracteres do rótulo (bits por caractere).
    Rótulos legíveis ficam perto de 3–4 bits/caractere; acima de ~4,0
    há indício de nome aleatório ou gerado por DGA.
    """
    if not isinstance(label, str) or not label.strip():
        raise ValidationError("label vazio ou inválido", field="label")
    text = label.strip().lower()
    if len(text) < 2:
        return {"label": text, "entropy": 0.0, "length": len(text), "suspicious": False}
    counts = Counter(text)
    entropy = -sum((count / len(text)) * math.log2(count / len(text)) for count in counts.values())
    return {
        "label": text,
        "entropy": round(entropy, 3),
        "length": len(text),
        "distinct_chars": len(counts),
        "suspicious": entropy > 4.0,
    }


def subdomain_numeric_pattern(subdomain: str, domain: str | None = None) -> dict[str, Any]:
    """Detecta padrões numéricos nos rótulos (srv01, web2).

    Classifica cada rótulo com dígitos: ``numbered`` (nome+número,
    como ``srv01``), ``version`` (``v2``, ``api2``) ou ``pure_number``.
    Devolve também a sequência numérica máxima observada.
    """
    name = _validate_subdomain(subdomain, domain)
    labels = _labels_of(name, domain)
    patterns: list[dict[str, Any]] = []
    max_number: int | None = None
    for label in labels:
        for match in _DIGITS_RE.finditer(label):
            number = int(match.group())
            max_number = number if max_number is None else max(max_number, number)
            kind = "pure_number" if match.group() == label else (
                "version" if label.startswith("v") and match.start() == 1 else "numbered")
            patterns.append({"label": label, "number": number, "kind": kind})
    return {
        "subdomain": name,
        "has_numeric": bool(patterns),
        "patterns": patterns,
        "max_number": max_number,
        "sequential_hint": bool(patterns) and max_number is not None and max_number <= 100,
    }


def subdomain_geo_hint(subdomain: str, domain: str | None = None) -> dict[str, Any]:
    """Aponta indício geográfico no rótulo (us-east, br, sao).

    Casa os rótulos com regiões de nuvem e códigos de país/cidade. O
    resultado é só um indício léxico — não prova a localização real do
    servidor.
    """
    name = _validate_subdomain(subdomain, domain)
    labels = _labels_of(name, domain)
    hints: list[dict[str, str]] = []
    for label in labels:
        for keyword, region, code in _GEO_HINTS:
            if label == keyword or label.startswith(keyword + "-") or label.endswith("-" + keyword):
                hints.append({"label": label, "region": region, "code": code})
                break
    return {
        "subdomain": name,
        "hints": hints,
        "has_geo_hint": bool(hints),
        "regions": sorted({item["region"] for item in hints}),
        "codes": sorted({item["code"] for item in hints}),
    }


def subdomain_language_detect(subdomain: str, domain: str | None = None) -> dict[str, Any]:
    """Detecta o idioma provável dos rótulos de subdomínio.

    Compara os rótulos com listas curadas de palavras em português,
    inglês e espanhol e devolve a pontuação por idioma. Sem nenhuma
    correspondência, o idioma é ``unknown``.
    """
    name = _validate_subdomain(subdomain, domain)
    labels = _labels_of(name, domain)
    scores: dict[str, int] = {}
    matches: dict[str, list[str]] = {}
    for language, words in _LANGUAGE_WORDS.items():
        found = [label for label in labels if label in words]
        if found:
            scores[language] = len(found)
            matches[language] = found
    best = max(scores, key=lambda lang: scores[lang]) if scores else "unknown"
    return {
        "subdomain": name,
        "language": best,
        "scores": scores,
        "matches": matches,
        "labels": labels,
    }


# ---------------------------------------------------------------------------
# 26, 27 e 28. Typosquat, redirects e evidências de takeover


def subdomain_typosquat_variants(subdomain: str, domain: str | None = None) -> dict[str, Any]:
    """Gera variantes typosquat de um subdomínio (nível de rótulo).

    Aplica ao primeiro rótulo: omissão de caractere, duplicação,
    transposição de adjacentes, substituição por vizinho de teclado e
    troca/inserção de hífen. Variantes iguais ao original são removidas.
    """
    name = _validate_subdomain(subdomain, domain)
    labels = _labels_of(name, domain)
    if not labels:
        raise ValidationError("subdomínio sem rótulo", field="subdomain")
    first = labels[0]
    rest = labels[1:]
    variants: set[str] = set()
    for index in range(len(first)):
        variants.add(first[:index] + first[index + 1:])  # omissão
        variants.add(first[:index] + first[index] * 2 + first[index + 1:])  # duplicação
        neighbors = _KEYBOARD_NEIGHBORS.get(first[index], "")
        for neighbor in neighbors:
            variants.add(first[:index] + neighbor + first[index + 1:])  # vizinho de teclado
        if "-" not in first:
            variants.add(first[:index] + "-" + first[index:])  # hífen
    for index in range(len(first) - 1):
        chars = list(first)
        chars[index], chars[index + 1] = chars[index + 1], chars[index]
        variants.add("".join(chars))  # transposição
    variants.discard(first)
    variants.discard("")
    variants = {item for item in variants if _LABEL_RE.fullmatch(item)}
    suffix = ("." + ".".join(rest)) if rest else ""
    base_domain = f".{domain}" if domain else ""
    full = sorted(f"{variant}{suffix}{base_domain}" for variant in variants)
    return {
        "subdomain": name,
        "label": first,
        "variants": sorted(variants),
        "full_variants": full,
        "variant_count": len(variants),
    }


def subdomain_http_redirect_map(redirects: list[dict[str, Any]]) -> dict[str, Any]:
    """Mapeia redirecionamentos entre subdomínios a partir de dados fornecidos.

    Recebe uma lista de ``{"source": ..., "target": ..., "status": ...}``
    e monta o mapa origem → destino, detectando cadeias e loops de
    redirecionamento.
    """
    if not isinstance(redirects, list):
        raise ValidationError("redirects deve ser uma lista de dicionários", field="redirects")
    mapping: dict[str, dict[str, Any]] = {}
    for item in redirects:
        if not isinstance(item, dict):
            raise ValidationError("cada redirect deve ser um dicionário", field="redirects")
        source = _entry_name(item.get("source"))
        target = _entry_name(item.get("target"))
        if not source or not target:
            raise ValidationError("redirect precisa de 'source' e 'target'", field="redirects")
        status = item.get("status")
        if status is not None and (not isinstance(status, int) or status < 300 or status >= 400):
            raise ValidationError("status de redirect deve ser um código 3xx", field="redirects")
        mapping[source] = {"target": target, "status": status}
    chains: dict[str, list[str]] = {}
    loops: list[list[str]] = []
    for source in mapping:
        chain = [source]
        seen = {source}
        current = source
        loop: list[str] | None = None
        while current in mapping:
            nxt = mapping[current]["target"]
            if nxt in seen:
                loop = chain[chain.index(nxt):] + [nxt]
                break
            seen.add(nxt)
            chain.append(nxt)
            current = nxt
        chains[source] = chain
        if loop:
            loops.append(loop)
    return {
        "map": mapping,
        "chains": chains,
        "loops": loops,
        "redirect_count": len(mapping),
        "loop_count": len(loops),
    }


def subdomain_takeover_evidence_bundle(
    subdomain: str,
    fetcher: Callable[..., FetchResult] = FETCH,
) -> dict[str, Any]:
    """Monta o pacote de evidências de takeover (CNAME, NXDOMAIN, assinatura) para relatório.

    Consolida o CNAME, a vitalidade do alvo, a assinatura de serviço e
    o score de risco num único pacote com veredito e lista de evidências.
    """
    name = _validate_subdomain(subdomain)
    risk = subdomain_takeover_risk_score(name, fetcher)
    target = risk["cname_target"]
    alive = None
    if target is not None:
        alive = subdomain_cname_target_alive(target, fetcher)
    profile = subdomain_dns_record_profile(name, fetcher)
    verdict = ("takeover provável" if risk["level"] == "alto" else
               ("suspeito" if risk["level"] == "médio" else "sem indício de takeover"))
    evidence = list(risk["evidence"])
    if alive is not None:
        evidence.append(f"alvo do CNAME: {alive['state']}")
    return {
        "subdomain": name,
        "verdict": verdict,
        "risk": risk,
        "cname_target": target,
        "target_alive": alive,
        "profile": profile,
        "evidence": evidence,
    }


# ---------------------------------------------------------------------------
# 29, 30 e 31. Mescla e cobertura de enumeração


def subdomain_enum_source_merge(sources: dict[str, list[str]]) -> dict[str, Any]:
    """Mescla resultados de enumeração de várias fontes com proveniência.

    Recebe ``{fonte: [subdomínios]}`` e devolve a lista unificada com,
    para cada subdomínio, as fontes que o encontraram.
    """
    if not isinstance(sources, dict) or not sources:
        raise ValidationError("sources deve ser um dicionário não vazio", field="sources")
    provenance: dict[str, list[str]] = {}
    for source, names in sources.items():
        if not isinstance(source, str) or not source.strip():
            raise ValidationError("cada fonte deve ter um nome não vazio", field="sources")
        for name in _normalize_name_list(names, f"sources[{source!r}]"):
            provenance.setdefault(name, []).append(source)
    merged = sorted(provenance)
    return {
        "subdomains": merged,
        "count": len(merged),
        "provenance": {name: sorted(provenance[name]) for name in merged},
        "sources": sorted(sources),
        "multi_source": sorted(name for name in merged if len(provenance[name]) > 1),
        "multi_source_count": sum(1 for name in merged if len(provenance[name]) > 1),
    }


def subdomain_enum_coverage_score(
    sources: dict[str, list[str]],
    expected_depth: int = 2,
) -> dict[str, Any]:
    """Calcula score de cobertura da enumeração (fontes × profundidade).

    Pontua até 60 pela diversidade de fontes (12 por fonte, teto de 5)
    e até 40 pela profundidade alcançada (rótulos além do domínio) e
    pelo volume de subdomínios únicos.
    """
    merged = subdomain_enum_source_merge(sources)
    if isinstance(expected_depth, bool) or not isinstance(expected_depth, int) or expected_depth < 1:
        raise ValidationError("expected_depth deve ser um inteiro >= 1", field="expected_depth")
    source_points = min(60, 12 * len(merged["sources"]))
    depths = [len(name.split(".")) - 2 for name in merged["subdomains"]]
    max_depth = max(depths) if depths else 0
    depth_points = 20 if max_depth >= expected_depth else (10 if max_depth >= 1 else 0)
    volume_points = 20 if len(merged["subdomains"]) >= 20 else (
        10 if len(merged["subdomains"]) >= 5 else (5 if merged["subdomains"] else 0))
    score = source_points + depth_points + volume_points
    return {
        "score": score,
        "grade": "alta" if score >= 80 else ("média" if score >= 50 else "baixa"),
        "source_points": source_points,
        "depth_points": depth_points,
        "volume_points": volume_points,
        "sources": merged["sources"],
        "source_count": len(merged["sources"]),
        "subdomain_count": merged["count"],
        "max_depth": max_depth,
    }


def subdomain_enum_wordlist_coverage(
    wordlist: list[str],
    found: list[str],
    domain: str | None = None,
) -> dict[str, Any]:
    """Mede a cobertura da wordlist usada contra os rótulos encontrados.

    Conta quantas palavras da wordlist aparecem como rótulo nos
    subdomínios encontrados e quais palavras não foram encontradas —
    as não encontradas podem indicar rótulos fora da wordlist.
    """
    if not isinstance(wordlist, list) or not wordlist:
        raise ValidationError("wordlist deve ser uma lista não vazia", field="wordlist")
    names = _normalize_name_list(found, "found")
    if domain is not None:
        domain = _validate_domain(domain)
    found_labels: set[str] = set()
    for name in names:
        found_labels.update(_labels_of(name, domain))
    words = [str(word).strip().lower() for word in wordlist if isinstance(word, str) and str(word).strip()]
    if not words:
        raise ValidationError("wordlist deve conter ao menos uma palavra válida", field="wordlist")
    hit = sorted({word for word in words if word in found_labels})
    missed = sorted({word for word in words if word not in found_labels})
    return {
        "wordlist_size": len(set(words)),
        "found_labels": len(found_labels),
        "hit": hit,
        "hit_count": len(hit),
        "missed": missed,
        "missed_count": len(missed),
        "coverage": round(len(hit) / len(set(words)), 3),
    }
