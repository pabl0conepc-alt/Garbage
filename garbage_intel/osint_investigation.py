"""OSINT Investigation: structured, passive investigation of one target.

This is a layer over what already exists, not a second engine:

* the cascade (domain, URL, IP, block, ASN, CNPJ, organisation) is a Sniper
  search (:mod:`garbage_intel.sniper.engine`) restricted to the curated,
  passive sources listed in :data:`MODULES`;
* e-mail and username checks are direct multi-source runs
  (:func:`garbage_intel.intel.run_query`);
* phone numbers, names (search links) and uploaded files are analysed
  locally.

Each module is independent: a source that fails, times out, has no key or is
switched off is recorded with its state and the others go on. What this
module adds on top is the investigation record (purpose, tags, notes,
timeline), one result format for every source, the state of every source,
relationship review (documented versus inferred, confirm or reject with
history), comparison between runs, map points with their uncertainty,
exports and complete deletion.
"""

from __future__ import annotations

import csv
import getpass
import hashlib
import html
import io
import json
import re
from typing import Any
from urllib.parse import quote, quote_plus

from . import intel
from .db import _connection, new_id, record_activity, utc_now
from .errors import AppError, NotFoundError, ValidationError
from .modules.intel_br_connectors import mask_cpf
from .osint_targets import TARGET_LABELS, TARGET_TYPES, detect_target
from .sniper import catalog
from .sniper import engine as sniper

MAX_TAGS = 20
MAX_NOTE = 5000
MAX_FILE_BYTES = 4 * 1024 * 1024
MAX_GRAPH_NODES = 150
DEFAULT_DEPTH = 2
DEFAULT_MAX_QUERIES = 80

# ---------------------------------------------------------------------------
# Modules and their sources. Only passive, public sources: no username
# dictionary on a domain (dns-common-names), no leaked-document datasets
# (icij-offshore), no tool that returns third-party e-mail addresses
# (theharvester). Sources that need a key or a local tool are listed and
# report "sem chave" or "ferramenta ausente" when they cannot run.

DOMAIN_SOURCES = (
    "dns-doh", "dns-hygiene", "email-posture", "rdap", "crtsh", "certspotter", "subdomain-center",
    "hackertarget-hosts", "otx-hosts", "securitytrails", "mnemonic-pdns", "tls-certificate", "web-fingerprint",
    "web-surface", "security-txt", "org-pages", "typosquat", "wayback", "phishing-lists", "urlhaus",
    "threatfox", "urlscan", "virustotal", "otx", "local-workspace",
)
IP_SOURCES = (
    "rdap", "ripestat", "cymru-asn", "rpki", "reverse-dns", "ip-geo", "ip-lists", "dnsbl", "shodan-internetdb",
    "abuseipdb", "greynoise", "otx", "virustotal", "ipinfo", "reverse-ip", "local-workspace",
)
ASN_SOURCES = ("rdap", "ripestat", "cymru-asn", "peeringdb")
COMPANY_SOURCES = (
    "br-documents", "brasilapi-cnpj", "minhareceita-cnpj", "registrobr-cnpj", "sancoes-cgu", "contratos-cgu",
    "pncp-orgao", "gleif", "ransomware-live", "sec-edgar", "wikidata-org", "opencorporates", "companieshouse",
    "opensanctions",
)
EMAIL_SOURCES = ("gravatar", "hibp-breaches")
EMAIL_DOMAIN_SOURCES = ("dns-doh", "email-posture", "rdap", "dns-hygiene")
USERNAME_SOURCES = ("username-sites", "sherlock", "maigret")
# Local analysis only: br-documents never opens a socket and the registry
# refuses any network connector that accepts CPF or phone numbers.
DOCUMENT_SOURCES = ("br-documents",)
# Known-file lookups by SHA-256 only (the file itself never leaves).
HASH_SOURCES = ("circl-hashlookup", "malwarebazaar", "virustotal", "otx", "threatfox", "local-workspace")
FILE_ANALYSERS = (
    ("Hashes MD5, SHA-1 e SHA-256", "local"), ("Hashes de similaridade TLSH e ssdeep", "local"),
    ("Metadados EXIF de imagens", "local"), ("Metadados de PDF", "local"), ("Metadados de Office (OOXML/ODF)", "local"),
    ("Identificação do formato pelo conteúdo", "local"),
)
LINK_SOURCES = (
    "DuckDuckGo", "Google", "Bing", "Querido Diário (diários municipais)", "Diário Oficial da União",
    "Portal da Transparência", "Minha Receita (CNPJ)", "BrasilAPI (CNPJ)", "Receita Federal (comprovante de CNPJ)",
    "Dados abertos CNPJ (gov.br)",
)
DEFAULT_PURPOSE = "não informada"

MODULES: dict[str, dict[str, Any]] = {
    "dominio": {"label": "Domínio e site", "types": ("domain", "url"), "mode": "cascade",
                "sources": DOMAIN_SOURCES + IP_SOURCES + ASN_SOURCES},
    "ip": {"label": "IP e infraestrutura", "types": ("ipv4", "ipv6", "cidr", "asn"), "mode": "cascade",
           "sources": IP_SOURCES + ASN_SOURCES + DOMAIN_SOURCES},
    "empresa": {"label": "Empresa e organização", "types": ("cnpj", "organization"), "mode": "cascade",
                "sources": COMPANY_SOURCES + DOMAIN_SOURCES + IP_SOURCES},
    "email": {"label": "E-mail", "types": ("email",), "mode": "direct", "sources": EMAIL_SOURCES + EMAIL_DOMAIN_SOURCES},
    "usuario": {"label": "Nome de usuário", "types": ("username",), "mode": "direct", "sources": USERNAME_SOURCES},
    "telefone": {"label": "Telefone", "types": ("phone",), "mode": "direct", "local": True, "sources": DOCUMENT_SOURCES},
    "documento": {"label": "CPF (análise local)", "types": ("cpf",), "mode": "direct", "local": True, "sources": DOCUMENT_SOURCES},
    "links": {"label": "Links de busca", "types": ("name", "organization", "cnpj"), "mode": "local", "sources": (),
              "extra_sources": [(name, "link pronto, nada é consultado") for name in LINK_SOURCES]},
    "arquivos": {"label": "Arquivos", "types": (), "mode": "upload", "sources": HASH_SOURCES,
                 "extra_sources": [(name, availability) for name, availability in FILE_ANALYSERS]},
}

SOURCE_STATES = {
    "ok": "sucesso", "empty": "sem dados", "timeout": "timeout", "rate-limited": "limite de requisições",
    "key-missing": "sem chave", "unsupported": "não suportado", "error": "erro", "pending": "em andamento",
    "network-disabled": "rede desligada", "target-contact-disabled": "contato com o alvo desligado",
    "disabled": "desativada", "module-disabled": "módulo desligado", "cancelled": "cancelada",
    "tool-missing": "ferramenta ausente",
}
RUN_STATUS = {"running": "em andamento", "completed": "concluída", "cancelled": "cancelada"}
STATUS_LABELS = {"confirmed": "confirmado", "estimated": "estimado", "unverified": "não verificado", "inferred": "inferido"}
CONFIDENCE_LABELS = {"confirmed": "confirmada", "probable": "provável", "possible": "possível",
                     "unverified": "não verificada", "contradictory": "contraditória"}
ESTIMATED_TYPES = frozenset({"geolocation", "coordinates", "phone-region", "country", "ip-geo"})
INFERRED_TYPES = frozenset({"account", "username", "site-unknown", "typosquat", "cohosted-domain", "infra-class"})
CONTACT_TYPES = frozenset({
    "published-email", "published-phone", "abuse-contact", "security-contact", "security-contact-email",
    "security-contact-url", "security-txt", "company-phone", "institutional-page", "official-profile", "gravatar",
    "breach", "account", "email-facts", "phone-facts", "search-link",
})
INFRA_PREFIXES = ("dns", "cert", "tls", "ct-", "http", "security-header", "missing-header", "cookie", "robots",
                  "sitemap", "posture", "mail-provider", "rpki", "ptr", "geolocation", "announced-prefix",
                  "origin-asn", "as-holder", "network-owner", "routing", "cloud-range", "subdomain", "dangling",
                  "page-", "csp", "technology", "open-port", "hostname", "observed-url", "snapshot", "wayback",
                  "infra-class", "canonical", "hreflang", "web-manifest", "mixed-content", "seo", "social-meta",
                  "disclosure-header", "final-url", "blocklist", "drop-listed", "tor-exit", "lists-checked")
SINGLE_VALUED = frozenset({
    "registrar", "registration-status", "expiration", "expires", "origin-asn", "as-holder", "organization",
    "trade-name", "address", "main-activity", "company-size", "share-capital", "dns-soa", "rpki", "posture-score",
    "page-title", "tls-trust", "mail-provider", "dns-wildcard", "legal-nature", "gravatar",
})
INDIVIDUAL_NATURE = re.compile(r"empres[áa]rio\s*\(?individual|microempreendedor|\bMEI\b", re.IGNORECASE)
CDN_HOLDERS = (
    ("cloudflare", "CDN (Cloudflare)"), ("akamai", "CDN (Akamai)"), ("fastly", "CDN (Fastly)"),
    ("cloudfront", "CDN (Amazon CloudFront)"), ("incapsula", "CDN (Imperva)"), ("imperva", "CDN (Imperva)"),
    ("edgecast", "CDN (Edgio)"), ("stackpath", "CDN (StackPath)"), ("bunny", "CDN (bunny.net)"),
)
CLOUD_HOLDERS = (
    ("amazon", "nuvem (AWS)"), ("aws", "nuvem (AWS)"), ("google", "nuvem (Google)"), ("microsoft", "nuvem (Microsoft Azure)"),
    ("azure", "nuvem (Microsoft Azure)"), ("oracle", "nuvem (Oracle)"), ("digitalocean", "nuvem (DigitalOcean)"),
    ("linode", "nuvem (Akamai/Linode)"), ("vultr", "nuvem (Vultr)"), ("hetzner", "hospedagem (Hetzner)"),
    ("ovh", "hospedagem (OVHcloud)"), ("locaweb", "hospedagem (Locaweb)"), ("hostinger", "hospedagem (Hostinger)"),
    ("kinghost", "hospedagem (KingHost)"), ("hostgator", "hospedagem (HostGator)"), ("godaddy", "hospedagem (GoDaddy)"),
)
ANYCAST_HINT = re.compile(r"anycast|cloudflare|google public dns|quad9|opendns", re.IGNORECASE)
SHARED_HOSTING_THRESHOLD = 10
LIMITATIONS = [
    "Coleta passiva: só fontes públicas e acessos comuns a páginas publicadas; sem varredura de portas, força bruta, "
    "transferência de zona, exploração de falhas ou contorno de login, CAPTCHA ou paywall.",
    "Fonte que falhou, sem chave ou desligada aparece com o estado; nenhum resultado é inventado.",
    "Geolocalização de IP indica a rede, com margem de erro; nunca o endereço de uma pessoa.",
    "IP compartilhado, CDN ou mesmo ASN não bastam para afirmar que dois domínios são da mesma organização.",
    "Subdomínio visto em certificado não está necessariamente ativo; DNS curinga invalida a prova por resolução.",
    "Não encontrar DKIM nos seletores comuns não prova que o domínio não usa DKIM.",
    "MX válido indica que o domínio recebe e-mail, não que a caixa exista.",
    "Presença de nome de usuário em uma plataforma é 'possível': nome igual não prova identidade.",
    "Região do DDD não é a localização do aparelho; por causa da portabilidade, a faixa não confirma a operadora.",
]


def _operator() -> str:
    try:
        return getpass.getuser()
    except (OSError, KeyError):
        return "local-operator"


def module_for(target_type: str) -> list[str]:
    return [name for name, spec in MODULES.items() if target_type in spec["types"]]


def describe(database: str) -> dict[str, Any]:
    """Target types, modules, their sources and whether each can run now."""
    status = {item["connector_id"]: item for item in intel.list_connectors(database)["items"]}
    modules = []
    for name, spec in MODULES.items():
        sources = []
        for connector_id in dict.fromkeys(spec["sources"]):
            item = status.get(connector_id)
            if item is None:
                continue
            sources.append({
                "connector_id": connector_id, "name": item.get("name", connector_id),
                "availability": item.get("availability", ""), "requires_key": bool(item.get("requires_key")),
                "network": bool(item.get("network")), "contacts_target": bool(item.get("contacts_target")),
                "key_env": _key_env(connector_id),
            })
        for extra_name, availability in spec.get("extra_sources", []):
            sources.append({"connector_id": "", "name": extra_name, "availability": availability, "requires_key": False,
                            "network": False, "contacts_target": False, "key_env": ""})
        modules.append({"id": name, "label": spec["label"], "types": list(spec["types"]), "mode": spec["mode"], "sources": sources})
    return {"types": [{"id": kind, "label": TARGET_LABELS[kind]} for kind in TARGET_TYPES], "modules": modules,
            "limitations": LIMITATIONS, "source_states": SOURCE_STATES, "status_labels": STATUS_LABELS,
            "confidence_labels": CONFIDENCE_LABELS, "defaults": {"max_depth": DEFAULT_DEPTH, "max_queries": DEFAULT_MAX_QUERIES}}


def _key_env(connector_id: str) -> str:
    from .intel_keys import env_var_names

    connector = next((item for item in intel.connectors() if item.connector_id == connector_id), None)
    if connector is None or not connector.key_id:
        return ""
    try:
        return env_var_names(connector.key_id)[-1]
    except Exception:  # noqa: BLE001 - unknown provider
        return ""


# ---------------------------------------------------------------------------
# Create, run, rerun


def _clean_tags(tags: object) -> list[str]:
    if tags in (None, ""):
        return []
    if not isinstance(tags, list) or not all(isinstance(item, str) for item in tags):
        raise ValidationError("etiquetas devem ser uma lista de textos")
    clean = []
    for item in tags:
        text = " ".join(item.split())[:40]
        if text and text.lower() not in {tag.lower() for tag in clean}:
            clean.append(text)
    if len(clean) > MAX_TAGS:
        raise ValidationError(f"no máximo {MAX_TAGS} etiquetas")
    return clean


def _options(payload: object) -> dict[str, Any]:
    payload = payload or {}
    if not isinstance(payload, dict):
        raise ValidationError("options deve ser um objeto")
    options = {"max_depth": DEFAULT_DEPTH, "max_queries": DEFAULT_MAX_QUERIES, "use_cache": True}
    if "max_depth" in payload:
        value = payload["max_depth"]
        if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 3:
            raise ValidationError("max_depth deve ser um inteiro de 0 a 3")
        options["max_depth"] = value
    if "max_queries" in payload:
        value = payload["max_queries"]
        if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 300:
            raise ValidationError("max_queries deve ser um inteiro de 1 a 300")
        options["max_queries"] = value
    if "use_cache" in payload:
        if not isinstance(payload["use_cache"], bool):
            raise ValidationError("use_cache deve ser verdadeiro ou falso")
        options["use_cache"] = payload["use_cache"]
    unknown = set(payload) - set(options)
    if unknown:
        raise ValidationError(f"opções desconhecidas: {', '.join(sorted(unknown))}")
    return options


def create(database: str, *, target: object, target_type: object = None, purpose: object = None, legal_basis: object = "",
           title: object = "", tags: object = None, investigation_id: object = None, options: object = None,
           wait: bool = False) -> dict[str, Any]:
    detected = detect_target(target, target_type)
    if detected["type"] == "ambiguous":
        raise ValidationError(" ".join(detected["warnings"]) or "tipo ambíguo: escolha o tipo antes de consultar")
    if purpose in (None, ""):
        purpose = DEFAULT_PURPOSE
    if not isinstance(purpose, str):
        raise ValidationError("finalidade deve ser texto")
    if not purpose.strip():
        purpose = DEFAULT_PURPOSE
    if not isinstance(legal_basis, str) or not isinstance(title, str):
        raise ValidationError("base legal e título devem ser textos")
    clean_tags = _clean_tags(tags)
    settings = _options(options)
    case_id = investigation_id if isinstance(investigation_id, str) and investigation_id else None
    osint_id = new_id()
    now = utc_now()
    who = _operator()
    with _connection(database) as connection:
        if case_id and connection.execute("SELECT 1 FROM investigations WHERE id = ?", (case_id,)).fetchone() is None:
            raise NotFoundError(f"investigation not found: {case_id}")
        connection.execute(
            """INSERT INTO osint_investigations
               (id, title, target_type, target_value, scope, purpose, legal_basis, requested_by, investigation_id,
                options_json, tags_json, created_at, updated_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (osint_id, (title.strip() or f"{TARGET_LABELS[detected['type']]}: {detected['value']}")[:200],
             detected["type"], detected["value"], detected["scope"], purpose.strip()[:2000], legal_basis.strip()[:500],
             who, case_id, json.dumps(settings, sort_keys=True), json.dumps(clean_tags, ensure_ascii=False), now, now),
        )
        record_activity(connection, action="osint-create", target_type="osint_investigation", target_id=osint_id,
                        investigation_id=case_id, actor=who,
                        summary=f"OSINT investigation created ({detected['type']}); purpose recorded")
    start_run(database, osint_id, wait=wait)
    return get(database, osint_id)


def _row(connection: Any, osint_id: str) -> dict[str, Any]:
    row = connection.execute("SELECT * FROM osint_investigations WHERE id = ?", (osint_id,)).fetchone()
    if row is None:
        raise NotFoundError(f"OSINT investigation not found: {osint_id}")
    item = dict(row)
    item["options"] = json.loads(item.pop("options_json") or "{}")
    item["tags"] = json.loads(item.pop("tags_json") or "[]")
    return item


def start_run(database: str, osint_id: str, *, wait: bool = False, use_cache: bool | None = None) -> dict[str, Any]:
    """Run every module for the target once more. Modules are independent."""
    with _connection(database) as connection:
        record = _row(connection, osint_id)
        running = connection.execute(
            "SELECT 1 FROM osint_runs WHERE osint_id = ? AND status = 'running'", (osint_id,)).fetchone()
        number = (connection.execute("SELECT MAX(run_number) FROM osint_runs WHERE osint_id = ?", (osint_id,)).fetchone()[0] or 0) + 1
    if running and _refresh_status(database, osint_id) == "running":
        raise ValidationError("já existe uma execução em andamento; aguarde ou cancele")
    options = dict(record["options"])
    if use_cache is not None:
        options["use_cache"] = bool(use_cache)
    kind, value = record["target_type"], record["target_value"]
    local = _local_findings(kind, value)
    run_id = new_id()
    with _connection(database) as connection:
        connection.execute(
            """INSERT INTO osint_runs (id, osint_id, run_number, local_json, status, started_at)
               VALUES (?, ?, ?, ?, 'running', ?)""",
            (run_id, osint_id, number, json.dumps(local, ensure_ascii=False), utc_now()),
        )
        record_activity(connection, action="osint-run", target_type="osint_investigation", target_id=osint_id,
                        investigation_id=record["investigation_id"], actor=_operator(),
                        summary=f"OSINT run {number} started" + ("" if options.get("use_cache", True) else " (sem cache)"))
    errors: list[str] = []
    search_id = ""
    intel_runs: list[dict[str, str]] = []
    for module in module_for(kind):
        spec = MODULES[module]
        if record["scope"] != "full" and not spec.get("local"):
            continue
        try:
            if spec["mode"] == "cascade":
                search = sniper.start_search(
                    database, value=intel.query_form(kind, value) if kind != "url" else value, query_type=kind,
                    purpose=record["purpose"], legal_basis=record["legal_basis"], requested_by=record["requested_by"],
                    investigation_id=record["investigation_id"],
                    options={"connectors": list(dict.fromkeys(spec["sources"])), "max_depth": options["max_depth"],
                             "max_queries": options["max_queries"], "scope_lock": True, "use_cache": options.get("use_cache", True),
                             "min_relevance": 0.5},
                    wait=wait,
                )
                search_id = search["id"]
            elif spec["mode"] == "direct":
                intel_runs += _direct(database, module, kind, value, record["investigation_id"], options, wait)
        except AppError as exc:
            # One module failing never stops the others.
            errors.append(f"{spec['label']}: {exc}")
    with _connection(database) as connection:
        connection.execute(
            "UPDATE osint_runs SET sniper_search_id = ?, intel_runs_json = ?, local_json = ? WHERE id = ?",
            (search_id, json.dumps(intel_runs), json.dumps(local + [_error_finding(item) for item in errors], ensure_ascii=False), run_id),
        )
        connection.execute("UPDATE osint_investigations SET updated_at = ? WHERE id = ?", (utc_now(), osint_id))
    _refresh_status(database, osint_id)
    return get(database, osint_id)


def _direct(database: str, module: str, kind: str, value: str, case_id: str | None, options: dict[str, Any],
            wait: bool) -> list[dict[str, str]]:
    runs = []
    plans: list[tuple[str, str, tuple[str, ...]]] = []
    if module == "email":
        plans.append(("email", value, EMAIL_SOURCES))
        plans.append(("domain", value.rsplit("@", 1)[1], EMAIL_DOMAIN_SOURCES))
    elif module == "usuario":
        plans.append(("username", value, USERNAME_SOURCES))
    elif module == "telefone":
        plans.append((kind, value, DOCUMENT_SOURCES))
    elif module == "documento":
        plans.append((kind, f"{value[:3]}.{value[3:6]}.{value[6:9]}-{value[9:]}", DOCUMENT_SOURCES))
    for query_type, query_value, sources in plans:
        run = intel.run_query(database, value=intel.query_form(query_type, query_value), query_type=query_type,
                              connector_ids=list(sources), investigation_id=case_id, wait=wait,
                              use_cache=options.get("use_cache", True))
        runs.append({"id": run["id"], "type": query_type, "value": query_value, "module": module})
    return runs


def _error_finding(message: str) -> dict[str, Any]:
    return {"type": "module-error", "value": message[:300], "source": "GARBAGE", "connector_id": "local",
            "status": "unverified", "confidence": "unverified", "details": {}}


# ---------------------------------------------------------------------------
# Local analysis (phone, e-mail facts, search links)


def search_links(kind: str, value: str) -> list[dict[str, str]]:
    """Ready-made links the analyst opens. Nothing is fetched by GARBAGE."""
    phrase = f'"{value}"'
    links = [
        ("Buscador", "DuckDuckGo", f"https://duckduckgo.com/?q={quote_plus(phrase)}"),
        ("Buscador", "Google", f"https://www.google.com/search?q={quote_plus(phrase)}"),
        ("Buscador", "Bing", f"https://www.bing.com/search?q={quote_plus(phrase)}"),
        ("Diário oficial", "Querido Diário (diários municipais)", f"https://queridodiario.ok.org.br/pesquisa?termo={quote_plus(phrase)}"),
        ("Diário oficial", "Diário Oficial da União", f"https://www.in.gov.br/consulta/-/buscar/dou?q={quote_plus(phrase)}"),
        ("Dados abertos", "Portal da Transparência", f"https://portaldatransparencia.gov.br/busca?termo={quote_plus(value)}"),
    ]
    if kind == "cnpj":
        digits = value
        links += [
            ("Dados abertos de CNPJ", "Minha Receita (JSON)", f"https://minhareceita.org/{quote(digits)}"),
            ("Dados abertos de CNPJ", "BrasilAPI (JSON)", f"https://brasilapi.com.br/api/cnpj/v1/{quote(digits)}"),
            ("Dados abertos de CNPJ", "Receita Federal (comprovante, com CAPTCHA feito por você)",
             "https://solucoes.receita.fazenda.gov.br/servicos/cnpjreva/cnpjreva_solicitacao.asp"),
        ]
    else:
        links.append(("Dados abertos de CNPJ", "Dados abertos CNPJ (gov.br)",
                      "https://dados.gov.br/dados/conjuntos-dados/cadastro-nacional-da-pessoa-juridica---cnpj"))
    return [{"group": group, "label": label, "url": url} for group, label, url in links]


def _local_findings(kind: str, value: str) -> list[dict[str, Any]]:
    detected = detect_target(value, kind)
    findings: list[dict[str, Any]] = []

    def add(result_type: str, item_value: str, details: dict[str, Any], status: str = "confirmed", confidence: str = "confirmed") -> None:
        findings.append({"type": result_type, "value": item_value, "source": "análise local (GARBAGE)", "connector_id": "local",
                         "status": status, "confidence": confidence, "details": details})

    if kind == "email":
        facts = detected["facts"]
        add("email-facts", f"sintaxe válida · domínio {facts['class']}" + (" · caixa genérica" if facts["generic"] else ""), facts)
    elif kind == "phone":
        facts = detected["facts"]
        add("phone-facts", facts.get("formatted") or facts.get("e164", value), facts)
        if facts.get("region"):
            add("phone-region", f"DDD {facts['ddd']} · {facts['region']} ({facts['state']})",
                {"meaning": "Região onde o número foi emitido, não onde o aparelho está."}, status="estimated", confidence="probable")
        if facts.get("service"):
            add("phone-service", facts["service"], {"meaning": facts.get("service_meaning", "")})
    if kind in ("name", "organization", "cnpj"):
        for link in search_links(kind, value):
            add("search-link", link["url"], {"group": link["group"], "label": link["label"],
                                              "meaning": "Link pronto; GARBAGE não abriu a página."},
                status="unverified", confidence="unverified")
    if detected.get("local_only") and detected.get("category"):
        add("local-only", detected.get("category", "local"), {"meaning": " ".join(detected["warnings"])})
    for warning in detected.get("warnings", []):
        add("notice", warning, {}, status="unverified", confidence="unverified")
    return findings


# ---------------------------------------------------------------------------
# Status of the latest run


def _run_states(database: str, run: dict[str, Any]) -> tuple[str, list[dict[str, Any]], dict[str, Any] | None]:
    """(status, intel runs with their results, sniper search) for one OSINT run."""
    search = None
    states = []
    if run["sniper_search_id"]:
        try:
            search = sniper.get_search(database, run["sniper_search_id"])
            states.append(search["status"])
        except NotFoundError:
            states.append("expired")
    direct = []
    for item in json.loads(run["intel_runs_json"] or "[]"):
        try:
            detail = intel.get_run(database, item["id"])
            direct.append({**item, "run": detail})
            states.append(detail["status"])
        except NotFoundError:
            states.append("expired")
    if "running" in states:
        return "running", direct, search
    if states and all(state == "cancelled" for state in states):
        return "cancelled", direct, search
    return "completed", direct, search


def _refresh_status(database: str, osint_id: str) -> str:
    with _connection(database) as connection:
        row = connection.execute(
            "SELECT * FROM osint_runs WHERE osint_id = ? ORDER BY run_number DESC LIMIT 1", (osint_id,)).fetchone()
    if row is None:
        return "none"
    run = dict(row)
    if run["status"] != "running":
        return run["status"]
    status, direct, search = _run_states(database, run)
    if status == "running":
        return status
    results = _normalize(run, direct, search)
    snapshot = sorted({f"{item['subject']}|{item['type']}|{item['value'].lower()}" for item in results})
    with _connection(database) as connection:
        connection.execute(
            "UPDATE osint_runs SET status = ?, finished_at = ?, snapshot_json = ? WHERE id = ? AND status = 'running'",
            (status, utc_now(), json.dumps(snapshot, ensure_ascii=False), run["id"]))
    return status


# ---------------------------------------------------------------------------
# Normalisation


def _tab(result_type: str, category: str) -> str:
    if result_type in CONTACT_TYPES:
        return "contacts"
    if result_type.startswith(INFRA_PREFIXES) or category in ("infrastructure", "ip-asn", "email-domain", "archive"):
        return "infrastructure"
    return "overview"


def _status(result_type: str, confidence: str, connector_id: str) -> str:
    if result_type in ESTIMATED_TYPES:
        return "estimated"
    if result_type in INFERRED_TYPES or connector_id in USERNAME_SOURCES or confidence == "possible":
        return "inferred"
    if confidence == "confirmed":
        return "confirmed"
    return "unverified"


def _mask(text: str) -> str:
    return mask_cpf(text)


def _details(data: dict[str, Any], connector_id: str) -> dict[str, Any]:
    if connector_id == "hibp":
        # Only the breach name (the value) and date are kept.
        return {"breach_date": data.get("breach_date", "")}
    out: dict[str, Any] = {}
    for key, item in list(data.items())[:30]:
        if isinstance(item, (str, int, float, bool)) or item is None:
            out[key] = _mask(item) if isinstance(item, str) else item
        elif isinstance(item, list):
            out[key] = [_mask(str(entry))[:300] for entry in item[:20]]
        elif isinstance(item, dict):
            out[key] = {str(k)[:60]: _mask(str(v))[:300] for k, v in list(item.items())[:20]}
    return out


def _normalize(run: dict[str, Any], direct: list[dict[str, Any]], search: dict[str, Any] | None) -> list[dict[str, Any]]:
    """One format for every result; duplicates merged keeping every source and date."""
    names = {item.connector_id: item.name for item in intel.connectors()}
    merged: dict[str, dict[str, Any]] = {}
    # The CPF the analyst typed is shown as typed; any other CPF a source
    # mentions stays masked.
    own = run.get("target_value", "") if run.get("target_type") == "cpf" else ""
    own_forms = [own, f"{own[:3]}.{own[3:6]}.{own[6:9]}-{own[9:]}"] if own else []

    def mask(text: str) -> str:
        if not own_forms:
            return _mask(text)
        for index, form in enumerate(own_forms):
            text = text.replace(form, f"\x00{index}\x00")
        text = _mask(text)
        for index, form in enumerate(own_forms):
            text = text.replace(f"\x00{index}\x00", form)
        return text

    def add(subject: str, result_type: str, value: str, connector_id: str, source_url: str, collected_at: str,
            confidence: str, cached: bool, data: dict[str, Any], status: str | None = None, category: str = "") -> None:
        value = mask(str(value or ""))[:2000]
        if not value and not result_type:
            return
        key = hashlib.sha256(f"{subject}|{result_type}|{value.lower()}".encode("utf-8")).hexdigest()[:20]
        entry = merged.get(key)
        source = {"connector_id": connector_id, "source": names.get(connector_id, connector_id if connector_id != "local" else "análise local (GARBAGE)"),
                  "url": source_url, "collected_at": collected_at, "cached": cached}
        if entry is None:
            merged[key] = {
                "id": key, "subject": subject, "type": result_type, "value": value,
                "tab": _tab(result_type, category or catalog.category_of(connector_id)),
                "status": status or _status(result_type, confidence, connector_id), "confidence": confidence,
                "sources": [source], "collected_at": collected_at, "details": _details(data, connector_id),
            }
            return
        if not any(item["connector_id"] == connector_id and item["url"] == source_url for item in entry["sources"]):
            entry["sources"].append(source)
        entry["collected_at"] = max(entry["collected_at"], collected_at)
        order = ("unverified", "possible", "probable", "confirmed")
        if confidence in order and entry["confidence"] in order and order.index(confidence) > order.index(entry["confidence"]):
            entry["confidence"] = confidence
            entry["status"] = status or _status(result_type, confidence, connector_id)
        if confidence == "contradictory":
            entry["confidence"] = "contradictory"

    root = f"{run.get('target_type', '')}:{run.get('target_value', '')}"
    for item in json.loads(run["local_json"] or "[]"):
        add(root, item["type"], item["value"], "local", "", run["started_at"], item["confidence"], False,
            item.get("details") or {}, item["status"], category="overview")
    if search:
        for finding in search["findings"]:
            subject = f"{finding['node_type']}:{finding['node_value']}"
            add(subject, finding["result_type"], finding["value"], finding["connector_id"], finding["source_url"],
                finding["collected_at"], finding["confidence"], bool(finding["cached"]), {}, category=finding["category"])
    for item in direct:
        subject = f"{item['type']}:{item['value']}"
        for result in item["run"]["results"]:
            if result["status"] != "ok":
                continue
            connector_id = result["connector_id"]
            confidence = catalog.base_confidence(connector_id, result["result_type"], result.get("data") or {})
            add(subject, result["result_type"], result["value"], connector_id, result.get("source_url") or "",
                result.get("fetched_at") or "", confidence, bool(result.get("cached")), result.get("data") or {})
    return list(merged.values())


def _derived(results: list[dict[str, Any]], raw: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    """Infrastructure classes and company flags computed from the results."""
    derived: list[dict[str, Any]] = []
    holders: dict[str, list[dict[str, Any]]] = {}
    for item in results:
        if item["type"] in ("origin-asn", "as-holder", "network-owner", "cloud-range", "technology"):
            text = f"{item['value']} {json.dumps(raw.get(item['id'], {}), ensure_ascii=False)}".lower()
            holders.setdefault(item["subject"], []).append({"text": text, "item": item})
    for subject, entries in holders.items():
        labels: dict[str, list[str]] = {}
        for entry in entries:
            for needle, label in CDN_HOLDERS + CLOUD_HOLDERS:
                if needle in entry["text"]:
                    labels.setdefault(label, []).append(f"{entry['item']['type']}: {entry['item']['value']}")
            if ANYCAST_HINT.search(entry["text"]):
                labels.setdefault("anycast provável", []).append(f"{entry['item']['type']}: {entry['item']['value']}")
        for label, evidence in labels.items():
            derived.append({"subject": subject, "type": "infra-class", "value": label, "evidence": evidence[:5]})
    cohosted: dict[str, int] = {}
    for item in results:
        if item["type"] == "cohosted-domain":
            cohosted[item["subject"]] = cohosted.get(item["subject"], 0) + 1
    for subject, count in cohosted.items():
        if count >= SHARED_HOSTING_THRESHOLD:
            derived.append({"subject": subject, "type": "infra-class", "value": "hospedagem compartilhada provável",
                            "evidence": [f"{count} domínios no mesmo IP"]})
    return derived


def _company_flags(results: list[dict[str, Any]]) -> tuple[set[str], list[dict[str, Any]]]:
    """Subjects that are individual entrepreneurs, and address divergences."""
    individual = {item["subject"] for item in results
                  if item["type"] in ("legal-nature", "company-size", "tax-regime") and INDIVIDUAL_NATURE.search(item["value"])}
    addresses: dict[str, list[dict[str, Any]]] = {}
    for item in results:
        if item["type"] == "address":
            addresses.setdefault(item["subject"], []).append(item)
    divergences = []
    for subject, items in addresses.items():
        normalized = {re.sub(r"\W+", " ", item["value"].lower()).strip() for item in items}
        if len(normalized) > 1:
            divergences.append({"subject": subject, "values": [
                {"value": item["value"], "sources": [source["source"] for source in item["sources"]],
                 "collected_at": item["collected_at"]} for item in items
            ], "meaning": "Fontes diferentes publicam endereços diferentes; nenhum foi escolhido."})
    return individual, divergences


# ---------------------------------------------------------------------------
# Relationships

DOCUMENTED_RELATIONS = frozenset({
    "resolves-to", "a", "aaaa", "mx", "ns", "cname", "dns-a", "dns-aaaa", "dns-mx", "dns-ns", "dns-cname",
    "ct-name", "cert-san", "subdomain", "origin-asn", "asn", "announced-prefix", "website", "official-website",
    "company-domain", "registrant", "ptr", "network",
})


def relation_key(edge: dict[str, Any]) -> str:
    text = f"{edge['source_type']}:{edge['source_value']}|{edge['relation']}|{edge['target_type']}:{edge['target_value']}"
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:24]


def _relationships(database: str, osint_id: str, search: dict[str, Any] | None) -> list[dict[str, Any]]:
    names = {item.connector_id: item.name for item in intel.connectors()}
    with _connection(database) as connection:
        reviews = {row["relation_key"]: dict(row) for row in connection.execute(
            "SELECT * FROM osint_relation_reviews WHERE osint_id = ?", (osint_id,))}
        history: dict[str, list[dict[str, Any]]] = {}
        for row in connection.execute(
            "SELECT relation_key, from_decision, to_decision, note, actor, at FROM osint_relation_history WHERE osint_id = ? ORDER BY id",
            (osint_id,)):
            history.setdefault(row["relation_key"], []).append(dict(row))
    evidence: dict[tuple[str, str, str], list[str]] = {}
    for finding in (search or {}).get("findings", []):
        for related in finding.get("related_indicators") or []:
            evidence.setdefault((f"{finding['node_type']}:{finding['node_value']}", related, finding["connector_id"]), []).append(
                f"{finding['result_type']}: {_mask(finding['value'])[:200]}")
    relations = []
    for edge in (search or {}).get("edges", []):
        key = relation_key(edge)
        inferred = edge["connector_id"] in catalog.HEURISTIC_SOURCES or edge["relation"] not in DOCUMENTED_RELATIONS
        review = reviews.get(key)
        relations.append({
            "key": key,
            "source": f"{edge['source_type']}:{edge['source_value']}",
            "target": f"{edge['target_type']}:{edge['target_value']}",
            "relation": edge["relation"],
            "kind": "inferida" if inferred else "documentada",
            "evidence": evidence.get((f"{edge['source_type']}:{edge['source_value']}", f"{edge['target_type']}:{edge['target_value']}", edge["connector_id"]), [])[:5],
            "source_name": names.get(edge["connector_id"], edge["connector_id"]),
            "connector_id": edge["connector_id"],
            "collected_at": edge["collected_at"],
            "confidence": edge["confidence"],
            "decision": review["decision"] if review else ("pendente" if inferred else "documentada"),
            "decision_note": review["note"] if review else "",
            "history": history.get(key, []),
        })
    return relations


def review_relation(database: str, osint_id: str, key: object, decision: object, note: object = "") -> dict[str, Any]:
    if not isinstance(key, str) or not re.fullmatch(r"[0-9a-f]{24}", key):
        raise ValidationError("chave de relação inválida")
    if decision not in ("confirmada", "rejeitada", "pendente"):
        raise ValidationError("decisão deve ser confirmada, rejeitada ou pendente")
    if not isinstance(note, str):
        raise ValidationError("nota deve ser texto")
    who = _operator()
    with _connection(database) as connection:
        _row(connection, osint_id)
        previous = connection.execute(
            "SELECT decision FROM osint_relation_reviews WHERE osint_id = ? AND relation_key = ?", (osint_id, key)).fetchone()
        old = previous["decision"] if previous else "pendente"
        connection.execute(
            """INSERT INTO osint_relation_reviews (osint_id, relation_key, decision, note, actor, decided_at)
               VALUES (?, ?, ?, ?, ?, ?)
               ON CONFLICT(osint_id, relation_key) DO UPDATE SET decision = excluded.decision, note = excluded.note,
                   actor = excluded.actor, decided_at = excluded.decided_at""",
            (osint_id, key, decision, note.strip()[:1000], who, utc_now()))
        connection.execute(
            """INSERT INTO osint_relation_history (osint_id, relation_key, from_decision, to_decision, note, actor, at)
               VALUES (?, ?, ?, ?, ?, ?, ?)""", (osint_id, key, old, decision, note.strip()[:1000], who, utc_now()))
        record_activity(connection, action="osint-relation", target_type="osint_investigation", target_id=osint_id,
                        actor=who, summary=f"Relation {key[:8]} {old} -> {decision}")
    return {"key": key, "decision": decision, "previous": old}


# ---------------------------------------------------------------------------
# Read


def _map_points(results: list[dict[str, Any]], raw: dict[str, dict[str, Any]], individual: set[str]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    points, excluded = [], []
    for item in results:
        data = raw.get(item["id"]) or item["details"]
        if item["type"] == "geolocation" and data.get("latitude") is not None:
            points.append({"kind": "infraestrutura", "label": f"{item['subject']} · {item['value']}",
                           "lat": data.get("latitude"), "lon": data.get("longitude"),
                           "radius_km": data.get("radius_km", 1000), "accuracy": data.get("accuracy", "país"),
                           "source": item["sources"][0]["source"], "collected_at": item["collected_at"]})
        elif item["type"] == "coordinates":
            if item["subject"] in individual:
                excluded.append({"label": item["subject"], "reason": "empresário individual ou MEI: o endereço pode ser residencial e não é marcado no mapa"})
                continue
            match = re.match(r"\s*(-?\d+(?:\.\d+)?)\s*,\s*(-?\d+(?:\.\d+)?)", item["value"])
            if match:
                points.append({"kind": "endereço comercial", "label": item["subject"], "lat": float(match.group(1)),
                               "lon": float(match.group(2)), "radius_km": data.get("radius_km", 2), "accuracy": data.get("precision", "CEP"),
                               "source": item["sources"][0]["source"], "collected_at": item["collected_at"]})
    return points, excluded


def _graph(relations: list[dict[str, Any]], root: str) -> dict[str, Any]:
    nodes: dict[str, dict[str, Any]] = {root: {"id": root, "type": root.split(":", 1)[0], "label": root.split(":", 1)[1], "root": True}}
    edges = []
    for relation in relations:
        if relation["decision"] == "rejeitada":
            continue
        for end in (relation["source"], relation["target"]):
            if end not in nodes and len(nodes) < MAX_GRAPH_NODES:
                nodes[end] = {"id": end, "type": end.split(":", 1)[0], "label": end.split(":", 1)[1], "root": False}
        if relation["source"] in nodes and relation["target"] in nodes:
            edges.append({"source": relation["source"], "target": relation["target"], "relation": relation["relation"],
                          "kind": relation["kind"], "key": relation["key"], "evidence": relation["evidence"],
                          "source_name": relation["source_name"], "collected_at": relation["collected_at"]})
    return {"nodes": list(nodes.values()), "edges": edges, "truncated": len(nodes) >= MAX_GRAPH_NODES, "limit": MAX_GRAPH_NODES}


def _sources(direct: list[dict[str, Any]], search: dict[str, Any] | None, database: str) -> list[dict[str, Any]]:
    names = {item.connector_id: item.name for item in intel.connectors()}
    rows = []
    labels = {item["id"]: f"{item['type']}:{item['value']}" for item in direct}
    if search:
        labels.update({node["run_id"]: f"{node['indicator_type']}:{node['value']}" for node in search["nodes"] if node.get("run_id")})
    if not labels:
        return rows
    with _connection(database) as connection:
        found = connection.execute(
            f"""SELECT run_id, connector_id, MIN(status) AS status, MAX(error) AS error, MAX(cached) AS cached,
                       MAX(elapsed_ms) AS elapsed_ms, SUM(CASE WHEN value <> '' OR result_type <> '' THEN 1 ELSE 0 END) AS count
                FROM intel_results WHERE run_id IN ({','.join('?' for _ in labels)})
                GROUP BY run_id, connector_id ORDER BY connector_id""", list(labels)).fetchall()
    for source in found:
        rows.append({
            "connector_id": source["connector_id"], "source": names.get(source["connector_id"], source["connector_id"]),
            "indicator": labels[source["run_id"]], "status": source["status"],
            "state": SOURCE_STATES.get(source["status"], source["status"]),
            "error": (source["error"] or "")[:300], "cached": bool(source["cached"]), "count": source["count"] or 0,
            "elapsed_ms": source["elapsed_ms"] or 0, "not_found": source["status"] == "empty",
            "failed": source["status"] in ("error", "timeout", "rate-limited"),
        })
    return rows


def _diff(database: str, osint_id: str) -> dict[str, Any] | None:
    with _connection(database) as connection:
        rows = [dict(row) for row in connection.execute(
            """SELECT run_number, snapshot_json, finished_at FROM osint_runs
               WHERE osint_id = ? AND status <> 'running' AND snapshot_json <> '' ORDER BY run_number DESC LIMIT 2""",
            (osint_id,))]
    if len(rows) < 2:
        return None
    new, old = set(json.loads(rows[0]["snapshot_json"])), set(json.loads(rows[1]["snapshot_json"]))
    added, removed = sorted(new - old), sorted(old - new)

    def split(item: str) -> tuple[str, str, str]:
        subject, rest = item.split("|", 1)
        kind, value = rest.split("|", 1)
        return subject, kind, value

    changed = []
    by_key_new: dict[tuple[str, str], list[str]] = {}
    by_key_old: dict[tuple[str, str], list[str]] = {}
    for item in added:
        subject, kind, value = split(item)
        by_key_new.setdefault((subject, kind), []).append(value)
    for item in removed:
        subject, kind, value = split(item)
        by_key_old.setdefault((subject, kind), []).append(value)
    for key in set(by_key_new) & set(by_key_old):
        if key[1] in SINGLE_VALUED:
            changed.append({"subject": key[0], "type": key[1], "before": by_key_old[key], "after": by_key_new[key]})
            added = [item for item in added if split(item)[:2] != key]
            removed = [item for item in removed if split(item)[:2] != key]
    return {"from_run": rows[1]["run_number"], "to_run": rows[0]["run_number"],
            "added": [dict(zip(("subject", "type", "value"), split(item), strict=True)) for item in added][:500],
            "removed": [dict(zip(("subject", "type", "value"), split(item), strict=True)) for item in removed][:500],
            "changed": changed[:200]}


def _timeline(database: str, osint_id: str, record: dict[str, Any]) -> list[dict[str, Any]]:
    events = [{"at": record["created_at"], "kind": "criação", "text": "Investigação criada; finalidade registrada"}]
    with _connection(database) as connection:
        for row in connection.execute("SELECT run_number, status, started_at, finished_at FROM osint_runs WHERE osint_id = ?", (osint_id,)):
            events.append({"at": row["started_at"], "kind": "execução", "text": f"Execução {row['run_number']} iniciada"})
            if row["finished_at"]:
                events.append({"at": row["finished_at"], "kind": "execução",
                               "text": f"Execução {row['run_number']}: {RUN_STATUS.get(row['status'], row['status'])}"})
        for row in connection.execute("SELECT body, author, created_at FROM osint_notes WHERE osint_id = ?", (osint_id,)):
            events.append({"at": row["created_at"], "kind": "nota", "text": row["body"][:300], "actor": row["author"]})
        for row in connection.execute("SELECT relation_key, from_decision, to_decision, note, actor, at FROM osint_relation_history WHERE osint_id = ?", (osint_id,)):
            events.append({"at": row["at"], "kind": "relação", "actor": row["actor"],
                           "text": f"Relação {row['relation_key'][:8]}: {row['from_decision']} → {row['to_decision']}" + (f" ({row['note'][:120]})" if row["note"] else "")})
        for row in connection.execute("SELECT filename, sha256, created_at FROM osint_files WHERE osint_id = ?", (osint_id,)):
            events.append({"at": row["created_at"], "kind": "arquivo", "text": f"Arquivo {row['filename']} ({row['sha256'][:12]}…)"})
    return sorted(events, key=lambda item: item["at"])


def get(database: str, osint_id: str) -> dict[str, Any]:
    _refresh_status(database, osint_id)
    with _connection(database) as connection:
        record = _row(connection, osint_id)
        runs = [dict(row) for row in connection.execute(
            "SELECT id, run_number, sniper_search_id, intel_runs_json, local_json, status, started_at, finished_at FROM osint_runs WHERE osint_id = ? ORDER BY run_number DESC",
            (osint_id,))]
        notes = [dict(row) for row in connection.execute(
            "SELECT id, body, author, created_at FROM osint_notes WHERE osint_id = ? ORDER BY created_at DESC", (osint_id,))]
        files = [dict(row) for row in connection.execute(
            "SELECT id, filename, size, md5, sha1, sha256, format, metadata_json, created_at FROM osint_files WHERE osint_id = ? ORDER BY created_at DESC",
            (osint_id,))]
    names = {connector.connector_id: connector.name for connector in intel.connectors()}
    for item in files:
        item["metadata"] = json.loads(item.pop("metadata_json") or "{}")
        lookup_id = item["metadata"].pop("_garbage_hash_lookup", None)
        if lookup_id:
            try:
                run = intel.get_run(database, lookup_id)
            except NotFoundError:
                continue
            item["lookup"] = {
                "status": run["status"],
                "sources": [{"source": names.get(row["connector_id"], row["connector_id"]),
                             "state": SOURCE_STATES.get(row["status"], row["status"])} for row in run["sources"]],
                "results": [{"type": row["result_type"], "value": _mask(str(row["value"]))[:300],
                             "source": names.get(row["connector_id"], row["connector_id"]), "url": row.get("source_url") or ""}
                            for row in run["results"] if row["status"] == "ok"][:100],
            }
    latest = runs[0] if runs else None
    results: list[dict[str, Any]] = []
    sources: list[dict[str, Any]] = []
    relations: list[dict[str, Any]] = []
    search = None
    progress = {}
    if latest:
        _, direct, search = _run_states(database, latest)
        latest_full = {**latest, "target_type": record["target_type"], "target_value": record["target_value"]}
        results = _normalize(latest_full, direct, search)
        raw = _raw_data(database, search, results)
        individual, divergences = _company_flags(results)
        for derived in _derived(results, raw):
            results.append({
                "id": hashlib.sha256(f"{derived['subject']}|infra-class|{derived['value']}".encode()).hexdigest()[:20],
                "subject": derived["subject"], "type": "infra-class", "value": derived["value"], "tab": "infrastructure",
                "status": "inferred", "confidence": "possible", "collected_at": latest["started_at"],
                "sources": [{"connector_id": "local", "source": "classificação local (GARBAGE)", "url": "", "collected_at": latest["started_at"], "cached": False}],
                "details": {"evidence": derived["evidence"], "meaning": "Classificação pelo nome do responsável pela rede; não prova a organização dona do domínio."},
            })
        for item in results:
            if item["type"] == "address" and item["subject"] in individual:
                item["flags"] = ["possivelmente-residencial"]
                item["details"]["meaning"] = "Empresário individual ou MEI: o endereço pode ser residencial; não é marcado no mapa."
            if item["id"] in raw:
                for field in ("latitude", "longitude", "radius_km", "accuracy", "breach_date", "platform", "verification", "found_on", "kind", "meaning", "status", "risk", "service", "target"):
                    if field in raw[item["id"]] and field not in item["details"]:
                        value = raw[item["id"]][field]
                        item["details"][field] = _mask(value) if isinstance(value, str) else value
        relations = _relationships(database, osint_id, search)
        sources = _sources(direct, search, database)
        points, excluded = _map_points(results, raw, individual)
        if search:
            progress = search.get("progress", {})
        pending = sum(1 for row in sources if row["status"] == "pending")
        progress = {**progress, "sources_total": len(sources), "sources_pending": pending}
    else:
        divergences, points, excluded = [], [], []
    root = f"{record['target_type']}:{record['target_value']}"
    tabs = {name: [item for item in results if item["tab"] == name] for name in ("overview", "infrastructure", "contacts")}
    return {
        **record,
        "status": latest["status"] if latest else "none",
        "runs": [{key: run[key] for key in ("id", "run_number", "sniper_search_id", "status", "started_at", "finished_at")} for run in runs],
        "results": results,
        "tabs": {name: len(items) for name, items in tabs.items()},
        "sources": sources,
        "relationships": relations,
        "graph": _graph(relations, root),
        "map": {"points": points, "excluded": excluded,
                "tiles_notice": "O mapa de ruas busca blocos de imagem em tile.openstreetmap.org: o servidor do OpenStreetMap recebe a área vista e o seu IP. Nada do caso é enviado."},
        "address_divergences": divergences,
        "suppressed": (search or {}).get("suppressed", []),
        "progress": progress,
        "diff": _diff(database, osint_id),
        "notes": notes,
        "files": files,
        "timeline": _timeline(database, osint_id, record),
        "limitations": LIMITATIONS,
    }


def _raw_data(database: str, search: dict[str, Any] | None, results: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """Raw data of Sniper findings, keyed by normalized result id (already
    redacted by the Sniper information policy)."""
    raw: dict[str, dict[str, Any]] = {}
    if not search:
        return raw
    with _connection(database) as connection:
        rows = connection.execute(
            "SELECT node_type, node_value, result_type, value, raw_json FROM sniper_findings WHERE search_id = ?",
            (search["id"],)).fetchall()
    for row in rows:
        key = hashlib.sha256(f"{row['node_type']}:{row['node_value']}|{row['result_type']}|{_mask(row['value'])[:2000].lower()}".encode("utf-8")).hexdigest()[:20]
        try:
            data = json.loads(row["raw_json"] or "{}")
        except ValueError:
            data = {}
        if isinstance(data, dict):
            raw.setdefault(key, {}).update(data)
    return raw


def list_investigations(database: str, *, limit: int = 50) -> dict[str, Any]:
    with _connection(database) as connection:
        rows = [dict(row) for row in connection.execute(
            """SELECT o.id, o.title, o.target_type, o.target_value, o.purpose, o.requested_by, o.tags_json, o.created_at,
                      o.updated_at, (SELECT status FROM osint_runs r WHERE r.osint_id = o.id ORDER BY run_number DESC LIMIT 1) AS status,
                      (SELECT COUNT(*) FROM osint_runs r WHERE r.osint_id = o.id) AS run_count
               FROM osint_investigations o ORDER BY o.updated_at DESC LIMIT ?""", (max(1, min(int(limit), 200)),))]
    for row in rows:
        row["tags"] = json.loads(row.pop("tags_json") or "[]")
        if row["status"] == "running":
            row["status"] = _refresh_status(database, row["id"])
    return {"items": rows, "total": len(rows)}


# ---------------------------------------------------------------------------
# Notes, tags, files, cancel


def add_note(database: str, osint_id: str, body: object) -> dict[str, Any]:
    if not isinstance(body, str) or not body.strip():
        raise ValidationError("nota vazia")
    note_id = new_id()
    with _connection(database) as connection:
        _row(connection, osint_id)
        connection.execute("INSERT INTO osint_notes (id, osint_id, body, author, created_at) VALUES (?, ?, ?, ?, ?)",
                           (note_id, osint_id, body.strip()[:MAX_NOTE], _operator(), utc_now()))
        connection.execute("UPDATE osint_investigations SET updated_at = ? WHERE id = ?", (utc_now(), osint_id))
    return {"id": note_id}


def set_tags(database: str, osint_id: str, tags: object) -> dict[str, Any]:
    clean = _clean_tags(tags)
    with _connection(database) as connection:
        _row(connection, osint_id)
        connection.execute("UPDATE osint_investigations SET tags_json = ?, updated_at = ? WHERE id = ?",
                           (json.dumps(clean, ensure_ascii=False), utc_now(), osint_id))
        record_activity(connection, action="osint-tags", target_type="osint_investigation", target_id=osint_id,
                        actor=_operator(), summary=f"Tags updated ({len(clean)})")
    return {"tags": clean}


def attach_file(database: str, osint_id: str, *, filename: object, data: bytes, lookup: bool = False) -> dict[str, Any]:
    """Hashes and metadata of a file the analyst uploads (the bytes are not kept).

    With ``lookup`` the SHA-256 (never the file) is asked of public
    known-file and malware databases."""
    from .modules.file_intel import analyze_bytes

    if not isinstance(filename, str):
        raise ValidationError("nome do arquivo deve ser texto")
    if len(data) > MAX_FILE_BYTES:
        raise ValidationError("arquivo maior que o limite de 4 MiB")
    analysis = analyze_bytes(data, filename)
    hashes = analysis.get("hashes") or {}
    metadata = analysis.get("metadata") or {}
    item = {
        "id": new_id(), "filename": str(analysis.get("file_name") or "arquivo")[:300], "size": int(analysis.get("size_bytes") or len(data)),
        "md5": hashes.get("md5", hashlib.md5(data).hexdigest()), "sha1": hashes.get("sha1", hashlib.sha1(data).hexdigest()),
        "sha256": hashes.get("sha256", hashlib.sha256(data).hexdigest()),
        "format": str(analysis.get("format_label") or analysis.get("format") or "")[:120],
    }
    text = json.dumps(metadata, default=str, ensure_ascii=False)
    item["metadata"] = json.loads(text) if len(text) <= 60000 else {"truncated": True, "meaning": "metadados grandes demais"}
    if not isinstance(lookup, bool):
        raise ValidationError("lookup deve ser verdadeiro ou falso")
    if lookup:
        with _connection(database) as connection:
            case_id = _row(connection, osint_id)["investigation_id"]
        run = intel.run_query(database, value=item["sha256"], query_type="sha256", connector_ids=list(HASH_SOURCES),
                              investigation_id=case_id, wait=False)
        item["metadata"]["_garbage_hash_lookup"] = run["id"]
    with _connection(database) as connection:
        _row(connection, osint_id)
        connection.execute(
            """INSERT INTO osint_files (id, osint_id, filename, size, md5, sha1, sha256, format, metadata_json, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (item["id"], osint_id, item["filename"], item["size"], item["md5"], item["sha1"], item["sha256"], item["format"],
             json.dumps(item["metadata"], ensure_ascii=False, default=str), utc_now()))
        record_activity(connection, action="osint-file", target_type="osint_investigation", target_id=osint_id,
                        actor=_operator(), summary=f"File hashed (sha256 {item['sha256'][:12]})")
    return item


def cancel(database: str, osint_id: str) -> dict[str, Any]:
    with _connection(database) as connection:
        _row(connection, osint_id)
        row = connection.execute(
            "SELECT * FROM osint_runs WHERE osint_id = ? ORDER BY run_number DESC LIMIT 1", (osint_id,)).fetchone()
    if row is not None and row["status"] == "running":
        if row["sniper_search_id"]:
            try:
                sniper.cancel_search(database, row["sniper_search_id"])
            except NotFoundError:
                pass
        for item in json.loads(row["intel_runs_json"] or "[]"):
            try:
                intel.cancel_run(database, item["id"])
            except (NotFoundError, ValidationError):
                pass
    return get(database, osint_id)


# ---------------------------------------------------------------------------
# Delete


def delete(database: str, osint_id: str) -> dict[str, Any]:
    """Complete deletion: the investigation, its runs, the Sniper searches and
    multi-source runs it made, their cached answers and the target value in
    the activity log."""
    cancel(database, osint_id)
    with _connection(database) as connection:
        record = _row(connection, osint_id)
        runs = [dict(row) for row in connection.execute("SELECT * FROM osint_runs WHERE osint_id = ?", (osint_id,))]
    searches = [run["sniper_search_id"] for run in runs if run["sniper_search_id"]]
    direct = [item for run in runs for item in json.loads(run["intel_runs_json"] or "[]")]
    with _connection(database) as connection:
        for row in connection.execute("SELECT sha256, metadata_json FROM osint_files WHERE osint_id = ?", (osint_id,)):
            lookup_id = json.loads(row["metadata_json"] or "{}").get("_garbage_hash_lookup")
            if lookup_id:
                direct.append({"id": lookup_id, "type": "sha256", "value": row["sha256"], "module": "arquivos"})
    with _connection(database) as connection:
        node_runs = [row["run_id"] for search_id in searches for row in connection.execute(
            "SELECT run_id FROM sniper_nodes WHERE search_id = ? AND run_id <> ''", (search_id,))]
    for search_id in searches:
        try:
            sniper.delete_search(database, search_id, reason="OSINT investigation deleted")
        except NotFoundError:
            pass
        except ValidationError:
            sniper.cancel_search(database, search_id)
            sniper.delete_search(database, search_id, reason="OSINT investigation deleted")
    with _connection(database) as connection:
        for item in direct:
            connection.execute("DELETE FROM intel_runs WHERE id = ?", (item["id"],))
            connection.execute("DELETE FROM intel_cache WHERE query_type = ? AND query_value = ?", (item["type"], item["value"]))
        connection.execute("DELETE FROM intel_cache WHERE query_type = ? AND query_value = ?",
                           (record["target_type"], record["target_value"]))
        connection.execute("DELETE FROM osint_investigations WHERE id = ?", (osint_id,))
        # The activity log keeps that something was deleted, never what.
        ids = [osint_id, *searches, *node_runs, *[item["id"] for item in direct]]
        connection.execute(
            f"UPDATE activities SET summary = 'registro OSINT excluído' WHERE target_id IN ({','.join('?' for _ in ids)})", ids)
        record_activity(connection, action="delete", target_type="osint_investigation", target_id=osint_id,
                        actor=_operator(), summary=f"OSINT investigation deleted: {len(runs)} runs, {len(searches)} searches")
    return {"id": osint_id, "deleted": True, "runs": len(runs), "searches": len(searches), "direct_runs": len(direct)}


# ---------------------------------------------------------------------------
# Export

FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def csv_cell(value: object) -> str:
    text = "" if value is None else str(value)
    return "'" + text if text.startswith(FORMULA_PREFIXES) else text


def export(database: str, osint_id: str, file_format: str) -> tuple[str, bytes]:
    report = get(database, osint_id)
    with _connection(database) as connection:
        record_activity(connection, action="export", target_type="osint_investigation", target_id=osint_id,
                        actor=_operator(), summary=f"OSINT investigation exported ({file_format})")
    if file_format == "json":
        payload = {key: report[key] for key in (
            "id", "title", "target_type", "target_value", "purpose", "legal_basis", "requested_by", "tags", "created_at",
            "status", "runs", "results", "sources", "relationships", "address_divergences", "suppressed", "diff", "notes",
            "files", "timeline", "limitations")}
        payload["exported_at"] = utc_now()
        return "application/json; charset=utf-8", json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8")
    if file_format == "csv":
        buffer = io.StringIO()
        writer = csv.writer(buffer)
        writer.writerow(["aba", "assunto", "tipo", "valor", "situação", "confiança", "fontes", "urls", "coletado em (UTC)", "cache"])
        for item in report["results"]:
            writer.writerow([csv_cell(value) for value in (
                item["tab"], item["subject"], item["type"], item["value"], STATUS_LABELS.get(item["status"], item["status"]),
                CONFIDENCE_LABELS.get(item["confidence"], item["confidence"]),
                "; ".join(source["source"] for source in item["sources"]), "; ".join(source["url"] for source in item["sources"] if source["url"]),
                item["collected_at"], "sim" if any(source["cached"] for source in item["sources"]) else "não")])
        return "text/csv; charset=utf-8", ("﻿" + buffer.getvalue()).encode("utf-8")
    if file_format == "html":
        return "text/html; charset=utf-8", render_html(report).encode("utf-8")
    raise ValidationError("formato deve ser json, csv ou html")


def render_html(report: dict[str, Any]) -> str:
    esc = html.escape

    def rows(items: list[dict[str, Any]]) -> str:
        return "".join(
            f"<tr><td>{esc(item['subject'])}</td><td>{esc(item['type'])}</td><td>{esc(item['value'])}</td>"
            f"<td>{esc(STATUS_LABELS.get(item['status'], item['status']))}</td><td>{esc(CONFIDENCE_LABELS.get(item['confidence'], item['confidence']))}</td>"
            f"<td>{'<br>'.join(esc(source['source']) + (' (cache)' if source['cached'] else '') for source in item['sources'])}</td>"
            f"<td>{esc(item['collected_at'])}</td></tr>" for item in items)

    sections = []
    for tab, title in (("overview", "Visão geral"), ("infrastructure", "Infraestrutura"), ("contacts", "Contatos")):
        items = [item for item in report["results"] if item["tab"] == tab]
        sections.append(f"<h2>{title} ({len(items)})</h2><table><thead><tr><th>Assunto</th><th>Tipo</th><th>Valor</th><th>Situação</th>"
                        f"<th>Confiança</th><th>Fontes</th><th>Coletado (UTC)</th></tr></thead><tbody>{rows(items)}</tbody></table>")
    source_rows = "".join(f"<tr><td>{esc(row['source'])}</td><td>{esc(row['indicator'])}</td><td>{esc(row['state'])}</td><td>{esc(row['error'])}</td></tr>"
                          for row in report["sources"])
    relation_rows = "".join(f"<tr><td>{esc(item['source'])}</td><td>{esc(item['relation'])}</td><td>{esc(item['target'])}</td>"
                            f"<td>{esc(item['kind'])}</td><td>{esc(item['decision'])}</td><td>{esc(item['source_name'])}</td><td>{esc(item['collected_at'])}</td></tr>"
                            for item in report["relationships"])
    limitations = "".join(f"<li>{esc(text)}</li>" for text in report["limitations"])
    return f"""<!DOCTYPE html><html lang="pt-BR"><head><meta charset="utf-8"><title>{esc(report['title'])}</title>
<style>body{{font:13px/1.45 system-ui,sans-serif;margin:24px;color:#111}}table{{border-collapse:collapse;width:100%;margin:8px 0 20px}}
th,td{{border:1px solid #bbb;padding:4px 6px;text-align:left;vertical-align:top;word-break:break-word}}th{{background:#eee}}
@media print{{h2{{break-after:avoid}}tr{{break-inside:avoid}}}}</style></head><body>
<h1>{esc(report['title'])}</h1>
<p><b>Alvo:</b> {esc(TARGET_LABELS.get(report['target_type'], report['target_type']))} {esc(report['target_value'])}<br>
<b>Finalidade:</b> {esc(report['purpose'])}<br><b>Base legal:</b> {esc(report['legal_basis'] or '—')}<br>
<b>Responsável:</b> {esc(report['requested_by'])} · <b>Criada em:</b> {esc(report['created_at'])} · <b>Gerado em:</b> {esc(utc_now())}</p>
{''.join(sections)}
<h2>Fontes consultadas</h2><table><thead><tr><th>Fonte</th><th>Indicador</th><th>Estado</th><th>Detalhe</th></tr></thead><tbody>{source_rows}</tbody></table>
<h2>Relações</h2><table><thead><tr><th>Origem</th><th>Tipo</th><th>Destino</th><th>Natureza</th><th>Decisão</th><th>Fonte</th><th>Data</th></tr></thead><tbody>{relation_rows}</tbody></table>
<h2>Limitações</h2><ul>{limitations}</ul></body></html>"""
