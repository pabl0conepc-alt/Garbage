"""OSINT corporativo: empresas em registros públicos (lote C05, grupo C).

Funções passivas sobre empresas a partir de registros e fontes públicas:
montagem de URLs de busca em juntas comerciais, tribunais, portais de
transparência, CEIS/CNEP, INPI e Companies House; extração offline de
endereço, telefone, fundação, capital social e CNAE a partir de registros
fornecidos pelo operador; rede de sócios, sobreposição societária,
histórico de diretoria, doações públicas e sinais de exposição política;
portfólio de domínios e certificados via crt.sh; perfil de tecnologias
do site público; verificação de perfis sociais pelo site oficial; e
consultas públicas sem chave ao SEC EDGAR, à GLEIF (LEI), ao VIES (IVA
europeu) e a cotações públicas.

A rede passa sempre por ``garbage_intel.net.fetch`` com ``allowed_hosts``
explícito e ``FETCH`` injetável no nível do módulo. Todo o resto é
offline: nenhuma função faz requisição por conta própria, e as funções
que montam URLs só montam URLs.

Limitação LGPD: só são usados dados de fontes públicas (registros
comerciais, diários, portais de transparência, crt.sh, EDGAR, GLEIF e
sites oficiais). Quadros societários, doações e endereços aqui tratados
são os já públicos nesses registros; nada é enriquecido com dados
restritos, nada serve para identificar pessoas fora do contexto da
empresa investigada e nada burla autenticação. E-mails sugeridos são
apenas padrões prováveis a partir do domínio público — não são
endereços verificados e não devem ser usados para contato sem
confirmação. Nada de doxxing.
"""

from __future__ import annotations

import json
import math
import re
import unicodedata
from datetime import date, datetime, timezone
from typing import Any, Callable
from urllib.parse import quote, urljoin, urlsplit

from .. import net
from ..errors import ValidationError
from ..net import FetchResult, NetworkError

FETCH: Callable[..., FetchResult] = net.fetch

__all__ = [
    "corp_company_registry_search_url",
    "corp_company_domain_match",
    "corp_company_email_pattern_guess",
    "corp_company_website_technology_profile",
    "corp_company_job_listing_search_url",
    "corp_company_review_search_url",
    "corp_company_news_search_url",
    "corp_company_press_release_rss",
    "corp_company_brand_variant_search",
    "corp_company_subsidiary_hint",
    "corp_company_address_public_extract",
    "corp_company_phone_public_extract",
    "corp_company_founding_date_public",
    "corp_company_capital_public",
    "corp_company_activity_code_profile",
    "corp_company_cnae_description_lookup",
    "corp_company_partner_network",
    "corp_company_partner_overlap_detect",
    "corp_company_director_history_signals",
    "corp_company_legal_process_search_url",
    "corp_company_debt_search_url",
    "corp_company_government_contract_search_url",
    "corp_company_sanction_br_search_url",
    "corp_company_politically_exposed_hint",
    "corp_company_donation_profile_public",
    "corp_company_lobby_register_search_url",
    "corp_company_patent_search_url",
    "corp_company_domain_portfolio",
    "corp_company_ssl_cert_portfolio",
    "corp_company_social_account_verify",
    "corp_company_impersonation_signals",
    "corp_company_data_breach_mention_search",
    "corp_company_open_data_dataset_search",
    "corp_company_stock_ticker_lookup",
    "corp_company_stock_price_public",
    "corp_company_financial_filing_search_url",
    "corp_company_sec_edgar_filing_list",
    "corp_company_lei_lookup",
    "corp_company_vat_validate_eu",
    "corp_company_uk_companies_house_search_url",
    "corp_company_us_sec_cik_lookup",
    "corp_company_charity_register_search_url",
    "corp_company_ngo_register_search_url",
    "corp_company_franchise_search_url",
    "corp_company_reputation_score_public",
]

_MAX_TEXT = 100_000
_MAX_LIST = 1000

_DOMAIN_RE = re.compile(
    r"\A(?=.{1,253}\Z)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}\Z"
)
_CNPJ_RE = re.compile(r"\d{14}")
_CEP_RE = re.compile(r"\b\d{5}-\d{3}\b")
_PHONE_BR_RE = re.compile(r"\b(?:\+?55\s*)?\(?(\d{2})\)?[\s.-]?(\d{4,5})[\s.-]?(\d{4})\b")
_CNAE_RE = re.compile(r"\b(\d{4})-(\d)/(\d{2})\b")
_CNAE_DIGITS_RE = re.compile(r"\b(\d{7})\b")
_DATE_BR_RE = re.compile(r"\b(\d{2})/(\d{2})/(\d{4})\b")
_DATE_ISO_RE = re.compile(r"\b(\d{4})-(\d{2})-(\d{2})\b")
_MONEY_RE = re.compile(
    r"(?:R\$\s*)?(\d{1,3}(?:\.\d{3})*(?:,\d{1,2})?|\d+(?:,\d{1,2})?)"
    r"\s*(milh(?:ão|ões)|bilh(?:ão|ões))?",
    re.IGNORECASE,
)
_TICKER_RE = re.compile(r"\A[A-Z0-9.\-]{1,12}\Z")

_LEGAL_SUFFIXES = {
    "ltda", "sa", "s/a", "s.a.", "eireli", "me", "epp", "cia", "companhia",
    "s.a", "ltda.", "mei", "eirelli", "ss", "s/s", "inc", "llc", "ltd",
    "co", "corp", "corporation", "group", "grupo", "holding", "holdings",
}
_COMMON_WORDS = {
    "de", "do", "da", "dos", "das", "e", "the", "and", "of", "para",
    "com", "em", "no", "na", "servicos", "serviços", "comercio",
    "comércio", "industria", "indústria", "brasil", "brasileira",
}

# Descrições CNAE (curadas, públicas): códigos específicos frequentes e
# a descrição da divisão (2 primeiros dígitos) como fallback.
_CNAE_CODES: dict[str, str] = {
    "6201-5/00": "Desenvolvimento de programas de computador sob encomenda",
    "6202-3/00": "Desenvolvimento e licenciamento de programas de computador customizáveis",
    "6203-1/00": "Desenvolvimento e licenciamento de programas de computador não customizáveis",
    "6204-0/00": "Consultoria em tecnologia da informação",
    "6209-1/00": "Suporte técnico, manutenção e outros serviços em tecnologia da informação",
    "6311-9/00": "Tratamento de dados, provedores de serviços de aplicação e hospedagem na internet",
    "6319-4/00": "Portais, provedores de conteúdo e outros serviços de informação na internet",
    "4711-3/01": "Comércio varejista de mercadorias em geral, com predominância de produtos alimentícios — hipermercados",
    "4711-3/02": "Comércio varejista de mercadorias em geral, com predominância de produtos alimentícios — supermercados",
    "4712-1/00": "Comércio varejista de mercadorias em geral, com predominância de produtos alimentícios — minimercados",
    "5611-2/01": "Restaurantes e similares",
    "5611-2/03": "Lanchonetes, casas de chá, de sucos e similares",
    "8599-6/04": "Treinamento em desenvolvimento profissional e gerencial",
    "8599-6/99": "Outras atividades de ensino não especificadas anteriormente",
    "4110-7/00": "Incorporação de empreendimentos imobiliários",
    "4120-4/00": "Construção de edifícios",
    "4511-1/01": "Comércio a varejo de automóveis, camionetas e utilitários novos",
    "4530-7/03": "Comércio a varejo de peças e acessórios novos para veículos automotores",
    "4930-2/01": "Transporte rodoviário de carga, exceto produtos perigosos e mudanças, municipal",
    "4930-2/02": "Transporte rodoviário de carga, exceto produtos perigosos e mudanças, intermunicipal",
    "5510-8/01": "Hotéis",
    "6911-7/01": "Serviços advocatícios",
    "6920-6/01": "Atividades de contabilidade",
    "7020-4/00": "Atividades de consultoria em gestão empresarial",
    "7311-4/00": "Agências de publicidade",
    "7711-0/00": "Locação de automóveis sem condutor",
    "8211-3/00": "Serviços combinados de escritório e apoio administrativo",
    "9602-5/01": "Cabeleireiros, manicure e pedicure",
}
_CNAE_DIVISIONS: dict[str, str] = {
    "01": "Agricultura, pecuária e serviços relacionados",
    "10": "Fabricação de produtos alimentícios",
    "11": "Fabricação de bebidas",
    "13": "Fabricação de produtos têxteis",
    "14": "Confecção de artigos do vestuário e acessórios",
    "20": "Fabricação de produtos químicos",
    "21": "Fabricação de produtos farmoquímicos e farmacêuticos",
    "22": "Fabricação de produtos de borracha e de material plástico",
    "25": "Fabricação de produtos de metal, exceto máquinas e equipamentos",
    "26": "Fabricação de equipamentos de informática, produtos eletrônicos e ópticos",
    "27": "Fabricação de máquinas, aparelhos e materiais elétricos",
    "28": "Fabricação de máquinas e equipamentos",
    "29": "Fabricação de veículos automotores, reboques e carrocerias",
    "33": "Manutenção, reparação e instalação de máquinas e equipamentos",
    "35": "Eletricidade, gás e outras utilidades",
    "36": "Captação, tratamento e distribuição de água",
    "41": "Construção de edifícios",
    "42": "Obras de infraestrutura",
    "43": "Serviços especializados para construção",
    "45": "Comércio e reparação de veículos automotores e motocicletas",
    "46": "Comércio por atacado, exceto veículos automotores e motocicletas",
    "47": "Comércio varejista",
    "49": "Transporte terrestre",
    "50": "Transporte aquaviário",
    "51": "Transporte aéreo",
    "52": "Armazenagem e atividades auxiliares dos transportes",
    "53": "Correio e outras atividades de entrega",
    "55": "Alojamento",
    "56": "Alimentação",
    "58": "Edição e edição integrada à impressão",
    "59": "Atividades cinematográficas, produção de vídeos e de programas de televisão",
    "60": "Atividades de rádio e de televisão",
    "61": "Telecomunicações",
    "62": "Atividades dos serviços de tecnologia da informação",
    "63": "Atividades de prestação de serviços de informação",
    "64": "Atividades de serviços financeiros",
    "65": "Seguros, resseguros, previdência complementar e planos de saúde",
    "66": "Atividades auxiliares dos serviços financeiros, seguros, previdência complementar e planos de saúde",
    "68": "Atividades imobiliárias",
    "69": "Atividades jurídicas, de contabilidade e de auditoria",
    "70": "Atividades de sedes de empresas e de consultoria em gestão empresarial",
    "71": "Serviços de arquitetura e engenharia",
    "72": "Pesquisa e desenvolvimento científico",
    "73": "Publicidade e pesquisa de mercado",
    "74": "Outras atividades profissionais, científicas e técnicas",
    "77": "Aluguéis não imobiliários e gestão de ativos intangíveis não financeiros",
    "78": "Seleção, agenciamento e locação de mão de obra",
    "79": "Agências de viagens, operadores turísticos e serviços de reservas",
    "80": "Atividades de vigilância, segurança e investigação",
    "81": "Serviços para edifícios e atividades paisagísticas",
    "82": "Serviços de escritório, de apoio administrativo e outros serviços prestados às empresas",
    "84": "Administração pública, defesa e seguridade social",
    "85": "Educação",
    "86": "Atividades de atenção à saúde humana",
    "87": "Atividades de atenção à saúde humana integradas com assistência social",
    "88": "Serviços de assistência social sem alojamento",
    "90": "Atividades artísticas, criativas e de espetáculos",
    "93": "Atividades esportivas e de recreação e lazer",
    "94": "Atividades de organizações associativas",
    "95": "Reparação e manutenção de equipamentos de informática e comunicação e de objetos pessoais e domésticos",
    "96": "Outras atividades de serviços pessoais",
}

_SOCIAL_DOMAINS: dict[str, tuple[str, ...]] = {
    "linkedin": ("linkedin.com",),
    "instagram": ("instagram.com",),
    "x": ("x.com", "twitter.com"),
    "facebook": ("facebook.com", "fb.com"),
    "youtube": ("youtube.com", "youtu.be"),
    "tiktok": ("tiktok.com",),
    "github": ("github.com",),
}

_TECH_SIGNATURES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("WordPress", ("wp-content", "wp-includes", "/wp-json/")),
    ("Joomla", ("joomla", "/media/jui/")),
    ("Drupal", ("drupal", "sites/default/files")),
    ("Next.js", ("__NEXT_DATA__", "_next/static")),
    ("React", ("react-dom", "reactjs", 'id="root"')),
    ("Vue.js", ("vue.js", "__VUE__", 'id="app"')),
    ("Angular", ("ng-version", "angular")),
    ("Google Analytics", ("googletagmanager.com", "google-analytics.com", "gtag(")),
    ("Google Tag Manager", ("googletagmanager.com/gtm.js",)),
    ("Cloudflare", ("__cfduid", "cf-ray", "cloudflare")),
    ("jQuery", ("jquery",)),
    ("Bootstrap", ("bootstrap.min.css", "bootstrap.min.js")),
    ("Shopify", ("cdn.shopify.com", "myshopify")),
    ("WooCommerce", ("woocommerce",)),
    ("Magento", ("mage/cookies", "Magento")),
    ("HubSpot", ("hs-scripts.com", "hubspot")),
    ("Hotjar", ("static.hotjar.com",)),
    ("Meta Pixel", ("connect.facebook.net", "fbq(")),
)


# ---------------------------------------------------------------------------
# Validação e normalização


def _require_text(value: Any, field: str) -> str:
    """Valida uma string não vazia e devolve-a sem espaços nas pontas."""
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"{field} tem de ser uma string não vazia", field=field)
    if len(value) > _MAX_TEXT:
        raise ValidationError(f"{field} excede o tamanho máximo", field=field)
    return value.strip()


def _strip_accents(text: str) -> str:
    """Remove acentos (NFKD) mantendo só ASCII."""
    return "".join(
        char for char in unicodedata.normalize("NFKD", text)
        if not unicodedata.combining(char)
    )


def _validate_domain(domain: str) -> str:
    """Normaliza e valida um domínio; levanta ``ValidationError`` se inválido."""
    if not isinstance(domain, str):
        raise ValidationError("o domínio precisa ser uma string", field="domain")
    clean = domain.strip().lower().rstrip(".")
    if not clean or not _DOMAIN_RE.match(clean):
        raise ValidationError(f"domínio inválido: {domain!r}", field="domain")
    return clean


def _company_tokens(name: str) -> list[str]:
    """Tokens do nome empresarial sem sufixos legais nem palavras comuns."""
    base = _strip_accents(name.lower())
    base = re.sub(r"[^a-z0-9]+", " ", base)
    tokens = [token for token in base.split() if token not in _LEGAL_SUFFIXES]
    return tokens


def _company_core(name: str) -> str:
    """Nome empresarial essencial: tokens distintivos unidos por espaço."""
    tokens = [token for token in _company_tokens(name) if token not in _COMMON_WORDS]
    return " ".join(tokens) if tokens else " ".join(_company_tokens(name))


def _company_slug(name: str) -> str:
    """Slug do nome empresarial (minúsculo, sem acento, sem sufixos legais)."""
    return "".join(_company_tokens(name))


def _google_search_url(query: str) -> str:
    """URL de busca no Google para a consulta dada."""
    return f"https://www.google.com/search?q={quote(query, safe='')}"


def _bing_search_url(query: str) -> str:
    """URL de busca no Bing para a consulta dada."""
    return f"https://www.bing.com/search?q={quote(query, safe='')}"


def _require_list(value: Any, field: str, *, allow_empty: bool = False) -> list[Any]:
    """Valida uma lista (de tamanho limitado) e devolve-a."""
    if not isinstance(value, list):
        raise ValidationError(f"{field} tem de ser uma lista", field=field)
    if not allow_empty and not value:
        raise ValidationError(f"{field} não pode ser uma lista vazia", field=field)
    if len(value) > _MAX_LIST:
        raise ValidationError(f"{field} tem itens demais (máx. {_MAX_LIST})", field=field)
    return value


def _parse_amount(value: Any) -> float | None:
    """Converte um valor monetário (número ou string BR) em float; None se inválido."""
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value) if math.isfinite(value) else None
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()
    match = _MONEY_RE.search(text)
    if not match:
        return None
    raw, multiplier = match.groups()
    try:
        amount = float(raw.replace(".", "").replace(",", "."))
    except ValueError:
        return None
    if multiplier:
        amount *= 1_000_000.0 if multiplier.lower().startswith("milh") else 1_000_000_000.0
    return amount


def _parse_date(value: Any) -> date | None:
    """Faz o parse de uma data BR (DD/MM/AAAA) ou ISO (AAAA-MM-DD); None se inválida."""
    if isinstance(value, date) and not isinstance(value, datetime):
        return value
    if isinstance(value, datetime):
        return value.date()
    if not isinstance(value, str):
        return None
    match = _DATE_BR_RE.search(value.strip())
    if match:
        day, month, year = (int(part) for part in match.groups())
    else:
        match = _DATE_ISO_RE.search(value.strip())
        if not match:
            return None
        year, month, day = (int(part) for part in match.groups())
    try:
        return date(year, month, day)
    except ValueError:
        return None


def _levenshtein(a: str, b: str, limit: int = 3) -> int:
    """Distância de Levenshtein com corte: devolve ``limit + 1`` quando passa do limite."""
    if abs(len(a) - len(b)) > limit:
        return limit + 1
    previous = list(range(len(b) + 1))
    for i, char_a in enumerate(a, 1):
        current = [i]
        best = i
        for j, char_b in enumerate(b, 1):
            cost = 0 if char_a == char_b else 1
            value = min(previous[j] + 1, current[j - 1] + 1, previous[j - 1] + cost)
            current.append(value)
            best = min(best, value)
        if best > limit:
            return limit + 1
        previous = current
    return previous[-1]


def _fetch_json(
    url: str,
    *,
    allowed_hosts: tuple[str, ...],
    headers: dict[str, str] | None = None,
    fetcher: Callable[..., FetchResult],
) -> Any:
    """Busca uma URL via FETCH e devolve o JSON; erros viram ``NetworkError``."""
    result = fetcher(
        url,
        headers=headers or {"Accept": "application/json"},
        allowed_hosts=allowed_hosts,
        max_bytes=16 * 1024 * 1024,
        timeout=25.0,
    )
    if result.status == 404:
        return None
    if result.status == 429:
        raise NetworkError(f"o serviço limitou a requisição (HTTP 429): {url}")
    if result.status >= 400:
        raise NetworkError(f"o serviço respondeu HTTP {result.status}: {url}")
    try:
        return json.loads(result.body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise NetworkError(f"o serviço devolveu JSON inválido: {url}") from exc


def _crtsh_rows(
    domain: str, fetcher: Callable[..., FetchResult]
) -> list[dict[str, Any]]:
    """Consulta o crt.sh e devolve as linhas JSON da busca por ``%.<domínio>``."""
    url = f"https://crt.sh/?q={quote('%.' + domain, safe='')}&output=json&exclude=expired"
    result = fetcher(
        url,
        headers={"Accept": "application/json"},
        allowed_hosts=("crt.sh",),
        max_bytes=16 * 1024 * 1024,
        timeout=25.0,
    )
    if result.status == 404:
        return []
    if result.status == 429:
        raise NetworkError("o crt.sh limitou a requisição (HTTP 429)")
    if result.status >= 400:
        raise NetworkError(f"o crt.sh respondeu HTTP {result.status}")
    try:
        data = json.loads(result.body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise NetworkError("o crt.sh devolveu JSON inválido") from exc
    if not isinstance(data, list):
        raise NetworkError("o crt.sh devolveu um JSON inesperado (esperada uma lista)")
    return [row for row in data if isinstance(row, dict)]


# ---------------------------------------------------------------------------
# URLs de busca pública


def corp_company_registry_search_url(
    company: str, *, jurisdiction: str = "BR", cnpj: str | None = None
) -> dict[str, Any]:
    """Monta URL de busca pública da empresa em junta comercial / registro.

    ``jurisdiction``: ``BR`` (Receita/Junta), ``UK`` (Companies House),
    ``US`` (SEC EDGAR), ``FR`` (Annuaire des Entreprises) ou ``DE``
    (Handelsregister). Outras siglas caem no buscador genérico. Com
    ``cnpj`` (14 dígitos), a busca inclui o CNPJ. Só monta URLs.
    """
    name = _require_text(company, "company")
    jurisdiction = _require_text(jurisdiction, "jurisdiction").upper()
    if len(jurisdiction) > 10 or not jurisdiction.isalpha():
        raise ValidationError("jurisdiction tem de ser uma sigla de letras", field="jurisdiction")
    cnpj_clean: str | None = None
    if cnpj is not None:
        digits = re.sub(r"\D", "", str(cnpj))
        if not _CNPJ_RE.fullmatch(digits):
            raise ValidationError("cnpj tem de ter 14 dígitos", field="cnpj")
        cnpj_clean = digits
    query = name + (f" CNPJ {cnpj_clean}" if cnpj_clean else "")
    encoded = quote(query, safe="")
    registries: dict[str, dict[str, str]] = {
        "BR": {
            "registry": "Receita Federal / Junta Comercial",
            "registry_url": "https://servicos.receita.fazenda.gov.br/Servicos/cnpjreva/Cnpjreva_Solicitacao.asp",
            "search_url": _google_search_url(f"{query} CNPJ Receita Federal junta comercial"),
        },
        "UK": {
            "registry": "Companies House",
            "registry_url": "https://find-and-update.company-information.service.gov.uk/",
            "search_url": f"https://find-and-update.company-information.service.gov.uk/search?q={encoded}",
        },
        "US": {
            "registry": "SEC EDGAR",
            "registry_url": "https://www.sec.gov/edgar/search/",
            "search_url": f"https://www.sec.gov/cgi-bin/browse-edgar?action=getcompany&company={encoded}&owner=include&count=10",
        },
        "FR": {
            "registry": "Annuaire des Entreprises",
            "registry_url": "https://annuaire-entreprises.data.gouv.fr/",
            "search_url": f"https://annuaire-entreprises.data.gouv.fr/rechercher?terme={encoded}",
        },
        "DE": {
            "registry": "Handelsregister",
            "registry_url": "https://www.handelsregister.de/",
            "search_url": _google_search_url(f"{query} Handelsregister"),
        },
    }
    entry = registries.get(jurisdiction)
    if entry is None:
        entry = {
            "registry": "Buscador público (registro genérico)",
            "registry_url": _google_search_url(f"{query} company registry"),
            "search_url": _google_search_url(f"{query} company registry"),
        }
    return {
        "company": name,
        "jurisdiction": jurisdiction,
        "cnpj": cnpj_clean,
        "registry": entry["registry"],
        "registry_url": entry["registry_url"],
        "search_url": entry["search_url"],
    }


def corp_company_job_listing_search_url(
    company: str, *, site: str = "linkedin"
) -> dict[str, Any]:
    """Monta URL de busca pública de vagas da empresa.

    ``site``: ``linkedin``, ``indeed``, ``glassdoor`` ou ``google``.
    Só monta a URL — não faz nenhuma requisição.
    """
    name = _require_text(company, "company")
    site_key = _require_text(site, "site").lower()
    encoded = quote(name, safe="")
    urls = {
        "linkedin": f"https://www.linkedin.com/jobs/search?keywords={encoded}",
        "indeed": f"https://www.indeed.com/jobs?q={encoded}",
        "glassdoor": f"https://www.glassdoor.com/Search/results.htm?keyword={encoded}",
        "google": _google_search_url(f"vagas {name}"),
    }
    if site_key not in urls:
        raise ValidationError(
            f"site desconhecido: {site!r} (use linkedin, indeed, glassdoor ou google)",
            field="site",
        )
    return {"company": name, "site": site_key, "search_url": urls[site_key]}


def corp_company_review_search_url(
    company: str, *, site: str = "glassdoor"
) -> dict[str, Any]:
    """Monta URL de busca pública de avaliações da empresa.

    ``site``: ``glassdoor``, ``reclameaqui``, ``trustpilot`` ou
    ``google``. Só monta a URL.
    """
    name = _require_text(company, "company")
    site_key = _require_text(site, "site").lower()
    encoded = quote(name, safe="")
    urls = {
        "glassdoor": f"https://www.glassdoor.com/Search/results.htm?keyword={encoded}",
        "reclameaqui": f"https://www.reclameaqui.com.br/busca/?q={encoded}",
        "trustpilot": f"https://www.trustpilot.com/search?query={encoded}",
        "google": _google_search_url(f"avaliações {name} empresa"),
    }
    if site_key not in urls:
        raise ValidationError(
            f"site desconhecido: {site!r} (use glassdoor, reclameaqui, trustpilot ou google)",
            field="site",
        )
    return {"company": name, "site": site_key, "search_url": urls[site_key]}


def corp_company_news_search_url(
    company: str, *, site: str = "google_news"
) -> dict[str, Any]:
    """Monta URL de busca pública de notícias sobre a empresa.

    ``site``: ``google_news`` ou ``bing_news``. Só monta a URL.
    """
    name = _require_text(company, "company")
    site_key = _require_text(site, "site").lower()
    encoded = quote(name, safe="")
    urls = {
        "google_news": f"https://news.google.com/search?q={encoded}&hl=pt-BR&gl=BR&ceid=BR:pt-419",
        "bing_news": f"https://www.bing.com/news/search?q={encoded}",
    }
    if site_key not in urls:
        raise ValidationError(
            f"site desconhecido: {site!r} (use google_news ou bing_news)", field="site"
        )
    return {"company": name, "site": site_key, "search_url": urls[site_key]}


def corp_company_legal_process_search_url(
    company: str, *, jurisdiction: str = "BR"
) -> dict[str, Any]:
    """Monta URL de busca pública de processos da empresa.

    ``BR`` usa o Jusbrasil (consulta processual pública); outras
    jurisdições usam busca genérica. Só monta URLs — o conteúdo dos
    processos é público, mas a consulta em si não é feita aqui.
    """
    name = _require_text(company, "company")
    jurisdiction = _require_text(jurisdiction, "jurisdiction").upper()
    encoded = quote(name, safe="")
    if jurisdiction == "BR":
        search_url = f"https://www.jusbrasil.com.br/busca?q={encoded}"
        source = "Jusbrasil (consulta processual pública)"
    else:
        search_url = _google_search_url(f'"{name}" processo judicial tribunal')
        source = "Buscador público (processos)"
    return {
        "company": name,
        "jurisdiction": jurisdiction,
        "source": source,
        "search_url": search_url,
        "google_search_url": _google_search_url(f'"{name}" processo judicial'),
    }


def corp_company_debt_search_url(company: str, *, cnpj: str | None = None) -> dict[str, Any]:
    """Monta URL de busca pública de protestos e dívidas da empresa.

    Agrega busca genérica de protestos e a página pública de consulta
    do Serasa. Só monta URLs — nenhuma consulta é executada.
    """
    name = _require_text(company, "company")
    cnpj_clean: str | None = None
    if cnpj is not None:
        digits = re.sub(r"\D", "", str(cnpj))
        if not _CNPJ_RE.fullmatch(digits):
            raise ValidationError("cnpj tem de ter 14 dígitos", field="cnpj")
        cnpj_clean = digits
    query = name + (f" {cnpj_clean}" if cnpj_clean else "")
    return {
        "company": name,
        "cnpj": cnpj_clean,
        "protest_search_url": _google_search_url(f"{query} protesto dívida"),
        "serasa_url": "https://www.serasa.com.br/consultar-cnpj/",
        "google_search_url": _google_search_url(f"{query} protesto Serasa SPC"),
    }


def corp_company_government_contract_search_url(company: str) -> dict[str, Any]:
    """Monta URL de busca de contratos públicos da empresa.

    Aponta para a busca do Portal da Transparência (contratos, licitações
    e convênios federais) e para busca genérica. Só monta URLs.
    """
    name = _require_text(company, "company")
    encoded = quote(name, safe="")
    return {
        "company": name,
        "portal_transparencia_url": f"https://portaldatransparencia.gov.br/busca?termo={encoded}",
        "compras_gov_url": "https://www.gov.br/compras/pt-br",
        "google_search_url": _google_search_url(f"{name} contrato público licitação"),
    }


def corp_company_sanction_br_search_url(company: str) -> dict[str, Any]:
    """Monta URL de busca em CEIS e CNEP da empresa.

    CEIS (empresas inidôneas e suspensas) e CNEP (empresas punidas) são
    listas públicas do Portal da Transparência. Só monta URLs.
    """
    name = _require_text(company, "company")
    encoded = quote(name, safe="")
    return {
        "company": name,
        "ceis_url": "https://portaldatransparencia.gov.br/sancoes/ceis?ordenarPor=nome&direcao=asc",
        "cnep_url": "https://portaldatransparencia.gov.br/sancoes/cnep?ordenarPor=nome&direcao=asc",
        "portal_search_url": f"https://portaldatransparencia.gov.br/busca?termo={encoded}",
        "google_search_url": _google_search_url(f"{name} CEIS CNEP sanção"),
    }


def corp_company_lobby_register_search_url(company: str) -> dict[str, Any]:
    """Monta URL de busca pública em registro de lobby.

    Aponta para o Registro de Transparência da UE e para busca genérica
    sobre lobby/advocacy da empresa. Só monta URLs.
    """
    name = _require_text(company, "company")
    encoded = quote(name, safe="")
    return {
        "company": name,
        "eu_transparency_register_url": "https://transparency-register.europa.eu/searchregister-or/search",
        "eu_search_url": f"https://transparency-register.europa.eu/searchregister-or/search?text={encoded}",
        "google_search_url": _google_search_url(f"{name} lobby registro transparência"),
    }


def corp_company_patent_search_url(company: str) -> dict[str, Any]:
    """Monta URL de busca pública de patentes da empresa no INPI.

    Aponta para a busca de patentes do INPI e para busca genérica.
    Só monta URLs.
    """
    name = _require_text(company, "company")
    return {
        "company": name,
        "inpi_url": "https://busca.inpi.gov.br/pePI/jsp/patentes/PatenteSearchBasico.jsp",
        "inpi_search_url": _google_search_url(f"site:busca.inpi.gov.br {name} patente"),
        "google_search_url": _google_search_url(f"{name} patente INPI"),
    }


def corp_company_uk_companies_house_search_url(company: str) -> dict[str, Any]:
    """Monta URL de busca pública na Companies House do Reino Unido."""
    name = _require_text(company, "company")
    encoded = quote(name, safe="")
    return {
        "company": name,
        "search_url": f"https://find-and-update.company-information.service.gov.uk/search?q={encoded}",
        "registry_url": "https://find-and-update.company-information.service.gov.uk/",
    }


def corp_company_charity_register_search_url(company: str) -> dict[str, Any]:
    """Monta URL de busca pública em registro de entidades beneficentes.

    Cobre a Charity Commission (Reino Unido) e o ProPublica Nonprofit
    Explorer (EUA). Só monta URLs.
    """
    name = _require_text(company, "company")
    encoded = quote(name, safe="")
    return {
        "company": name,
        "uk_charity_url": f"https://register-of-charities.charitycommission.gov.uk/charity-search/-/search/results/1?q={encoded}",
        "us_nonprofit_url": f"https://projects.propublica.org/nonprofits/organizations/search?q={encoded}",
        "google_search_url": _google_search_url(f"{name} charity registro beneficente"),
    }


def corp_company_ngo_register_search_url(company: str) -> dict[str, Any]:
    """Monta URL de busca pública em registro de ONGs.

    Aponta para o ProPublica Nonprofit Explorer (EUA) e busca genérica
    de registro de ONG. Só monta URLs.
    """
    name = _require_text(company, "company")
    encoded = quote(name, safe="")
    return {
        "company": name,
        "us_nonprofit_url": f"https://projects.propublica.org/nonprofits/organizations/search?q={encoded}",
        "google_search_url": _google_search_url(f"{name} ONG registro"),
        "bing_search_url": _bing_search_url(f"{name} ONG nonprofit register"),
    }


def corp_company_franchise_search_url(company: str) -> dict[str, Any]:
    """Monta URL de busca pública de franquias da empresa. Só monta URLs."""
    name = _require_text(company, "company")
    return {
        "company": name,
        "google_search_url": _google_search_url(f"{name} franquia franchising"),
        "bing_search_url": _bing_search_url(f"{name} franquia"),
    }


def corp_company_financial_filing_search_url(company: str) -> dict[str, Any]:
    """Monta URL de busca de balanços públicos da empresa.

    Aponta para o sistema RAD da CVM (Brasil) e para o EDGAR da SEC
    (EUA). Só monta URLs.
    """
    name = _require_text(company, "company")
    encoded = quote(name, safe="")
    return {
        "company": name,
        "cvm_rad_url": "https://www.rad.cvm.gov.br/ENET/frmConsultaExternaCVM.aspx",
        "sec_edgar_url": f"https://www.sec.gov/cgi-bin/browse-edgar?action=getcompany&company={encoded}&type=10-K&dateb=&owner=include&count=10",
        "google_search_url": _google_search_url(f"{name} balanço demonstrações financeiras CVM"),
    }


def corp_company_data_breach_mention_search(company: str) -> dict[str, Any]:
    """Monta busca pública de menções de vazamento da empresa.

    Só monta URLs de buscadores — não consulta bases de vazamento nem
    dados de credenciais.
    """
    name = _require_text(company, "company")
    return {
        "company": name,
        "google_search_url": _google_search_url(f'"{name}" vazamento dados breach'),
        "bing_search_url": _bing_search_url(f'"{name}" data breach vazamento'),
        "news_search_url": f"https://news.google.com/search?q={quote(name + ' vazamento dados', safe='')}&hl=pt-BR&gl=BR&ceid=BR:pt-419",
    }


def corp_company_open_data_dataset_search(company: str) -> dict[str, Any]:
    """Busca datasets abertos sobre a empresa em portais públicos.

    Aponta para o dados.gov.br e o catalog.data.gov. Só monta URLs.
    """
    name = _require_text(company, "company")
    encoded = quote(name, safe="")
    return {
        "company": name,
        "dados_gov_br_url": f"https://dados.gov.br/dados/conjuntos-dados?q={encoded}",
        "data_gov_url": f"https://catalog.data.gov/dataset?q={encoded}",
        "google_search_url": _google_search_url(f"{name} dataset dados abertos"),
    }


def corp_company_brand_variant_search(company: str) -> dict[str, Any]:
    """Busca variações de marca da empresa em registros públicos.

    Gera variações do nome (compacto, hifenizado, iniciais, sem sufixo)
    e monta URLs de busca de marca no INPI e em buscadores. Só gera
    variantes e monta URLs — não consulta nenhum registro.
    """
    name = _require_text(company, "company")
    tokens = _company_tokens(name)
    if not tokens:
        raise ValidationError("não foi possível extrair tokens do nome da empresa", field="company")
    compact = "".join(tokens)
    hyphenated = "-".join(tokens)
    initials = "".join(token[0] for token in tokens if token)
    spaced = " ".join(tokens)
    variants = sorted({spaced, compact, hyphenated, initials.upper(), name.strip()})
    encoded = quote(spaced, safe="")
    return {
        "company": name,
        "core_name": spaced,
        "variants": variants,
        "inpi_url": "https://busca.inpi.gov.br/pePI/jsp/marcas/Pesquisa_classe_basica.jsp",
        "inpi_search_url": _google_search_url(f"site:busca.inpi.gov.br {spaced} marca"),
        "google_search_url": _google_search_url(f'"{spaced}" marca registrada'),
    }


# ---------------------------------------------------------------------------
# Correspondência, padrões e extração offline de registros públicos


def corp_company_domain_match(company: str, domain: str) -> dict[str, Any]:
    """Verifica se domínio público corresponde ao nome empresarial.

    Compara o slug do nome (sem sufixos legais e sem acento) com os
    rótulos do domínio: igualdade, contenção e sobreposição de tokens.
    Devolve um escore 0-1 e a classificação (``exact``, ``strong``,
    ``partial`` ou ``none``). Não resolve DNS nem faz requisição.
    """
    name = _require_text(company, "company")
    clean_domain = _validate_domain(domain)
    slug = _company_slug(name)
    if not slug:
        raise ValidationError("não foi possível extrair o nome essencial da empresa", field="company")
    labels = clean_domain.split(".")
    base = labels[0] if labels else ""
    registrable = ".".join(labels[-2:]) if len(labels) >= 2 else clean_domain
    tokens = _company_tokens(name)
    label_tokens = set(re.split(r"[-_]", base))
    token_overlap = len(set(tokens) & label_tokens) / max(len(set(tokens)), 1)
    if base == slug or registrable == slug:
        score, verdict = 1.0, "exact"
    elif slug in base or base in slug:
        score, verdict = 0.8, "strong"
    elif token_overlap >= 0.5:
        score, verdict = round(0.4 + 0.4 * token_overlap, 2), "partial"
    elif token_overlap > 0:
        score, verdict = round(0.2 + 0.2 * token_overlap, 2), "partial"
    else:
        score, verdict = 0.0, "none"
    return {
        "company": name,
        "domain": clean_domain,
        "company_slug": slug,
        "domain_base": base,
        "score": score,
        "match": verdict in ("exact", "strong"),
        "verdict": verdict,
        "token_overlap": round(token_overlap, 2),
    }


def corp_company_email_pattern_guess(
    domain: str,
    *,
    first_name: str | None = None,
    last_name: str | None = None,
) -> dict[str, Any]:
    """Sugere padrão de e-mail corporativo a partir do domínio público.

    Devolve padrões prováveis (``nome.sobrenome@``, ``inicial+sobrenome@``
    etc.) e endereços genéricos (``contato@``, ``sac@``). São apenas
    palpites a partir do domínio — nenhum endereço é verificado nem
    confirmado como existente.
    """
    clean_domain = _validate_domain(domain)
    first = _strip_accents(first_name.strip().lower()) if isinstance(first_name, str) and first_name.strip() else ""
    last = _strip_accents(last_name.strip().lower()) if isinstance(last_name, str) and last_name.strip() else ""
    first = re.sub(r"[^a-z]+", "", first)
    last = re.sub(r"[^a-z]+", "", last)
    patterns: list[dict[str, str]] = []
    if first and last:
        candidates = [
            ("nome.sobrenome", f"{first}.{last}"),
            ("nome_sobrenome", f"{first}_{last}"),
            ("inicial+sobrenome", f"{first[0]}{last}"),
            ("nome+inicial", f"{first}{last[0]}"),
            ("somente_nome", first),
            ("nome-sobrenome", f"{first}-{last}"),
        ]
        for label, local in candidates:
            patterns.append({"pattern": label, "example": f"{local}@{clean_domain}"})
    elif first:
        patterns.append({"pattern": "somente_nome", "example": f"{first}@{clean_domain}"})
    else:
        for label, local in (
            ("nome.sobrenome", "nome.sobrenome"),
            ("inicial+sobrenome", "inicialsobrenome"),
            ("somente_nome", "nome"),
        ):
            patterns.append({"pattern": label, "example": f"{local}@{clean_domain}"})
    generic = [f"{local}@{clean_domain}" for local in ("contato", "sac", "comercial", "vendas", "suporte", "rh")]
    return {
        "domain": clean_domain,
        "first_name": first or None,
        "last_name": last or None,
        "patterns": patterns,
        "generic_addresses": generic,
        "note": "Padrões prováveis apenas; nenhum endereço foi verificado.",
    }


def corp_company_subsidiary_hint(
    company: str, records: list[dict[str, Any]]
) -> dict[str, Any]:
    """Indica possíveis subsidiárias por nomes relacionados em registros.

    Recebe registros públicos (dicts com ``name`` e opcionalmente
    ``cnpj``) e devolve os que partilham tokens distintivos com a
    empresa-base, ordenados pelo número de tokens em comum. São
    indícios, não prova de vínculo societário.
    """
    name = _require_text(company, "company")
    records = _require_list(records, "records")
    base_tokens = {token for token in _company_tokens(name) if len(token) >= 4}
    if not base_tokens:
        raise ValidationError("o nome da empresa não tem tokens distintivos", field="company")
    hints: list[dict[str, Any]] = []
    for record in records:
        if not isinstance(record, dict):
            raise ValidationError("cada registro tem de ser um dict", field="records")
        other = record.get("name")
        if not isinstance(other, str) or not other.strip() or other.strip() == name.strip():
            continue
        other_tokens = {token for token in _company_tokens(other) if len(token) >= 4}
        shared = sorted(base_tokens & other_tokens)
        if not shared:
            continue
        hints.append({
            "name": other.strip(),
            "cnpj": record.get("cnpj"),
            "shared_tokens": shared,
            "shared_count": len(shared),
        })
    hints.sort(key=lambda item: (-item["shared_count"], item["name"]))
    return {"company": name, "hints": hints, "hint_count": len(hints)}


def _record_text(record: Any) -> str:
    """Texto de um registro público (dict ou string) para extração por regex."""
    if isinstance(record, dict):
        parts: list[str] = []
        for key in ("address", "endereco", "logradouro", "street", "phone", "telefone",
                    "founded", "fundacao", "data_abertura", "capital", "capital_social",
                    "cnae", "cnaes", "activity", "name", "nome"):
            value = record.get(key)
            if isinstance(value, (str, int, float)):
                parts.append(str(value))
            elif isinstance(value, list):
                parts.extend(str(item) for item in value if isinstance(item, (str, int, float)))
        return " ".join(parts)
    if isinstance(record, str):
        return record
    raise ValidationError("o registro tem de ser um dict ou uma string", field="record")


def corp_company_address_public_extract(record: Any) -> dict[str, Any]:
    """Extrai endereço público da empresa a partir do registro.

    Aceita um dict de registro (campos ``address``/``endereco`` etc.)
    ou texto livre; extrai logradouro, CEP, cidade/UF quando presentes.
    Só lê o que o registro público já contém.
    """
    if isinstance(record, dict):
        text = _record_text(record)
        raw_address = record.get("address") or record.get("endereco") or ""
    elif isinstance(record, str):
        text = record
        raw_address = record
    else:
        raise ValidationError("o registro tem de ser um dict ou uma string", field="record")
    if not text.strip():
        raise ValidationError("o registro está vazio", field="record")
    cep_match = _CEP_RE.search(text)
    cep = cep_match.group(0) if cep_match else None
    city_state: str | None = None
    uf_match = re.search(r"\b([A-Z][a-zÀ-ú]+(?:\s+[A-Z][a-zÀ-ú]+)*)\s*-\s*([A-Z]{2})\b", text)
    if uf_match:
        city_state = f"{uf_match.group(1).strip()} - {uf_match.group(2)}"
    street: str | None = None
    street_match = re.search(
        r"\b((?:Rua|Av\.?|Avenida|Rodovia|Praça|Travessa|Alameda|Estrada)\s+[^,;]{3,80})",
        text,
        re.IGNORECASE,
    )
    if street_match:
        street = street_match.group(1).strip()
    return {
        "raw": raw_address if isinstance(raw_address, str) else text.strip()[:500],
        "street": street,
        "cep": cep,
        "city_state": city_state,
        "found": bool(street or cep or city_state),
    }


def corp_company_phone_public_extract(record: Any) -> dict[str, Any]:
    """Extrai telefone público da empresa a partir do registro.

    Aceita dict (campo ``phone``/``telefone``) ou texto; normaliza
    telefones brasileiros para ``(DD) NNNNN-NNNN``. Só lê o que o
    registro público já contém.
    """
    text = _record_text(record) if isinstance(record, (dict, str)) else None
    if text is None:
        raise ValidationError("o registro tem de ser um dict ou uma string", field="record")
    if not text.strip():
        raise ValidationError("o registro está vazio", field="record")
    phones: list[str] = []
    for match in _PHONE_BR_RE.finditer(text):
        ddd, first, second = match.groups()
        if len(first) == 5:
            formatted = f"({ddd}) {first}-{second}"
        else:
            formatted = f"({ddd}) {first}-{second}"
        if formatted not in phones:
            phones.append(formatted)
    return {"phones": phones, "phone_count": len(phones), "found": bool(phones)}


def corp_company_founding_date_public(record: Any) -> dict[str, Any]:
    """Data de fundação pública da empresa a partir do registro.

    Aceita dict (campo ``founded``/``data_abertura``) ou texto com data
    BR/ISO. Devolve a data em ISO e a idade em anos (quando calculável).
    """
    if isinstance(record, dict):
        raw = record.get("founded") or record.get("fundacao") or record.get("data_abertura") or record.get("opening_date")
        parsed = _parse_date(raw)
        text = "" if parsed else _record_text(record)
    elif isinstance(record, str):
        raw = record
        parsed = _parse_date(record)
        text = record
    else:
        raise ValidationError("o registro tem de ser um dict ou uma string", field="record")
    if parsed is None and isinstance(text, str):
        parsed = _parse_date(text)
    if parsed is None:
        return {"founded": None, "founded_iso": None, "age_years": None, "found": False}
    today = date.today()
    age = today.year - parsed.year - ((today.month, today.day) < (parsed.month, parsed.day))
    return {
        "founded": parsed.isoformat(),
        "founded_iso": parsed.isoformat(),
        "age_years": age,
        "found": True,
    }


def corp_company_capital_public(record: Any) -> dict[str, Any]:
    """Capital social público da empresa a partir do registro.

    Aceita dict (campo ``capital``/``capital_social``) ou texto com
    valor em reais. Devolve o valor numérico e a faixa (micro/pequeno/
    médio/grande, por faixas usuais de referência).
    """
    if isinstance(record, dict):
        raw = record.get("capital") or record.get("capital_social") or record.get("share_capital")
        amount = _parse_amount(raw)
        if amount is None:
            amount = _parse_amount(_record_text(record))
    elif isinstance(record, str):
        amount = _parse_amount(record)
    else:
        raise ValidationError("o registro tem de ser um dict ou uma string", field="record")
    if amount is None:
        return {"capital": None, "capital_brl": None, "range": None, "found": False}
    if amount < 100_000:
        band = "micro"
    elif amount < 1_000_000:
        band = "pequeno"
    elif amount < 10_000_000:
        band = "medio"
    else:
        band = "grande"
    return {"capital": amount, "capital_brl": amount, "range": band, "found": True}


def corp_company_cnae_description_lookup(cnae: str) -> dict[str, Any]:
    """Descrição de um código CNAE por tabela pública.

    Aceita ``6201-5/00`` ou 7 dígitos (``6201500``). Devolve a descrição
    do código exato quando conhecida, ou a da divisão (2 dígitos) como
    fallback; códigos fora da tabela devolvem ``known: False``.
    """
    if not isinstance(cnae, str) or not cnae.strip():
        raise ValidationError("cnae tem de ser uma string não vazia", field="cnae")
    text = cnae.strip()
    match = _CNAE_RE.match(text)
    if match:
        normalized = f"{match.group(1)}-{match.group(2)}/{match.group(3)}"
    else:
        digits = re.sub(r"\D", "", text)
        if len(digits) != 7:
            raise ValidationError(f"código CNAE inválido: {cnae!r}", field="cnae")
        normalized = f"{digits[:4]}-{digits[4]}/{digits[5:]}"
    description = _CNAE_CODES.get(normalized)
    division = normalized[:2]
    division_desc = _CNAE_DIVISIONS.get(division)
    if description is not None:
        return {
            "cnae": normalized,
            "description": description,
            "division": division,
            "division_description": division_desc,
            "known": True,
            "exact": True,
        }
    return {
        "cnae": normalized,
        "description": division_desc,
        "division": division,
        "division_description": division_desc,
        "known": division_desc is not None,
        "exact": False,
    }


def corp_company_activity_code_profile(cnaes: list[str]) -> dict[str, Any]:
    """Perfil de códigos de atividade CNAE da empresa.

    Recebe a lista de CNAEs do registro público e agrupa por divisão,
    contando códigos por divisão e indicando a atividade principal
    (primeiro código da lista). Códigos inválidos levantam erro.
    """
    codes = _require_list(cnaes, "cnaes")
    if not all(isinstance(item, str) for item in codes):
        raise ValidationError("cada CNAE tem de ser uma string", field="cnaes")
    looked_up = [corp_company_cnae_description_lookup(item) for item in codes]
    by_division: dict[str, dict[str, Any]] = {}
    for item in looked_up:
        division = item["division"]
        entry = by_division.setdefault(
            division, {"division": division, "description": item["division_description"], "count": 0, "codes": []}
        )
        entry["count"] += 1
        entry["codes"].append(item["cnae"])
    return {
        "codes": [item["cnae"] for item in looked_up],
        "descriptions": [item["description"] for item in looked_up],
        "primary": looked_up[0]["cnae"] if looked_up else None,
        "primary_description": looked_up[0]["description"] if looked_up else None,
        "by_division": dict(sorted(by_division.items())),
        "division_count": len(by_division),
        "total": len(looked_up),
    }


def corp_company_partner_network(records: list[dict[str, Any]]) -> dict[str, Any]:
    """Rede de sócios ligando vários CNPJs públicos.

    Recebe registros (``cnpj``, ``name``, ``partners``: lista de nomes
    de sócios) e devolve o mapa sócio → CNPJs e as ligações entre
    empresas que partilham ao menos um sócio. Só usa o quadro
    societário público informado.
    """
    records = _require_list(records, "records")
    partner_to_companies: dict[str, list[str]] = {}
    companies: list[dict[str, Any]] = []
    for record in records:
        if not isinstance(record, dict):
            raise ValidationError("cada registro tem de ser um dict", field="records")
        cnpj = record.get("cnpj")
        name = record.get("name")
        partners = record.get("partners") or []
        if not isinstance(name, str) or not name.strip():
            raise ValidationError("cada registro precisa de name", field="records")
        if not isinstance(partners, list) or not all(isinstance(p, str) for p in partners):
            raise ValidationError("partners tem de ser uma lista de strings", field="records")
        label = str(cnpj) if cnpj else name.strip()
        companies.append({"cnpj": cnpj, "name": name.strip(), "partners": sorted({p.strip() for p in partners if p.strip()})})
        for partner in companies[-1]["partners"]:
            partner_to_companies.setdefault(partner, [])
            if label not in partner_to_companies[partner]:
                partner_to_companies[partner].append(label)
    links: list[dict[str, Any]] = []
    for i, first in enumerate(companies):
        for second in companies[i + 1:]:
            shared = sorted(set(first["partners"]) & set(second["partners"]))
            if shared:
                links.append({
                    "company_a": first["name"],
                    "company_b": second["name"],
                    "cnpj_a": first["cnpj"],
                    "cnpj_b": second["cnpj"],
                    "shared_partners": shared,
                })
    return {
        "companies": companies,
        "partners": {partner: sorted(cnpjs) for partner, cnpjs in sorted(partner_to_companies.items())},
        "partner_count": len(partner_to_companies),
        "links": links,
        "link_count": len(links),
    }


def corp_company_partner_overlap_detect(
    company_a: Any, company_b: Any
) -> dict[str, Any]:
    """Detecta sócio em comum entre duas empresas públicas.

    Aceita dois registros (dicts com ``partners``) ou duas listas de
    sócios. Devolve os sócios em comum e a fração de sobreposição
    (Jaccard) dos quadros societários.
    """
    def _partners(value: Any, field: str) -> list[str]:
        if isinstance(value, dict):
            partners = value.get("partners") or []
        elif isinstance(value, list):
            partners = value
        else:
            raise ValidationError(f"{field} tem de ser um dict com partners ou uma lista", field=field)
        if not isinstance(partners, list) or not all(isinstance(p, str) for p in partners):
            raise ValidationError(f"{field}: partners tem de ser uma lista de strings", field=field)
        return sorted({p.strip() for p in partners if p.strip()})

    partners_a = _partners(company_a, "company_a")
    partners_b = _partners(company_b, "company_b")
    set_a, set_b = set(partners_a), set(partners_b)
    common = sorted(set_a & set_b)
    union = set_a | set_b
    return {
        "partners_a": partners_a,
        "partners_b": partners_b,
        "common_partners": common,
        "common_count": len(common),
        "has_overlap": bool(common),
        "jaccard": round(len(common) / len(union), 3) if union else 0.0,
    }


def corp_company_director_history_signals(entries: list[dict[str, Any]]) -> dict[str, Any]:
    """Sinais de histórico de diretoria em registros públicos.

    Recebe cargos (``person``, ``role``, ``company``, ``start``, ``end``
    opcional) e devolve, por pessoa, nº de cargos, tempo total, cargos
    simultâneos e lacunas; e sinais agregados (rotatividade, pessoas
    com muitos cargos). Datas em DD/MM/AAAA ou ISO.
    """
    entries = _require_list(entries, "entries")
    by_person: dict[str, dict[str, Any]] = {}
    for entry in entries:
        if not isinstance(entry, dict):
            raise ValidationError("cada entrada tem de ser um dict", field="entries")
        person = entry.get("person")
        if not isinstance(person, str) or not person.strip():
            raise ValidationError("cada entrada precisa de person", field="entries")
        start = _parse_date(entry.get("start"))
        end = _parse_date(entry.get("end")) if entry.get("end") else None
        if start is None:
            raise ValidationError(f"entrada de {person!r} sem start válido", field="entries")
        if end is not None and end < start:
            raise ValidationError(f"entrada de {person!r} com end antes de start", field="entries")
        person_data = by_person.setdefault(person.strip(), {"person": person.strip(), "roles": []})
        person_data["roles"].append({
            "role": entry.get("role"),
            "company": entry.get("company"),
            "start": start.isoformat(),
            "end": end.isoformat() if end else None,
            "_start": start,
            "_end": end or date.today(),
        })
    people: list[dict[str, Any]] = []
    for person_data in by_person.values():
        roles = sorted(person_data["roles"], key=lambda r: r["_start"])
        total_days = sum((role["_end"] - role["_start"]).days for role in roles)
        concurrent = 0
        gaps: list[dict[str, Any]] = []
        for first, second in zip(roles, roles[1:]):
            if second["_start"] <= first["_end"]:
                concurrent += 1
            else:
                gaps.append({
                    "gap_days": (second["_start"] - first["_end"]).days,
                    "from": first["_end"].isoformat(),
                    "to": second["_start"].isoformat(),
                })
        people.append({
            "person": person_data["person"],
            "role_count": len(roles),
            "total_days": total_days,
            "concurrent_roles": concurrent,
            "gaps": gaps,
            "roles": [{k: v for k, v in role.items() if not k.startswith("_")} for role in roles],
        })
    people.sort(key=lambda p: (-p["role_count"], p["person"]))
    return {
        "people": people,
        "person_count": len(people),
        "total_roles": sum(p["role_count"] for p in people),
        "multi_role_people": [p["person"] for p in people if p["role_count"] > 1],
        "high_turnover": [p["person"] for p in people if p["role_count"] >= 3],
    }


def corp_company_politically_exposed_hint(data: dict[str, Any]) -> dict[str, Any]:
    """Indica exposição política por cargos e doações públicas.

    Recebe dados públicos (``positions``: cargos ocupados; ``donations``:
    doações eleitorais) e devolve sinais: cargo eletivo/comissionado,
    doações a campanhas e um nível (``none``/``low``/``medium``/``high``).
    São indícios a partir de dados já públicos — não é classificação
    oficial de pessoa politicamente exposta.
    """
    if not isinstance(data, dict):
        raise ValidationError("data tem de ser um dict", field="data")
    positions = data.get("positions") or []
    donations = data.get("donations") or []
    if not isinstance(positions, list) or not isinstance(donations, list):
        raise ValidationError("positions e donations têm de ser listas", field="data")
    elective_words = ("prefeito", "vereador", "deputado", "senador", "governador", "presidente", "ministro", "secretario", "secretário")
    signals: list[str] = []
    elective = [p for p in positions if isinstance(p, dict) and any(w in str(p.get("title", "")).lower() for w in elective_words)]
    if elective:
        signals.append(f"cargo público eletivo/comissionado: {len(elective)}")
    donation_total = sum((_parse_amount(d.get("amount")) or 0.0) for d in donations if isinstance(d, dict))
    if donations:
        signals.append(f"doações eleitorais públicas: {len(donations)} (total R$ {donation_total:,.2f})")
    score = 0
    if elective:
        score += 2
    if donation_total > 0:
        score += 1
    if donation_total >= 100_000:
        score += 1
    level = "none" if score == 0 else ("low" if score == 1 else ("medium" if score == 2 else "high"))
    return {
        "positions": positions,
        "donations": donations,
        "elective_positions": elective,
        "donation_count": len(donations),
        "donation_total_brl": round(donation_total, 2),
        "signals": signals,
        "exposure_level": level,
        "politically_exposed_hint": level in ("medium", "high"),
    }


def corp_company_donation_profile_public(donations: list[dict[str, Any]]) -> dict[str, Any]:
    """Perfil de doações eleitorais públicas ligadas à empresa.

    Recebe registros de doação (``donor``, ``recipient``, ``year``,
    ``amount``) de dados abertos do TSE e agrega por ano e por
    destinatário. Só agrega os dados informados.
    """
    donations = _require_list(donations, "donations")
    by_year: dict[str, float] = {}
    by_recipient: dict[str, float] = {}
    total = 0.0
    years: list[int] = []
    for donation in donations:
        if not isinstance(donation, dict):
            raise ValidationError("cada doação tem de ser um dict", field="donations")
        amount = _parse_amount(donation.get("amount"))
        if amount is None:
            raise ValidationError("cada doação precisa de amount numérico", field="donations")
        year = donation.get("year")
        if not isinstance(year, int) or not 1900 <= year <= 2100:
            raise ValidationError("cada doação precisa de year válido", field="donations")
        recipient = str(donation.get("recipient") or "desconhecido")
        total += amount
        years.append(year)
        by_year[str(year)] = by_year.get(str(year), 0.0) + amount
        by_recipient[recipient] = by_recipient.get(recipient, 0.0) + amount
    top_recipients = sorted(
        ({"recipient": name, "total": round(value, 2)} for name, value in by_recipient.items()),
        key=lambda item: -item["total"],
    )
    return {
        "donation_count": len(donations),
        "total_brl": round(total, 2),
        "by_year": {year: round(value, 2) for year, value in sorted(by_year.items())},
        "by_recipient": {name: round(value, 2) for name, value in sorted(by_recipient.items())},
        "top_recipients": top_recipients[:10],
        "year_range": [min(years), max(years)] if years else None,
    }


def corp_company_reputation_score_public(signals: dict[str, Any]) -> dict[str, Any]:
    """Score de reputação agregando sinais públicos da empresa.

    Parte de 50 pontos e soma/penaliza: avaliação média (0-5) até +20,
    notícias positivas até +10; sanções -30 cada (máx. -30), processos
    -5 cada (máx. -20), menções de vazamento -10 cada (máx. -20),
    notícias negativas -3 cada (máx. -15). Resultado 0-100 com nível
    ``ruim``/``regular``/``boa``/``excelente``. É um agregado
    heurístico, não uma avaliação oficial.
    """
    if not isinstance(signals, dict):
        raise ValidationError("signals tem de ser um dict", field="signals")

    def _count(key: str) -> int:
        value = signals.get(key, 0)
        if isinstance(value, bool) or not isinstance(value, (int, float)) or value < 0:
            raise ValidationError(f"{key} tem de ser um número >= 0", field="signals")
        return int(value)

    def _score_0_5(key: str) -> float:
        value = signals.get(key)
        if value is None:
            return None  # type: ignore[return-value]
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not 0 <= value <= 5:
            raise ValidationError(f"{key} tem de ser um número entre 0 e 5", field="signals")
        return float(value)

    review_score = _score_0_5("review_score")
    positive_news = _count("positive_news")
    negative_news = _count("negative_news")
    sanctions = _count("sanctions")
    lawsuits = _count("lawsuits")
    breach_mentions = _count("breach_mentions")
    breakdown: dict[str, float] = {"base": 50.0}
    score = 50.0
    if review_score is not None:
        delta = round(review_score / 5.0 * 20.0, 2)
        breakdown["reviews"] = delta
        score += delta
    if positive_news:
        delta = min(10.0, positive_news * 2.0)
        breakdown["positive_news"] = delta
        score += delta
    if negative_news:
        delta = -min(15.0, negative_news * 3.0)
        breakdown["negative_news"] = delta
        score += delta
    if sanctions:
        delta = -min(30.0, sanctions * 30.0)
        breakdown["sanctions"] = delta
        score += delta
    if lawsuits:
        delta = -min(20.0, lawsuits * 5.0)
        breakdown["lawsuits"] = delta
        score += delta
    if breach_mentions:
        delta = -min(20.0, breach_mentions * 10.0)
        breakdown["breach_mentions"] = delta
        score += delta
    score = max(0.0, min(100.0, round(score, 2)))
    level = "ruim" if score < 30 else ("regular" if score < 55 else ("boa" if score < 80 else "excelente"))
    return {"score": score, "level": level, "breakdown": breakdown}


def corp_company_impersonation_signals(
    brand: str, candidates: list[str], *, official_domain: str | None = None
) -> dict[str, Any]:
    """Sinais de domínios e perfis que imitam a marca.

    Recebe a marca e domínios candidatos (ex.: vindos do crt.sh) e
    aponta os parecidos: distância de edição ≤ 2 do nome da marca,
    marca com prefixo/sufixo extra, ou marca hifenizada. Cada achado
    traz ``signal`` (``typosquat``/``lookalike``/``affix``) e um escore.
    O domínio oficial, quando informado, é excluído.
    """
    name = _require_text(brand, "brand")
    candidates = _require_list(candidates, "candidates", allow_empty=True)
    if not all(isinstance(item, str) for item in candidates):
        raise ValidationError("cada candidato tem de ser uma string", field="candidates")
    official = _validate_domain(official_domain) if official_domain is not None else None
    slug = _company_slug(name)
    if not slug:
        raise ValidationError("não foi possível extrair o nome essencial da marca", field="brand")
    findings: list[dict[str, Any]] = []
    for candidate in candidates:
        try:
            clean = _validate_domain(candidate)
        except ValidationError:
            continue
        if official and clean == official:
            continue
        base = clean.split(".")[0]
        compact = re.sub(r"[^a-z0-9]", "", base)
        distance = _levenshtein(compact, slug, limit=3)
        signal: str | None = None
        score = 0.0
        reason = ""
        if distance == 1:
            signal, score, reason = "typosquat", 0.9, "difere da marca por 1 caractere"
        elif distance == 2:
            signal, score, reason = "typosquat", 0.7, "difere da marca por 2 caracteres"
        elif slug in compact and compact != slug:
            signal, score, reason = "affix", 0.6, "contém a marca com prefixo/sufixo extra"
        elif compact in slug and len(compact) >= 4:
            signal, score, reason = "lookalike", 0.5, "subconjunto da marca (possível truncamento)"
        if signal:
            findings.append({
                "domain": clean,
                "signal": signal,
                "score": score,
                "reason": reason,
                "edit_distance": distance,
            })
    findings.sort(key=lambda item: (-item["score"], item["domain"]))
    return {
        "brand": name,
        "brand_slug": slug,
        "official_domain": official,
        "findings": findings,
        "finding_count": len(findings),
        "checked": len(candidates),
    }


def corp_company_stock_ticker_lookup(
    company: str, *, tickers: dict[str, str] | None = None
) -> dict[str, Any]:
    """Localiza ticker de bolsa da empresa por nome.

    Com ``tickers`` (dict nome → ticker, ex.: de lista pública da B3
    ou da SEC), casa o nome por substring; sem ele, devolve URLs de
    busca pública (B3 e Yahoo Finance). Não adivinha tickers.
    """
    name = _require_text(company, "company")
    core = _company_core(name).lower()
    encoded = quote(name, safe="")
    result: dict[str, Any] = {
        "company": name,
        "ticker": None,
        "matched_name": None,
        "b3_search_url": f"https://www.b3.com.br/pt_br/produtos-e-servicos/negociacao/renda-variavel/empresas-listadas.htm",
        "yahoo_search_url": f"https://finance.yahoo.com/lookup/?s={encoded}",
        "google_search_url": _google_search_url(f"{name} ticker bolsa ação"),
    }
    if tickers is not None:
        if not isinstance(tickers, dict):
            raise ValidationError("tickers tem de ser um dict nome -> ticker", field="tickers")
        best: tuple[str, str] | None = None
        for key, value in tickers.items():
            if not isinstance(key, str) or not isinstance(value, str):
                raise ValidationError("tickers tem de mapear strings para strings", field="tickers")
            key_core = _company_core(key).lower()
            if core and (core in key_core or key_core in core):
                if best is None or len(key_core) > len(_company_core(best[0]).lower()):
                    best = (key, value)
        if best is not None:
            result["ticker"] = best[1].strip().upper()
            result["matched_name"] = best[0]
    return result


# ---------------------------------------------------------------------------
# Rede (só via net.fetch, FETCH injetável)


def corp_company_website_technology_profile(
    domain: str, fetcher: Callable[..., FetchResult] = FETCH
) -> dict[str, Any]:
    """Perfil de tecnologias do site público da empresa.

    Busca a página inicial e identifica tecnologias por cabeçalhos e
    marcadores no HTML (CMS, frameworks JS, analytics, CDN). Devolve a
    lista de tecnologias e os sinais que as detectaram.
    """
    clean = _validate_domain(domain)
    url = f"https://{clean}/"
    result = fetcher(
        url,
        headers={"Accept": "text/html"},
        allowed_hosts=(clean,),
        max_bytes=4 * 1024 * 1024,
        timeout=25.0,
        keep_all_headers=True,
    )
    if result.status >= 400:
        raise NetworkError(f"o site respondeu HTTP {result.status}: {url}")
    try:
        html = result.body.decode("utf-8", errors="replace")
    except Exception as exc:  # pragma: no cover - decode com replace não falha
        raise NetworkError("não foi possível decodificar o HTML do site") from exc
    lowered = html.lower()
    headers_lower = {key.lower(): value for key, value in result.headers.items()}
    signals: dict[str, list[str]] = {}
    for tech, needles in _TECH_SIGNATURES:
        found = [needle for needle in needles if needle.lower() in lowered]
        if found:
            signals[tech] = found
    server = headers_lower.get("server")
    if server:
        signals.setdefault("Servidor HTTP", []).append(f"Server: {server}")
    powered = headers_lower.get("x-powered-by")
    if powered:
        signals.setdefault("X-Powered-By", []).append(powered)
    generator = re.search(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)', html, re.IGNORECASE)
    if generator:
        signals.setdefault("Gerador", []).append(generator.group(1))
    return {
        "domain": clean,
        "url": url,
        "status": result.status,
        "server": server,
        "technologies": sorted(signals),
        "signals": signals,
    }


def corp_company_press_release_rss(
    domain: str, fetcher: Callable[..., FetchResult] = FETCH
) -> dict[str, Any]:
    """Descobre feed RSS público de comunicados da empresa.

    Busca a página inicial e procura o ``<link rel="alternate"
    type="application/rss+xml">``; sem ele, devolve os caminhos
    habituais de feed como candidatos a verificar.
    """
    clean = _validate_domain(domain)
    url = f"https://{clean}/"
    result = fetcher(
        url,
        headers={"Accept": "text/html"},
        allowed_hosts=(clean,),
        max_bytes=4 * 1024 * 1024,
        timeout=25.0,
    )
    if result.status >= 400:
        raise NetworkError(f"o site respondeu HTTP {result.status}: {url}")
    html = result.body.decode("utf-8", errors="replace")
    rss_url: str | None = None
    link_match = re.search(
        r'<link[^>]+type=["\']application/rss\+xml["\'][^>]+href=["\']([^"\']+)["\']'
        r'|<link[^>]+href=["\']([^"\']+)["\'][^>]+type=["\']application/rss\+xml["\']',
        html,
        re.IGNORECASE,
    )
    if link_match:
        href = link_match.group(1) or link_match.group(2)
        rss_url = urljoin(url, href)
    candidates = [urljoin(url, path) for path in
                  ("/feed", "/feed.xml", "/rss.xml", "/rss", "/blog/feed", "/press/feed", "/noticias/feed", "/imprensa/feed")]
    return {
        "domain": clean,
        "site_url": url,
        "rss_url": rss_url,
        "found": rss_url is not None,
        "candidates": candidates,
    }


def corp_company_domain_portfolio(
    domain: str, fetcher: Callable[..., FetchResult] = FETCH
) -> dict[str, Any]:
    """Portfólio de domínios com mesmo registrante público.

    Lista os nomes presentes nos certificados do crt.sh para o domínio
    (subdomínios e SANs), que indicam o portfólio de domínios da
    organização. Fonte: crt.sh público.
    """
    clean = _validate_domain(domain)
    rows = _crtsh_rows(clean, fetcher)
    domains: set[str] = set()
    for row in rows:
        for raw in str(row.get("name_value", "")).splitlines():
            name = raw.strip().lower().rstrip(".").lstrip("*.")
            if name and _DOMAIN_RE.match(name):
                domains.add(name)
    return {
        "domain": clean,
        "domains": sorted(domains),
        "domain_count": len(domains),
        "certificate_count": len(rows),
        "source": "crt.sh",
    }


def corp_company_ssl_cert_portfolio(
    domain: str, fetcher: Callable[..., FetchResult] = FETCH
) -> dict[str, Any]:
    """Portfólio de certificados com o nome da empresa.

    Lista os certificados do crt.sh para o domínio, com emissor,
    nome comum e janela de validade. Fonte: crt.sh público.
    """
    clean = _validate_domain(domain)
    rows = _crtsh_rows(clean, fetcher)
    certificates: list[dict[str, Any]] = []
    for row in rows:
        certificates.append({
            "id": row.get("id"),
            "common_name": str(row.get("common_name", "")),
            "issuer_name": str(row.get("issuer_name", "")),
            "not_before": str(row.get("not_before", "")),
            "not_after": str(row.get("not_after", "")),
            "name_value": str(row.get("name_value", "")),
        })
    certificates.sort(key=lambda item: item["not_before"], reverse=True)
    return {
        "domain": clean,
        "certificates": certificates,
        "certificate_count": len(certificates),
        "source": "crt.sh",
    }


def corp_company_social_account_verify(
    domain: str, fetcher: Callable[..., FetchResult] = FETCH
) -> dict[str, Any]:
    """Confere se perfil social pertence à empresa por link no site oficial.

    Busca a página inicial do site oficial e extrai links para redes
    sociais conhecidas. Um perfil só é considerado verificado quando o
    próprio site oficial aponta para ele. Devolve os perfis por rede.
    """
    clean = _validate_domain(domain)
    url = f"https://{clean}/"
    result = fetcher(
        url,
        headers={"Accept": "text/html"},
        allowed_hosts=(clean,),
        max_bytes=4 * 1024 * 1024,
        timeout=25.0,
    )
    if result.status >= 400:
        raise NetworkError(f"o site respondeu HTTP {result.status}: {url}")
    html = result.body.decode("utf-8", errors="replace")
    hrefs = re.findall(r'href=["\']([^"\']+)["\']', html, re.IGNORECASE)
    profiles: dict[str, list[str]] = {}
    for platform, hosts in _SOCIAL_DOMAINS.items():
        found: list[str] = []
        for href in hrefs:
            try:
                host = (urlsplit(href).hostname or "").lower()
            except ValueError:
                continue
            if any(host == item or host.endswith("." + item) for item in hosts):
                if href not in found:
                    found.append(href)
        if found:
            profiles[platform] = sorted(found)
    return {
        "domain": clean,
        "site_url": url,
        "profiles": profiles,
        "verified_platforms": sorted(profiles),
        "profile_count": sum(len(urls) for urls in profiles.values()),
        "verified": bool(profiles),
    }


def corp_company_stock_price_public(
    ticker: str, fetcher: Callable[..., FetchResult] = FETCH
) -> dict[str, Any]:
    """Preço público atual da ação da empresa.

    Consulta a API pública de cotações do Yahoo Finance (sem chave) e
    devolve preço, moeda, bolsa, fechamento anterior e horário da
    cotação. Ticker inválido levanta ``ValidationError``.
    """
    if not isinstance(ticker, str) or not ticker.strip():
        raise ValidationError("ticker tem de ser uma string não vazia", field="ticker")
    symbol = ticker.strip().upper()
    if not _TICKER_RE.match(symbol):
        raise ValidationError(f"ticker inválido: {ticker!r}", field="ticker")
    url = f"https://query1.finance.yahoo.com/v8/finance/chart/{quote(symbol, safe='')}?interval=1d&range=1d"
    data = _fetch_json(url, allowed_hosts=("query1.finance.yahoo.com",), fetcher=fetcher)
    if not isinstance(data, dict):
        raise NetworkError("o Yahoo Finance devolveu um JSON inesperado")
    chart = data.get("chart") or {}
    results = chart.get("result") or []
    if not results or not isinstance(results[0], dict):
        raise NetworkError(f"sem cotação pública para o ticker {symbol}")
    meta = results[0].get("meta") or {}
    price = meta.get("regularMarketPrice")
    if not isinstance(price, (int, float)):
        raise NetworkError(f"sem preço público para o ticker {symbol}")
    market_time = meta.get("regularMarketTime")
    timestamp = None
    if isinstance(market_time, (int, float)):
        timestamp = datetime.fromtimestamp(market_time, tz=timezone.utc).isoformat()
    return {
        "ticker": symbol,
        "price": float(price),
        "currency": meta.get("currency"),
        "exchange": meta.get("exchangeName") or meta.get("fullExchangeName"),
        "previous_close": meta.get("previousClose"),
        "market_time": timestamp,
        "source": "Yahoo Finance (API pública)",
    }


def corp_company_sec_edgar_filing_list(
    cik: str, *, limit: int = 10, fetcher: Callable[..., FetchResult] = FETCH
) -> dict[str, Any]:
    """Lista filings públicos da empresa no SEC EDGAR.

    Consulta o endpoint público de submissions da SEC (sem chave) pelo
    CIK (10 dígitos, com zeros à esquerda) e devolve os filings
    recentes com links para o documento no EDGAR.
    """
    if not isinstance(cik, str) or not re.fullmatch(r"\d{1,10}", cik.strip()):
        raise ValidationError("cik tem de ser uma string de até 10 dígitos", field="cik")
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 100:
        raise ValidationError("limit tem de ser um inteiro entre 1 e 100", field="limit")
    padded = cik.strip().zfill(10)
    url = f"https://data.sec.gov/submissions/CIK{padded}.json"
    data = _fetch_json(
        url,
        allowed_hosts=("data.sec.gov",),
        headers={
            "Accept": "application/json",
            "User-Agent": "Garbeige/0.1 (OSINT local; contato do operador)",
        },
        fetcher=fetcher,
    )
    if data is None:
        raise NetworkError(f"nenhum filing público no EDGAR para o CIK {padded}")
    if not isinstance(data, dict):
        raise NetworkError("o EDGAR devolveu um JSON inesperado")
    filings = data.get("filings") or {}
    recent = filings.get("recent") or {}
    forms = recent.get("form") or []
    dates = recent.get("filingDate") or []
    accessions = recent.get("accessionNumber") or []
    documents = recent.get("primaryDocument") or []
    count = min(len(forms), len(dates), len(accessions), len(documents), limit)
    cik_int = str(int(padded))
    items: list[dict[str, Any]] = []
    for index in range(count):
        accession_nodash = accessions[index].replace("-", "")
        items.append({
            "form": forms[index],
            "filing_date": dates[index],
            "accession_number": accessions[index],
            "primary_document": documents[index],
            "url": f"https://www.sec.gov/Archives/edgar/data/{cik_int}/{accession_nodash}/{documents[index]}",
        })
    return {
        "cik": padded,
        "name": data.get("name"),
        "filings": items,
        "filing_count": len(items),
        "source": "SEC EDGAR (público, sem chave)",
    }


def corp_company_lei_lookup(
    company: str, fetcher: Callable[..., FetchResult] = FETCH
) -> dict[str, Any]:
    """Consulta identificador LEI da empresa na GLEIF.

    Busca por nome legal na API pública da GLEIF (sem chave) e devolve
    o LEI, o nome, o endereço legal e os status da entidade e do
    registro, quando encontrados.
    """
    name = _require_text(company, "company")
    encoded = quote(name, safe="")
    url = (
        "https://api.gleif.org/api/v1/lei-records"
        f"?filter%5Bentity.legalName%5D={encoded}&page%5Bsize%5D=5"
    )
    data = _fetch_json(url, allowed_hosts=("api.gleif.org",), fetcher=fetcher)
    if not isinstance(data, dict):
        raise NetworkError("a GLEIF devolveu um JSON inesperado")
    records = data.get("data") or []
    if not isinstance(records, list):
        raise NetworkError("a GLEIF devolveu um JSON inesperado")
    matches: list[dict[str, Any]] = []
    for record in records:
        if not isinstance(record, dict):
            continue
        attrs = record.get("attributes") or {}
        entity = attrs.get("entity") or {}
        matches.append({
            "lei": attrs.get("lei"),
            "legal_name": (entity.get("legalName") or {}).get("name"),
            "legal_address": entity.get("legalAddress"),
            "entity_status": entity.get("status"),
            "registration_status": (attrs.get("registration") or {}).get("status"),
        })
    return {
        "company": name,
        "matches": matches,
        "match_count": len(matches),
        "found": bool(matches),
        "source": "GLEIF (público, sem chave)",
    }


def corp_company_vat_validate_eu(
    country_code: str, vat_number: str, fetcher: Callable[..., FetchResult] = FETCH
) -> dict[str, Any]:
    """Valida número de IVA europeu via VIES público.

    Consulta a API REST pública do VIES com o código do país (2 letras)
    e o número de IVA, devolvendo se é válido e, quando disponível, o
    nome e o endereço registados.
    """
    if not isinstance(country_code, str) or not re.fullmatch(r"[A-Za-z]{2}", country_code.strip()):
        raise ValidationError("country_code tem de ter 2 letras", field="country_code")
    if not isinstance(vat_number, str) or not vat_number.strip():
        raise ValidationError("vat_number tem de ser uma string não vazia", field="vat_number")
    number = re.sub(r"[^A-Za-z0-9]", "", vat_number.strip())
    if not number or len(number) > 20:
        raise ValidationError("vat_number inválido", field="vat_number")
    country = country_code.strip().upper()
    url = f"https://ec.europa.eu/taxation_customs/vies/rest-api/ms/{country}/vat/{quote(number, safe='')}"
    data = _fetch_json(url, allowed_hosts=("ec.europa.eu",), fetcher=fetcher)
    if not isinstance(data, dict):
        raise NetworkError("o VIES devolveu um JSON inesperado")
    return {
        "country_code": country,
        "vat_number": number,
        "valid": bool(data.get("valid")),
        "name": data.get("name"),
        "address": data.get("address"),
        "source": "VIES (público)",
    }


def corp_company_us_sec_cik_lookup(
    company: str, fetcher: Callable[..., FetchResult] = FETCH
) -> dict[str, Any]:
    """Localiza CIK da empresa na SEC por nome.

    Baixa a tabela pública ``company_tickers.json`` da SEC (sem chave)
    e casa o nome por substring (ou o ticker exato). Devolve os
    candidatos com CIK, ticker e nome oficial.
    """
    name = _require_text(company, "company")
    url = "https://www.sec.gov/files/company_tickers.json"
    data = _fetch_json(
        url,
        allowed_hosts=("www.sec.gov",),
        headers={
            "Accept": "application/json",
            "User-Agent": "Garbeige/0.1 (OSINT local; contato do operador)",
        },
        fetcher=fetcher,
    )
    if not isinstance(data, dict):
        raise NetworkError("a SEC devolveu um JSON inesperado")
    core = _company_core(name).lower()
    matches: list[dict[str, Any]] = []
    for entry in data.values():
        if not isinstance(entry, dict):
            continue
        title = str(entry.get("title", ""))
        ticker = str(entry.get("ticker", ""))
        title_core = _company_core(title).lower()
        if (core and (core in title_core or title_core in core)) or ticker.upper() == name.strip().upper():
            matches.append({
                "cik": str(entry.get("cik_str", "")).zfill(10),
                "ticker": ticker,
                "title": title,
            })
        if len(matches) >= 10:
            break
    return {
        "company": name,
        "matches": matches,
        "match_count": len(matches),
        "found": bool(matches),
        "source": "SEC (público, sem chave)",
    }
