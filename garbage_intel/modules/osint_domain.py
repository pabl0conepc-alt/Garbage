"""Análise de domínios e registro (lote B01, grupo B — OSINT infraestrutura).

Funções passivas sobre dados públicos de registro de domínios (RDAP),
listas públicas de sufixos/TLDs, Certificate Transparency (crt.sh),
Wayback Machine e DNS-over-HTTPS. Cobrem ciclo de vida do domínio,
análise de rótulos e IDN/homógrafos, geração de variantes typosquat,
scores de risco/confiança e consolidação de veredito e evidências.

Limitação LGPD: só são usados dados de fontes públicas. Os registros
RDAP podem conter vCards de pessoas físicas (registrante, contatos
administrativo e técnico); esses dados pessoais são descartados e nunca
retornam nas saídas — só papéis organizacionais, contagens por papel e
o contato de abuse (e-mail/URL de reporte) são preservados. Nada aqui
identifica pessoas, burla autenticação ou acessa dado restrito.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import math
import re
import secrets
import unicodedata
from datetime import date, datetime, timedelta, timezone
from difflib import SequenceMatcher
from typing import Any, Callable
from urllib.parse import quote, urlencode

from .. import net
from ..errors import ValidationError
from ..net import FetchResult, NetworkError

FETCH: Callable[..., FetchResult] = net.fetch

RDAP_URL = "https://rdap.org"
RDAP_HOSTS = ("rdap.org",)
DOH_URL = "https://cloudflare-dns.com/dns-query"
DOH_HOSTS = ("cloudflare-dns.com",)
CRTSH_URL = "https://crt.sh/"
CRTSH_HOSTS = ("crt.sh",)
WAYBACK_CDX_URL = "https://web.archive.org/cdx/search/cdx"
WAYBACK_HOSTS = ("web.archive.org",)

_MAX_ITEMS = 10000
_MAX_VARIANTS = 500

# ---------------------------------------------------------------------------
# Tabelas públicas embutidas
# ---------------------------------------------------------------------------

STATUS_DESCRIPTIONS: dict[str, tuple[str, str]] = {
    "active": ("Ativo: o domínio está registrado e operacional.", "active"),
    "inactive": ("Inativo: o domínio não tem nameservers delegados.", "inactive"),
    "clienthold": ("Suspenso pelo registrador: o domínio não resolve.", "suspended"),
    "serverhold": ("Suspenso pelo registry: o domínio não resolve.", "suspended"),
    "clienttransferprohibited": ("Trava de transferência imposta pelo registrador.", "locked"),
    "servertransferprohibited": ("Trava de transferência imposta pelo registry.", "locked"),
    "clientupdateprohibited": ("Trava de atualização imposta pelo registrador.", "locked"),
    "serverupdateprohibited": ("Trava de atualização imposta pelo registry.", "locked"),
    "clientdeleteprohibited": ("Trava de exclusão imposta pelo registrador.", "locked"),
    "serverdeleteprohibited": ("Trava de exclusão imposta pelo registry.", "locked"),
    "clientrenewprohibited": ("Trava de renovação imposta pelo registrador.", "locked"),
    "serverrenewprohibited": ("Trava de renovação imposta pelo registry.", "locked"),
    "pendingdelete": ("Exclusão pendente: o domínio será apagado em breve.", "pending_delete"),
    "pendingtransfer": ("Transferência pendente.", "pending"),
    "pendingupdate": ("Atualização pendente.", "pending"),
    "pendingcreate": ("Criação pendente.", "pending"),
    "pendingrenew": ("Renovação pendente.", "pending"),
    "addperiod": ("Período de adição: registro recente, pode ser cancelado.", "grace"),
    "autorenewperiod": ("Período de renovação automática (grace) após a expiração.", "grace"),
    "redemptionperiod": ("Período de redenção: o domínio expirou e pode ser restaurado com custo.", "redemption"),
    "renewperiod": ("Período de renovação.", "grace"),
    "transferperiod": ("Período de transferência.", "pending"),
    "serverregistrantchangeprohibited": ("Trava de troca de registrante imposta pelo registry.", "locked"),
    "clientregistrantchangeprohibited": ("Trava de troca de registrante imposta pelo registrador.", "locked"),
    "associated": ("Associado a outro objeto RDAP.", "active"),
    "validated": ("Dados validados.", "active"),
    "locked": ("Travado.", "locked"),
    "ok": ("Sem restrições (status genérico).", "active"),
}

# Sufixos públicos com mais de um rótulo (subconjunto curado da PSL).
MULTI_LABEL_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "net.uk",
    "com.br", "net.br", "org.br", "gov.br", "edu.br", "mil.br",
    "com.au", "net.au", "org.au", "edu.au", "gov.au",
    "co.jp", "or.jp", "ne.jp", "ac.jp", "go.jp",
    "co.nz", "org.nz", "net.nz", "ac.nz", "govt.nz",
    "com.mx", "org.mx", "gob.mx", "edu.mx",
    "com.ar", "org.ar", "gob.ar",
    "com.co", "org.co", "net.co",
    "co.za", "org.za", "net.za",
    "com.pl", "org.pl", "net.pl",
    "com.tr", "org.tr", "net.tr",
    "co.in", "org.in", "net.in",
    "com.cn", "org.cn", "net.cn",
    "co.kr", "or.kr", "ne.kr",
    "com.tw", "org.tw", "net.tw",
    "com.hk", "org.hk", "net.hk",
    "com.sg", "org.sg", "net.sg",
    "co.il", "org.il", "net.il",
    "com.pe", "org.pe", "net.pe",
    "com.ve", "org.ve", "net.ve",
    "com.uy", "org.uy",
    "com.py", "org.py",
    "com.bo", "org.bo",
    "com.ec", "org.ec",
    "com.gt", "org.gt",
    "com.do", "org.do",
    "com.sv", "org.sv",
    "com.hn", "org.hn",
    "com.ni", "org.ni",
    "com.pa", "org.pa",
    "com.cr", "org.cr",
    "com.cu", "org.cu",
    "com.jm", "org.jm",
    "com.tt", "org.tt",
    "com.bb", "org.bb",
    "com.bs", "org.bs",
    "com.bz", "org.bz",
    "com.gy", "org.gy",
    "com.sr", "org.sr",
    "co.th", "or.th", "ac.th",
    "com.my", "org.my", "net.my",
    "com.ph", "org.ph", "net.ph",
    "com.vn", "org.vn", "net.vn",
    "com.pk", "org.pk", "net.pk",
    "com.bd", "org.bd",
    "com.np", "org.np",
    "com.lk", "org.lk",
    "com.mm", "org.mm",
    "com.kh", "org.kh",
    "com.la", "org.la",
    "com.bn", "org.bn",
    "com.mo", "org.mo",
    "com.af", "org.af",
    "com.et", "org.et",
    "com.gh", "org.gh",
    "com.ke", "org.ke",
    "com.ng", "org.ng",
    "com.eg", "org.eg",
    "com.ma", "org.ma",
    "com.tn", "org.tn",
    "com.dz", "org.dz",
    "com.ly", "org.ly",
    "com.sd", "org.sd",
    "com.ua", "org.ua", "net.ua",
    "com.ru", "org.ru", "net.ru",
    "com.by", "org.by",
    "com.kz", "org.kz",
    "com.ge", "org.ge",
    "com.am", "org.am",
    "com.az", "org.az",
    "com.md", "org.md",
    "com.al", "org.al",
    "com.ba", "org.ba",
    "com.hr", "org.hr",
    "com.rs", "org.rs",
    "com.mk", "org.mk",
    "com.si", "org.si",
    "com.sk", "org.sk",
    "com.cz", "org.cz",
    "com.hu", "org.hu",
    "com.ro", "org.ro",
    "com.bg", "org.bg",
    "com.gr", "org.gr",
    "com.pt", "org.pt",
    "com.es", "org.es",
    "com.fr", "org.fr",
    "com.de", "org.de",
    "com.it", "org.it",
    "com.nl", "org.nl",
    "com.be", "org.be",
    "com.ch", "org.ch",
    "com.at", "org.at",
    "com.se", "org.se",
    "com.no", "org.no",
    "com.dk", "org.dk",
    "com.fi", "org.fi",
    "com.ie", "org.ie",
    "com.is", "org.is",
    "com.lv", "org.lv",
    "com.lt", "org.lt",
    "com.ee", "org.ee",
    "github.io", "gitlab.io", "herokuapp.com", "appspot.com",
    "cloudfront.net", "s3.amazonaws.com", "azurewebsites.net",
    "blogspot.com", "wordpress.com", "tumblr.com",
}

TLD_PROFILES: dict[str, dict[str, str]] = {
    "com": {"type": "gTLD", "registry": "Verisign", "rules": "Registro aberto, sem restrição de residência; renovação anual."},
    "net": {"type": "gTLD", "registry": "Verisign", "rules": "Registro aberto, originalmente para infra de rede."},
    "org": {"type": "gTLD", "registry": "Public Interest Registry", "rules": "Registro aberto, voltado a organizações sem fins lucrativos."},
    "info": {"type": "gTLD", "registry": "Afilias (Identity Digital)", "rules": "Registro aberto, sem restrições."},
    "biz": {"type": "gTLD", "registry": "Neustar (GoDaddy Registry)", "rules": "Registro aberto, voltado a negócios."},
    "io": {"type": "ccTLD", "registry": "Identity Digital (Território Britânico do Oceano Índico)", "rules": "Registro aberto; popular entre empresas de tecnologia."},
    "ai": {"type": "ccTLD", "registry": "Governo de Anguila", "rules": "Registro aberto; popular entre empresas de IA."},
    "br": {"type": "ccTLD", "registry": "NIC.br (Registro.br)", "rules": "Exige CPF/CNPJ para registro; categorias como com.br, net.br e org.br."},
    "uk": {"type": "ccTLD", "registry": "Nominet UK", "rules": "Registro aberto; segundo nível direto (.uk) e .co.uk."},
    "de": {"type": "ccTLD", "registry": "DENIC", "rules": "Registro aberto; exige contato administrativo com endereço válido."},
    "fr": {"type": "ccTLD", "registry": "AFNIC", "rules": "Registro aberto na UE/EEE; algumas restrições de residência."},
    "xyz": {"type": "gTLD", "registry": "XYZ.com LLC", "rules": "Registro aberto e barato; taxa de abuso historicamente alta."},
    "top": {"type": "gTLD", "registry": "Jiangsu Bangning", "rules": "Registro aberto e barato; taxa de abuso historicamente alta."},
    "club": {"type": "gTLD", "registry": "Club Domains LLC", "rules": "Registro aberto; taxa de abuso historicamente acima da média."},
    "online": {"type": "gTLD", "registry": "Radix", "rules": "Registro aberto; taxa de abuso historicamente acima da média."},
    "site": {"type": "gTLD", "registry": "Radix", "rules": "Registro aberto; taxa de abuso historicamente acima da média."},
    "shop": {"type": "gTLD", "registry": "GMO Registry", "rules": "Registro aberto, voltado a comércio eletrônico."},
    "app": {"type": "gTLD", "registry": "Google (Charleston Road Registry)", "rules": "Registro aberto; HSTS pré-carregado (só HTTPS)."},
    "dev": {"type": "gTLD", "registry": "Google (Charleston Road Registry)", "rules": "Registro aberto; HSTS pré-carregado (só HTTPS)."},
    "edu": {"type": "sTLD", "registry": "Educause", "rules": "Restrito a instituições de ensino superior credenciadas nos EUA."},
    "gov": {"type": "sTLD", "registry": "CISA (EUA)", "rules": "Restrito a órgãos governamentais dos EUA."},
    "mil": {"type": "sTLD", "registry": "DoD (EUA)", "rules": "Restrito às forças armadas dos EUA."},
}

# Taxa de abuso conhecida por TLD (0-100, tabela curada; valores ilustrativos
# de relatórios públicos de abuso — usar como heurística, não como prova).
TLD_ABUSE_SCORES: dict[str, int] = {
    "xyz": 85, "top": 80, "club": 70, "online": 70, "buzz": 75, "work": 65,
    "site": 65, "fun": 60, "click": 70, "link": 65, "live": 60, "space": 55,
    "monster": 70, "quest": 65, "bar": 60, "rest": 60, "party": 60,
    "gq": 80, "tk": 85, "ml": 80, "ga": 80, "cf": 80, "zip": 75, "mov": 75,
    "com": 30, "net": 30, "org": 25, "io": 35, "br": 20, "de": 15, "uk": 20,
    "edu": 5, "gov": 5, "mil": 5, "app": 20, "dev": 20,
}

REGISTRAR_REPUTATION: dict[str, dict[str, str]] = {
    "godaddy": {"hint": "estabelecido", "note": "Um dos maiores registradores do mundo; alto volume."},
    "namecheap": {"hint": "estabelecido", "note": "Registrador grande, popular e de baixo custo."},
    "cloudflare": {"hint": "estabelecido", "note": "Registrador a preço de custo, vinculado à CDN Cloudflare."},
    "google": {"hint": "estabelecido", "note": "Google Domains (migrado para Squarespace em 2023)." },
    "squarespace": {"hint": "estabelecido", "note": "Sucessor do Google Domains."},
    "tucows": {"hint": "estabelecido", "note": "Registrador atacadista grande (Hover, Enom)."},
    "enom": {"hint": "estabelecido", "note": "Registrador atacadista do grupo Tucows."},
    "porkbun": {"hint": "estabelecido", "note": "Registrador independente de baixo custo."},
    "name.com": {"hint": "estabelecido", "note": "Registrador do grupo Identity Digital."},
    "dynadot": {"hint": "estabelecido", "note": "Registrador independente de baixo custo."},
    "gandi": {"hint": "estabelecido", "note": "Registrador europeu com foco em privacidade."},
    "ovh": {"hint": "estabelecido", "note": "Registrador e provedor de nuvem europeu."},
    "registro.br": {"hint": "estabelecido", "note": "Registro oficial do .br (NIC.br)."},
    "nic.br": {"hint": "estabelecido", "note": "Registro oficial do .br (NIC.br)."},
    "hostinger": {"hint": "estabelecido", "note": "Provedor de hospedagem com serviço de registro."},
    "bluehost": {"hint": "estabelecido", "note": "Provedor de hospedagem com serviço de registro."},
    "network solutions": {"hint": "estabelecido", "note": "Registrador histórico (um dos primeiros)."},
    "1api": {"hint": "alto volume", "note": "Registrador atacadista de alto volume e baixo custo."},
    "pdr": {"hint": "alto volume", "note": "Public Domain Registry; alto volume e baixo custo."},
    "alibaba": {"hint": "alto volume", "note": "Registrador de alto volume (HiChina/Alibaba Cloud)."},
    "namebright": {"hint": "alto volume", "note": "Registrador de alto volume e baixo custo."},
    "namesilo": {"hint": "estabelecido", "note": "Registrador independente de baixo custo."},
}

REGISTRAR_COUNTRY: dict[str, str] = {
    "godaddy": "US", "namecheap": "US", "cloudflare": "US", "google": "US",
    "squarespace": "US", "tucows": "CA", "enom": "US", "porkbun": "US",
    "name.com": "US", "dynadot": "US", "gandi": "FR", "ovh": "FR",
    "registro.br": "BR", "nic.br": "BR", "hostinger": "LT",
    "1api": "DE", "pdr": "IN", "alibaba": "CN", "namebright": "US",
    "namesilo": "US", "bluehost": "US", "network solutions": "US",
}

# Marcas curadas para detecção de impersonação (nomes, sem domínios).
CURATED_BRANDS = [
    "google", "microsoft", "apple", "amazon", "facebook", "instagram",
    "whatsapp", "netflix", "paypal", "nubank", "bradesco", "itau",
    "caixa", "bancodobrasil", "santander", "mercadolivre", "mercadopago",
    "picpay", "binance", "openai", "chatgpt", "linkedin", "twitter",
    "x", "youtube", "gmail", "outlook", "hotmail", "spotify", "steam",
    "correios", "receita", "govbr", "serasa", "shopee", "aliexpress",
    "shein", "airbnb", "booking", "uber", "ifood", "rappi",
]

PRIVACY_MARKERS = (
    "privacy", "proxy", "protect", "whoisguard", "domains by proxy",
    "redacted for privacy", "contact privacy", "private registration",
    "whois protection", "registration private", "data protected",
    "perfect privacy", "whois privacy",
)

LEGAL_SUFFIXES = {
    "ltda", "s.a.", "sa", "s/a", "eireli", "mei", "inc", "inc.",
    "llc", "ltd", "ltd.", "corp", "corp.", "co", "co.", "company",
    "gmbh", "srl", "sarl", "bv", "nv", "pty", "plc", "llp",
}

# Caracteres Unicode que se parecem com ASCII (confusíveis comuns).
CONFUSABLES: dict[str, str] = {
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x",
    "у": "y", "і": "i", "ј": "j", "ѕ": "s", "һ": "h", "ԁ": "d",
    "ɡ": "g", "ᴍ": "m", "ɴ": "n", "ʙ": "b", "ʀ": "r", "ᴛ": "t",
    "ο": "o", "α": "a", "ε": "e", "ι": "i", "κ": "k", "ν": "v",
    "ρ": "p", "τ": "t", "χ": "x", "η": "n", "μ": "u", "ω": "w",
    "ｓ": "s", "ａ": "a", "ｅ": "e", "ｏ": "o", "ｐ": "p", "ｃ": "c",
    "０": "0", "１": "1", "ｌ": "l", "Ｉ": "I", "Ｏ": "O",
    "ı": "i", "ſ": "s", "ɑ": "a", "ɒ": "o", "ɛ": "e",
}

_KEYBOARD_ROWS = ("qwertyuiop", "asdfghjkl", "zxcvbnm")
_KEYBOARD_ADJACENT: dict[str, list[str]] = {}
for _row in _KEYBOARD_ROWS:
    for _i, _ch in enumerate(_row):
        _neighbors = []
        if _i > 0:
            _neighbors.append(_row[_i - 1])
        if _i + 1 < len(_row):
            _neighbors.append(_row[_i + 1])
        _KEYBOARD_ADJACENT[_ch] = _neighbors

_TLD_SWAP_DEFAULT = ("com", "net", "org", "io", "co", "xyz", "info", "biz", "online", "top", "app", "dev")

_PHONETIC_SUBS: tuple[tuple[str, str], ...] = (
    ("ph", "f"), ("f", "ph"), ("c", "k"), ("k", "c"), ("c", "s"),
    ("s", "z"), ("z", "s"), ("y", "i"), ("i", "y"), ("qu", "k"),
    ("ck", "k"), ("x", "ks"), ("oo", "u"), ("ee", "i"),
)

__all__ = []

# ---------------------------------------------------------------------------
# Helpers internos
# ---------------------------------------------------------------------------

_LABEL_RE = re.compile(r"[^\W\d_](?:[^\W\d_]|[\d-]){0,62}[^\W\d_]?|[^\W\d_]", re.UNICODE)
_ASCII_LABEL_RE = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")


def _validate_domain(value: Any) -> str:
    """Normaliza e valida um domínio (aceita rótulos Unicode/IDN)."""
    if not isinstance(value, str) or not value.strip():
        raise ValidationError("domínio vazio ou inválido", field="domain")
    domain = value.strip().rstrip(".").lower()
    if len(domain) > 253 or "." not in domain:
        raise ValidationError(f"domínio inválido: {value!r}", field="domain")
    if any(ord(ch) < 33 or ch.isspace() for ch in domain):
        raise ValidationError(f"domínio inválido: {value!r}", field="domain")
    for label in domain.split("."):
        if not label or len(label) > 63 or label.startswith("-") or label.endswith("-"):
            raise ValidationError(f"domínio inválido: {value!r}", field="domain")
    return domain


def _parse_date(value: Any) -> date | None:
    """Converte uma data ISO (``AAAA-MM-DD`` ou datetime) em ``date``."""
    if isinstance(value, date) and not isinstance(value, datetime):
        return value
    if isinstance(value, datetime):
        return value.date()
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()
    try:
        return datetime.fromisoformat(text.replace("Z", "+00:00")).date()
    except ValueError:
        pass
    try:
        return date.fromisoformat(text[:10])
    except ValueError:
        return None


def _reference_date(value: Any) -> date:
    """Normaliza a data de referência (``date``/str ISO); padrão: hoje."""
    parsed = _parse_date(value) if value is not None else None
    return parsed if parsed is not None else date.today()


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


def _rdap_data(domain_or_rdap: Any, fetcher: Callable[..., FetchResult]) -> dict[str, Any]:
    """Aceita um objeto RDAP pronto (dict) ou um domínio (str, busca via RDAP)."""
    if isinstance(domain_or_rdap, dict):
        return domain_or_rdap
    if not isinstance(domain_or_rdap, str):
        raise ValidationError("esperava um domínio ou um objeto RDAP", field="domain")
    return _fetch_rdap(_validate_domain(domain_or_rdap), fetcher)


def _rdap_domain_name(data: dict[str, Any], fallback: str = "") -> str:
    """Nome LDH do objeto RDAP, em minúsculas."""
    return str(data.get("ldhName") or data.get("handle") or fallback).lower().rstrip(".")


def _rdap_events(data: dict[str, Any]) -> dict[str, date | None]:
    """Extrai as datas de criação/atualização/expiração dos eventos RDAP."""
    found: dict[str, date | None] = {"created": None, "updated": None, "expires": None}
    action_map = {"registration": "created", "last changed": "updated", "expiration": "expires"}
    for event in data.get("events") or []:
        if not isinstance(event, dict):
            continue
        key = action_map.get(str(event.get("eventAction") or "").lower())
        if key and found[key] is None:
            found[key] = _parse_date(event.get("eventDate"))
    return found


def _rdap_statuses(data: dict[str, Any]) -> list[str]:
    """Lista de status RDAP em minúsculas, sem duplicatas, na ordem original."""
    seen: list[str] = []
    for item in data.get("status") or []:
        if isinstance(item, str) and item.strip():
            lowered = item.strip().lower()
            if lowered not in seen:
                seen.append(lowered)
    return seen


def _vcard_value(entity: dict[str, Any], prop: str) -> list[str]:
    """Extrai valores de uma propriedade do vCard de uma entidade RDAP."""
    card = entity.get("vcardArray")
    if not isinstance(card, list) or len(card) < 2 or not isinstance(card[1], list):
        return []
    return [
        str(item[3]).strip()
        for item in card[1]
        if isinstance(item, list) and len(item) >= 4 and item[0] == prop
        and isinstance(item[3], str) and item[3].strip()
    ]


def _vcard_name(entity: dict[str, Any]) -> str:
    """Extrai o nome (``fn``/``org``) do vCard de uma entidade RDAP."""
    for prop in ("fn", "org"):
        values = _vcard_value(entity, prop)
        if values:
            return values[0]
    return ""


def _rdap_registrar(data: dict[str, Any]) -> str | None:
    """Nome do registrador a partir das entidades RDAP com papel ``registrar``."""
    for entity in data.get("entities") or []:
        if not isinstance(entity, dict):
            continue
        roles = {str(role).lower() for role in entity.get("roles") or [] if isinstance(role, str)}
        if "registrar" in roles:
            name = _vcard_name(entity)
            return name or None
    return None


def _rdap_nameservers(data: dict[str, Any]) -> list[str]:
    """Nameservers (LDH) do objeto RDAP, em minúsculas."""
    names: list[str] = []
    for item in data.get("nameservers") or []:
        if isinstance(item, dict) and isinstance(item.get("ldhName"), str):
            name = item["ldhName"].strip().lower().rstrip(".")
            if name and name not in names:
                names.append(name)
    return names


def _entropy(text: str) -> float:
    """Entropia de Shannon (bits por caractere) de uma string."""
    if not text:
        return 0.0
    counts: dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    total = len(text)
    return round(-sum((n / total) * math.log2(n / total) for n in counts.values()), 3)


def _levenshtein(left: str, right: str) -> int:
    """Distância de edição entre duas strings."""
    if left == right:
        return 0
    if not left:
        return len(right)
    if not right:
        return len(left)
    previous = list(range(len(right) + 1))
    for i, char_left in enumerate(left, 1):
        current = [i]
        for j, char_right in enumerate(right, 1):
            current.append(min(
                previous[j] + 1,
                current[j - 1] + 1,
                previous[j - 1] + (0 if char_left == char_right else 1),
            ))
        previous = current
    return previous[-1]


def _similarity(left: str, right: str) -> float:
    """Similaridade 0-1 entre duas strings (SequenceMatcher)."""
    return round(SequenceMatcher(None, left, right).ratio(), 3)


def _public_suffix(domain: str) -> str:
    """Sufixo público de um domínio (tabela embutida; padrão: último rótulo)."""
    labels = domain.lower().split(".")
    for size in (2, 3):
        if len(labels) >= size:
            candidate = ".".join(labels[-size:])
            if candidate in MULTI_LABEL_SUFFIXES:
                return candidate
    return labels[-1]


def _registrable(domain: str) -> str:
    """Domínio registrável (rótulo imediatamente acima do sufixo público)."""
    suffix = _public_suffix(domain)
    labels = domain.lower().split(".")
    suffix_labels = suffix.split(".")
    if len(labels) <= len(suffix_labels):
        return domain.lower()
    return ".".join(labels[-(len(suffix_labels) + 1):])


def _split_registrable(domain: str) -> tuple[str, str]:
    """Divide um domínio em (SLD, sufixo público)."""
    registrable = _registrable(_validate_domain(domain))
    suffix = _public_suffix(registrable)
    sld = registrable[: -len(suffix) - 1] if registrable.endswith("." + suffix) else registrable
    return sld, suffix


def _soundex(word: str) -> str:
    """Soundex adaptado para o alfabeto latino (4 caracteres)."""
    codes = {
        "b": "1", "f": "1", "p": "1", "v": "1",
        "c": "2", "g": "2", "j": "2", "k": "2", "q": "2", "s": "2", "x": "2", "z": "2",
        "d": "3", "t": "3", "l": "4", "m": "5", "n": "5", "r": "6",
    }
    letters = [ch for ch in word.lower() if ch.isalpha()]
    if not letters:
        return "0000"
    first = letters[0].upper()
    encoded = "".join(codes.get(ch, "") for ch in letters[1:])
    collapsed = re.sub(r"(\d)\1+", r"\1", encoded)
    return (first + collapsed + "000")[:4]


def _clamp_score(value: float) -> int:
    """Limita um score ao intervalo 0-100 (inteiro)."""
    return max(0, min(100, int(round(value))))


# ---------------------------------------------------------------------------
# RDAP: papéis, status, travas, expiração e abuse
# ---------------------------------------------------------------------------

def rdap_entity_roles(domain_or_rdap: Any, fetcher: Callable[..., FetchResult] = FETCH) -> dict[str, Any]:
    """Lista os papéis das entidades RDAP sem expor valores pessoais.

    Devolve os papéis presentes (registrant, admin, tech, abuse,
    registrar...) e, por entidade, só os papéis e o handle. Nomes,
    e-mails e demais dados do vCard são descartados (LGPD: só fontes
    públicas e sem identificação de pessoas).
    """
    data = _rdap_data(domain_or_rdap, fetcher)
    entities: list[dict[str, Any]] = []
    roles_seen: list[str] = []
    for entity in data.get("entities") or []:
        if not isinstance(entity, dict):
            continue
        roles = sorted({str(role).lower() for role in entity.get("roles") or [] if isinstance(role, str)})
        if not roles:
            continue
        for role in roles:
            if role not in roles_seen:
                roles_seen.append(role)
        entities.append({"roles": roles, "handle": entity.get("handle")})
    return {
        "domain": _rdap_domain_name(data),
        "roles": roles_seen,
        "role_count": {role: sum(1 for item in entities if role in item["roles"]) for role in roles_seen},
        "entities": entities,
        "total_entities": len(entities),
    }


def rdap_status_codes(domain_or_rdap: Any, fetcher: Callable[..., FetchResult] = FETCH) -> dict[str, Any]:
    """Interpreta os códigos de status EPP/RDAP em linguagem clara.

    Cada status traz a descrição em português e a categoria
    (``active``, ``locked``, ``suspended``, ``grace``, ``redemption``,
    ``pending_delete``, ``pending`` ou ``inactive``).
    """
    data = _rdap_data(domain_or_rdap, fetcher)
    statuses = _rdap_statuses(data)
    interpreted = [
        {
            "code": code,
            "description": STATUS_DESCRIPTIONS.get(code, ("Status não catalogado.", "unknown"))[0],
            "category": STATUS_DESCRIPTIONS.get(code, ("", "unknown"))[1],
        }
        for code in statuses
    ]
    return {
        "domain": _rdap_domain_name(data),
        "status": statuses,
        "interpreted": interpreted,
        "categories": sorted({item["category"] for item in interpreted}),
    }


def domain_lock_status(domain_or_rdap: Any, fetcher: Callable[..., FetchResult] = FETCH) -> dict[str, Any]:
    """Verifica travas de transferência e atualização via status RDAP.

    ``transfer_locked`` cobre ``clientTransferProhibited`` e
    ``serverTransferProhibited``; o mesmo vale para atualização e
    exclusão. ``locked`` é verdadeiro quando há qualquer trava.
    """
    data = _rdap_data(domain_or_rdap, fetcher)
    statuses = set(_rdap_statuses(data))
    transfer = bool(statuses & {"clienttransferprohibited", "servertransferprohibited"})
    update = bool(statuses & {"clientupdateprohibited", "serverupdateprohibited"})
    delete = bool(statuses & {"clientdeleteprohibited", "serverdeleteprohibited"})
    renew = bool(statuses & {"clientrenewprohibited", "serverrenewprohibited"})
    return {
        "domain": _rdap_domain_name(data),
        "transfer_locked": transfer,
        "update_locked": update,
        "delete_locked": delete,
        "renew_locked": renew,
        "locked": transfer or update or delete or renew,
        "status": sorted(statuses),
    }


def domain_expiry_window(
    domain_or_rdap: Any,
    fetcher: Callable[..., FetchResult] = FETCH,
    reference_date: Any = None,
) -> dict[str, Any]:
    """Calcula dias até a expiração e as janelas do ciclo de vida.

    Janelas (a partir da expiração): renovação abre 90 dias antes;
    grace (auto-renew) 0-30 dias depois; redenção 30-60 dias depois;
    exclusão pendente 60-65 dias depois. Sem data de expiração no
    RDAP, ``days_to_expiry`` é ``None``.
    """
    data = _rdap_data(domain_or_rdap, fetcher)
    events = _rdap_events(data)
    today = _reference_date(reference_date)
    expires = events["expires"]
    days: int | None = None
    if expires is not None:
        days = (expires - today).days
    windows: dict[str, dict[str, str | None]] = {"renewal": {}, "grace": {}, "redemption": {}, "pending_delete": {}}
    if expires is not None:
        windows["renewal"] = {
            "start": (expires - timedelta(days=90)).isoformat(),
            "end": expires.isoformat(),
        }
        windows["grace"] = {
            "start": expires.isoformat(),
            "end": (expires + timedelta(days=30)).isoformat(),
        }
        windows["redemption"] = {
            "start": (expires + timedelta(days=30)).isoformat(),
            "end": (expires + timedelta(days=60)).isoformat(),
        }
        windows["pending_delete"] = {
            "start": (expires + timedelta(days=60)).isoformat(),
            "end": (expires + timedelta(days=65)).isoformat(),
        }
    if days is None:
        stage = "unknown"
    elif days < 0:
        stage = "expired"
    elif days <= 30:
        stage = "expiring_soon"
    else:
        stage = "active"
    return {
        "domain": _rdap_domain_name(data),
        "created": events["created"].isoformat() if events["created"] else None,
        "updated": events["updated"].isoformat() if events["updated"] else None,
        "expires": expires.isoformat() if expires else None,
        "days_to_expiry": days,
        "reference_date": today.isoformat(),
        "stage": stage,
        "windows": windows,
    }


def domain_abuse_contact_extract(domain_or_rdap: Any, fetcher: Callable[..., FetchResult] = FETCH) -> dict[str, Any]:
    """Extrai o contato de abuse (e-mail/URL) do RDAP para reporte.

    Só o contato organizacional de abuse é devolvido; e-mails de
    registrante e contatos administrativo/técnico são descartados.
    """
    data = _rdap_data(domain_or_rdap, fetcher)
    abuse_email: str | None = None
    abuse_url: str | None = None
    for entity in data.get("entities") or []:
        if not isinstance(entity, dict):
            continue
        roles = {str(role).lower() for role in entity.get("roles") or [] if isinstance(role, str)}
        if "abuse" not in roles:
            continue
        if abuse_email is None:
            emails = _vcard_value(entity, "email")
            if emails:
                abuse_email = emails[0]
        if abuse_url is None:
            urls = _vcard_value(entity, "url")
            if urls:
                abuse_url = urls[0]
    return {
        "domain": _rdap_domain_name(data),
        "abuse_email": abuse_email,
        "abuse_url": abuse_url,
        "registrar": _rdap_registrar(data),
        "has_abuse_contact": abuse_email is not None or abuse_url is not None,
    }


def domain_contact_role_summary(rdap: dict[str, Any]) -> dict[str, Any]:
    """Resume papéis de contato (contagem por papel) sem dados pessoais.

    Recebe um objeto RDAP já obtido. Só contagens por papel são
    devolvidas; nenhum nome, e-mail ou telefone aparece na saída.
    """
    if not isinstance(rdap, dict):
        raise ValidationError("rdap deve ser um objeto RDAP (dict)", field="rdap")
    counts: dict[str, int] = {}
    total = 0
    for entity in rdap.get("entities") or []:
        if not isinstance(entity, dict):
            continue
        roles = {str(role).lower() for role in entity.get("roles") or [] if isinstance(role, str)}
        if not roles:
            continue
        total += 1
        for role in roles:
            counts[role] = counts.get(role, 0) + 1
    return {
        "domain": _rdap_domain_name(rdap),
        "roles": dict(sorted(counts.items())),
        "total_entities": total,
        "has_registrant": counts.get("registrant", 0) > 0,
        "has_abuse": counts.get("abuse", 0) > 0,
    }


def domain_lifecycle_stage(domain_or_rdap: Any, fetcher: Callable[..., FetchResult] = FETCH, reference_date: Any = None) -> dict[str, Any]:
    """Classifica o estágio do ciclo de vida do domínio.

    Estágios: ``active``, ``grace`` (auto-renew), ``redemption``,
    ``pending_delete``, ``expired``, ``suspended`` e ``inactive``,
    decididos pelos status RDAP e pelos dias até a expiração.
    """
    data = _rdap_data(domain_or_rdap, fetcher)
    statuses = set(_rdap_statuses(data))
    events = _rdap_events(data)
    today = _reference_date(reference_date)
    days: int | None = None
    if events["expires"] is not None:
        days = (events["expires"] - today).days
    if "pendingdelete" in statuses:
        stage = "pending_delete"
    elif "redemptionperiod" in statuses:
        stage = "redemption"
    elif "autorenewperiod" in statuses or "addperiod" in statuses:
        stage = "grace"
    elif statuses & {"clienthold", "serverhold"}:
        stage = "suspended"
    elif "inactive" in statuses:
        stage = "inactive"
    elif days is not None and days < 0:
        stage = "expired"
    else:
        stage = "active"
    return {
        "domain": _rdap_domain_name(data),
        "stage": stage,
        "status": sorted(statuses),
        "expires": events["expires"].isoformat() if events["expires"] else None,
        "days_to_expiry": days,
    }


def domain_renewal_risk(domain_or_rdap: Any, fetcher: Callable[..., FetchResult] = FETCH, reference_date: Any = None) -> dict[str, Any]:
    """Estima o risco de perda do domínio por expiração próxima.

    O RDAP não informa se a renovação automática está ativa, então o
    risco é calculado só pela proximidade da expiração e por travas de
    renovação; a incerteza aparece explicitamente em ``reasons``.
    """
    data = _rdap_data(domain_or_rdap, fetcher)
    events = _rdap_events(data)
    today = _reference_date(reference_date)
    statuses = set(_rdap_statuses(data))
    reasons: list[str] = ["renovação automática desconhecida via RDAP"]
    if events["expires"] is None:
        return {
            "domain": _rdap_domain_name(data),
            "risk": "unknown",
            "risk_score": 50,
            "days_to_expiry": None,
            "reasons": reasons + ["data de expiração ausente no RDAP"],
        }
    days = (events["expires"] - today).days
    if days < 0:
        risk, score = "critical", 100
        reasons.append("domínio já expirado")
    elif days <= 7:
        risk, score = "critical", 95
        reasons.append("expira em 7 dias ou menos")
    elif days <= 30:
        risk, score = "high", 75
        reasons.append("expira em 30 dias ou menos")
    elif days <= 90:
        risk, score = "medium", 45
        reasons.append("expira em 90 dias ou menos")
    else:
        risk, score = "low", 10
        reasons.append("expiração distante (mais de 90 dias)")
    if statuses & {"clientrenewprohibited", "serverrenewprohibited"}:
        score = min(100, score + 20)
        risk = "critical" if score >= 90 else ("high" if score >= 60 else risk)
        reasons.append("renovação travada por status RDAP")
    return {
        "domain": _rdap_domain_name(data),
        "risk": risk,
        "risk_score": score,
        "days_to_expiry": days,
        "expires": events["expires"].isoformat(),
        "reasons": reasons,
    }


def domain_transfer_lock_check(domain_or_rdap: Any, fetcher: Callable[..., FetchResult] = FETCH, reference_date: Any = None) -> dict[str, Any]:
    """Verifica a trava de 60 dias e outras restrições de transferência.

    Domínios criados há menos de 60 dias não podem ser transferidos
    (regra da ICANN). Soma-se a isso qualquer ``*TransferProhibited``
    no RDAP.
    """
    data = _rdap_data(domain_or_rdap, fetcher)
    events = _rdap_events(data)
    today = _reference_date(reference_date)
    statuses = set(_rdap_statuses(data))
    locked_60 = False
    days_since_creation: int | None = None
    if events["created"] is not None:
        days_since_creation = (today - events["created"]).days
        locked_60 = 0 <= days_since_creation < 60
    status_lock = bool(statuses & {"clienttransferprohibited", "servertransferprohibited"})
    reasons: list[str] = []
    if locked_60:
        reasons.append(f"criado há {days_since_creation} dias (trava de 60 dias)")
    if status_lock:
        reasons.append("status RDAP proíbe transferência")
    if not reasons:
        reasons.append("nenhuma restrição de transferência detectada")
    return {
        "domain": _rdap_domain_name(data),
        "transfer_allowed": not (locked_60 or status_lock),
        "locked_60_days": locked_60,
        "status_lock": status_lock,
        "days_since_creation": days_since_creation,
        "created": events["created"].isoformat() if events["created"] else None,
        "reasons": reasons,
    }


def domain_age_score(domain_or_rdap: Any, fetcher: Callable[..., FetchResult] = FETCH, reference_date: Any = None) -> dict[str, Any]:
    """Calcula o score de confiança por idade do domínio (0-100).

    Domínios antigos pontuam mais: 10+ anos = 100; 5+ anos = 90;
    2+ anos = 75; 1+ ano = 60; 90+ dias = 40; 30+ dias = 25;
    menos de 30 dias = 10. Sem data de criação, score ``None``.
    """
    data = _rdap_data(domain_or_rdap, fetcher)
    events = _rdap_events(data)
    today = _reference_date(reference_date)
    if events["created"] is None:
        return {
            "domain": _rdap_domain_name(data),
            "age_days": None,
            "score": None,
            "band": "unknown",
            "reason": "data de criação ausente no RDAP",
        }
    age = (today - events["created"]).days
    if age < 0:
        raise ValidationError("data de criação no futuro", field="rdap")
    bands = ((3650, 100, "10+ anos"), (1825, 90, "5+ anos"), (730, 75, "2+ anos"),
             (365, 60, "1+ ano"), (90, 40, "90+ dias"), (30, 25, "30+ dias"))
    score, band = 10, "menos de 30 dias"
    for threshold, value, label in bands:
        if age >= threshold:
            score, band = value, label
            break
    return {
        "domain": _rdap_domain_name(data),
        "age_days": age,
        "created": events["created"].isoformat(),
        "score": score,
        "band": band,
    }


def domain_whois_privacy_detect(domain_or_rdap: Any, fetcher: Callable[..., FetchResult] = FETCH) -> dict[str, Any]:
    """Detecta uso de privacidade de WHOIS/RDAP no registro.

    Procura marcadores de privacidade/proxy no nome do registrador e
    nos nomes de entidades organizacionais. Só nomes de organizações
    são inspecionados; vCards de pessoas físicas não são lidos.
    """
    data = _rdap_data(domain_or_rdap, fetcher)
    markers_found: list[str] = []
    candidates: list[str] = []
    registrar = _rdap_registrar(data)
    if registrar:
        candidates.append(registrar)
    for entity in data.get("entities") or []:
        if not isinstance(entity, dict):
            continue
        roles = {str(role).lower() for role in entity.get("roles") or [] if isinstance(role, str)}
        if roles & {"registrar", "reseller", "abuse"}:
            name = _vcard_name(entity)
            if name:
                candidates.append(name)
    for candidate in candidates:
        lowered = candidate.lower()
        for marker in PRIVACY_MARKERS:
            if marker in lowered and marker not in markers_found:
                markers_found.append(marker)
    return {
        "domain": _rdap_domain_name(data),
        "privacy_detected": bool(markers_found),
        "markers": markers_found,
        "registrar": registrar,
    }


def domain_registration_pattern_score(domain_or_rdap: Any, fetcher: Callable[..., FetchResult] = FETCH, reference_date: Any = None) -> dict[str, Any]:
    """Calcula o score de risco por padrão de registro (0-100).

    Componentes: privacidade de WHOIS (+20), registrador desconhecido
    ou de alto volume (+15), idade inferior a 90 dias (+25) e TLD com
    taxa de abuso alta (até +25). Score alto = padrão mais suspeito.
    """
    data = _rdap_data(domain_or_rdap, fetcher)
    domain = _rdap_domain_name(data)
    components: list[dict[str, Any]] = []
    privacy = domain_whois_privacy_detect(data)
    if privacy["privacy_detected"]:
        components.append({"name": "whois_privacy", "points": 20, "detail": "privacidade de WHOIS ativa"})
    registrar = _rdap_registrar(data) or ""
    rep = domain_registrar_reputation_hint(registrar) if registrar else {"hint": "desconhecido"}
    if rep["hint"] == "desconhecido":
        components.append({"name": "registrar_desconhecido", "points": 15, "detail": "registrador fora da lista curada"})
    elif rep["hint"] == "alto volume":
        components.append({"name": "registrar_alto_volume", "points": 10, "detail": "registrador de alto volume e baixo custo"})
    age = domain_age_score(data, reference_date=reference_date)
    if age["age_days"] is not None and age["age_days"] < 90:
        components.append({"name": "idade_baixa", "points": 25, "detail": f"idade de {age['age_days']} dias"})
    tld_score = domain_suspicious_tld_score(domain)
    if tld_score["score"] >= 50:
        components.append({"name": "tld_suspeito", "points": 25, "detail": f"TLD .{tld_score['tld']} com score de abuso {tld_score['score']}"})
    return {
        "domain": domain,
        "score": _clamp_score(sum(item["points"] for item in components)),
        "components": components,
        "registrar": registrar or None,
        "privacy_detected": privacy["privacy_detected"],
    }


def domain_registration_country_hint(domain_or_rdap: Any, fetcher: Callable[..., FetchResult] = FETCH) -> dict[str, Any]:
    """Estima o país provável do registro a partir do registrador e do TLD.

    Usa a tabela curada registrador→país e o ccTLD (quando houver).
    É uma estimativa heurística, não uma afirmação sobre o registrante.
    """
    data = _rdap_data(domain_or_rdap, fetcher)
    domain = _rdap_domain_name(data)
    registrar = _rdap_registrar(data) or ""
    evidence: list[str] = []
    country: str | None = None
    confidence = "baixa"
    key = registrar.lower()
    for known, code in REGISTRAR_COUNTRY.items():
        if known in key:
            country, confidence = code, "média"
            evidence.append(f"registrador {registrar} associado a {code}")
            break
    tld = domain.rsplit(".", 1)[-1] if "." in domain else ""
    if len(tld) == 2 and tld.isalpha():
        evidence.append(f"ccTLD .{tld} sugere {tld.upper()}")
        if country is None:
            country, confidence = tld.upper(), "baixa"
        elif country == tld.upper():
            confidence = "alta"
    return {
        "domain": domain,
        "country": country,
        "confidence": confidence,
        "registrar": registrar or None,
        "evidence": evidence,
    }

# ---------------------------------------------------------------------------
# TLD, rótulos, IDN e parsing
# ---------------------------------------------------------------------------

def domain_tld_profile(domain_or_tld: str) -> dict[str, Any]:
    """Descreve o perfil do TLD (gTLD/ccTLD/sTLD, registry, regras).

    Aceita um domínio completo ou só o TLD. TLDs fora da tabela curada
    recebem classificação genérica (2 letras = ccTLD, resto = gTLD).
    """
    if not isinstance(domain_or_tld, str) or not domain_or_tld.strip():
        raise ValidationError("TLD vazio ou inválido", field="tld")
    text = domain_or_tld.strip().lower().lstrip(".")
    tld = text.rsplit(".", 1)[-1] if "." in text else text
    if not re.fullmatch(r"[a-z]{2,63}", tld):
        raise ValidationError(f"TLD inválido: {domain_or_tld!r}", field="tld")
    profile = TLD_PROFILES.get(tld)
    if profile is not None:
        return {"tld": tld, "type": profile["type"], "registry": profile["registry"],
                "rules": profile["rules"], "curated": True}
    kind = "ccTLD" if len(tld) == 2 else "gTLD"
    return {
        "tld": tld,
        "type": kind,
        "registry": "desconhecido (fora da tabela curada)",
        "rules": "Regras não catalogadas; consultar o registry do TLD.",
        "curated": False,
    }


def domain_label_analysis(domain: str) -> dict[str, Any]:
    """Analisa os rótulos do domínio (comprimento, hífens, dígitos, entropia).

    Devolve por rótulo e no agregado: comprimentos, contagem de
    hífens e dígitos, proporção de dígitos e entropia de Shannon do
    domínio e do SLD (entropia alta sugere rótulo gerado/aleatório).
    """
    domain = _validate_domain(domain)
    labels = domain.split(".")
    sld = labels[-2] if len(labels) >= 2 else labels[0]
    hyphen_count = sum(label.count("-") for label in labels)
    digit_count = sum(sum(ch.isdigit() for ch in label) for label in labels)
    total_chars = sum(len(label) for label in labels)
    return {
        "domain": domain,
        "labels": labels,
        "label_count": len(labels),
        "label_lengths": [len(label) for label in labels],
        "total_length": len(domain),
        "sld": sld,
        "sld_length": len(sld),
        "hyphen_count": hyphen_count,
        "digit_count": digit_count,
        "digit_ratio": round(digit_count / total_chars, 3) if total_chars else 0.0,
        "has_digits": digit_count > 0,
        "has_hyphen": hyphen_count > 0,
        "starts_or_ends_with_hyphen": any(label.startswith("-") or label.endswith("-") for label in labels),
        "entropy": _entropy(domain.replace(".", "")),
        "sld_entropy": _entropy(sld),
    }


def domain_unicode_confusables(domain: str) -> dict[str, Any]:
    """Aponta caracteres Unicode confusíveis com ASCII no domínio.

    Cada ocorrência traz o caractere, o codepoint, a posição e o
    equivalente ASCII com o qual ele se confunde visualmente.
    """
    domain = _validate_domain(domain)
    found: list[dict[str, Any]] = []
    for position, ch in enumerate(domain):
        lookalike = CONFUSABLES.get(ch)
        if lookalike is not None:
            found.append({
                "char": ch,
                "codepoint": f"U+{ord(ch):04X}",
                "position": position,
                "ascii_lookalike": lookalike,
                "script": unicodedata.name(ch, "desconhecido").split(" ")[0],
            })
    return {
        "domain": domain,
        "has_confusables": bool(found),
        "confusable_count": len(found),
        "confusables": found,
        "ascii_lookalike": "".join(CONFUSABLES.get(ch, ch) for ch in domain),
    }


def domain_punycode_decode(domain: str) -> dict[str, Any]:
    """Decodifica rótulos punycode/IDNA para Unicode legível."""
    domain = _validate_domain(domain)
    decoded_labels: list[str] = []
    was_punycode = False
    for label in domain.split("."):
        if label.startswith("xn--"):
            was_punycode = True
            try:
                decoded_labels.append(label.encode("ascii").decode("idna"))
            except (UnicodeError, ValueError) as exc:
                raise ValidationError(f"rótulo punycode inválido: {label!r}", field="domain") from exc
        else:
            decoded_labels.append(label)
    return {
        "domain": domain,
        "decoded": ".".join(decoded_labels),
        "was_punycode": was_punycode,
        "is_idn": any(ord(ch) > 127 for ch in ".".join(decoded_labels)),
    }


def domain_punycode_encode(domain: str) -> dict[str, Any]:
    """Codifica um domínio Unicode para punycode/IDNA (ASCII)."""
    domain = _validate_domain(domain)
    try:
        encoded = domain.encode("idna").decode("ascii")
    except (UnicodeError, ValueError) as exc:
        raise ValidationError(f"domínio inválido para IDNA: {domain!r}", field="domain") from exc
    return {
        "domain": domain,
        "encoded": encoded,
        "was_unicode": encoded != domain,
        "is_idn": any(ord(ch) > 127 for ch in domain),
    }


def domain_sld_extract(hostname: str) -> dict[str, Any]:
    """Extrai o domínio registrável (SLD + sufixo público) de um hostname."""
    hostname = _validate_domain(hostname)
    registrable = _registrable(hostname)
    suffix = _public_suffix(hostname)
    return {
        "hostname": hostname,
        "registrable": registrable,
        "sld": registrable[: -len(suffix) - 1] if registrable.endswith("." + suffix) else registrable,
        "public_suffix": suffix,
        "subdomain": hostname[: -len(registrable) - 1] if hostname != registrable else "",
    }


def domain_public_suffix_lookup(domain: str) -> dict[str, Any]:
    """Consulta a lista pública de sufixos para um domínio (tabela embutida)."""
    domain = _validate_domain(domain)
    suffix = _public_suffix(domain)
    labels = domain.split(".")
    return {
        "domain": domain,
        "public_suffix": suffix,
        "suffix_labels": len(suffix.split(".")),
        "registrable": _registrable(domain),
        "is_public_suffix": domain == suffix,
        "in_curated_list": suffix in MULTI_LABEL_SUFFIXES or len(suffix.split(".")) == 1,
    }


def domain_subdomain_depth(hostname: str) -> dict[str, Any]:
    """Mede a profundidade e a estrutura de rótulos de um hostname.

    ``depth`` é o número de rótulos acima do domínio registrável
    (0 = o próprio domínio registrável, sem subdomínios).
    """
    hostname = _validate_domain(hostname)
    registrable = _registrable(hostname)
    labels = hostname.split(".")
    registrable_labels = len(registrable.split("."))
    return {
        "hostname": hostname,
        "labels": labels,
        "label_count": len(labels),
        "registrable": registrable,
        "depth": len(labels) - registrable_labels,
        "subdomain_labels": labels[: len(labels) - registrable_labels],
        "is_apex": hostname == registrable,
    }


def domain_parse_fqdn(value: str) -> dict[str, Any]:
    """Faz o parsing estrito de um FQDN (rótulos, comprimento total, TLD).

    Valida: comprimento total ≤ 253, cada rótulo 1-63 caracteres, sem
    rótulo vazio, sem hífen nas pontas, só letras/dígitos/hífen em
    ASCII (ou Unicode válido em IDN) e TLD alfabético com 2+ letras.
    Levanta ``ValidationError`` com o motivo exato quando inválido.
    """
    if not isinstance(value, str) or not value.strip():
        raise ValidationError("FQDN vazio ou inválido", field="fqdn")
    raw = value.strip()
    trailing_dot = raw.endswith(".")
    domain = raw.rstrip(".").lower()
    if not domain:
        raise ValidationError("FQDN vazio", field="fqdn")
    if len(raw if trailing_dot else domain) > 254 or len(domain) > 253:
        raise ValidationError("FQDN excede 253 caracteres", field="fqdn")
    if ".." in domain:
        raise ValidationError("FQDN com rótulo vazio", field="fqdn")
    labels = domain.split(".")
    if len(labels) < 2:
        raise ValidationError("FQDN precisa de ao menos dois rótulos", field="fqdn")
    for label in labels:
        if not label or len(label) > 63:
            raise ValidationError(f"rótulo inválido (vazio ou > 63 caracteres): {label!r}", field="fqdn")
        if label.startswith("-") or label.endswith("-"):
            raise ValidationError(f"rótulo começa ou termina com hífen: {label!r}", field="fqdn")
        if not all(ch.isalnum() or ch == "-" for ch in label):
            raise ValidationError(f"rótulo com caractere inválido: {label!r}", field="fqdn")
    tld = labels[-1]
    if not tld.isalpha() or len(tld) < 2:
        raise ValidationError(f"TLD inválido: {tld!r}", field="fqdn")
    return {
        "fqdn": domain,
        "labels": labels,
        "label_count": len(labels),
        "total_length": len(domain),
        "tld": tld,
        "registrable": _registrable(domain),
        "public_suffix": _public_suffix(domain),
        "trailing_dot": trailing_dot,
        "valid": True,
    }


def domain_ds_digest_verify(ds_record: dict[str, Any], dnskey: dict[str, Any]) -> dict[str, Any]:
    """Confere o digest DS contra a DNSKEY com dados fornecidos (offline).

    Recalcula o digest sobre o RDATA da DNSKEY (flags + protocolo +
    algoritmo + chave pública em base64) com o algoritmo indicado pelo
    ``digest_type`` (1 = SHA-1, 2 = SHA-256, 4 = SHA-384) e compara com
    o digest do registro DS. Não faz rede: os dois registros são dados.
    """
    if not isinstance(ds_record, dict) or not isinstance(dnskey, dict):
        raise ValidationError("ds_record e dnskey devem ser dicts", field="ds_record")
    digest_type = ds_record.get("digest_type")
    expected = str(ds_record.get("digest") or "").lower().strip()
    if digest_type not in (1, 2, 4, "1", "2", "4"):
        raise ValidationError(f"digest_type sem suporte: {digest_type!r}", field="ds_record")
    if not re.fullmatch(r"[0-9a-f]+", expected):
        raise ValidationError("digest DS deve ser hexadecimal", field="ds_record")
    try:
        flags = int(dnskey["flags"])
        protocol = int(dnskey["protocol"])
        algorithm = int(dnskey["algorithm"])
        public_key = base64.b64decode(str(dnskey["public_key"]), validate=True)
    except (KeyError, TypeError, ValueError, binascii.Error) as exc:
        raise ValidationError("DNSKEY incompleta ou com chave pública inválida", field="dnskey") from exc
    rdata = flags.to_bytes(2, "big") + bytes([protocol, algorithm]) + public_key
    algo = {1: "sha1", 2: "sha256", 4: "sha384"}[int(digest_type)]
    computed = hashlib.new(algo, rdata).hexdigest()
    key_tag = ds_record.get("key_tag")
    # Cálculo canônico do key tag (RFC 4034, apêndice B).
    tag = 0
    for index, byte in enumerate(rdata):
        tag += byte << 8 if index % 2 == 0 else byte
    tag += (tag >> 16) & 0xFFFF
    tag &= 0xFFFF
    return {
        "match": computed == expected,
        "computed_digest": computed,
        "expected_digest": expected,
        "digest_type": int(digest_type),
        "algorithm": algo,
        "key_tag": key_tag,
        "computed_key_tag": tag,
        "key_tag_match": key_tag is None or int(key_tag) == tag,
    }


def domain_registrant_org_normalize(name: str) -> dict[str, Any]:
    """Normaliza o nome de uma organização registrante para correlação.

    Minúsculas, sem acentos, sem pontuação excedente e sem sufixos
    jurídicos (Ltda, S.A., Inc., LLC...). A forma normalizada serve
    para agrupar grafias diferentes da mesma organização.
    """
    if not isinstance(name, str) or not name.strip():
        raise ValidationError("nome de organização vazio", field="name")
    original = name.strip()
    stripped_suffixes = {re.sub(r"[^a-z0-9]", "", item) for item in LEGAL_SUFFIXES}
    tokens: list[str] = []
    removed: list[str] = []
    for raw_token in original.lower().split():
        base = "".join(
            ch for ch in unicodedata.normalize("NFKD", raw_token.strip(".,;")) if not unicodedata.combining(ch)
        )
        base = re.sub(r"[^a-z0-9]", "", base)
        if base and base in stripped_suffixes:
            removed.append(base)
        elif base:
            tokens.append(base)
    normalized = re.sub(r"\s+", " ", " ".join(tokens)).strip()
    return {
        "original": original,
        "normalized": normalized,
        "tokens": tokens,
        "removed_suffixes": removed,
    }


def domain_registrar_reputation_hint(registrar: str) -> dict[str, Any]:
    """Heurística de reputação do registrador a partir de lista curada.

    ``hint`` pode ser ``estabelecido``, ``alto volume`` ou
    ``desconhecido`` (fora da lista curada). É uma heurística de
    triagem, não uma avaliação de confiabilidade do registrador.
    """
    if not isinstance(registrar, str) or not registrar.strip():
        raise ValidationError("registrador vazio", field="registrar")
    name = registrar.strip()
    key = name.lower()
    for known, info in REGISTRAR_REPUTATION.items():
        if known in key:
            return {"registrar": name, "hint": info["hint"], "note": info["note"], "curated": True}
    return {
        "registrar": name,
        "hint": "desconhecido",
        "note": "Registrador fora da lista curada; verificar no RDAP/IANA.",
        "curated": False,
    }


def domain_suspicious_tld_score(domain: str) -> dict[str, Any]:
    """Calcula o score de risco por TLD a partir da tabela curada (0-100)."""
    domain = _validate_domain(domain)
    tld = domain.rsplit(".", 1)[-1]
    score = TLD_ABUSE_SCORES.get(tld, 40)
    if score >= 70:
        level = "alto"
    elif score >= 50:
        level = "médio"
    elif score >= 30:
        level = "baixo"
    else:
        level = "muito baixo"
    return {
        "domain": domain,
        "tld": tld,
        "score": score,
        "level": level,
        "curated": tld in TLD_ABUSE_SCORES,
    }


# ---------------------------------------------------------------------------
# Diff de snapshots, rajadas e portfólio (offline)
# ---------------------------------------------------------------------------

def _ensure_record_list(records: Any, field: str = "records") -> list[dict[str, Any]]:
    """Valida uma lista de registros (dicts) fornecida pelo operador."""
    if not isinstance(records, list):
        raise ValidationError(f"{field} deve ser uma lista", field=field)
    if len(records) > _MAX_ITEMS:
        raise ValidationError(f"{field} excede {_MAX_ITEMS} itens", field=field)
    for item in records:
        if not isinstance(item, dict):
            raise ValidationError(f"cada item de {field} deve ser um dict", field=field)
    return records


def domain_registration_burst(records: list[dict[str, Any]], threshold: int = 3) -> dict[str, Any]:
    """Detecta rajadas de registros no mesmo registrador e período.

    Agrupa os registros por (registrador, dia de criação); grupos com
    contagem >= ``threshold`` são rajadas. Cada registro precisa de
    ``domain``, ``registrar`` e ``created`` (data ISO).
    """
    records = _ensure_record_list(records)
    if not isinstance(threshold, int) or isinstance(threshold, bool) or threshold < 2:
        raise ValidationError("threshold deve ser um inteiro >= 2", field="threshold")
    groups: dict[tuple[str, str], list[str]] = {}
    for item in records:
        domain = str(item.get("domain") or "").strip().lower()
        registrar = str(item.get("registrar") or "").strip()
        created = _parse_date(item.get("created"))
        if not domain or not registrar or created is None:
            continue
        groups.setdefault((registrar, created.isoformat()), []).append(domain)
    bursts = [
        {"registrar": registrar, "date": day, "count": len(domains), "domains": sorted(domains)}
        for (registrar, day), domains in groups.items()
        if len(domains) >= threshold
    ]
    bursts.sort(key=lambda item: (-item["count"], item["date"]))
    return {"bursts": bursts, "burst_count": len(bursts), "threshold": threshold,
            "total_records": len(records)}


def domain_creation_burst_cluster(records: list[dict[str, Any]]) -> dict[str, Any]:
    """Agrupa domínios criados no mesmo dia e registrador (clusters >= 2)."""
    records = _ensure_record_list(records)
    groups: dict[tuple[str, str], list[str]] = {}
    for item in records:
        domain = str(item.get("domain") or "").strip().lower()
        registrar = str(item.get("registrar") or "").strip()
        created = _parse_date(item.get("created"))
        if not domain or not registrar or created is None:
            continue
        groups.setdefault((registrar, created.isoformat()), []).append(domain)
    clusters = [
        {"registrar": registrar, "date": day, "count": len(domains), "domains": sorted(domains)}
        for (registrar, day), domains in groups.items()
        if len(domains) >= 2
    ]
    clusters.sort(key=lambda item: (-item["count"], item["date"]))
    return {"clusters": clusters, "cluster_count": len(clusters),
            "largest_cluster": clusters[0] if clusters else None,
            "total_records": len(records)}


def domain_nameserver_churn(before: Any, after: Any) -> dict[str, Any]:
    """Mede a rotatividade de nameservers entre dois snapshots.

    Aceita dicts com ``nameservers`` (ou objetos RDAP) ou listas de
    nameservers. ``churn_rate`` = (adicionados + removidos) / união.
    """
    def _names(value: Any) -> set[str]:
        if isinstance(value, dict):
            raw = value.get("nameservers") or []
            if raw:
                if isinstance(raw[0], dict):
                    return {str(item.get("ldhName") or "").lower().rstrip(".") for item in raw if isinstance(item, dict)}
                return {str(item).lower().rstrip(".") for item in raw}
            return set(_rdap_nameservers(value))
        if isinstance(value, (list, tuple, set)):
            return {str(item).lower().rstrip(".") for item in value}
        raise ValidationError("snapshot deve ser dict, lista ou objeto RDAP", field="snapshot")
    old, new = _names(before), _names(after)
    added, removed = sorted(new - old), sorted(old - new)
    union = old | new
    return {
        "before": sorted(old),
        "after": sorted(new),
        "added": added,
        "removed": removed,
        "unchanged": sorted(old & new),
        "churn_rate": round((len(added) + len(removed)) / len(union), 3) if union else 0.0,
        "changed": bool(added or removed),
    }


def domain_registrar_migration(before: Any, after: Any) -> dict[str, Any]:
    """Detecta troca de registrador entre dois snapshots RDAP.

    Aceita objetos RDAP (dict) ou nomes de registrador (str).
    """
    def _registrar(value: Any) -> str | None:
        if isinstance(value, str):
            return value.strip() or None
        if isinstance(value, dict):
            return _rdap_registrar(value)
        raise ValidationError("snapshot deve ser dict (RDAP) ou str (registrador)", field="snapshot")
    old, new = _registrar(before), _registrar(after)
    return {
        "before": old,
        "after": new,
        "changed": old is not None and new is not None and old.lower() != new.lower(),
        "migration": f"{old} -> {new}" if old and new and old.lower() != new.lower() else None,
    }


def domain_whois_history_summary(snapshots: list[dict[str, Any]]) -> dict[str, Any]:
    """Resume mudanças de registro entre snapshots RDAP fornecidos.

    Compara pares consecutivos em registrador, nameservers, status e
    expiração; cada mudança traz campo, valor anterior e posterior.
    """
    snapshots = _ensure_record_list(snapshots, "snapshots")
    if len(snapshots) < 2:
        raise ValidationError("são necessários ao menos 2 snapshots", field="snapshots")
    changes: list[dict[str, Any]] = []
    for index in range(1, len(snapshots)):
        old, new = snapshots[index - 1], snapshots[index]
        pair = {"from_index": index - 1, "to_index": index, "changes": []}
        old_reg, new_reg = _rdap_registrar(old), _rdap_registrar(new)
        if (old_reg or "") != (new_reg or ""):
            pair["changes"].append({"field": "registrar", "before": old_reg, "after": new_reg})
        old_ns, new_ns = _rdap_nameservers(old), _rdap_nameservers(new)
        if old_ns != new_ns:
            pair["changes"].append({"field": "nameservers", "before": old_ns, "after": new_ns})
        old_status, new_status = _rdap_statuses(old), _rdap_statuses(new)
        if old_status != new_status:
            pair["changes"].append({"field": "status", "before": old_status, "after": new_status})
        old_exp = _rdap_events(old)["expires"]
        new_exp = _rdap_events(new)["expires"]
        if old_exp != new_exp:
            pair["changes"].append({
                "field": "expires",
                "before": old_exp.isoformat() if old_exp else None,
                "after": new_exp.isoformat() if new_exp else None,
            })
        if pair["changes"]:
            changes.append(pair)
    return {
        "snapshot_count": len(snapshots),
        "change_count": sum(len(pair["changes"]) for pair in changes),
        "changes": changes,
        "stable": not changes,
    }


def domain_portfolio_overlap(records: list[dict[str, Any]]) -> dict[str, Any]:
    """Agrupa domínios da mesma organização registrante (dados RDAP).

    Normaliza o nome da organização (``registrant_org`` ou ``org``) e
    agrupa os domínios; grupos com 2+ domínios indicam portfólio comum.
    Nenhum dado pessoal é usado — só o nome da organização.
    """
    records = _ensure_record_list(records)
    groups: dict[str, list[str]] = {}
    for item in records:
        domain = str(item.get("domain") or "").strip().lower()
        org = str(item.get("registrant_org") or item.get("org") or "").strip()
        if not domain or not org:
            continue
        key = domain_registrant_org_normalize(org)["normalized"]
        if key:
            groups.setdefault(key, []).append(domain)
    portfolios = [
        {"organization": org, "count": len(domains), "domains": sorted(domains)}
        for org, domains in groups.items() if len(domains) >= 2
    ]
    portfolios.sort(key=lambda item: (-item["count"], item["organization"]))
    return {
        "portfolios": portfolios,
        "portfolio_count": len(portfolios),
        "total_domains": len(records),
        "grouped_domains": sum(item["count"] for item in portfolios),
    }


def domain_expiry_calendar(items: list[Any], fetcher: Callable[..., FetchResult] = FETCH, reference_date: Any = None) -> dict[str, Any]:
    """Monta o calendário de expirações de uma carteira de domínios.

    Aceita objetos RDAP (dict) ou domínios (str, buscados via RDAP).
    Ordena por expiração crescente; itens sem expiração vão ao fim.
    """
    if not isinstance(items, list):
        raise ValidationError("items deve ser uma lista", field="items")
    if len(items) > _MAX_ITEMS:
        raise ValidationError(f"items excede {_MAX_ITEMS} itens", field="items")
    today = _reference_date(reference_date)
    entries: list[dict[str, Any]] = []
    for item in items:
        data = _rdap_data(item, fetcher)
        events = _rdap_events(data)
        expires = events["expires"]
        entries.append({
            "domain": _rdap_domain_name(data),
            "expires": expires.isoformat() if expires else None,
            "days_to_expiry": (expires - today).days if expires else None,
            "created": events["created"].isoformat() if events["created"] else None,
        })
    entries.sort(key=lambda item: (item["expires"] is None, item["expires"] or ""))
    expiring_30 = [item for item in entries if item["days_to_expiry"] is not None and 0 <= item["days_to_expiry"] <= 30]
    return {
        "entries": entries,
        "total": len(entries),
        "expiring_in_30_days": expiring_30,
        "expiring_in_30_days_count": len(expiring_30),
        "without_expiry": [item for item in entries if item["expires"] is None],
    }


def domain_registration_date_consistency(
    domain_or_rdap: Any,
    fetcher: Callable[..., FetchResult] = FETCH,
    *,
    rdap: dict[str, Any] | None = None,
    ct_first_seen: Any = None,
    wayback_first_seen: Any = None,
) -> dict[str, Any]:
    """Compara datas de criação entre RDAP, CT e Wayback.

    A data de criação RDAP é confrontada com a primeira emissão de
    certificado no crt.sh e a primeira captura na Wayback Machine.
    ``consistent`` é verdadeiro quando todas as fontes conhecidas estão
    a até 90 dias umas das outras. Fontes podem ser injetadas
    (``ct_first_seen``/``wayback_first_seen``) para uso offline.
    """
    data = rdap if isinstance(rdap, dict) else _rdap_data(domain_or_rdap, fetcher)
    domain = _rdap_domain_name(data)
    created = _rdap_events(data)["created"]
    if ct_first_seen is None:
        ct_first_seen = _fetch_crtsh_first_seen(domain, fetcher)
    if wayback_first_seen is None:
        wayback_first_seen = _fetch_wayback_first_seen(domain, fetcher)
    ct_date = _parse_date(ct_first_seen)
    wb_date = _parse_date(wayback_first_seen)
    dates: dict[str, str | None] = {
        "rdap_created": created.isoformat() if created else None,
        "ct_first_seen": ct_date.isoformat() if ct_date else None,
        "wayback_first_seen": wb_date.isoformat() if wb_date else None,
    }
    known = [value for value in (created, ct_date, wb_date) if value is not None]
    spread = (max(known) - min(known)).days if len(known) >= 2 else 0
    notes: list[str] = []
    if created is None:
        notes.append("RDAP sem data de criação")
    if ct_date is None:
        notes.append("sem certificado no crt.sh")
    if wb_date is None:
        notes.append("sem captura na Wayback Machine")
    if ct_date is not None and created is not None and ct_date < created:
        notes.append("certificado anterior à criação RDAP (inconsistência ou re-registro)")
    return {
        "domain": domain,
        "dates": dates,
        "spread_days": spread,
        "consistent": spread <= 90 and created is not None,
        "sources_seen": sum(1 for value in known if value is not None),
        "notes": notes,
    }


def _fetch_crtsh_first_seen(domain: str, fetcher: Callable[..., FetchResult]) -> str | None:
    """Primeira data ``not_before`` de certificados do domínio no crt.sh."""
    query = urlencode({"q": domain, "output": "json"})
    data = _fetch_json(f"{CRTSH_URL}?{query}", CRTSH_HOSTS, fetcher, timeout=30.0)
    if not isinstance(data, list):
        return None
    dates = [_parse_date(item.get("not_before")) for item in data if isinstance(item, dict)]
    valid = [value for value in dates if value is not None]
    return min(valid).isoformat() if valid else None


def _fetch_wayback_first_seen(domain: str, fetcher: Callable[..., FetchResult]) -> str | None:
    """Data da primeira captura do domínio na Wayback Machine (CDX)."""
    query = urlencode({
        "url": f"{domain}/*", "output": "json", "fl": "timestamp",
        "limit": "1", "from": "1996",
    })
    data = _fetch_json(f"{WAYBACK_CDX_URL}?{query}", WAYBACK_HOSTS, fetcher, timeout=30.0)
    if not isinstance(data, list) or len(data) < 2 or not isinstance(data[1], list):
        return None
    timestamp = str(data[1][0]) if data[1] else ""
    parsed = _parse_date(timestamp[:4] + "-" + timestamp[4:6] + "-" + timestamp[6:8]) if len(timestamp) >= 8 else None
    return parsed.isoformat() if parsed else None

# ---------------------------------------------------------------------------
# Homógrafos, typosquat e impersonação
# ---------------------------------------------------------------------------

def domain_idn_homograph_score(domain: str, brand: str) -> dict[str, Any]:
    """Calcula o score de homógrafo IDN de um domínio contra uma marca.

    Decodifica punycode, conta caracteres confusíveis e mede a
    similaridade visual (o domínio com confusíveis trocados por ASCII)
    contra a marca. Score 0-100; acima de 70 indica provável homógrafo.
    """
    if not isinstance(brand, str) or not brand.strip():
        raise ValidationError("brand vazia ou inválida", field="brand")
    domain = _validate_domain(domain)
    decoded = domain_punycode_decode(domain)["decoded"]
    conf = domain_unicode_confusables(decoded)
    sld, _suffix = _split_registrable(conf["ascii_lookalike"])
    brand_clean = brand.strip().lower()
    similarity = _similarity(sld, brand_clean)
    confusable_ratio = conf["confusable_count"] / max(len(decoded.replace(".", "")), 1)
    score = _clamp_score(60 * confusable_ratio + 40 * similarity) if conf["has_confusables"] else _clamp_score(40 * similarity)
    return {
        "domain": domain,
        "decoded": decoded,
        "brand": brand_clean,
        "score": score,
        "similarity": similarity,
        "confusable_count": conf["confusable_count"],
        "confusables": conf["confusables"],
        "is_homograph": conf["has_confusables"] and similarity >= 0.6,
    }


def domain_homoglyph_score(domain: str, brand: str) -> dict[str, Any]:
    """Calcula o score de homógrafo Unicode de um domínio contra uma marca.

    Compara caractere a caractere o SLD com a marca: cada posição em
    que o caractere do domínio é confusível do caractere da marca soma
    ponto. O score combina essa taxa com a similaridade global.
    """
    if not isinstance(brand, str) or not brand.strip():
        raise ValidationError("brand vazia ou inválida", field="brand")
    domain = _validate_domain(domain)
    decoded = domain_punycode_decode(domain)["decoded"]
    sld, _suffix = _split_registrable(decoded)
    brand_clean = brand.strip().lower()
    matches = 0
    compared = min(len(sld), len(brand_clean))
    for index in range(compared):
        ch, expected = sld[index], brand_clean[index]
        if ch == expected:
            continue
        if CONFUSABLES.get(ch) == expected:
            matches += 1
    rate = matches / max(compared, 1)
    similarity = _similarity(sld, brand_clean)
    return {
        "domain": domain,
        "brand": brand_clean,
        "score": _clamp_score(70 * rate + 30 * similarity),
        "confusable_matches": matches,
        "compared_chars": compared,
        "similarity": similarity,
        "is_homoglyph": matches > 0 and similarity >= 0.5,
    }


def domain_phishing_similarity(domain: str, brands: list[str] | None = None) -> dict[str, Any]:
    """Mede a similaridade com marcas conhecidas (lista curada).

    Compara o SLD com cada marca (SequenceMatcher) e devolve as 5 mais
    próximas. Similaridade >= 0.8 com uma marca diferente do próprio
    domínio é um forte indicador de phishing.
    """
    domain = _validate_domain(domain)
    sld, _suffix = _split_registrable(domain)
    candidates = list(brands) if brands is not None else list(CURATED_BRANDS)
    if not candidates:
        raise ValidationError("lista de marcas vazia", field="brands")
    ranked = [
        {"brand": str(brand).lower(), "similarity": _similarity(sld, str(brand).lower()),
         "levenshtein": _levenshtein(sld, str(brand).lower())}
        for brand in candidates
    ]
    ranked.sort(key=lambda item: (-item["similarity"], item["levenshtein"]))
    return {
        "domain": domain,
        "sld": sld,
        "top_matches": ranked[:5],
        "best_match": ranked[0],
        "suspicious": ranked[0]["similarity"] >= 0.8 and ranked[0]["brand"] != sld,
    }


def domain_brand_impersonation(domain: str, brands: list[str] | None = None) -> dict[str, Any]:
    """Detecta impersonação de marca (typosquat + homógrafo + TLD suspeito).

    Combina similaridade com marcas, caracteres confusíveis, distância
    de edição 1-2 (typosquat), marca em subdomínio e TLD com alta taxa
    de abuso. ``impersonates`` traz a marca provável ou ``None``.
    """
    domain = _validate_domain(domain)
    decoded = domain_punycode_decode(domain)["decoded"]
    conf = domain_unicode_confusables(decoded)
    similarity = domain_phishing_similarity(domain, brands)
    best = similarity["best_match"]
    techniques: list[str] = []
    if conf["has_confusables"]:
        techniques.append("homograph")
    if 1 <= best["levenshtein"] <= 2 and best["similarity"] >= 0.6:
        techniques.append("typosquat")
    elif best["similarity"] >= 0.8:
        techniques.append("lookalike")
    tld_info = domain_suspicious_tld_score(domain)
    if tld_info["score"] >= 60:
        techniques.append("suspicious_tld")
    labels = domain.split(".")
    if len(labels) > 2 and best["brand"] in labels[:-2]:
        techniques.append("brand_in_subdomain")
    impersonates = best["brand"] if techniques and best["similarity"] >= 0.6 else None
    confidence = _clamp_score(best["similarity"] * 70 + len(techniques) * 10)
    return {
        "domain": domain,
        "impersonates": impersonates,
        "confidence": confidence if impersonates else 0,
        "techniques": techniques,
        "best_match": best,
        "confusable_count": conf["confusable_count"],
        "tld_score": tld_info["score"],
        "verdict": "impersonation" if impersonates else "no_match",
    }


def domain_lookalike_monitor_list(brand: str, candidates: list[str]) -> dict[str, Any]:
    """Monta a lista de lookalikes registrados para monitorar.

    Filtra os candidatos (de CT/RDAP fornecidos) por similaridade
    >= 0.6 com a marca, distância de edição <= 2 ou presença de
    confusíveis, ordenados por similaridade decrescente.
    """
    if not isinstance(brand, str) or not brand.strip():
        raise ValidationError("brand vazia ou inválida", field="brand")
    if not isinstance(candidates, list):
        raise ValidationError("candidates deve ser uma lista", field="candidates")
    brand_clean = brand.strip().lower()
    watch: list[dict[str, Any]] = []
    for candidate in candidates:
        if not isinstance(candidate, str) or not candidate.strip():
            continue
        domain = candidate.strip().lower().rstrip(".")
        try:
            sld, _suffix = _split_registrable(domain)
        except ValidationError:
            continue
        similarity = _similarity(sld, brand_clean)
        distance = _levenshtein(sld, brand_clean)
        confusables = domain_unicode_confusables(domain)["confusable_count"] if any(ord(ch) > 127 for ch in domain) else 0
        reason = None
        if similarity >= 0.6:
            reason = "similaridade alta"
        elif distance <= 2:
            reason = "distância de edição <= 2"
        elif confusables:
            reason = "caracteres confusíveis"
        if reason:
            watch.append({"domain": domain, "similarity": similarity, "levenshtein": distance,
                          "confusable_count": confusables, "reason": reason})
    watch.sort(key=lambda item: (-item["similarity"], item["levenshtein"]))
    return {"brand": brand_clean, "watchlist": watch, "count": len(watch),
            "total_candidates": len(candidates)}


def _typosquat_base(domain: str) -> tuple[str, str]:
    """SLD e sufixo de um domínio para geração de variantes typosquat."""
    domain = _validate_domain(domain)
    sld, suffix = _split_registrable(domain)
    if not sld or not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", sld):
        raise ValidationError("typosquat exige SLD válido (letras, dígitos, hífen)", field="domain")
    return sld, suffix


def _join_variants(sld_variants: set[str], suffix: str) -> list[str]:
    """Monta domínios a partir de variantes de SLD, ordenados e limitados."""
    return sorted({f"{variant}.{suffix}" for variant in sld_variants if variant})[:_MAX_VARIANTS]


def domain_typosquat_keyboard(domain: str) -> dict[str, Any]:
    """Gera variantes por proximidade de teclas no teclado (QWERTY)."""
    sld, suffix = _typosquat_base(domain)
    variants: set[str] = set()
    for index, ch in enumerate(sld):
        for neighbor in _KEYBOARD_ADJACENT.get(ch, []):
            variants.add(sld[:index] + neighbor + sld[index + 1:])
    return {"domain": f"{sld}.{suffix}", "variants": _join_variants(variants, suffix),
            "variant_count": len(variants), "technique": "keyboard"}


def domain_typosquat_omission(domain: str) -> dict[str, Any]:
    """Gera variantes por omissão de um caractere do SLD."""
    sld, suffix = _typosquat_base(domain)
    variants = {sld[:index] + sld[index + 1:] for index in range(len(sld)) if len(sld) > 1}
    return {"domain": f"{sld}.{suffix}", "variants": _join_variants(variants, suffix),
            "variant_count": len(variants), "technique": "omission"}


def domain_typosquat_transposition(domain: str) -> dict[str, Any]:
    """Gera variantes por transposição de caracteres adjacentes do SLD."""
    sld, suffix = _typosquat_base(domain)
    variants = {
        sld[:index] + sld[index + 1] + sld[index] + sld[index + 2:]
        for index in range(len(sld) - 1)
    }
    return {"domain": f"{sld}.{suffix}", "variants": _join_variants(variants, suffix),
            "variant_count": len(variants), "technique": "transposition"}


def domain_typosquat_tld_swap(domain: str, tlds: list[str] | None = None) -> dict[str, Any]:
    """Gera variantes por troca de TLD."""
    sld, suffix = _typosquat_base(domain)
    options = [str(item).lower().strip(".") for item in (tlds if tlds is not None else _TLD_SWAP_DEFAULT)]
    options = [item for item in options if item and item != suffix]
    if not options:
        raise ValidationError("lista de TLDs vazia ou igual ao TLD atual", field="tlds")
    variants = [f"{sld}.{tld}" for tld in sorted(set(options))]
    return {"domain": f"{sld}.{suffix}", "variants": variants[:_MAX_VARIANTS],
            "variant_count": len(variants), "technique": "tld_swap"}


def domain_typosquat_hyphen(domain: str) -> dict[str, Any]:
    """Gera variantes com inserção ou remoção de hífen no SLD."""
    sld, suffix = _typosquat_base(domain)
    variants: set[str] = set()
    if "-" in sld:
        variants.add(sld.replace("-", ""))
    for index in range(1, len(sld)):
        variants.add(sld[:index] + "-" + sld[index:])
    return {"domain": f"{sld}.{suffix}", "variants": _join_variants(variants, suffix),
            "variant_count": len(variants), "technique": "hyphen"}


def domain_bitsquat_variants(domain: str) -> dict[str, Any]:
    """Gera variantes bitsquat (um bit de diferença em um caractere do SLD).

    Para cada caractere do SLD, inverte um bit por vez; só variantes
    com caracteres válidos de rótulo (``[a-z0-9-]``) são mantidas.
    """
    sld, suffix = _typosquat_base(domain)
    variants: set[str] = set()
    for index, ch in enumerate(sld):
        code = ord(ch)
        for bit in range(8):
            flipped = chr(code ^ (1 << bit))
            if re.fullmatch(r"[a-z0-9-]", flipped) and flipped != ch:
                candidate = sld[:index] + flipped + sld[index + 1:]
                if not candidate.startswith("-") and not candidate.endswith("-"):
                    variants.add(candidate)
    return {"domain": f"{sld}.{suffix}", "variants": _join_variants(variants, suffix),
            "variant_count": len(variants), "technique": "bitsquat"}


def domain_sounds_like(domain: str) -> dict[str, Any]:
    """Gera variantes por similaridade fonética (soundex adaptado).

    Aplica substituições fonéticas comuns (``ph``→``f``, ``c``→``k``,
    ``s``→``z`` etc.) ao SLD e devolve também o código soundex do SLD
    original para agrupar grafias que soam iguais.
    """
    sld, suffix = _typosquat_base(domain)
    variants: set[str] = set()
    for source, target in _PHONETIC_SUBS:
        start = 0
        while True:
            position = sld.find(source, start)
            if position == -1:
                break
            variants.add(sld[:position] + target + sld[position + len(source):])
            start = position + 1
    variants.discard(sld)
    return {"domain": f"{sld}.{suffix}", "variants": _join_variants(variants, suffix),
            "variant_count": len(variants), "technique": "sounds_like",
            "soundex": _soundex(sld)}


# ---------------------------------------------------------------------------
# Scores e anomalias
# ---------------------------------------------------------------------------

def _doh_answers(name: str, record_type: str, fetcher: Callable[..., FetchResult]) -> list[str]:
    """Consulta DoH (formato dns-json) e devolve os valores do tipo pedido."""
    url = f"{DOH_URL}?name={quote(name, safe='')}&type={record_type}"
    data = _fetch_json(url, DOH_HOSTS, fetcher, headers={"Accept": "application/dns-json"})
    if not isinstance(data, dict):
        return []
    type_map = {"A": 1, "AAAA": 28, "NS": 2, "MX": 15, "TXT": 16}
    wanted = type_map.get(record_type)
    return [
        str(item.get("data", "")).strip().rstrip(".")
        for item in data.get("Answer") or []
        if isinstance(item, dict) and item.get("type") == wanted and str(item.get("data", "")).strip()
    ]


def domain_risk_score(signals: dict[str, Any]) -> dict[str, Any]:
    """Calcula o score consolidado de risco (0-100) a partir de sinais.

    Sinais aceitos: ``age_days``, ``has_dnssec``, ``has_dmarc``,
    ``has_mx``, ``wildcard``, ``ct_count``, ``asn_suspicious``,
    ``registrar_reputation`` (``established``/``alto volume``/``desconhecido``),
    ``tld_score``, ``burst_size`` e ``blocklisted``. Score alto = risco alto.
    """
    if not isinstance(signals, dict):
        raise ValidationError("signals deve ser um dict", field="signals")
    components: list[dict[str, Any]] = []

    def add(name: str, points: int, detail: str) -> None:
        if points:
            components.append({"name": name, "points": points, "detail": detail})

    age = signals.get("age_days")
    if isinstance(age, (int, float)) and not isinstance(age, bool):
        if age < 30:
            add("idade_baixa", 25, f"idade de {int(age)} dias")
        elif age < 90:
            add("idade_baixa", 15, f"idade de {int(age)} dias")
    if signals.get("has_dnssec") is False:
        add("sem_dnssec", 5, "zona sem DNSSEC")
    if signals.get("has_dmarc") is False:
        add("sem_dmarc", 5, "domínio sem DMARC")
    if signals.get("has_mx") is False:
        add("sem_mx", 10, "domínio sem MX")
    if signals.get("wildcard"):
        add("wildcard", 10, "wildcard DNS ativo")
    ct_count = signals.get("ct_count")
    if isinstance(ct_count, (int, float)) and ct_count == 0:
        add("sem_certificado", 10, "nenhum certificado no CT")
    if signals.get("asn_suspicious"):
        add("asn_suspeito", 20, "ASN sinalizado como suspeito")
    reputation = str(signals.get("registrar_reputation") or "").lower()
    if reputation == "desconhecido":
        add("registrador_desconhecido", 10, "registrador fora da lista curada")
    elif "alto volume" in reputation:
        add("registrador_alto_volume", 5, "registrador de alto volume")
    tld_score = signals.get("tld_score")
    if isinstance(tld_score, (int, float)):
        add("tld_suspeito", max(0, int(tld_score) // 4), f"TLD com score de abuso {tld_score}")
    burst = signals.get("burst_size")
    if isinstance(burst, (int, float)) and burst >= 3:
        add("rajada", min(20, (int(burst) - 2) * 5), f"{int(burst)} domínios na mesma rajada")
    if signals.get("blocklisted"):
        add("blocklist", 30, "domínio presente em blocklist")
    score = _clamp_score(sum(item["points"] for item in components))
    if score >= 70:
        level = "alto"
    elif score >= 40:
        level = "médio"
    elif score >= 15:
        level = "baixo"
    else:
        level = "muito baixo"
    return {"score": score, "level": level, "components": components,
            "signals_seen": sorted(str(key) for key in signals)}


def domain_trust_signals(signals: dict[str, Any]) -> dict[str, Any]:
    """Lista os sinais de confiança presentes (idade, DNSSEC, DMARC, certificado).

    Cada sinal traz ``present`` (bool) e um detalhe. ``trust_count`` é
    o número de sinais positivos; ``trust_score`` é 0-100.
    """
    if not isinstance(signals, dict):
        raise ValidationError("signals deve ser um dict", field="signals")
    age = signals.get("age_days")
    checks = [
        {"signal": "idade", "present": isinstance(age, (int, float)) and age >= 365,
         "detail": f"idade de {int(age)} dias" if isinstance(age, (int, float)) else "idade desconhecida"},
        {"signal": "dnssec", "present": bool(signals.get("has_dnssec")),
         "detail": "DNSSEC presente" if signals.get("has_dnssec") else "sem DNSSEC"},
        {"signal": "dmarc", "present": bool(signals.get("has_dmarc")),
         "detail": "DMARC presente" if signals.get("has_dmarc") else "sem DMARC"},
        {"signal": "certificado_valido", "present": bool(signals.get("has_valid_cert")),
         "detail": "certificado válido no CT" if signals.get("has_valid_cert") else "sem certificado válido"},
        {"signal": "mx_configurado", "present": bool(signals.get("has_mx")),
         "detail": "MX configurado" if signals.get("has_mx") else "sem MX"},
        {"signal": "registrador_conhecido", "present": str(signals.get("registrar_reputation") or "").lower() == "estabelecido",
         "detail": f"registrador: {signals.get('registrar_reputation') or 'desconhecido'}"},
    ]
    present = sum(1 for item in checks if item["present"])
    return {"signals": checks, "trust_count": present, "total_signals": len(checks),
            "trust_score": _clamp_score(present / len(checks) * 100)}


def domain_newly_registered_score(
    domain_or_rdap: Any,
    fetcher: Callable[..., FetchResult] = FETCH,
    *,
    rdap: dict[str, Any] | None = None,
    ct_first_seen: Any = None,
    dns_data: dict[str, Any] | None = None,
    reference_date: Any = None,
) -> dict[str, Any]:
    """Calcula o score de domínio recém-registrado (0-100, risco).

    Combina idade RDAP, primeira aparição no CT e presença de DNS.
    Domínios com menos de 7 dias e já com DNS ativo pontuam mais alto.
    """
    data = rdap if isinstance(rdap, dict) else _rdap_data(domain_or_rdap, fetcher)
    domain = _rdap_domain_name(data)
    today = _reference_date(reference_date)
    events = _rdap_events(data)
    components: list[dict[str, Any]] = []
    age: int | None = None
    if events["created"] is not None:
        age = (today - events["created"]).days
        if age < 7:
            components.append({"name": "idade_menor_7d", "points": 50, "detail": f"criado há {age} dias"})
        elif age < 30:
            components.append({"name": "idade_menor_30d", "points": 35, "detail": f"criado há {age} dias"})
        elif age < 90:
            components.append({"name": "idade_menor_90d", "points": 20, "detail": f"criado há {age} dias"})
    else:
        components.append({"name": "idade_desconhecida", "points": 10, "detail": "sem data de criação no RDAP"})
    if ct_first_seen is None:
        ct_first_seen = _fetch_crtsh_first_seen(domain, fetcher)
    ct_date = _parse_date(ct_first_seen)
    if ct_date is not None and events["created"] is not None and (ct_date - events["created"]).days <= 7:
        components.append({"name": "certificado_imediato", "points": 15, "detail": "certificado emitido até 7 dias após o registro"})
    has_dns = None
    if dns_data is not None:
        has_dns = bool(dns_data.get("a_records") or dns_data.get("aaaa_records"))
    else:
        has_dns = bool(_doh_answers(domain, "A", fetcher) or _doh_answers(domain, "AAAA", fetcher))
    if has_dns and age is not None and age < 30:
        components.append({"name": "dns_ativo_rapido", "points": 15, "detail": "DNS já ativo em domínio novo"})
    return {
        "domain": domain,
        "score": _clamp_score(sum(item["points"] for item in components)),
        "age_days": age,
        "ct_first_seen": ct_date.isoformat() if ct_date else None,
        "has_dns": has_dns,
        "components": components,
    }


def domain_dns_anomaly_score(
    domain: str,
    fetcher: Callable[..., FetchResult] = FETCH,
    *,
    dns_data: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Calcula o score de anomalias DNS (0-100): TTL baixo, wildcard, sem MX.

    Recebe ``dns_data`` (``a_records``, ``aaaa_records``, ``mx_records``,
    ``ns_records``, ``ttl`` em segundos e ``wildcard``) ou consulta o
    DoH quando não fornecido.
    """
    domain = _validate_domain(domain)
    if dns_data is None:
        answers_a = _doh_answers(domain, "A", fetcher)
        answers_aaaa = _doh_answers(domain, "AAAA", fetcher)
        probe = f"gbg-{secrets.token_hex(4)}.{domain}"
        wildcard = bool(_doh_answers(probe, "A", fetcher))
        dns_data = {
            "a_records": answers_a,
            "aaaa_records": answers_aaaa,
            "mx_records": _doh_answers(domain, "MX", fetcher),
            "ns_records": _doh_answers(domain, "NS", fetcher),
            "ttl": None,
            "wildcard": wildcard,
        }
    anomalies: list[dict[str, Any]] = []

    def add(name: str, points: int, detail: str) -> None:
        anomalies.append({"name": name, "points": points, "detail": detail})

    ttl = dns_data.get("ttl")
    if isinstance(ttl, (int, float)) and ttl < 60:
        add("ttl_muito_baixo", 15, f"TTL mínimo de {ttl}s")
    if not dns_data.get("mx_records"):
        add("sem_mx", 15, "domínio sem registros MX")
    if dns_data.get("wildcard"):
        add("wildcard", 20, "wildcard DNS ativo")
    ns_records = dns_data.get("ns_records") or []
    if len(ns_records) == 1:
        add("ns_unico", 15, "apenas um nameserver")
    elif not ns_records:
        add("sem_ns", 20, "nenhum nameserver encontrado")
    if not dns_data.get("a_records") and not dns_data.get("aaaa_records"):
        add("sem_endereco", 15, "sem registros A/AAAA")
    return {
        "domain": domain,
        "score": _clamp_score(sum(item["points"] for item in anomalies)),
        "anomalies": anomalies,
        "a_count": len(dns_data.get("a_records") or []),
        "mx_count": len(dns_data.get("mx_records") or []),
        "ns_count": len(ns_records),
        "wildcard": bool(dns_data.get("wildcard")),
    }


def domain_cert_anomaly_score(
    domain: str,
    fetcher: Callable[..., FetchResult] = FETCH,
    *,
    certs: list[dict[str, Any]] | None = None,
    reference_date: Any = None,
) -> dict[str, Any]:
    """Calcula o score de anomalias de certificado (0-100) via crt.sh.

    Anomalias: muitos certificados em 30 dias, SANs em excesso,
    validade restante curta, emissor ausente e certificado autoassinado
    (emissor igual ao sujeito). Aceita ``certs`` injetados (offline).
    """
    domain = _validate_domain(domain)
    today = _reference_date(reference_date)
    if certs is None:
        query = urlencode({"q": domain, "output": "json"})
        data = _fetch_json(f"{CRTSH_URL}?{query}", CRTSH_HOSTS, fetcher, timeout=30.0)
        certs = []
        if isinstance(data, list):
            for item in data:
                if not isinstance(item, dict):
                    continue
                sans = str(item.get("name_value") or "").split("\n")
                certs.append({
                    "issuer": item.get("issuer_name") or "",
                    "subject": item.get("common_name") or "",
                    "not_before": item.get("not_before"),
                    "not_after": item.get("not_after"),
                    "san_count": len([name for name in sans if name.strip()]),
                })
    anomalies: list[dict[str, Any]] = []

    def add(name: str, points: int, detail: str) -> None:
        anomalies.append({"name": name, "points": points, "detail": detail})

    recent = 0
    for cert in certs:
        issued = _parse_date(cert.get("not_before"))
        if issued is not None and 0 <= (today - issued).days <= 30:
            recent += 1
        if (cert.get("san_count") or 0) > 50:
            add("sans_em_excesso", 15, f"{cert.get('san_count')} SANs em um certificado")
        if not (cert.get("issuer") or "").strip():
            add("emissor_ausente", 10, "certificado sem emissor")
        issuer = str(cert.get("issuer") or "")
        subject = str(cert.get("subject") or "")
        if issuer and subject and issuer.lower() == subject.lower():
            add("autoassinado", 20, "certificado autoassinado")
        expires = _parse_date(cert.get("not_after"))
        if expires is not None and 0 <= (expires - today).days <= 7:
            add("expiracao_curta", 15, f"certificado expira em {(expires - today).days} dias")
    if recent >= 5:
        add("muitos_certificados", 20, f"{recent} certificados emitidos nos últimos 30 dias")
    elif recent >= 3:
        add("varios_certificados", 10, f"{recent} certificados emitidos nos últimos 30 dias")
    return {
        "domain": domain,
        "score": _clamp_score(sum(item["points"] for item in anomalies)),
        "anomalies": anomalies,
        "cert_count": len(certs),
        "recent_30d": recent,
    }


def domain_infra_anomaly_score(
    domain: str,
    fetcher: Callable[..., FetchResult] = FETCH,
    *,
    infra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Calcula o score de anomalias de infra (0-100): ASN, país, IPs.

    Recebe ``infra`` (``ips``, ``asn``, ``country``, ``countries``,
    ``asn_suspicious``, ``hosting``) ou, sem ele, resolve os A via
    DoH e pontua só o que é observável (IPs privados/reservados).
    """
    domain = _validate_domain(domain)
    if infra is None:
        ips = _doh_answers(domain, "A", fetcher) + _doh_answers(domain, "AAAA", fetcher)
        infra = {"ips": ips, "asn": None, "country": None, "countries": [],
                 "asn_suspicious": False, "hosting": None}
    anomalies: list[dict[str, Any]] = []

    def add(name: str, points: int, detail: str) -> None:
        anomalies.append({"name": name, "points": points, "detail": detail})

    import ipaddress
    ips = [str(item) for item in infra.get("ips") or []]
    for ip in ips:
        try:
            parsed = ipaddress.ip_address(ip)
        except ValueError:
            add("ip_invalido", 10, f"IP inválido: {ip}")
            continue
        if parsed.is_private:
            add("ip_privado", 20, f"IP privado/reservado: {ip}")
        elif parsed.is_reserved or parsed.is_loopback:
            add("ip_reservado", 20, f"IP reservado/loopback: {ip}")
    if infra.get("asn_suspicious"):
        add("asn_suspeito", 25, f"ASN {infra.get('asn')} sinalizado como suspeito")
    countries = infra.get("countries") or ([infra["country"]] if infra.get("country") else [])
    if len(set(countries)) > 2:
        add("paises_diversos", 15, f"IPs em {len(set(countries))} países: {sorted(set(countries))}")
    if not ips:
        add("sem_ips", 10, "nenhum IP resolvido")
    return {
        "domain": domain,
        "score": _clamp_score(sum(item["points"] for item in anomalies)),
        "anomalies": anomalies,
        "ips": ips,
        "asn": infra.get("asn"),
        "countries": sorted(set(countries)),
    }


def domain_burst_score(records: list[dict[str, Any]], domain: str | None = None) -> dict[str, Any]:
    """Calcula o score de rajada (0-100) a partir de registros fornecidos.

    Usa o maior cluster (mesmo dia + registrador): 2 domínios = 25,
    3 = 50, 4 = 75, 5+ = 100. Com ``domain``, indica se ele faz parte
    do maior cluster.
    """
    clustered = domain_creation_burst_cluster(records)
    largest = clustered["largest_cluster"]
    count = largest["count"] if largest else 0
    score = _clamp_score((count - 1) * 25) if count else 0
    in_largest = bool(domain and largest and domain.strip().lower() in largest["domains"])
    return {
        "score": score,
        "largest_cluster": largest,
        "cluster_count": clustered["cluster_count"],
        "domain_in_largest_cluster": in_largest,
        "domain": domain.strip().lower() if domain else None,
    }


# ---------------------------------------------------------------------------
# Feeds, blocklists, takedown e reputação (dados do operador)
# ---------------------------------------------------------------------------

def domain_takedown_history(domain: str, records: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """Levanta o histórico de takedown do domínio em listas públicas.

    Os registros são fornecidos pelo operador (``domain``, ``date``,
    ``source`` e ``action``); sem registros, o histórico é vazio — o
    módulo não inventa takedowns.
    """
    domain = _validate_domain(domain)
    entries = []
    for item in _ensure_record_list(records or []):
        if str(item.get("domain") or "").strip().lower() != domain:
            continue
        when = _parse_date(item.get("date"))
        entries.append({
            "date": when.isoformat() if when else None,
            "source": item.get("source"),
            "action": item.get("action"),
        })
    entries.sort(key=lambda item: item["date"] or "")
    return {
        "domain": domain,
        "takedowns": entries,
        "count": len(entries),
        "first": entries[0]["date"] if entries else None,
        "last": entries[-1]["date"] if entries else None,
    }


def domain_blocklist_history(domain: str, entries: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """Mostra o histórico temporal de um domínio em blocklists fornecidas.

    Cada entrada tem ``domain``, ``date``, ``list`` e ``listed`` (bool).
    ``currently_listed`` reflete a entrada mais recente.
    """
    domain = _validate_domain(domain)
    timeline = []
    for item in _ensure_record_list(entries or []):
        if str(item.get("domain") or "").strip().lower() != domain:
            continue
        when = _parse_date(item.get("date"))
        timeline.append({
            "date": when.isoformat() if when else None,
            "list": item.get("list"),
            "listed": bool(item.get("listed")),
        })
    timeline.sort(key=lambda item: item["date"] or "")
    return {
        "domain": domain,
        "timeline": timeline,
        "entries": len(timeline),
        "currently_listed": timeline[-1]["listed"] if timeline else False,
        "lists_seen": sorted({item["list"] for item in timeline if item["list"]}),
    }


def domain_threat_feed_match(domain: str, feeds: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """Casa um domínio contra feeds de ameaça locais do operador.

    Cada entrada do feed tem ``value`` (domínio exato, ``*.sufixo`` ou
    sufixo), ``feed`` e ``type``. O casamento é exato, por curinga ou
    por sufixo (subdomínio do valor).
    """
    domain = _validate_domain(domain)
    matches: list[dict[str, Any]] = []
    for item in _ensure_record_list(feeds or []):
        value = str(item.get("value") or "").strip().lower().lstrip("*.")
        if not value:
            continue
        matched = False
        kind = None
        if domain == value:
            matched, kind = True, "exact"
        elif str(item.get("value") or "").strip().lower().startswith("*.") and domain.endswith("." + value):
            matched, kind = True, "wildcard"
        elif domain.endswith("." + value):
            matched, kind = True, "suffix"
        if matched:
            matches.append({"feed": item.get("feed"), "type": item.get("type"),
                            "value": item.get("value"), "match": kind})
    return {"domain": domain, "matched": bool(matches), "matches": matches,
            "match_count": len(matches)}


def domain_reputation_timeline(domain: str, entries: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """Mostra a evolução da reputação de um domínio ao longo do tempo.

    Cada entrada tem ``date``, ``score`` (0-100, maior = pior) e
    ``source``. ``trend`` compara o primeiro e o último score.
    """
    domain = _validate_domain(domain)
    timeline = []
    for item in _ensure_record_list(entries or []):
        when = _parse_date(item.get("date"))
        score = item.get("score")
        if not isinstance(score, (int, float)) or isinstance(score, bool):
            raise ValidationError("cada entrada precisa de score numérico", field="entries")
        timeline.append({"date": when.isoformat() if when else None,
                         "score": int(score), "source": item.get("source")})
    timeline.sort(key=lambda item: item["date"] or "")
    trend = "stable"
    if len(timeline) >= 2:
        delta = timeline[-1]["score"] - timeline[0]["score"]
        trend = "worsening" if delta > 5 else ("improving" if delta < -5 else "stable")
    return {
        "domain": domain,
        "timeline": timeline,
        "entries": len(timeline),
        "trend": trend,
        "first_score": timeline[0]["score"] if timeline else None,
        "last_score": timeline[-1]["score"] if timeline else None,
    }


# ---------------------------------------------------------------------------
# Consolidação: veredito, evidências, explicação e ranking
# ---------------------------------------------------------------------------

def domain_verdict_summary(data: dict[str, Any]) -> dict[str, Any]:
    """Emite o veredito consolidado (benigno/suspeito/malicioso) com razões.

    Recebe um dict com ``risk_score`` (0-100) e, opcionalmente,
    ``components`` (lista de ``{"name", "points", "detail"}``) e
    ``signals``. Limites: >= 70 malicioso, >= 40 suspeito, senão benigno.
    """
    if not isinstance(data, dict):
        raise ValidationError("data deve ser um dict", field="data")
    risk = data.get("risk_score")
    if isinstance(data.get("scores"), dict) and risk is None:
        risk = data["scores"].get("risk_score")
    if not isinstance(risk, (int, float)) or isinstance(risk, bool):
        raise ValidationError("data precisa de risk_score numérico", field="data")
    risk = int(risk)
    reasons: list[str] = []
    for component in data.get("components") or []:
        if isinstance(component, dict) and component.get("detail"):
            reasons.append(str(component["detail"]))
    if risk >= 70:
        verdict = "malicious"
        reasons.append(f"risk_score {risk} acima do limite de 70")
    elif risk >= 40:
        verdict = "suspicious"
        reasons.append(f"risk_score {risk} entre 40 e 69")
    else:
        verdict = "benign"
        reasons.append(f"risk_score {risk} abaixo de 40")
    return {
        "domain": data.get("domain"),
        "verdict": verdict,
        "risk_score": risk,
        "reasons": reasons,
        "confidence": _clamp_score(abs(risk - 40) + 30) if verdict != "suspicious" else 50,
    }


def domain_evidence_bundle(domain: str, evidence: dict[str, Any] | None = None) -> dict[str, Any]:
    """Monta o pacote de evidências de um domínio para relatório.

    ``evidence`` é um dict de seções (ex.: ``rdap``, ``dns``, ``ct``,
    ``scores``) com os dados já coletados; o pacote acrescenta domínio,
    carimbo de geração (UTC) e contagem de seções.
    """
    domain = _validate_domain(domain)
    sections = dict(evidence) if evidence is not None else {}
    if not isinstance(sections, dict):
        raise ValidationError("evidence deve ser um dict de seções", field="evidence")
    return {
        "domain": domain,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "sections": sections,
        "section_count": len(sections),
        "section_names": sorted(sections),
        "summary": {
            "domain": domain,
            "sections": sorted(sections),
            "risk_score": (sections.get("scores") or {}).get("risk_score") if isinstance(sections.get("scores"), dict) else None,
        },
    }


def domain_score_explain(breakdown: dict[str, Any] | list[dict[str, Any]]) -> dict[str, Any]:
    """Explica os componentes de um score (transparência do cálculo).

    Aceita um dict ``nome -> pontos`` ou ``nome -> {"score", "weight"}``
    ou uma lista de ``{"name", "points"}``. Devolve o total, os
    componentes ordenados e o maior contribuidor.
    """
    components: list[dict[str, Any]] = []
    if isinstance(breakdown, dict):
        for name, value in breakdown.items():
            if isinstance(value, dict):
                points = value.get("points", value.get("score", 0))
                components.append({"name": str(name), "points": points,
                                   "weight": value.get("weight"),
                                   "detail": value.get("detail", "")})
            elif isinstance(value, (int, float)) and not isinstance(value, bool):
                components.append({"name": str(name), "points": value, "weight": None, "detail": ""})
            else:
                raise ValidationError(f"componente inválido: {name!r}", field="breakdown")
    elif isinstance(breakdown, list):
        for item in breakdown:
            if not isinstance(item, dict) or "name" not in item:
                raise ValidationError("cada componente precisa de name", field="breakdown")
            components.append({"name": str(item["name"]),
                               "points": item.get("points", item.get("score", 0)),
                               "weight": item.get("weight"),
                               "detail": item.get("detail", "")})
    else:
        raise ValidationError("breakdown deve ser dict ou lista", field="breakdown")
    total = sum(item["points"] for item in components if isinstance(item["points"], (int, float)))
    components.sort(key=lambda item: -item["points"])
    top = components[0] if components else None
    explanation = (
        f"O score total é {total}, soma de {len(components)} componentes. "
        + (f"Maior contribuidor: {top['name']} ({top['points']} pontos)." if top else "Sem componentes.")
    )
    return {"total": total, "components": components,
            "top_contributor": top, "explanation": explanation}


def domain_priority_rank(items: list[dict[str, Any]]) -> dict[str, Any]:
    """Ranqueia uma lista de domínios por prioridade de investigação.

    Cada item tem ``domain`` e ``risk_score`` (ou ``score``/``priority``).
    Ordena por risco decrescente e atribui ``rank`` (1 = maior prioridade).
    """
    items = _ensure_record_list(items, "items")
    ranked: list[dict[str, Any]] = []
    for item in items:
        domain = str(item.get("domain") or "").strip().lower()
        if not domain:
            raise ValidationError("cada item precisa de domain", field="items")
        risk = item.get("risk_score", item.get("score", item.get("priority")))
        if not isinstance(risk, (int, float)) or isinstance(risk, bool):
            raise ValidationError(f"item {domain!r} precisa de risk_score numérico", field="items")
        ranked.append({"domain": domain, "risk_score": int(risk)})
    ranked.sort(key=lambda item: (-item["risk_score"], item["domain"]))
    for index, item in enumerate(ranked, 1):
        item["rank"] = index
    return {"ranked": ranked, "total": len(ranked),
            "highest_priority": ranked[0] if ranked else None}


__all__ = [
    "rdap_entity_roles",
    "rdap_status_codes",
    "domain_lock_status",
    "domain_expiry_window",
    "domain_registration_burst",
    "domain_nameserver_churn",
    "domain_registrar_migration",
    "domain_contact_role_summary",
    "domain_tld_profile",
    "domain_label_analysis",
    "domain_unicode_confusables",
    "domain_punycode_decode",
    "domain_punycode_encode",
    "domain_sld_extract",
    "domain_public_suffix_lookup",
    "domain_subdomain_depth",
    "domain_registration_date_consistency",
    "domain_portfolio_overlap",
    "domain_abuse_contact_extract",
    "domain_lifecycle_stage",
    "domain_renewal_risk",
    "domain_whois_history_summary",
    "domain_registrant_org_normalize",
    "domain_registrar_reputation_hint",
    "domain_creation_burst_cluster",
    "domain_expiry_calendar",
    "domain_transfer_lock_check",
    "domain_idn_homograph_score",
    "domain_parse_fqdn",
    "domain_ds_digest_verify",
    "domain_registration_country_hint",
    "domain_risk_score",
    "domain_trust_signals",
    "domain_phishing_similarity",
    "domain_brand_impersonation",
    "domain_lookalike_monitor_list",
    "domain_typosquat_keyboard",
    "domain_typosquat_omission",
    "domain_typosquat_transposition",
    "domain_typosquat_tld_swap",
    "domain_typosquat_hyphen",
    "domain_homoglyph_score",
    "domain_bitsquat_variants",
    "domain_sounds_like",
    "domain_newly_registered_score",
    "domain_age_score",
    "domain_dns_anomaly_score",
    "domain_cert_anomaly_score",
    "domain_infra_anomaly_score",
    "domain_burst_score",
    "domain_takedown_history",
    "domain_blocklist_history",
    "domain_threat_feed_match",
    "domain_suspicious_tld_score",
    "domain_registration_pattern_score",
    "domain_whois_privacy_detect",
    "domain_reputation_timeline",
    "domain_verdict_summary",
    "domain_evidence_bundle",
    "domain_score_explain",
    "domain_priority_rank",
]
