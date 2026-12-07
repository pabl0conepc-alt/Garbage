"""Funções OSINT de e-mail — lote A01, grupo A (candidatas).

Análise passiva e offline de endereços, headers e corpos de e-mail, mais
consultas pontuais a fontes públicas (DoH para MX, RDAP para idade do
domínio, Gravatar para avatar e expansão de encurtadores por redirect).
Nenhuma função envia credencial, tenta login ou consulta caixa de correio
de terceiros; as checagens em corpus local só tratam dados fornecidos
pelo próprio operador.

Limitação LGPD: endereços de e-mail são dados pessoais. As funções deste
módulo só tratam endereços fornecidos pelo próprio operador (ou já
públicos) e só consultam fontes públicas; nada aqui faz doxxing, nada
acessa dado restrito e nada burla autenticação. O operador é responsável
por ter base legal para tratar cada endereço que passar a estas funções.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import ipaddress
import json
import re
import unicodedata
from datetime import date, datetime, timedelta, timezone
from difflib import SequenceMatcher
from email import policy
from email.header import decode_header
from email.parser import BytesParser, Parser
from email.utils import getaddresses, parsedate_to_datetime
from typing import Any, Callable
from urllib.parse import quote, quote_plus, urlsplit

from .. import net
from ..errors import ValidationError
from ..net import FetchResult, NetworkError

# Indireção para os testes poderem trocar por mock sem rede ao vivo.
FETCH: Callable[..., FetchResult] = net.fetch

__all__ = [
    "email_local_part_analysis",
    "email_provider_classify",
    "email_provider_country",
    "email_role_account_detect",
    "email_plus_address_parse",
    "email_plus_address_strip",
    "email_dots_variants",
    "email_gmail_normalize",
    "email_domain_typo_detect",
    "email_domain_reputation_local",
    "email_addresses_extract",
    "email_obfuscation_detect",
    "email_deobfuscate",
    "email_header_auth_results_parse",
    "email_received_hop_parse",
    "email_header_client_fingerprint",
    "email_header_timezone_infer",
    "email_header_delay_anomaly",
    "email_header_ip_extract",
    "email_header_spoof_signals",
    "email_header_date_validate",
    "email_thread_reconstruct",
    "email_message_id_parse",
    "email_attachment_risk_notes",
    "email_list_unsubscribe_parse",
    "email_dkim_selector_extract",
    "email_x_originating_ip",
    "email_user_agent_parse",
    "email_language_guess",
    "email_signature_extract",
    "email_quoted_text_strip",
    "email_forward_chain_detect",
    "email_alias_candidates",
    "email_department_guess",
    "email_domain_mx_provider_identify",
    "email_domain_free_provider_check",
    "email_breach_reuse_risk",
    "email_username_overlap_score",
    "email_creation_hint_from_username",
    "email_gravatar_avatar_check",
    "email_search_urls",
    "email_addresses_from_html",
    "email_bounce_risk_signals",
    "email_domain_age_band",
    "email_header_subject_decode",
    "email_body_encoding_detect",
    "email_header_missing_check",
    "email_sender_domain_match",
    "email_return_path_parse",
    "email_received_spf_status",
    "email_auth_dmarc_status",
    "email_auth_dkim_status",
    "email_header_order_fingerprint",
    "email_text_plain_extract",
    "email_html_links_extract",
    "email_tracking_pixel_detect",
    "email_url_shortener_expand",
]

DOH_URL = "https://cloudflare-dns.com/dns-query"
DOH_HOSTS = ("cloudflare-dns.com",)
RDAP_BOOTSTRAP = "https://rdap.org"

_EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")
_LABEL_RE = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
_EXTRACT_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_IPV6_RE = re.compile(r"\b(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}\b")
_YEAR_RE = re.compile(r"(19\d{2}|20\d{2})")
_DIGITS_RE = re.compile(r"\d+")

# Domínio -> (provedor, categoria). Categoria: gratuito, corporativo,
# educacional ou governamental (o resto é classificado por TLD/sufixo).
_PROVIDER_TABLE: dict[str, tuple[str, str]] = {
    "gmail.com": ("Gmail", "gratuito"),
    "googlemail.com": ("Gmail", "gratuito"),
    "outlook.com": ("Outlook", "gratuito"),
    "outlook.com.br": ("Outlook", "gratuito"),
    "hotmail.com": ("Outlook", "gratuito"),
    "hotmail.com.br": ("Outlook", "gratuito"),
    "live.com": ("Outlook", "gratuito"),
    "live.com.br": ("Outlook", "gratuito"),
    "msn.com": ("Outlook", "gratuito"),
    "yahoo.com": ("Yahoo Mail", "gratuito"),
    "yahoo.com.br": ("Yahoo Mail", "gratuito"),
    "ymail.com": ("Yahoo Mail", "gratuito"),
    "icloud.com": ("iCloud Mail", "gratuito"),
    "me.com": ("iCloud Mail", "gratuito"),
    "mac.com": ("iCloud Mail", "gratuito"),
    "proton.me": ("Proton Mail", "gratuito"),
    "protonmail.com": ("Proton Mail", "gratuito"),
    "pm.me": ("Proton Mail", "gratuito"),
    "tutanota.com": ("Tutanota", "gratuito"),
    "tuta.com": ("Tutanota", "gratuito"),
    "zoho.com": ("Zoho Mail", "gratuito"),
    "zohomail.com": ("Zoho Mail", "gratuito"),
    "yandex.com": ("Yandex Mail", "gratuito"),
    "yandex.ru": ("Yandex Mail", "gratuito"),
    "mail.ru": ("Mail.ru", "gratuito"),
    "aol.com": ("AOL Mail", "gratuito"),
    "gmx.com": ("GMX", "gratuito"),
    "gmx.net": ("GMX", "gratuito"),
    "uol.com.br": ("UOL", "gratuito"),
    "bol.com.br": ("BOL", "gratuito"),
    "terra.com.br": ("Terra", "gratuito"),
    "ig.com.br": ("IG", "gratuito"),
    "globo.com": ("Globo.com", "gratuito"),
    "oi.com.br": ("Oi Mail", "gratuito"),
}

_FREE_DOMAINS = frozenset(_PROVIDER_TABLE)

_DISPOSABLE_DOMAINS = frozenset(
    {
        "10minutemail.com",
        "20minutemail.com",
        "33mail.com",
        "anonbox.net",
        "discard.email",
        "dispostable.com",
        "emailondeck.com",
        "fakeinbox.com",
        "getnada.com",
        "guerrillamail.com",
        "guerrillamail.net",
        "harakirimail.com",
        "inboxbear.com",
        "jetable.org",
        "mailcatch.com",
        "maildrop.cc",
        "mailinator.com",
        "mailinator.net",
        "mailnesia.com",
        "mintemail.com",
        "mohmal.com",
        "mytemp.email",
        "sharklasers.com",
        "spam4.me",
        "spamgourmet.com",
        "temp-mail.org",
        "tempail.com",
        "tempinbox.com",
        "tempmail.com",
        "tempmailaddress.com",
        "throwawaymail.com",
        "trashmail.com",
        "yopmail.com",
        "yopmail.net",
    }
)

# TLD (ou sufixo) -> (código ISO, país). Amostra dos TLDs mais comuns.
_TLD_COUNTRY: dict[str, tuple[str, str]] = {
    "br": ("BR", "Brasil"),
    "pt": ("PT", "Portugal"),
    "uk": ("GB", "Reino Unido"),
    "us": ("US", "Estados Unidos"),
    "de": ("DE", "Alemanha"),
    "fr": ("FR", "França"),
    "es": ("ES", "Espanha"),
    "it": ("IT", "Itália"),
    "nl": ("NL", "Países Baixos"),
    "be": ("BE", "Bélgica"),
    "ch": ("CH", "Suíça"),
    "at": ("AT", "Áustria"),
    "se": ("SE", "Suécia"),
    "no": ("NO", "Noruega"),
    "dk": ("DK", "Dinamarca"),
    "fi": ("FI", "Finlândia"),
    "pl": ("PL", "Polônia"),
    "ru": ("RU", "Rússia"),
    "ua": ("UA", "Ucrânia"),
    "cz": ("CZ", "Tchéquia"),
    "gr": ("GR", "Grécia"),
    "tr": ("TR", "Turquia"),
    "ar": ("AR", "Argentina"),
    "mx": ("MX", "México"),
    "cl": ("CL", "Chile"),
    "co": ("CO", "Colômbia"),
    "pe": ("PE", "Peru"),
    "uy": ("UY", "Uruguai"),
    "ca": ("CA", "Canadá"),
    "au": ("AU", "Austrália"),
    "nz": ("NZ", "Nova Zelândia"),
    "jp": ("JP", "Japão"),
    "cn": ("CN", "China"),
    "kr": ("KR", "Coreia do Sul"),
    "in": ("IN", "Índia"),
    "za": ("ZA", "África do Sul"),
    "il": ("IL", "Israel"),
    "ae": ("AE", "Emirados Árabes Unidos"),
    "sa": ("SA", "Arábia Saudita"),
    "eg": ("EG", "Egito"),
}

# Domínio conhecido -> (código ISO, país) quando o TLD não diz nada.
_PROVIDER_COUNTRY: dict[str, tuple[str, str]] = {
    "gmail.com": ("US", "Estados Unidos"),
    "googlemail.com": ("US", "Estados Unidos"),
    "outlook.com": ("US", "Estados Unidos"),
    "hotmail.com": ("US", "Estados Unidos"),
    "yahoo.com": ("US", "Estados Unidos"),
    "icloud.com": ("US", "Estados Unidos"),
    "aol.com": ("US", "Estados Unidos"),
    "yandex.ru": ("RU", "Rússia"),
    "mail.ru": ("RU", "Rússia"),
    "uol.com.br": ("BR", "Brasil"),
    "bol.com.br": ("BR", "Brasil"),
    "terra.com.br": ("BR", "Brasil"),
    "globo.com": ("BR", "Brasil"),
}

_ROLE_ACCOUNTS: dict[str, str] = {
    "contato": "contato",
    "contact": "contato",
    "suporte": "suporte",
    "support": "suporte",
    "ajuda": "suporte",
    "help": "suporte",
    "admin": "administração",
    "administrador": "administração",
    "administrator": "administração",
    "webmaster": "administração",
    "postmaster": "administração",
    "info": "informações",
    "informacoes": "informações",
    "vendas": "vendas",
    "sales": "vendas",
    "comercial": "vendas",
    "rh": "recursos humanos",
    "recrutamento": "recursos humanos",
    "financeiro": "financeiro",
    "faturamento": "financeiro",
    "cobrança": "financeiro",
    "cobranca": "financeiro",
    "marketing": "marketing",
    "imprensa": "imprensa",
    "press": "imprensa",
    "ouvidoria": "ouvidoria",
    "juridico": "jurídico",
    "legal": "jurídico",
    "noreply": "sem resposta",
    "no-reply": "sem resposta",
    "donotreply": "sem resposta",
    "newsletter": "newsletter",
}

_DEPARTMENTS: dict[str, str] = {
    "rh": "Recursos Humanos",
    "recrutamento": "Recursos Humanos",
    "financeiro": "Financeiro",
    "faturamento": "Financeiro",
    "cobranca": "Financeiro",
    "contabilidade": "Financeiro",
    "vendas": "Vendas",
    "comercial": "Vendas",
    "marketing": "Marketing",
    "suporte": "Suporte",
    "atendimento": "Suporte",
    "sac": "Suporte",
    "ti": "Tecnologia da Informação",
    "tecnologia": "Tecnologia da Informação",
    "dev": "Tecnologia da Informação",
    "juridico": "Jurídico",
    "legal": "Jurídico",
    "diretoria": "Diretoria",
    "presidencia": "Diretoria",
    "operacoes": "Operações",
    "logistica": "Operações",
    "compras": "Compras",
    "imprensa": "Comunicação",
    "comunicacao": "Comunicação",
}

_ALIAS_LOCALS = (
    "admin",
    "contato",
    "info",
    "suporte",
    "vendas",
    "rh",
    "financeiro",
    "ouvidoria",
    "marketing",
    "comercial",
    "atendimento",
    "imprensa",
    "juridico",
    "diretoria",
    "webmaster",
    "postmaster",
)

# Padrão MX -> provedor de e-mail (substring do exchange, minúsculo).
_MX_PROVIDERS: tuple[tuple[str, str], ...] = (
    ("google", "Google Workspace / Gmail"),
    ("googlemail", "Google Workspace / Gmail"),
    ("outlook", "Microsoft 365 / Outlook"),
    ("microsoft", "Microsoft 365 / Outlook"),
    ("hotmail", "Microsoft 365 / Outlook"),
    ("zoho", "Zoho Mail"),
    ("proton", "Proton Mail"),
    ("yandex", "Yandex Mail"),
    ("mail.ru", "Mail.ru"),
    ("icloud", "iCloud Mail"),
    ("apple", "iCloud Mail"),
    ("yahoo", "Yahoo Mail"),
    ("aol", "AOL Mail"),
    ("gmx", "GMX"),
    ("fastmail", "Fastmail"),
    ("tutanota", "Tutanota"),
    ("amazonaws", "Amazon SES"),
    ("sendgrid", "SendGrid"),
    ("mailgun", "Mailgun"),
    ("uol", "UOL"),
)

# Extensões de anexo por nível de risco.
_RISKY_EXTENSIONS = {
    "exe", "bat", "cmd", "com", "scr", "msi", "vbs", "js", "jar",
    "ps1", "sh", "py", "apk", "dmg", "app", "gadget", "hta", "pif",
    "reg", "lnk", "cpl", "dll", "sys",
}
_MEDIUM_EXTENSIONS = {
    "zip", "rar", "7z", "tar", "gz", "iso", "img", "docm", "xlsm",
    "pptm", "pdf", "html", "htm", "svg",
}

# Assinaturas de cliente de e-mail por marcador (minúsculo) no header.
_CLIENT_SIGNATURES: tuple[tuple[str, str], ...] = (
    ("microsoft outlook", "Microsoft Outlook"),
    ("outlook", "Microsoft Outlook"),
    ("apple mail", "Apple Mail"),
    ("mail/", "Apple Mail"),
    ("thunderbird", "Mozilla Thunderbird"),
    ("gmail", "Gmail"),
    ("google", "Gmail"),
    ("yahoo", "Yahoo Mail"),
    ("protonmail", "Proton Mail"),
    ("proton mail", "Proton Mail"),
    ("zoho", "Zoho Mail"),
    ("roundcube", "Roundcube"),
    ("squirrelmail", "SquirrelMail"),
    ("horde", "Horde"),
    ("zimbra", "Zimbra"),
    ("exchange", "Microsoft Exchange"),
    ("postfix", "Postfix"),
    ("sendmail", "Sendmail"),
    ("exim", "Exim"),
    ("k-9 mail", "K-9 Mail"),
    ("fairmail", "FairEmail"),
    ("blue mail", "BlueMail"),
    ("spark", "Spark"),
    ("superhuman", "Superhuman"),
)

# Stopwords por idioma (amostra) para estimar o idioma do corpo.
_STOPWORDS: dict[str, tuple[str, ...]] = {
    "pt": ("de", "que", "para", "com", "uma", "você", "está", "não", "por", "seu", "sua", "mais", "como", "sobre"),
    "en": ("the", "and", "you", "that", "with", "this", "have", "from", "your", "will", "please", "email"),
    "es": ("que", "para", "con", "una", "está", "usted", "por", "sus", "más", "como", "sobre", "gracias"),
    "fr": ("que", "pour", "avec", "une", "vous", "être", "dans", "sur", "plus", "merci", "bonjour"),
    "de": ("und", "die", "der", "mit", "für", "von", "ist", "nicht", "sie", "ich", "haben", "danke"),
    "it": ("che", "per", "con", "una", "sono", "della", "grazie", "buongiorno", "non", "più"),
}

_SHORTENER_HOSTS = frozenset(
    {
        "bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly", "is.gd",
        "buff.ly", "adf.ly", "bitly.is", "shorte.st", "cutt.ly",
        "rebrand.ly", "shorturl.at", "tiny.cc", "rb.gy", "s.id",
    }
)

_MAX_DOT_VARIANTS = 128
_MAX_TEXT = 1_000_000


def _validate_email(email: str) -> str:
    """Valida e normaliza um e-mail; devolve minúsculo sem espaços."""
    if not isinstance(email, str) or not email.strip():
        raise ValidationError("email vazio ou inválido")
    clean = email.strip().lower()
    if not _EMAIL_RE.match(clean):
        raise ValidationError(f"email inválido: {email!r}")
    return clean


def _split_email(email: str) -> tuple[str, str]:
    """Devolve (local-part, domínio) de um e-mail já validado."""
    clean = _validate_email(email)
    local, domain = clean.rsplit("@", 1)
    return local, domain


def _validate_domain(domain: str) -> str:
    """Normaliza e valida um domínio; devolve minúsculo sem ponto final."""
    if not isinstance(domain, str) or not domain.strip():
        raise ValidationError("domínio vazio ou inválido")
    clean = domain.strip().rstrip(".").lower()
    if not clean or len(clean) > 253:
        raise ValidationError(f"domínio inválido: {domain!r}")
    labels = clean.split(".")
    if len(labels) < 2 or not _LABEL_RE.fullmatch(labels[-1]) or not labels[-1].isalpha():
        raise ValidationError(f"domínio inválido: {domain!r}")
    if any(not _LABEL_RE.fullmatch(label) for label in labels):
        raise ValidationError(f"domínio inválido: {domain!r}")
    return clean


def _domain_from_email_or_domain(value: str) -> str:
    """Aceita um e-mail ou um domínio e devolve o domínio validado."""
    if not isinstance(value, str) or not value.strip():
        raise ValidationError("valor vazio ou inválido")
    clean = value.strip().lower()
    if "@" in clean:
        return _split_email(clean)[1]
    return _validate_domain(clean)


def _resolve_fetcher(fetcher: Callable[..., FetchResult] | None) -> Callable[..., FetchResult]:
    """Resolve o fetcher: o passado pelo chamador ou o FETCH do módulo."""
    return fetcher if fetcher is not None else FETCH


def _require_text(value: Any, name: str) -> str:
    """Valida uma entrada de texto não vazia e devolve-a sem espaços."""
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"{name} deve ser uma string não vazia")
    return value.strip()


def _headers_dict(headers: Any) -> dict[str, list[str]]:
    """Normaliza headers (dict ou texto bruto) para {nome minúsculo: [valores]}."""
    if isinstance(headers, dict):
        result: dict[str, list[str]] = {}
        for key, value in headers.items():
            name = str(key).strip().lower()
            if not name:
                continue
            values = value if isinstance(value, list) else [value]
            result.setdefault(name, []).extend(str(item) for item in values)
        return result
    if isinstance(headers, str):
        return _parse_raw_headers(headers)
    raise ValidationError("headers deve ser um dicionário ou uma string com os headers")


def _parse_raw_headers(raw: str) -> dict[str, list[str]]:
    """Faz o parse de headers brutos (com unfolding de linhas dobradas)."""
    if not isinstance(raw, str):
        raise ValidationError("headers deve ser uma string")
    result: dict[str, list[str]] = {}
    current_name: str | None = None
    current_value: list[str] = []
    for line in raw.replace("\r\n", "\n").split("\n"):
        if not line.strip():
            break
        if line[0] in " \t" and current_name is not None:
            current_value.append(line.strip())
            continue
        if current_name is not None:
            result.setdefault(current_name, []).append(" ".join(current_value))
        if ":" not in line:
            current_name = None
            current_value = []
            continue
        name, value = line.split(":", 1)
        current_name = name.strip().lower()
        current_value = [value.strip()]
    if current_name is not None:
        result.setdefault(current_name, []).append(" ".join(current_value))
    return result


def _header_first(headers: Any, name: str) -> str | None:
    """Devolve o primeiro valor de um header (case-insensitive) ou None."""
    values = _headers_dict(headers).get(name.lower())
    return values[0] if values else None


def _header_all(headers: Any, name: str) -> list[str]:
    """Devolve todos os valores de um header (case-insensitive)."""
    return list(_headers_dict(headers).get(name.lower(), []))


def _parse_header_date(value: str) -> datetime | None:
    """Converte uma data de header para datetime ciente de fuso, ou None."""
    try:
        parsed = parsedate_to_datetime(value.strip())
    except (TypeError, ValueError, OverflowError):
        return None
    if parsed is None:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def _fetch_json(
    url: str,
    *,
    hosts: tuple[str, ...],
    fetcher: Callable[..., FetchResult],
    headers: dict[str, str] | None = None,
) -> tuple[Any, FetchResult]:
    """Busca JSON via ``fetcher``; ``None`` para 404, erro para o resto."""
    result = fetcher(
        url,
        headers={"Accept": "application/json", **(headers or {})},
        allowed_hosts=hosts,
        max_bytes=2 * 1024 * 1024,
        timeout=15.0,
    )
    if result.status == 404:
        return None, result
    if result.status == 429:
        raise NetworkError("a fonte limitou a requisição (HTTP 429)")
    if result.status >= 400:
        raise NetworkError(f"a fonte respondeu HTTP {result.status}")
    try:
        return json.loads(result.body.decode("utf-8")), result
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise NetworkError("a fonte devolveu JSON inválido") from exc


def _doh_mx_records(domain: str, fetcher: Callable[..., FetchResult]) -> list[dict[str, Any]]:
    """Lista os MX de um domínio via DoH (Cloudflare), ordenados por preferência."""
    url = f"{DOH_URL}?name={quote(domain, safe='')}&type=MX"
    data, _result = _fetch_json(
        url, hosts=DOH_HOSTS, fetcher=fetcher, headers={"Accept": "application/dns-json"}
    )
    records: list[dict[str, Any]] = []
    if isinstance(data, dict):
        for item in data.get("Answer") or []:
            if not isinstance(item, dict) or item.get("type") != 15:
                continue
            raw = str(item.get("data", "")).strip()
            parts = raw.split(None, 1)
            if len(parts) != 2 or not parts[0].isdigit():
                continue
            records.append({"exchange": parts[1].rstrip(".").lower(), "preference": int(parts[0])})
    records.sort(key=lambda item: item["preference"])
    return records


def _levenshtein(a: str, b: str) -> int:
    """Distância de edição entre duas strings (implementação clássica)."""
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    previous = list(range(len(b) + 1))
    for i, char_a in enumerate(a, start=1):
        current = [i]
        for j, char_b in enumerate(b, start=1):
            current.append(min(previous[j] + 1, current[j - 1] + 1, previous[j - 1] + (char_a != char_b)))
        previous = current
    return previous[-1]


def _slug_ascii(value: str) -> str:
    """Minúsculas, sem acento, só letras e dígitos (para comparações)."""
    decomposed = unicodedata.normalize("NFKD", value.strip().lower())
    ascii_text = "".join(char for char in decomposed if not unicodedata.combining(char))
    return re.sub(r"[^a-z0-9]+", "", ascii_text)


# ---------------------------------------------------------------------------
# 1. Análise do endereço


def email_local_part_analysis(email: str) -> dict[str, Any]:
    """Analisa o local-part de um e-mail.

    Devolve os tokens (separados por ``.``, ``_``, ``-`` e ``+``), se há
    dígitos, quais dígitos, o ano embutido (``19xx``/``20xx``, se houver),
    os separadores usados, o tamanho e um padrão resumido (``nome.sobrenome``,
    ``nome+ano``, ``nome+numero``, ``com_tag`` ou ``simples``).
    """
    local, domain = _split_email(email)
    base, _, tag = local.partition("+")
    tokens = [token for token in re.split(r"[._-]+", base) if token]
    digits = _DIGITS_RE.findall(local)
    year_match = _YEAR_RE.search(local)
    separators = sorted({char for char in local if char in "._-+"})
    if tag:
        pattern = "com_tag"
    elif "." in base and len(tokens) >= 2:
        pattern = "nome.sobrenome"
    elif year_match:
        pattern = "nome+ano"
    elif digits:
        pattern = "nome+numero"
    elif "_" in base or "-" in base:
        pattern = "nome_separado"
    else:
        pattern = "simples"
    return {
        "email": f"{local}@{domain}",
        "local": local,
        "base": base,
        "tag": tag or None,
        "domain": domain,
        "tokens": tokens,
        "token_count": len(tokens),
        "has_digits": bool(digits),
        "digits": digits,
        "year": int(year_match.group(1)) if year_match else None,
        "separators": separators,
        "length": len(local),
        "pattern": pattern,
    }


def email_provider_classify(email: str) -> dict[str, Any]:
    """Classifica o provedor de um e-mail.

    Usa a tabela interna de domínios conhecidos e, para o resto, o sufixo:
    ``.edu``/``.edu.br`` é educacional, ``.gov``/``.gov.br`` é
    governamental e qualquer outro domínio é tratado como corporativo.
    Devolve ``{provider, category, domain}``.
    """
    _local, domain = _split_email(email)
    if domain in _PROVIDER_TABLE:
        provider, category = _PROVIDER_TABLE[domain]
        return {"email": email.strip().lower(), "domain": domain, "provider": provider, "category": category}
    if domain.endswith(".edu.br") or domain.endswith(".edu"):
        return {"email": email.strip().lower(), "domain": domain, "provider": "Instituição de ensino", "category": "educacional"}
    if domain.endswith(".gov.br") or domain.endswith(".gov"):
        return {"email": email.strip().lower(), "domain": domain, "provider": "Órgão governamental", "category": "governamental"}
    return {"email": email.strip().lower(), "domain": domain, "provider": domain, "category": "corporativo"}


def email_provider_country(email: str) -> dict[str, Any]:
    """Estima o país do provedor de um e-mail pelo TLD e pelo domínio.

    O TLD de país (``.br``, ``.pt``, ``.de``...) manda; quando o domínio
    é genérico (``.com``), usa a tabela de provedores conhecidos; sem
    nenhuma pista, o país fica ``desconhecido`` (nunca inventado).
    """
    _local, domain = _split_email(email)
    tld = domain.rsplit(".", 1)[-1]
    if tld in _TLD_COUNTRY:
        code, country = _TLD_COUNTRY[tld]
        return {"email": email.strip().lower(), "domain": domain, "country_code": code, "country": country, "source": "tld"}
    if domain in _PROVIDER_COUNTRY:
        code, country = _PROVIDER_COUNTRY[domain]
        return {"email": email.strip().lower(), "domain": domain, "country_code": code, "country": country, "source": "provedor"}
    return {"email": email.strip().lower(), "domain": domain, "country_code": None, "country": "desconhecido", "source": "nenhum"}


def email_role_account_detect(email: str) -> dict[str, Any]:
    """Detecta se um e-mail é uma conta de papel (``contato@``, ``suporte@``...).

    Compara o local-part (sem tag ``+``) com uma lista curada de papéis
    em PT-BR e EN. Devolve ``{is_role, role, local}``; ``role`` é o papel
    em PT-BR ou ``None``.
    """
    local, domain = _split_email(email)
    base = local.split("+", 1)[0].strip("._-")
    role = _ROLE_ACCOUNTS.get(base.lower())
    return {"email": f"{local}@{domain}", "local": local, "is_role": role is not None, "role": role}


def email_plus_address_parse(email: str) -> dict[str, Any]:
    """Separa a tag de subaddressing (``+tag``, RFC 5233) de um e-mail.

    Devolve ``{email, base, tag, has_tag, local, domain}``; ``base`` é o
    endereço sem a tag e ``tag`` é ``None`` quando não há ``+``.
    """
    local, domain = _split_email(email)
    base_local, plus, tag = local.partition("+")
    base = f"{base_local}@{domain}" if plus else f"{local}@{domain}"
    return {
        "email": f"{local}@{domain}",
        "base": base,
        "tag": tag or None,
        "has_tag": bool(plus),
        "local": local,
        "domain": domain,
    }


def email_plus_address_strip(email: str) -> str:
    """Remove a tag ``+`` de um e-mail e devolve o endereço base."""
    return email_plus_address_parse(email)["base"]


def email_dots_variants(email: str) -> list[str]:
    """Gera variantes com pontos no local-part de um e-mail.

    Insere pontos em todas as posições possíveis entre os caracteres do
    local-part (sem tag ``+``), limitada a 128 variantes para não explodir
    combinatorialmente. Útil para testar a equivalência do Gmail.
    """
    local, domain = _split_email(email)
    base = local.split("+", 1)[0]
    if len(base) < 2:
        return [f"{base}@{domain}"]
    variants: list[str] = []
    gaps = len(base) - 1
    if gaps > 7:
        # Muitos caracteres: gera só as variantes com 1 ponto e a sem ponto.
        variants.append(f"{base}@{domain}")
        for index in range(gaps):
            variants.append(f"{base[:index + 1]}.{base[index + 1:]}@{domain}")
        return variants
    for mask in range(1 << gaps):
        parts = [base[0]]
        for index in range(gaps):
            if mask & (1 << index):
                parts.append(".")
            parts.append(base[index + 1])
        variants.append(f"{''.join(parts)}@{domain}")
        if len(variants) >= _MAX_DOT_VARIANTS:
            break
    return variants


def email_gmail_normalize(email: str) -> str:
    """Normaliza um endereço Gmail: ignora pontos e a tag ``+``.

    ``googlemail.com`` vira ``gmail.com``. Para domínios que não são do
    Gmail, devolve o endereço só em minúsculas e sem a tag ``+``.
    """
    local, domain = _split_email(email)
    base = local.split("+", 1)[0]
    if domain in ("gmail.com", "googlemail.com"):
        return f"{base.replace('.', '')}@gmail.com"
    return f"{base}@{domain}"


def email_domain_typo_detect(email: str) -> dict[str, Any]:
    """Detecta erro de digitação no domínio de um e-mail.

    Compara o domínio com a lista de domínios conhecidos por distância de
    edição (até 2) e devolve ``{is_typo, suggestion, domain}``; a sugestão
    é ``None`` quando o domínio é conhecido ou não parece com nenhum.
    """
    _local, domain = _split_email(email)
    if domain in _PROVIDER_TABLE:
        return {"email": email.strip().lower(), "domain": domain, "is_typo": False, "suggestion": None}
    best: str | None = None
    best_distance = 3
    for known in _PROVIDER_TABLE:
        distance = _levenshtein(domain, known)
        if distance < best_distance:
            best_distance = distance
            best = known
    if best is not None and best_distance <= 2:
        return {"email": email.strip().lower(), "domain": domain, "is_typo": True, "suggestion": best, "distance": best_distance}
    return {"email": email.strip().lower(), "domain": domain, "is_typo": False, "suggestion": None}


def email_domain_reputation_local(
    email: str, reputation: dict[str, Any] | None = None
) -> dict[str, Any]:
    """Reputação do domínio de um e-mail contra lista local do operador.

    ``reputation`` é um dicionário ``{domínio: rótulo}`` (ex.:
    ``{"spam.com": "ruim"}``) ou ``{domínio: nota 0-100}``. Sem lista ou
    sem entrada para o domínio, a reputação é ``desconhecida``.
    """
    _local, domain = _split_email(email)
    if not isinstance(reputation, dict):
        return {"email": email.strip().lower(), "domain": domain, "reputation": "desconhecida", "score": None}
    value = reputation.get(domain)
    if value is None:
        return {"email": email.strip().lower(), "domain": domain, "reputation": "desconhecida", "score": None}
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        score = float(value)
        label = "boa" if score >= 70 else "ruim" if score < 40 else "neutra"
        return {"email": email.strip().lower(), "domain": domain, "reputation": label, "score": score}
    label = str(value).strip().lower()
    return {"email": email.strip().lower(), "domain": domain, "reputation": label or "desconhecida", "score": None}


def email_addresses_extract(text: str) -> list[str]:
    """Extrai endereços de e-mail de um texto.

    Devolve os endereços em minúsculas, sem duplicatas, na ordem em que
    aparecem. Não faz rede e não valida existência do endereço.
    """
    if not isinstance(text, str):
        raise ValidationError("text deve ser uma string")
    if len(text) > _MAX_TEXT:
        raise ValidationError("texto grande demais (limite de 1.000.000 caracteres)")
    seen: set[str] = set()
    found: list[str] = []
    for match in _EXTRACT_RE.finditer(text):
        address = match.group(0).lower()
        if address not in seen:
            seen.add(address)
            found.append(address)
    return found


def email_obfuscation_detect(text: str) -> dict[str, Any]:
    """Detecta ofuscação de e-mail num texto (``[at]``, ``(arroba)``, `` at ``...).

    Devolve ``{found, patterns, count}`` com os padrões encontrados.
    """
    if not isinstance(text, str):
        raise ValidationError("text deve ser uma string")
    patterns = {
        "[at]": r"\[at\]",
        "(at)": r"\(at\)",
        " at ": r"\s+at\s+",
        "[arroba]": r"\[arroba\]",
        "(arroba)": r"\(arroba\)",
        " arroba ": r"\s+arroba\s+",
        "[dot]": r"\[dot\]",
        "(dot)": r"\(dot\)",
        " dot ": r"\s+dot\s+",
        "[ponto]": r"\[ponto\]",
        "(ponto)": r"\(ponto\)",
        " ponto ": r"\s+ponto\s+",
    }
    found: list[str] = []
    count = 0
    lowered = text.lower()
    for name, pattern in patterns.items():
        hits = len(re.findall(pattern, lowered))
        if hits:
            found.append(name)
            count += hits
    return {"found": bool(found), "patterns": found, "count": count}


def email_deobfuscate(text: str) -> str:
    """Desofusca endereços ofuscados num texto.

    Substitui ``[at]``/``(at)``/`` at ``/``[arroba]``/``(arroba)``/
    `` arroba `` por ``@`` e ``[dot]``/``(dot)``/`` dot ``/``[ponto]``/
    ``(ponto)``/`` ponto `` por ``.``. Só faz substituição de texto.
    """
    if not isinstance(text, str):
        raise ValidationError("text deve ser uma string")
    result = text
    for pattern in (r"\s*\[at\]\s*", r"\s*\(at\)\s*", r"\s+at\s+", r"\s*\[arroba\]\s*", r"\s*\(arroba\)\s*", r"\s+arroba\s+"):
        result = re.sub(pattern, "@", result, flags=re.IGNORECASE)
    for pattern in (r"\s*\[dot\]\s*", r"\s*\(dot\)\s*", r"\s+dot\s+", r"\s*\[ponto\]\s*", r"\s*\(ponto\)\s*", r"\s+ponto\s+"):
        result = re.sub(pattern, ".", result, flags=re.IGNORECASE)
    return result


# ---------------------------------------------------------------------------
# 2. Headers: autenticação, hops e spoof


def email_header_auth_results_parse(header: str) -> dict[str, Any]:
    """Extrai os resultados SPF/DKIM/DMARC de um header Authentication-Results.

    Aceita o valor do header (ou o header completo). Devolve
    ``{spf, dkim, dmarc, authserv_id, raw}`` com ``pass``/``fail``/
    ``softfail``/``neutral``/``none``/``temperror`` ou ``None`` quando o
    mecanismo não aparece.
    """
    if not isinstance(header, str) or not header.strip():
        raise ValidationError("header deve ser uma string não vazia")
    text = header.strip()
    if ":" in text and text.split(":", 1)[0].strip().lower() == "authentication-results":
        text = text.split(":", 1)[1].strip()
    authserv = text.split(";", 1)[0].strip() or None
    result: dict[str, Any] = {"spf": None, "dkim": None, "dmarc": None, "authserv_id": authserv, "raw": header.strip()}
    for mechanism in ("spf", "dkim", "dmarc"):
        match = re.search(rf"(?i)\b{mechanism}\s*=\s*([a-z]+)", text)
        if match:
            result[mechanism] = match.group(1).lower()
    return result


def email_received_hop_parse(header: str) -> dict[str, Any]:
    """Extrai origem, destino, data e IP de um hop Received.

    Aceita o valor do header (ou o header completo). Devolve
    ``{from, by, ip, date, date_iso, for, with, id}``; campos ausentes
    ficam ``None``.
    """
    if not isinstance(header, str) or not header.strip():
        raise ValidationError("header deve ser uma string não vazia")
    text = " ".join(header.strip().split())
    if text.lower().startswith("received:"):
        text = text[len("received:"):].strip()
    from_match = re.search(r"(?i)\bfrom\s+(.+?)(?=\s+by\s+|\s+with\s+|\s+for\s+|\s+id\s+|;\s*$)", text)
    by_match = re.search(r"(?i)\bby\s+([^\s;]+)", text)
    with_match = re.search(r"(?i)\bwith\s+([^\s;]+(?:\s+[^\s;]+)?)", text)
    for_match = re.search(r"(?i)\bfor\s+<?([^<>\s;]+)>?", text)
    id_match = re.search(r"(?i)\bid\s+([^\s;]+)", text)
    ip_match = _IP_RE.search(text) or _IPV6_RE.search(text)
    date_text: str | None = None
    if ";" in text:
        date_text = text.rsplit(";", 1)[1].strip()
    parsed = _parse_header_date(date_text) if date_text else None
    return {
        "from": from_match.group(1).strip() if from_match else None,
        "by": by_match.group(1).strip() if by_match else None,
        "ip": ip_match.group(0) if ip_match else None,
        "date": date_text,
        "date_iso": parsed.isoformat() if parsed else None,
        "for": for_match.group(1).strip() if for_match else None,
        "with": with_match.group(1).strip() if with_match else None,
        "id": id_match.group(1).strip() if id_match else None,
        "raw": header.strip(),
    }


def email_header_client_fingerprint(headers: Any) -> dict[str, Any]:
    """Identifica o cliente de e-mail pelos headers (X-Mailer, User-Agent...).

    Aceita dict de headers ou texto bruto. Procura em ``X-Mailer``,
    ``User-Agent``, ``X-Mailer-Version`` e ``X-Microsoft-...`` e compara
    com assinaturas conhecidas. Devolve ``{client, evidence, raw}``.
    """
    normalized = _headers_dict(headers)
    candidates: list[str] = []
    for name in ("x-mailer", "user-agent", "x-microsoft-antispam-mailbox-delivery", "x-mailer-version"):
        candidates.extend(normalized.get(name, []))
    joined = " ".join(candidates)
    if not joined.strip():
        return {"client": "desconhecido", "evidence": None, "raw": None}
    lowered = joined.lower()
    for marker, client in _CLIENT_SIGNATURES:
        if marker in lowered:
            return {"client": client, "evidence": joined.strip()[:200], "raw": joined.strip()[:200]}
    return {"client": "desconhecido", "evidence": joined.strip()[:200], "raw": joined.strip()[:200]}


def email_header_timezone_infer(headers: Any) -> dict[str, Any]:
    """Infere o fuso horário a partir das datas dos hops Received.

    Coleta os offsets (``+0300``, ``-0300``...) das datas dos headers
    ``Received`` e ``Date`` e devolve o mais frequente com a contagem.
    Sem nenhuma data com offset, o fuso fica ``desconhecido``.
    """
    normalized = _headers_dict(headers)
    texts: list[str] = []
    texts.extend(normalized.get("received", []))
    texts.extend(normalized.get("date", []))
    offsets: list[str] = []
    for text in texts:
        offsets.extend(re.findall(r"([+-]\d{4})\b", text))
        offsets.extend(re.findall(r"\b(UTC|GMT|UT|Z)\b", text))
    counts: dict[str, int] = {}
    for offset in offsets:
        counts[offset] = counts.get(offset, 0) + 1
    if not counts:
        return {"timezone": "desconhecido", "offset": None, "count": 0, "offsets": {}}
    best = max(sorted(counts), key=lambda key: counts[key])
    return {"timezone": best, "offset": best, "count": counts[best], "offsets": dict(sorted(counts.items()))}


def email_header_delay_anomaly(
    received_headers: list[str], threshold_seconds: int = 3600
) -> dict[str, Any]:
    """Detecta atrasos anômalos entre hops Received.

    Ordena os hops pela data e calcula o intervalo entre hops consecutivos
    (a ordem de chegada é o inverso da ordem dos headers). Intervalos
    acima de ``threshold_seconds`` (padrão: 1 hora) são anomalias.
    Devolve ``{delays, anomalies, max_delay_seconds}``.
    """
    if not isinstance(received_headers, (list, tuple)):
        raise ValidationError("received_headers deve ser uma lista de strings")
    if isinstance(threshold_seconds, bool) or not isinstance(threshold_seconds, int) or threshold_seconds <= 0:
        raise ValidationError("threshold_seconds deve ser um inteiro positivo")
    hops: list[dict[str, Any]] = []
    for raw in received_headers:
        if not isinstance(raw, str):
            continue
        parsed = email_received_hop_parse(raw)
        if parsed["date_iso"]:
            hops.append(parsed)
    hops.sort(key=lambda hop: hop["date_iso"])
    delays: list[dict[str, Any]] = []
    anomalies: list[dict[str, Any]] = []
    for previous, current in zip(hops, hops[1:]):
        start = datetime.fromisoformat(previous["date_iso"])
        end = datetime.fromisoformat(current["date_iso"])
        seconds = int((end - start).total_seconds())
        entry = {"from_hop": previous["by"], "to_hop": current["by"], "delay_seconds": seconds}
        delays.append(entry)
        if seconds > threshold_seconds:
            anomalies.append(entry)
    max_delay = max((entry["delay_seconds"] for entry in delays), default=0)
    return {"delays": delays, "anomalies": anomalies, "max_delay_seconds": max_delay, "hop_count": len(hops)}


def email_header_ip_extract(headers: Any) -> list[str]:
    """Extrai todos os IPs dos headers Received (IPv4 e IPv6).

    Aceita dict de headers ou texto bruto. Devolve IPs válidos, sem
    duplicatas, na ordem de aparição.
    """
    normalized = _headers_dict(headers)
    texts = normalized.get("received", [])
    if not texts and isinstance(headers, str):
        texts = [headers]
    seen: set[str] = set()
    found: list[str] = []
    for text in texts:
        for match in list(_IP_RE.finditer(text)) + list(_IPV6_RE.finditer(text)):
            candidate = match.group(0)
            try:
                ipaddress.ip_address(candidate)
            except ValueError:
                continue
            if candidate not in seen:
                seen.add(candidate)
                found.append(candidate)
    return found


def email_header_spoof_signals(headers: Any) -> dict[str, Any]:
    """Sinais de spoof: compara From, Return-Path e Reply-To.

    Devolve ``{from_domain, return_path_domain, reply_to_domain,
    mismatches, signals, spoof_score}``. Cada divergência soma 1 ao
    ``spoof_score``; ``From`` ausente ou sem domínio também é sinal.
    """
    normalized = _headers_dict(headers)
    from_value = _header_first(headers, "from")
    return_path = _header_first(headers, "return-path")
    reply_to = _header_first(headers, "reply-to")

    def _domain_of(value: str | None) -> str | None:
        if not value:
            return None
        addresses = getaddresses([value])
        address = addresses[0][1] if addresses else ""
        if "@" not in address:
            return None
        return address.rsplit("@", 1)[1].lower().strip(">").strip()

    from_domain = _domain_of(from_value)
    return_domain = _domain_of(return_path)
    reply_domain = _domain_of(reply_to)
    signals: list[str] = []
    mismatches: list[str] = []
    if not from_domain:
        signals.append("from_ausente_ou_invalido")
    if from_domain and return_domain and from_domain != return_domain:
        signals.append("from_diferente_de_return_path")
        mismatches.append(f"from={from_domain} return-path={return_domain}")
    if from_domain and reply_domain and from_domain != reply_domain:
        signals.append("from_diferente_de_reply_to")
        mismatches.append(f"from={from_domain} reply-to={reply_domain}")
    if return_domain and reply_domain and return_domain != reply_domain:
        signals.append("return_path_diferente_de_reply_to")
        mismatches.append(f"return-path={return_domain} reply-to={reply_domain}")
    return {
        "from_domain": from_domain,
        "return_path_domain": return_domain,
        "reply_to_domain": reply_domain,
        "mismatches": mismatches,
        "signals": signals,
        "spoof_score": len(signals),
    }


def email_header_date_validate(headers: Any) -> dict[str, Any]:
    """Valida as datas dos headers (futuro, passado absurdo, ausente).

    Usa o header ``Date`` (e, na falta dele, a data do primeiro hop
    Received). Considera absurdo antes de 1990 e futuro além de 1 dia
    de tolerância. Devolve ``{present, date_iso, is_future,
    is_too_old, valid, issues}``.
    """
    date_value = _header_first(headers, "date")
    if not date_value:
        received = _header_all(headers, "received")
        for raw in received:
            hop = email_received_hop_parse(raw)
            if hop["date"]:
                date_value = hop["date"]
                break
    if not date_value:
        return {"present": False, "date_iso": None, "is_future": False, "is_too_old": False, "valid": False, "issues": ["date_ausente"]}
    parsed = _parse_header_date(date_value)
    if parsed is None:
        return {"present": True, "date_iso": None, "is_future": False, "is_too_old": False, "valid": False, "issues": ["date_invalida"]}
    now = datetime.now(timezone.utc)
    is_future = parsed > now + timedelta(days=1)
    is_too_old = parsed < datetime(1990, 1, 1, tzinfo=timezone.utc)
    issues: list[str] = []
    if is_future:
        issues.append("data_no_futuro")
    if is_too_old:
        issues.append("data_muito_antiga")
    return {
        "present": True,
        "date_iso": parsed.isoformat(),
        "is_future": is_future,
        "is_too_old": is_too_old,
        "valid": not issues,
        "issues": issues,
    }


# ---------------------------------------------------------------------------
# 3. Threads, anexos e headers diversos


def email_thread_reconstruct(messages: list[dict[str, Any]]) -> dict[str, Any]:
    """Reconstrói threads por Message-ID, In-Reply-To e References.

    Cada mensagem é um dict com ``message_id`` e, opcionalmente,
    ``in_reply_to`` e ``references`` (string ou lista). Liga cada mensagem
    ao pai (``In-Reply-To`` ou o último ID conhecido de ``References``) e
    agrupa por raiz. Devolve ``{threads, orphans}``; ``threads`` é uma
    lista de ``{root, message_ids}`` e ``orphans`` são as mensagens cujo
    pai não está no conjunto.
    """
    if not isinstance(messages, (list, tuple)):
        raise ValidationError("messages deve ser uma lista de dicionários")
    by_id: dict[str, dict[str, Any]] = {}
    for message in messages:
        if not isinstance(message, dict):
            continue
        message_id = str(message.get("message_id") or "").strip()
        if message_id:
            by_id[message_id] = message
    parent: dict[str, str | None] = {}
    orphans: list[str] = []
    for message_id, message in by_id.items():
        candidate: str | None = None
        in_reply_to = str(message.get("in_reply_to") or "").strip()
        if in_reply_to:
            candidate = in_reply_to
        else:
            references = message.get("references") or []
            if isinstance(references, str):
                references = references.split()
            for reference in references:
                reference = str(reference).strip()
                if reference in by_id:
                    candidate = reference
        if candidate and candidate not in by_id:
            orphans.append(message_id)
            candidate = None
        parent[message_id] = candidate

    def _root(message_id: str) -> str:
        seen: set[str] = set()
        current = message_id
        while parent.get(current) and current not in seen:
            seen.add(current)
            current = parent[current]  # type: ignore[assignment]
        return current

    threads: dict[str, list[str]] = {}
    for message_id in by_id:
        threads.setdefault(_root(message_id), []).append(message_id)
    return {
        "threads": [{"root": root, "message_ids": sorted(ids)} for root, ids in sorted(threads.items())],
        "orphans": sorted(orphans),
        "thread_count": len(threads),
        "message_count": len(by_id),
    }


def email_message_id_parse(message_id: str) -> dict[str, Any]:
    """Extrai o domínio do remetente a partir do Message-ID.

    Aceita ``<abc@exemplo.com>`` ou ``abc@exemplo.com``. Devolve
    ``{message_id, local, domain}``; ``domain`` é ``None`` quando não há
    ``@``.
    """
    if not isinstance(message_id, str) or not message_id.strip():
        raise ValidationError("message_id vazio ou inválido")
    clean = message_id.strip().strip("<>").strip()
    if "@" in clean:
        local, domain = clean.rsplit("@", 1)
        return {"message_id": clean, "local": local or None, "domain": domain.lower() or None}
    return {"message_id": clean, "local": clean or None, "domain": None}


def email_attachment_risk_notes(
    attachments: list[Any],
) -> list[dict[str, Any]]:
    """Notas de risco de anexos por extensão e nome duplo.

    Cada anexo é um dict com ``filename`` (ou ``name``) ou uma string com
    o nome do arquivo. Extensões executáveis são risco ``alto``, arquivos
    e dupla extensão (``doc.pdf.exe``) também; compactados e macros são
    ``medio``; o resto é ``baixo``. Devolve uma lista por anexo.
    """
    if not isinstance(attachments, (list, tuple)):
        raise ValidationError("attachments deve ser uma lista")
    notes: list[dict[str, Any]] = []
    for item in attachments:
        filename = ""
        if isinstance(item, dict):
            filename = str(item.get("filename") or item.get("name") or "")
        elif isinstance(item, str):
            filename = item
        else:
            continue
        filename = filename.strip()
        if not filename:
            continue
        parts = filename.lower().rsplit(".", 1)
        extension = parts[1] if len(parts) == 2 else ""
        reasons: list[str] = []
        if extension in _RISKY_EXTENSIONS:
            risk = "alto"
            reasons.append(f"extensao_executavel_{extension}")
        elif extension in _MEDIUM_EXTENSIONS:
            risk = "medio"
            reasons.append(f"extensao_{extension}")
        else:
            risk = "baixo"
        dots = filename.count(".")
        if dots >= 2 and extension in _RISKY_EXTENSIONS:
            reasons.append("dupla_extensao")
        if re.search(r"\.(exe|scr|bat|js|vbs|ps1)\s*\.", filename.lower()):
            risk = "alto"
            if "dupla_extensao" not in reasons:
                reasons.append("dupla_extensao")
        if filename != filename.strip() or " " in filename.rsplit(".", 1)[0][-1:]:
            pass
        notes.append({"filename": filename, "extension": extension or None, "risk": risk, "reasons": reasons})
    return notes


def email_list_unsubscribe_parse(header: str) -> dict[str, Any]:
    """Extrai o mecanismo de descadastro do header List-Unsubscribe.

    Aceita o valor do header (ou o header completo). Devolve
    ``{methods, mailto, urls, has_unsubscribe}``.
    """
    if not isinstance(header, str) or not header.strip():
        raise ValidationError("header deve ser uma string não vazia")
    text = header.strip()
    if text.lower().startswith("list-unsubscribe:"):
        text = text.split(":", 1)[1].strip()
    mailtos = re.findall(r"mailto:([^\s<>,]+)", text, flags=re.IGNORECASE)
    urls = re.findall(r"https?://[^\s<>,]+", text, flags=re.IGNORECASE)
    methods: list[str] = []
    if mailtos:
        methods.append("mailto")
    if urls:
        methods.append("http")
    return {
        "methods": methods,
        "mailto": [f"mailto:{address}" for address in mailtos],
        "urls": urls,
        "has_unsubscribe": bool(methods),
    }


def email_dkim_selector_extract(header: str) -> dict[str, Any]:
    """Extrai o seletor DKIM do header DKIM-Signature.

    Aceita o valor do header (ou o header completo). Devolve
    ``{selector, domain, raw}``; ``selector`` é ``None`` quando não há
    ``s=``.
    """
    if not isinstance(header, str) or not header.strip():
        raise ValidationError("header deve ser uma string não vazia")
    text = header.strip()
    if text.lower().startswith("dkim-signature:"):
        text = text.split(":", 1)[1].strip()
    selector = re.search(r"(?i)(?:^|;)\s*s\s*=\s*([^;\s]+)", text)
    domain = re.search(r"(?i)(?:^|;)\s*d\s*=\s*([^;\s]+)", text)
    return {
        "selector": selector.group(1) if selector else None,
        "domain": domain.group(1).lower() if domain else None,
        "raw": header.strip()[:500],
    }


def email_x_originating_ip(headers: Any) -> dict[str, Any]:
    """Extrai o X-Originating-IP do header, quando presente.

    Aceita dict de headers ou texto bruto. Devolve ``{present, ip}``;
    ``ip`` é ``None`` quando ausente ou inválido.
    """
    value = _header_first(headers, "x-originating-ip")
    if not value:
        return {"present": False, "ip": None}
    match = _IP_RE.search(value) or _IPV6_RE.search(value)
    if not match:
        return {"present": True, "ip": None}
    candidate = match.group(0)
    try:
        ipaddress.ip_address(candidate)
    except ValueError:
        return {"present": True, "ip": None}
    return {"present": True, "ip": candidate}


def email_user_agent_parse(headers: Any) -> dict[str, Any]:
    """Extrai cliente e versão do header User-Agent/X-Mailer.

    Aceita dict de headers ou texto bruto. Devolve ``{client, version,
    raw}``; ``version`` é o primeiro número de versão encontrado após o
    nome do cliente, ou ``None``.
    """
    fingerprint = email_header_client_fingerprint(headers)
    raw = fingerprint["raw"]
    if not raw:
        return {"client": "desconhecido", "version": None, "raw": None}
    version_match = re.search(r"(\d+(?:\.\d+){1,3})", raw)
    return {"client": fingerprint["client"], "version": version_match.group(1) if version_match else None, "raw": raw}


def email_language_guess(text: str) -> dict[str, Any]:
    """Estima o idioma do corpo do e-mail por stopwords.

    Conta as stopwords de cada idioma suportado (pt, en, es, fr, de, it)
    e devolve ``{language, scores}`` com a contagem por idioma. Empate ou
    nenhuma stopword resulta em ``desconhecido``.
    """
    if not isinstance(text, str) or not text.strip():
        raise ValidationError("text deve ser uma string não vazia")
    words = re.findall(r"[a-zà-ú]+", text.lower())
    word_set = set(words)
    scores: dict[str, int] = {}
    for language, stopwords in _STOPWORDS.items():
        scores[language] = sum(1 for word in stopwords if word in word_set)
    best = max(scores, key=lambda key: scores[key])
    language = best if scores[best] > 0 else "desconhecido"
    return {"language": language, "scores": dict(sorted(scores.items(), key=lambda item: -item[1]))}


def email_signature_extract(body: str) -> dict[str, Any]:
    """Extrai o bloco de assinatura do final do corpo de um e-mail.

    Procura o separador ``-- ``, linhas como ``Atenciosamente,``/
    ``Att.``/``Best regards,`` e blocos finais curtos. Devolve
    ``{found, signature, separator}``; ``signature`` é ``None`` quando
    nada é encontrado.
    """
    if not isinstance(body, str) or not body.strip():
        raise ValidationError("body deve ser uma string não vazia")
    lines = body.rstrip("\n").split("\n")
    separators = ("-- ", "--", "___", "Atenciosamente,", "Atenciosamente", "Att.", "Att,", "Best regards,", "Kind regards,", "Cordialmente,", "Abraços,")
    for index, line in enumerate(lines):
        stripped = line.strip()
        if stripped in separators or stripped.startswith("-- "):
            signature = "\n".join(lines[index + 1:]).strip()
            if signature:
                return {"found": True, "signature": signature, "separator": stripped}
            return {"found": True, "signature": "", "separator": stripped}
    # Últimas linhas curtas após uma linha em branco podem ser assinatura.
    if len(lines) >= 3 and not lines[-2].strip() and lines[-1].strip():
        return {"found": True, "signature": lines[-1].strip(), "separator": "linha_final"}
    return {"found": False, "signature": None, "separator": None}


def email_quoted_text_strip(body: str) -> str:
    """Remove texto citado e histórico de uma mensagem.

    Corta a partir de marcadores como ``On ... wrote:``, ``Em ... escreveu:``,
    ``-----Original Message-----`` e ``De: ...`` e remove linhas que
    começam com ``>``. Devolve só o texto novo da mensagem.
    """
    if not isinstance(body, str):
        raise ValidationError("body deve ser uma string")
    markers = (
        r"^On .+ wrote:\s*$",
        r"^Em .+ escreveu:\s*$",
        r"^-{3,}\s*Original Message\s*-{3,}",
        r"^-{3,}\s*Mensagem original\s*-{3,}",
        r"^De:\s+.+",
        r"^From:\s+.+",
        r"^_{3,}\s*$",
    )
    kept: list[str] = []
    for line in body.split("\n"):
        if any(re.match(marker, line.strip(), flags=re.IGNORECASE) for marker in markers):
            break
        if line.lstrip().startswith(">"):
            continue
        kept.append(line)
    return "\n".join(kept).rstrip("\n")


def email_forward_chain_detect(text: str, subject: str = "") -> dict[str, Any]:
    """Detecta cadeia de encaminhamento (``Fw:``, ``Encaminhada``...).

    Procura marcadores de encaminhamento no assunto e no corpo
    (``Fw:``, ``FW:``, ``Enc:``, ``Encaminhada``, ``Forwarded message``,
    ``Mensagem encaminhada``). Devolve ``{is_forward, markers, depth}``,
    onde ``depth`` é a quantidade de marcadores encontrados.
    """
    if not isinstance(text, str):
        raise ValidationError("text deve ser uma string")
    if not isinstance(subject, str):
        raise ValidationError("subject deve ser uma string")
    combined = f"{subject}\n{text}"
    markers = {
        "fw:": r"(?im)^\s*(fw|fwd)\s*:",
        "enc:": r"(?im)^\s*enc\s*:",
        "encaminhada": r"(?i)\bencaminhad[ao]\b",
        "mensagem_encaminhada": r"(?i)mensagem encaminhada",
        "forwarded_message": r"(?i)forwarded message",
        "begin_forwarded": r"(?i)begin forwarded message",
    }
    found: list[str] = []
    for name, pattern in markers.items():
        if re.search(pattern, combined):
            found.append(name)
    return {"is_forward": bool(found), "markers": found, "depth": len(found)}


def email_alias_candidates(domain: str) -> list[str]:
    """Gera aliases prováveis de um domínio (``admin@``, ``contato@``...).

    Devolve endereços curados de papéis comuns no domínio informado.
    Não verifica existência: são só candidatos para o operador checar.
    """
    clean = _validate_domain(domain)
    return [f"{local}@{clean}" for local in _ALIAS_LOCALS]


def email_department_guess(email: str) -> dict[str, Any]:
    """Estima o departamento pelo local-part (``rh@``, ``financeiro@``...).

    Devolve ``{department, local}``; ``department`` é ``None`` quando o
    local-part não casa com nenhum departamento curado.
    """
    local, domain = _split_email(email)
    base = local.split("+", 1)[0].strip("._-").lower()
    department = _DEPARTMENTS.get(base)
    if department is None:
        for token in re.split(r"[._-]+", base):
            department = _DEPARTMENTS.get(token)
            if department:
                break
    return {"email": f"{local}@{domain}", "local": local, "department": department}


# ---------------------------------------------------------------------------
# 4. Provedor, corpus local e fontes públicas


def email_domain_mx_provider_identify(
    domain: str, fetcher: Callable[..., FetchResult] | None = None
) -> dict[str, Any]:
    """Identifica o provedor de e-mail pelo MX (Google Workspace, M365...).

    Consulta os MX via DoH (Cloudflare) e casa o exchange com padrões
    conhecidos. Devolve ``{domain, provider, mx_records}``; sem MX, o
    provedor é ``desconhecido`` e ``mx_records`` é vazio.
    """
    clean = _validate_domain(domain)
    records = _doh_mx_records(clean, _resolve_fetcher(fetcher))
    provider = "desconhecido"
    for record in records:
        exchange = record["exchange"]
        for marker, name in _MX_PROVIDERS:
            if marker in exchange:
                provider = name
                break
        if provider != "desconhecido":
            break
    return {"domain": clean, "provider": provider, "mx_records": records}


def email_domain_free_provider_check(value: str) -> dict[str, Any]:
    """Verifica se o domínio é de provedor gratuito.

    Aceita um e-mail ou um domínio. Devolve ``{domain, is_free,
    provider}``; ``provider`` é o nome da tabela interna ou ``None``.
    """
    domain = _domain_from_email_or_domain(value)
    if domain in _PROVIDER_TABLE:
        provider, _category = _PROVIDER_TABLE[domain]
        return {"domain": domain, "is_free": True, "provider": provider}
    return {"domain": domain, "is_free": False, "provider": None}


def email_breach_reuse_risk(email: str, corpus: list[Any]) -> dict[str, Any]:
    """Estima o risco de reuso de credencial a partir de corpus local.

    Conta quantas vezes o e-mail aparece no corpus do operador (lista de
    dicts com ``email`` ou de strings ``email:senha``). Devolve
    ``{found, occurrences, risk}``; ``risk`` é ``alto`` com 2+ ocorrências,
    ``medio`` com 1 e ``baixo`` sem nenhuma. Não baixa nem distribui dados
    de vazamento: o corpus é fornecido pelo operador.
    """
    clean = _validate_email(email)
    if not isinstance(corpus, (list, tuple)):
        raise ValidationError("corpus deve ser uma lista")
    occurrences = 0
    for record in corpus:
        candidate = ""
        if isinstance(record, dict):
            candidate = str(record.get("email") or "").strip().lower()
        elif isinstance(record, str):
            candidate = record.split(":", 1)[0].strip().lower()
        if candidate == clean:
            occurrences += 1
    if occurrences >= 2:
        risk = "alto"
    elif occurrences == 1:
        risk = "medio"
    else:
        risk = "baixo"
    return {"email": clean, "found": occurrences > 0, "occurrences": occurrences, "risk": risk}


def email_username_overlap_score(email: str, usernames: list[str]) -> dict[str, Any]:
    """Mede o overlap entre o local-part e usernames conhecidos.

    Compara o local-part (sem tag ``+``, sem acento) com cada username por
    similaridade de sequência (0 a 1). Devolve ``{best_username,
    best_score, scores}`` ordenado por score decrescente.
    """
    local, _domain = _split_email(email)
    base = _slug_ascii(local.split("+", 1)[0])
    if not isinstance(usernames, (list, tuple)):
        raise ValidationError("usernames deve ser uma lista de strings")
    scores: list[dict[str, Any]] = []
    for username in usernames:
        if not isinstance(username, str) or not username.strip():
            continue
        candidate = _slug_ascii(username)
        score = round(SequenceMatcher(None, base, candidate).ratio(), 4) if base and candidate else 0.0
        scores.append({"username": username.strip(), "score": score})
    scores.sort(key=lambda item: (-item["score"], item["username"]))
    best = scores[0] if scores else {"username": None, "score": 0.0}
    return {"email": email.strip().lower(), "local": local, "best_username": best["username"], "best_score": best["score"], "scores": scores}


def email_creation_hint_from_username(email: str) -> dict[str, Any]:
    """Indício de época de criação pelo padrão do local-part.

    Anos embutidos (``19xx``/``20xx``) viram o indício principal; nomes
    com sublinhado/números e formato ``nome.sobrenome`` sugerem contas
    mais antigas, enquanto nomes curtos e limpos sugerem contas recentes.
    É heurística, nunca uma data: devolve ``{era, hints}``.
    """
    analysis = email_local_part_analysis(email)
    hints: list[str] = []
    era = "indeterminado"
    if analysis["year"] is not None:
        hints.append(f"ano_{analysis['year']}")
        era = "antiga" if analysis["year"] <= 2010 else "recente"
    if "_" in analysis["local"]:
        hints.append("sublinhado")
        era = "antiga" if era == "indeterminado" else era
    if analysis["pattern"] == "nome.sobrenome":
        hints.append("formato_nome_sobrenome")
    if analysis["has_digits"]:
        hints.append("contem_digitos")
    if not hints:
        hints.append("local_limpo_sem_digitos")
        era = "recente"
    return {"email": analysis["email"], "local": analysis["local"], "era": era, "year": analysis["year"], "hints": hints}


def email_gravatar_avatar_check(
    email: str, fetcher: Callable[..., FetchResult] | None = None
) -> dict[str, Any]:
    """Verifica por HTTP se existe avatar no Gravatar para o e-mail.

    Faz GET no avatar com ``d=404`` (o Gravatar devolve 404 quando não há
    avatar). Devolve ``{exists, status, url, hash}``. Só o hash MD5 do
    e-mail sai da máquina; nenhuma credencial é enviada.
    """
    clean = _validate_email(email)
    digest = hashlib.md5(clean.encode("utf-8")).hexdigest()
    url = f"https://www.gravatar.com/avatar/{digest}?d=404"
    result = _resolve_fetcher(fetcher)(
        url,
        headers={"Accept": "image/*"},
        allowed_hosts=("www.gravatar.com",),
        max_bytes=256 * 1024,
        timeout=15.0,
    )
    if result.status == 200:
        return {"email": clean, "exists": True, "status": 200, "url": url, "hash": digest}
    if result.status == 404:
        return {"email": clean, "exists": False, "status": 404, "url": url, "hash": digest}
    if result.status == 429:
        raise NetworkError("o Gravatar limitou a requisição (HTTP 429)")
    raise NetworkError(f"o Gravatar respondeu HTTP {result.status}")


def email_search_urls(email: str) -> dict[str, str]:
    """Monta URLs de busca do e-mail em buscadores e pastes.

    Devolve ``{motor: url}`` para Google, Bing, DuckDuckGo, GitHub e
    busca restrita a sites de paste. Não faz rede: só monta as URLs.
    """
    clean = _validate_email(email)
    quoted = quote_plus(f'"{clean}"')
    return {
        "google": f"https://www.google.com/search?q={quoted}",
        "bing": f"https://www.bing.com/search?q={quoted}",
        "duckduckgo": f"https://duckduckgo.com/?q={quoted}",
        "github": f"https://github.com/search?q={quote_plus(clean)}&type=code",
        "pastes": f"https://www.google.com/search?q={quoted}+site%3Apastebin.com+OR+site%3Aghostbin.com",
    }


def email_addresses_from_html(html: str) -> list[str]:
    """Extrai e-mails de HTML (texto visível e links ``mailto:``).

    Devolve os endereços em minúsculas, sem duplicatas, na ordem em que
    aparecem. Não executa nada do HTML: só regex e parse de atributos.
    """
    if not isinstance(html, str):
        raise ValidationError("html deve ser uma string")
    if len(html) > _MAX_TEXT:
        raise ValidationError("HTML grande demais (limite de 1.000.000 caracteres)")
    seen: set[str] = set()
    found: list[str] = []
    for match in re.finditer(r"mailto:([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})", html, flags=re.IGNORECASE):
        address = match.group(1).lower()
        if address not in seen:
            seen.add(address)
            found.append(address)
    for address in email_addresses_extract(re.sub(r"<[^>]+>", " ", html)):
        if address not in seen:
            seen.add(address)
            found.append(address)
    return found


def email_bounce_risk_signals(
    email: str, fetcher: Callable[..., FetchResult] | None = None
) -> dict[str, Any]:
    """Sinais de risco de bounce (descartável, typo, papel, sem MX).

    Combina checagens offline (descartável, typo, conta de papel) com a
    consulta de MX via DoH. Falha de rede no MX vira ``mx_found=None``
    (desconhecido), sem derrubar a análise. Devolve ``{risk, signals,
    mx_found}``.
    """
    clean = _validate_email(email)
    _local, domain = clean.rsplit("@", 1)
    signals: list[str] = []
    if domain in _DISPOSABLE_DOMAINS:
        signals.append("dominio_descartavel")
    typo = email_domain_typo_detect(clean)
    if typo["is_typo"]:
        signals.append("possivel_typo_no_dominio")
    if email_role_account_detect(clean)["is_role"]:
        signals.append("conta_de_papel")
    mx_found: bool | None = None
    try:
        mx_found = bool(_doh_mx_records(domain, _resolve_fetcher(fetcher)))
        if mx_found is False:
            signals.append("sem_registro_mx")
    except (NetworkError, ValueError):
        mx_found = None
        signals.append("mx_desconhecido")
    if "dominio_descartavel" in signals or "sem_registro_mx" in signals:
        risk = "alto"
    elif len(signals) >= 2:
        risk = "alto"
    elif signals:
        risk = "medio"
    else:
        risk = "baixo"
    return {"email": clean, "risk": risk, "signals": signals, "mx_found": mx_found}


def email_domain_age_band(
    domain: str, fetcher: Callable[..., FetchResult] | None = None
) -> dict[str, Any]:
    """Classifica o domínio em faixa de idade (novo, recente, antigo).

    Consulta a data de registro via RDAP. Faixas: ``novo`` (< 90 dias),
    ``recente`` (< 1 ano), ``estabelecido`` (1 a 5 anos) e ``antigo``
    (> 5 anos). Sem data de registro, a faixa é ``desconhecida``.
    """
    clean = _validate_domain(domain)
    data, _result = _fetch_json(
        f"{RDAP_BOOTSTRAP}/domain/{clean}",
        hosts=("rdap.org",),
        fetcher=_resolve_fetcher(fetcher),
        headers={"Accept": "application/rdap+json, application/json"},
    )
    created: date | None = None
    if isinstance(data, dict):
        for event in data.get("events") or []:
            if not isinstance(event, dict):
                continue
            if str(event.get("eventAction", "")).lower() == "registration":
                raw = str(event.get("eventDate", ""))
                try:
                    created = datetime.fromisoformat(raw.replace("Z", "+00:00")).date()
                except ValueError:
                    created = None
    today = datetime.now(timezone.utc).date()
    if created is None:
        return {"domain": clean, "band": "desconhecida", "created": None, "age_days": None}
    age_days = (today - created).days
    if age_days < 90:
        band = "novo"
    elif age_days < 365:
        band = "recente"
    elif age_days <= 5 * 365:
        band = "estabelecido"
    else:
        band = "antigo"
    return {"domain": clean, "band": band, "created": created.isoformat(), "age_days": age_days}


# ---------------------------------------------------------------------------
# 5. Corpo, codificação e links


def email_header_subject_decode(subject: str) -> str:
    """Decodifica o subject MIME (encoded-words, RFC 2047).

    Usa ``email.header.decode_header``; partes sem charset decodificam
    como UTF-8 com fallback para latin-1. Devolve o texto legível.
    """
    if not isinstance(subject, str):
        raise ValidationError("subject deve ser uma string")
    parts: list[str] = []
    for chunk, charset in decode_header(subject):
        if isinstance(chunk, bytes):
            for encoding in (charset, "utf-8", "latin-1"):
                if not encoding:
                    continue
                try:
                    parts.append(chunk.decode(encoding))
                    break
                except (UnicodeDecodeError, LookupError):
                    continue
            else:
                parts.append(chunk.decode("utf-8", errors="replace"))
        else:
            parts.append(chunk)
    return "".join(parts)


def email_body_encoding_detect(body: Any) -> dict[str, Any]:
    """Detecta charset e encoding do corpo de uma mensagem.

    Aceita ``bytes`` ou ``str``. Tenta UTF-8, depois ASCII e latin-1, e
    classifica o encoding como ``base64``, ``quoted-printable`` ou
    ``7bit``/``8bit`` por heurística. Devolve ``{charset, encoding,
    is_ascii}``.
    """
    if isinstance(body, str):
        raw = body.encode("utf-8", errors="surrogateescape")
        text = body
    elif isinstance(body, (bytes, bytearray)):
        raw = bytes(body)
        text = raw.decode("utf-8", errors="replace")
    else:
        raise ValidationError("body deve ser uma string ou bytes")
    try:
        raw.decode("utf-8")
        charset = "utf-8"
    except UnicodeDecodeError:
        charset = "latin-1"
    is_ascii = all(byte < 128 for byte in raw)
    if is_ascii:
        charset = "ascii"
    stripped = re.sub(r"\s+", "", text)
    if stripped and len(stripped) >= 8 and re.fullmatch(r"[A-Za-z0-9+/=]+", stripped) and len(stripped) % 4 == 0:
        try:
            base64.b64decode(stripped, validate=True)
            encoding = "base64"
        except (binascii.Error, ValueError):
            encoding = "quoted-printable" if re.search(r"=[0-9A-Fa-f]{2}", text) else ("7bit" if is_ascii else "8bit")
    elif re.search(r"=[0-9A-Fa-f]{2}", text):
        encoding = "quoted-printable"
    else:
        encoding = "7bit" if is_ascii else "8bit"
    return {"charset": charset, "encoding": encoding, "is_ascii": is_ascii}


def email_header_missing_check(headers: Any) -> dict[str, Any]:
    """Lista headers obrigatórios ausentes (Date, Message-ID, From).

    Aceita dict de headers ou texto bruto. Devolve ``{missing, present}``
    para os headers ``date``, ``message-id``, ``from``, ``to`` e
    ``subject``.
    """
    normalized = _headers_dict(headers)
    required = ("date", "message-id", "from", "to", "subject")
    present = [name for name in required if name in normalized]
    missing = [name for name in required if name not in normalized]
    return {"missing": missing, "present": present}


def email_sender_domain_match(headers: Any) -> dict[str, Any]:
    """Confere se o domínio do From casa com o do Message-ID.

    Devolve ``{from_domain, message_id_domain, match}``; ``match`` é
    ``False`` quando um dos dois está ausente ou os domínios diferem.
    """
    from_value = _header_first(headers, "from")
    message_id = _header_first(headers, "message-id")
    from_domain: str | None = None
    if from_value:
        addresses = getaddresses([from_value])
        address = addresses[0][1] if addresses else ""
        if "@" in address:
            from_domain = address.rsplit("@", 1)[1].lower().strip(">")
    message_id_domain: str | None = None
    if message_id:
        message_id_domain = email_message_id_parse(message_id)["domain"]
    return {
        "from_domain": from_domain,
        "message_id_domain": message_id_domain,
        "match": bool(from_domain and message_id_domain and from_domain == message_id_domain),
    }


def email_return_path_parse(header: str) -> dict[str, Any]:
    """Extrai e valida o envelope sender do header Return-Path.

    Aceita o valor do header (ou o header completo, inclusive ``<>``
    para bounce). Devolve ``{address, domain, valid}``.
    """
    if not isinstance(header, str) or not header.strip():
        raise ValidationError("header deve ser uma string não vazia")
    text = header.strip()
    if text.lower().startswith("return-path:"):
        text = text.split(":", 1)[1].strip()
    address = text.strip("<>").strip()
    if not address:
        return {"address": None, "domain": None, "valid": False}
    if _EMAIL_RE.match(address):
        return {"address": address.lower(), "domain": address.rsplit("@", 1)[1].lower(), "valid": True}
    return {"address": address, "domain": None, "valid": False}


def email_received_spf_status(auth_results: str) -> dict[str, Any]:
    """Lê o resultado SPF no Authentication-Results.

    Devolve ``{result}`` com ``pass``/``fail``/``softfail``/``neutral``/
    ``none``/``temperror`` ou ``None`` quando o mecanismo não aparece.
    """
    parsed = email_header_auth_results_parse(auth_results)
    return {"result": parsed["spf"], "mechanism": "spf"}


def email_auth_dmarc_status(auth_results: str) -> dict[str, Any]:
    """Lê o resultado DMARC no Authentication-Results.

    Devolve ``{result}`` com ``pass``/``fail``/``none`` ou ``None``
    quando o mecanismo não aparece.
    """
    parsed = email_header_auth_results_parse(auth_results)
    return {"result": parsed["dmarc"], "mechanism": "dmarc"}


def email_auth_dkim_status(auth_results: str) -> dict[str, Any]:
    """Lê o resultado DKIM no Authentication-Results.

    Devolve ``{result}`` com ``pass``/``fail``/``none``/``temperror`` ou
    ``None`` quando o mecanismo não aparece.
    """
    parsed = email_header_auth_results_parse(auth_results)
    return {"result": parsed["dkim"], "mechanism": "dkim"}


def email_header_order_fingerprint(headers: Any) -> dict[str, Any]:
    """Fingerprint da mensagem pela ordem dos headers.

    Devolve ``{order, fingerprint}`` onde ``fingerprint`` é o SHA-256 da
    ordem dos nomes de header (minúsculos, separados por ``|``). A mesma
    pilha de software tende a emitir os headers na mesma ordem.
    """
    if isinstance(headers, dict):
        order = [str(key).strip().lower() for key in headers if str(key).strip()]
    elif isinstance(headers, str):
        order = list(_parse_raw_headers(headers).keys())
    else:
        raise ValidationError("headers deve ser um dicionário ou uma string com os headers")
    fingerprint = hashlib.sha256("|".join(order).encode("utf-8")).hexdigest()
    return {"order": order, "fingerprint": fingerprint}


def email_text_plain_extract(raw_message: Any) -> str:
    """Extrai a parte texto puro de uma mensagem MIME.

    Aceita a mensagem bruta como ``str`` ou ``bytes``. Prefere a parte
    ``text/plain``; sem ela, devolve o corpo decodificado. Sem corpo,
    devolve string vazia.
    """
    if isinstance(raw_message, str):
        message = Parser(policy=policy.default).parsestr(raw_message)
    elif isinstance(raw_message, (bytes, bytearray)):
        message = BytesParser(policy=policy.default).parsebytes(bytes(raw_message))
    else:
        raise ValidationError("raw_message deve ser uma string ou bytes")
    if message.is_multipart():
        for part in message.walk():
            if part.get_content_type() == "text/plain":
                try:
                    return str(part.get_content())
                except Exception:
                    payload = part.get_payload(decode=True)
                    return payload.decode("utf-8", errors="replace") if payload else ""
        return ""
    try:
        content = message.get_content()
    except Exception:
        payload = message.get_payload(decode=True)
        return payload.decode("utf-8", errors="replace") if isinstance(payload, bytes) else str(message.get_payload() or "")
    return content if isinstance(content, str) else ""


def email_html_links_extract(html: str) -> list[str]:
    """Extrai links (``href``) do corpo HTML de um e-mail.

    Devolve as URLs sem duplicatas, na ordem de aparição. Não executa
    nada do HTML: só regex sobre os atributos ``href``.
    """
    if not isinstance(html, str):
        raise ValidationError("html deve ser uma string")
    seen: set[str] = set()
    links: list[str] = []
    for match in re.finditer(r"""href\s*=\s*["']([^"']+)["']""", html, flags=re.IGNORECASE):
        url = match.group(1).strip()
        if url and url not in seen:
            seen.add(url)
            links.append(url)
    return links


def email_tracking_pixel_detect(html: str) -> dict[str, Any]:
    """Detecta pixel de rastreamento (imagem 1x1) no HTML.

    Procura ``<img>`` com ``width=1`` e ``height=1`` (ou 0), com estilo
    ``1px`` ou com ``src`` de rastreamento conhecido. Devolve
    ``{found, pixels}`` com as URLs suspeitas.
    """
    if not isinstance(html, str):
        raise ValidationError("html deve ser uma string")
    pixels: list[str] = []
    for match in re.finditer(r"<img\b[^>]*>", html, flags=re.IGNORECASE):
        tag = match.group(0)
        src_match = re.search(r"""src\s*=\s*["']([^"']+)["']""", tag, flags=re.IGNORECASE)
        src = src_match.group(1) if src_match else ""
        width = re.search(r"""width\s*=\s*["']?(\d+)""", tag, flags=re.IGNORECASE)
        height = re.search(r"""height\s*=\s*["']?(\d+)""", tag, flags=re.IGNORECASE)
        tiny_style = re.search(r"(?i)width\s*:\s*1px|height\s*:\s*1px", tag)
        is_tiny = (width and height and width.group(1) in ("0", "1") and height.group(1) in ("0", "1")) or bool(tiny_style)
        is_tracker = bool(re.search(r"(?i)track|pixel|open\?|beacon", src))
        if (is_tiny or is_tracker) and src:
            pixels.append(src)
    return {"found": bool(pixels), "pixels": pixels}


def email_url_shortener_expand(
    urls: Any, fetcher: Callable[..., FetchResult] | None = None
) -> list[dict[str, Any]]:
    """Expande encurtadores de URL presentes no corpo.

    Aceita uma URL ou uma lista de URLs. Só segue redirects de hosts
    encurtadores conhecidos (``bit.ly``, ``t.co``, ``tinyurl.com``...);
    os demais voltam como estão, com ``expanded=False``. Devolve uma
    lista de ``{original, final_url, expanded, status}``.
    """
    if isinstance(urls, str):
        url_list = [urls]
    elif isinstance(urls, (list, tuple)):
        url_list = list(urls)
    else:
        raise ValidationError("urls deve ser uma string ou uma lista de strings")
    fetch = _resolve_fetcher(fetcher)
    results: list[dict[str, Any]] = []
    for url in url_list:
        if not isinstance(url, str) or not url.strip():
            raise ValidationError("cada URL deve ser uma string não vazia")
        clean = url.strip()
        host = urlsplit(clean).hostname or ""
        if host.lower() not in _SHORTENER_HOSTS:
            results.append({"original": clean, "final_url": clean, "expanded": False, "status": None})
            continue
        try:
            result = fetch(
                clean,
                allowed_hosts=(host.lower(),),
                max_bytes=64 * 1024,
                timeout=15.0,
                max_redirects=5,
            )
        except (NetworkError, ValueError) as exc:
            results.append({"original": clean, "final_url": clean, "expanded": False, "status": None, "error": str(exc)})
            continue
        results.append(
            {
                "original": clean,
                "final_url": result.final_url,
                "expanded": result.final_url != clean,
                "status": result.status,
            }
        )
    return results
