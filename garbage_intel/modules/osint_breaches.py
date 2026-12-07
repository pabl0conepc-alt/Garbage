"""Vazamentos de credenciais (grupo G8 da expansão OSINT).

Funções passivas e lícitas para trabalhar com vazamentos de dados:

- ``password_breach_count`` consulta o HIBP Pwned Passwords por
  k-anonymity: só os 5 primeiros caracteres do SHA-1 da senha saem da
  máquina; a senha completa nunca é transmitida.
- As demais funções trabalham apenas com dados fornecidos pelo operador
  (corpus local, logs de stealer entregues para análise) ou com URLs de
  busca pública em sites de paste. Nenhuma função baixa, embute ou
  distribui dados reais de vazamento.

Limitação LGPD: dados pessoais só são tratados quando provêm de fontes
públicas ou foram fornecidos pelo próprio operador no âmbito de uma
investigação legítima. Nada aqui faz doxxing, nada burla autenticação e
nenhum dado restrito é acessado. Os testes usam apenas fixtures
sintéticas inventadas.
"""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any, Callable
from urllib.parse import quote_plus

from .. import net
from ..errors import ValidationError
from ..net import FetchResult, NetworkError

FETCH: Callable[..., FetchResult] = net.fetch

_HIBP_HOST = "api.pwnedpasswords.com"
_HIBP_RANGE_URL = "https://api.pwnedpasswords.com/range/"

_EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")
# Separadores aceitos em combo lists: "email:senha", "email;senha" e
# "email|senha". A divisão é sempre no primeiro separador, porque a
# senha pode conter os mesmos caracteres.
_SEPARATOR_RE = re.compile(r"[:;|]")

# Padrões de carteira comuns em logs de stealer (só detecção por formato).
_WALLET_PATTERNS = (
    ("BTC", re.compile(r"\b[13][a-km-zA-HJ-NP-Z1-9]{25,34}\b")),
    ("BTC", re.compile(r"\bbc1[a-z0-9]{11,71}\b")),
    ("ETH", re.compile(r"\b0x[a-fA-F0-9]{40}\b")),
    ("LTC", re.compile(r"\b[LM][a-km-zA-HJ-NP-Z1-9]{26,33}\b")),
    ("DOGE", re.compile(r"\bD[5-9A-HJ-NP-U][a-km-zA-HJ-NP-Z1-9]{32}\b")),
    ("XMR", re.compile(r"\b4[0-9AB][1-9A-HJ-NP-Za-km-z]{93}\b")),
)

_URL_RE = re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE)
_LOGIN_LINE_RE = re.compile(
    r"(?i)^(?:login|user|username|conta)\s*[:=]\s*(?P<user>[^:\s|]+)(?:\s*[:|]\s*(?P<password>\S+))?"
)
_PASSWORD_LINE_RE = re.compile(r"(?i)^(?:pass(?:word|wd)?|senha)\s*[:=]\s*(?P<password>\S+)")


def _resolve_fetcher(fetcher: Callable[..., FetchResult] | None) -> Callable[..., FetchResult]:
    """Resolve o fetcher: o passado pelo chamador ou o FETCH do módulo."""
    return fetcher if fetcher is not None else FETCH


def _require_text(value: Any, name: str) -> str:
    """Valida uma entrada de texto não vazia e devolve-a sem espaços."""
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"{name} deve ser uma string não vazia")
    return value.strip()


def _password_pattern(password: str) -> str:
    """Classifica o padrão de uma senha (só dígitos, letras, mista...)."""
    has_lower = any(char.islower() for char in password)
    has_upper = any(char.isupper() for char in password)
    has_digit = any(char.isdigit() for char in password)
    has_special = any(not char.isalnum() for char in password)
    kinds = sum((has_lower, has_upper, has_digit, has_special))
    if kinds == 1:
        if has_digit:
            return "somente_digitos"
        if has_lower or has_upper:
            return "somente_letras"
        return "somente_especiais"
    if has_lower and has_digit and not has_upper and not has_special:
        return "letras_minusculas_e_digitos"
    if has_lower and has_upper and has_digit and not has_special:
        return "letras_e_digitos"
    if kinds >= 3:
        return "mista_complexa"
    return "mista"


def _password_strength(password: str) -> str:
    """Força da senha por comprimento e variedade de caracteres."""
    kinds = sum(
        (
            any(char.islower() for char in password),
            any(char.isupper() for char in password),
            any(char.isdigit() for char in password),
            any(not char.isalnum() for char in password),
        )
    )
    length = len(password)
    if length >= 14 and kinds >= 3:
        return "forte"
    if length >= 10 and kinds >= 3:
        return "forte"
    if length >= 8 and kinds >= 2:
        return "media"
    if length >= 6 and kinds >= 2:
        return "media"
    return "fraca"


# ---------------------------------------------------------------------------
# 1. HIBP Pwned Passwords (k-anonymity)


def password_breach_count(password: str, fetcher: Callable[..., FetchResult] | None = None) -> dict[str, Any]:
    """Conta quantas vezes uma senha apareceu em vazamentos conhecidos.

    Usa o HIBP Pwned Passwords por k-anonymity: calcula o SHA-1 da senha
    e envia só os 5 primeiros caracteres do hash; o restante do hash
    nunca sai da máquina. Devolve ``{"count", "breached", "prefix"}``.
    """
    _require_text(password, "password")
    digest = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix, suffix = digest[:5], digest[5:]
    result = _resolve_fetcher(fetcher)(
        f"{_HIBP_RANGE_URL}{prefix}",
        headers={"Accept": "text/plain"},
        allowed_hosts=(_HIBP_HOST,),
        max_bytes=1024 * 1024,
        timeout=20.0,
    )
    if result.status == 429:
        raise NetworkError("o HIBP limitou a taxa de requisições (HTTP 429)")
    if result.status >= 400:
        raise NetworkError(f"o HIBP respondeu HTTP {result.status}")
    count = 0
    for line in result.body.decode("utf-8", errors="replace").splitlines():
        parts = line.strip().split(":")
        if len(parts) == 2 and parts[0].strip().upper() == suffix:
            try:
                count = int(parts[1].strip())
            except ValueError:
                count = 0
            break
    return {"count": count, "breached": count > 0, "prefix": prefix}


# ---------------------------------------------------------------------------
# 2. Parse de combo list do operador


def breach_corpus_parse(text: str) -> list[dict[str, Any]]:
    """Faz o parse de uma combo list (``email:senha`` por linha).

    Aceita os separadores ``:``, ``;`` e ``|`` (primeiro da linha) e
    aceita também ``usuario:senha`` quando não há ``@``. Linhas em
    branco, comentários (``#``) e linhas inválidas são ignoradas.
    Devolve uma lista de ``{"email", "password", "line"}``.
    """
    if not isinstance(text, str):
        raise ValidationError("text deve ser uma string")
    records: list[dict[str, Any]] = []
    for number, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        match = _SEPARATOR_RE.search(line)
        if not match:
            continue
        login = line[: match.start()].strip()
        password = line[match.end() :].strip()
        if not login or not password:
            continue
        # Sem "@" é um nome de usuário; com "@" precisa parecer e-mail.
        if "@" in login and not _EMAIL_RE.match(login):
            continue
        records.append({"email": login.lower(), "password": password, "line": number})
    return records


# ---------------------------------------------------------------------------
# 3. Estatísticas do corpus


def breach_corpus_stats(records: list[dict[str, Any]]) -> dict[str, Any]:
    """Estatísticas de um corpus já parseado.

    Devolve total, e-mails e senhas únicos, contagem por domínio de
    e-mail (top 10), padrões de senha e as 5 senhas mais frequentes.
    """
    if not isinstance(records, list):
        raise ValidationError("records deve ser uma lista de dicionários")
    domains: dict[str, int] = {}
    patterns: dict[str, int] = {}
    passwords: dict[str, int] = {}
    emails: set[str] = set()
    for record in records:
        if not isinstance(record, dict):
            continue
        email = str(record.get("email", "")).strip().lower()
        password = str(record.get("password", ""))
        if email:
            emails.add(email)
            domain = email.rsplit("@", 1)[-1] if "@" in email else "sem_dominio"
            domains[domain] = domains.get(domain, 0) + 1
        if password:
            passwords[password] = passwords.get(password, 0) + 1
            pattern = _password_pattern(password)
            patterns[pattern] = patterns.get(pattern, 0) + 1
    top_passwords = [
        {"password": password, "count": count}
        for password, count in sorted(passwords.items(), key=lambda item: (-item[1], item[0]))[:5]
    ]
    return {
        "total": len(records),
        "unique_emails": len(emails),
        "unique_passwords": len(passwords),
        "domains": dict(sorted(domains.items(), key=lambda item: (-item[1], item[0]))[:10]),
        "patterns": dict(sorted(patterns.items(), key=lambda item: (-item[1], item[0]))),
        "top_passwords": top_passwords,
    }


# ---------------------------------------------------------------------------
# 4. URLs de busca pública em sites de paste


def paste_url_builders(query: str) -> dict[str, str]:
    """Monta URLs de busca pública por uma consulta em sites de paste.

    A busca é feita via buscadores públicos, restrita aos domínios de
    paste mais comuns; nenhuma credencial é enviada e nada é baixado.
    Devolve ``{motor: url}``.
    """
    clean = _require_text(query, "query")
    quoted = quote_plus(f'"{clean}"')
    paste_sites = " OR ".join(
        f"site:{domain}"
        for domain in (
            "pastebin.com",
            "paste.ee",
            "ghostbin.com",
            "hastebin.com",
            "paste.debian.net",
            "dpaste.com",
        )
    )
    search_query = f"{quoted} ({paste_sites})"
    encoded = quote_plus(search_query)
    return {
        "google": f"https://www.google.com/search?q={encoded}",
        "bing": f"https://www.bing.com/search?q={encoded}",
        "duckduckgo": f"https://duckduckgo.com/?q={encoded}",
        "yandex": f"https://yandex.com/search/?text={encoded}",
    }


# ---------------------------------------------------------------------------
# 5. Indicadores de stealer logs fornecidos pelo operador


def stealer_log_indicators(data: Any) -> dict[str, Any]:
    """Extrai indicadores de um stealer log fornecido pelo operador.

    Aceita um dicionário (chaves ``urls``, ``logins`` e ``wallets``),
    uma string JSON com a mesma estrutura, ou texto livre no formato
    RedLine-like (linhas ``URL: ...``, ``Login: usuario:senha`` e
    endereços de carteira). Devolve ``{"urls", "logins", "wallets"}``.
    """
    urls: list[str] = []
    logins: list[dict[str, str]] = []
    wallets: list[dict[str, str]] = []

    def add_url(value: Any) -> None:
        if isinstance(value, str):
            for found in _URL_RE.findall(value):
                cleaned = found.rstrip(".,;")
                if cleaned not in urls:
                    urls.append(cleaned)

    def add_wallet(value: Any) -> None:
        if not isinstance(value, str):
            return
        for coin, pattern in _WALLET_PATTERNS:
            for found in pattern.findall(value):
                entry = {"address": found, "coin": coin}
                if entry not in wallets:
                    wallets.append(entry)

    def add_login(username: Any, password: Any, url: str = "") -> None:
        if isinstance(username, str) and username.strip():
            entry = {"username": username.strip(), "password": password.strip() if isinstance(password, str) else "", "url": url}
            if entry not in logins:
                logins.append(entry)

    if isinstance(data, dict):
        for value in data.get("urls") or []:
            add_url(value)
        for item in data.get("logins") or []:
            if isinstance(item, dict):
                add_login(item.get("username") or item.get("user"), item.get("password"), str(item.get("url") or ""))
            elif isinstance(item, str) and ":" in item:
                user, _, password = item.partition(":")
                add_login(user, password)
        for value in data.get("wallets") or []:
            if isinstance(value, dict) and value.get("address"):
                entry = {"address": str(value["address"]), "coin": str(value.get("coin") or "desconhecida")}
                if entry not in wallets:
                    wallets.append(entry)
            else:
                add_wallet(value)
        return {"urls": urls, "logins": logins, "wallets": wallets}

    if not isinstance(data, str):
        raise ValidationError("data deve ser um dicionário ou uma string (JSON ou texto)")
    text = data.strip()
    if not text:
        return {"urls": [], "logins": [], "wallets": []}
    if text.startswith("{"):
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ValidationError("data não é um JSON válido nem um texto de stealer log") from exc
        return stealer_log_indicators(parsed)

    current_url = ""
    pending_user = ""
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        lowered = line.lower()
        if lowered.startswith("url"):
            _, _, value = line.partition(":")
            value = value.strip()
            if value:
                current_url = value
                add_url(value)
            continue
        login_match = _LOGIN_LINE_RE.match(line)
        if login_match:
            pending_user = login_match.group("user")
            password = login_match.group("password") or ""
            if password:
                add_login(pending_user, password, current_url)
                pending_user = ""
            continue
        password_match = _PASSWORD_LINE_RE.match(line)
        if password_match and pending_user:
            add_login(pending_user, password_match.group("password"), current_url)
            pending_user = ""
            continue
        if ":" in line and "@" not in line.split(":", 1)[0]:
            user, _, password = line.partition(":")
            if user.strip() and password.strip():
                add_login(user, password, current_url)
                continue
        add_url(line)
        add_wallet(line)
    return {"urls": urls, "logins": logins, "wallets": wallets}


# ---------------------------------------------------------------------------
# 6. Dedupe de combo list com proveniência


def combo_list_dedupe(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Remove duplicatas por (e-mail, senha), mantendo a proveniência.

    A primeira ocorrência de cada par é mantida e ganha a chave
    ``sources`` com todas as fontes (campo ``source``) em que o par
    apareceu, na ordem de aparição.
    """
    if not isinstance(records, list):
        raise ValidationError("records deve ser uma lista de dicionários")
    seen: dict[tuple[str, str], dict[str, Any]] = {}
    order: list[tuple[str, str]] = []
    for record in records:
        if not isinstance(record, dict):
            continue
        email = str(record.get("email", "")).strip().lower()
        password = str(record.get("password", ""))
        if not email or not password:
            continue
        key = (email, password)
        source = str(record.get("source") or "").strip()
        if key not in seen:
            entry = dict(record)
            entry["email"] = email
            entry["sources"] = [source] if source else []
            seen[key] = entry
            order.append(key)
        elif source and source not in seen[key]["sources"]:
            seen[key]["sources"].append(source)
    return [seen[key] for key in order]


# ---------------------------------------------------------------------------
# 7. Checagem de e-mail em corpus local


def breach_email_check_local(email: str, corpus: list[dict[str, Any]]) -> dict[str, Any]:
    """Checa se um e-mail aparece num corpus local do operador.

    A comparação é insensível a maiúsculas/minúsculas. Devolve
    ``{"found", "entries", "email"}`` com as ocorrências encontradas.
    """
    clean = _require_text(email, "email").lower()
    if not _EMAIL_RE.match(clean):
        raise ValidationError("email inválido")
    if not isinstance(corpus, list):
        raise ValidationError("corpus deve ser uma lista de dicionários")
    entries = [
        dict(record)
        for record in corpus
        if isinstance(record, dict) and str(record.get("email", "")).strip().lower() == clean
    ]
    return {"found": bool(entries), "entries": entries, "email": clean}


# ---------------------------------------------------------------------------
# 8. Linha do tempo de vazamentos


def breach_timeline(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Agrupa registros de vazamento por data e fonte, em ordem cronológica.

    Cada registro precisa de ``date`` (``AAAA-MM-DD`` ou com hora) e
    pode ter ``source``. Devolve ``[{"date", "source", "count"}]``.
    Registros sem data válida são ignorados.
    """
    if not isinstance(records, list):
        raise ValidationError("records deve ser uma lista de dicionários")
    date_re = re.compile(r"^(\d{4}-\d{2}-\d{2})")
    grouped: dict[tuple[str, str], int] = {}
    for record in records:
        if not isinstance(record, dict):
            continue
        raw_date = str(record.get("date") or "").strip()
        match = date_re.match(raw_date)
        if not match:
            continue
        source = str(record.get("source") or "desconhecida").strip() or "desconhecida"
        key = (match.group(1), source)
        grouped[key] = grouped.get(key, 0) + 1
    return [
        {"date": date, "source": source, "count": count}
        for (date, source), count in sorted(grouped.items())
    ]


# ---------------------------------------------------------------------------
# 9. Validação de par credencial


def credential_pair_validate(pair: dict[str, Any]) -> dict[str, Any]:
    """Valida o formato e a força de um par credencial.

    ``pair`` tem ``email`` (ou ``username``) e ``password``. Devolve
    ``{"valid", "reasons", "strength"}``; ``valid`` é falso quando há
    qualquer problema de formato, e ``strength`` avalia só a senha.
    """
    if not isinstance(pair, dict):
        raise ValidationError("pair deve ser um dicionário")
    reasons: list[str] = []
    email = pair.get("email")
    username = pair.get("username")
    password = pair.get("password")
    login = ""
    if isinstance(email, str) and email.strip():
        login = email.strip()
        if not _EMAIL_RE.match(login):
            reasons.append("email inválido")
    elif isinstance(username, str) and username.strip():
        login = username.strip()
        if len(login) < 3:
            reasons.append("username muito curto")
    else:
        reasons.append("falta email ou username")
    if not isinstance(password, str) or not password:
        reasons.append("falta a senha")
        strength = "fraca"
    else:
        strength = _password_strength(password)
        if len(password) < 8:
            reasons.append("senha com menos de 8 caracteres")
        if strength == "fraca":
            reasons.append("senha fraca: use mais caracteres e variedade")
    return {"valid": not reasons, "reasons": reasons, "strength": strength}


__all__ = [
    "FETCH",
    "password_breach_count",
    "breach_corpus_parse",
    "breach_corpus_stats",
    "paste_url_builders",
    "stealer_log_indicators",
    "combo_list_dedupe",
    "breach_email_check_local",
    "breach_timeline",
    "credential_pair_validate",
]
