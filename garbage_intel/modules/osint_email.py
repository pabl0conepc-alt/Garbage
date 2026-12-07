"""Funções OSINT de e-mail (grupo G2 da expansão OSINT).

Tudo aqui é passivo e usa só fontes públicas: DNS-over-HTTPS, RDAP, a API
k-anonymity do Have I Been Pwned (só o prefixo SHA-1 da senha sai da máquina)
e URLs públicas do Gravatar. Nenhuma função envia credenciais, tenta login ou
consulta caixa de correio de terceiros.

Limitação LGPD: endereços de e-mail são dados pessoais. As funções deste
módulo só tratam endereços fornecidos pelo próprio operador (ou já públicos)
e só consultam fontes públicas; nada aqui faz doxxing, nada acessa dado
restrito e nada burla autenticação. O operador é responsável por ter base
legal para tratar cada endereço que passar a estas funções.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import unicodedata
from datetime import date, datetime, timezone
from email.utils import parsedate_to_datetime
from typing import Any, Callable
from urllib.parse import quote

from .. import net
from ..errors import ValidationError
from ..net import FetchResult, NetworkError

# Indireção para os testes poderem trocar por mock sem rede ao vivo.
FETCH: Callable[..., FetchResult] = net.fetch

DOH_URL = "https://cloudflare-dns.com/dns-query"
DOH_HOSTS = ("cloudflare-dns.com",)
RDAP_BOOTSTRAP = "https://rdap.org"
HIBP_RANGE_URL = "https://api.pwnedpasswords.com/range"
HIBP_HOSTS = ("api.pwnedpasswords.com",)

_LABEL_RE = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
_ATEXT_RE = re.compile(r"[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+")
_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_IPV6_RE = re.compile(r"\b(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}\b")

# Lista curada de domínios de e-mail descartável/temporário, compilada de
# listas públicas (ex.: listas de bloqueios de provedores descartáveis).
# É uma amostra, não uma lista exaustiva: um domínio fora dela não prova
# que o endereço é permanente.
DISPOSABLE_DOMAINS = frozenset(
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
        "guerrillamailblock.com",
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


def _validate_domain(domain: str) -> str:
    """Normaliza e valida um domínio; devolve minúsculo sem ponto final."""
    if not isinstance(domain, str) or not domain:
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


def _parse_rdap_date(value: str | None) -> date | None:
    """Converte uma data ISO 8601 de evento RDAP em ``date`` (ou None)."""
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed.date()


# ---------------------------------------------------------------------------
# 1. Parsing de endereço


def _strip_comments(text: str) -> str:
    """Remove comentários ``( ... )`` aninhados, fora de quoted-strings."""
    out: list[str] = []
    depth = 0
    in_quote = False
    escaped = False
    for char in text:
        if escaped:
            if depth == 0:
                out.append(char)
            escaped = False
            continue
        if char == "\\" and (in_quote or depth > 0):
            escaped = True
            if depth == 0:
                out.append(char)
            continue
        if char == '"' and depth == 0:
            in_quote = not in_quote
            out.append(char)
            continue
        if in_quote:
            out.append(char)
            continue
        if char == "(":
            depth += 1
            continue
        if char == ")":
            if depth == 0:
                raise ValidationError("parêntese de comentário sem abrir")
            depth -= 1
            continue
        if depth > 0:
            continue
        out.append(char)
    if in_quote:
        raise ValidationError("quoted-string sem fechar")
    if depth:
        raise ValidationError("comentário sem fechar")
    return "".join(out)


def parse_email_address(value: str) -> dict[str, str]:
    """Faz parsing estrito de um endereço ``local@domínio``.

    Aceita quoted-string no local-part, comentários ``( ... )`` e o formato
    ``Nome <endereço>``. Devolve ``local`` (como escrito), ``domain``
    (minúsculo) e ``normalized`` (tudo minúsculo, para comparação).
    """
    if not isinstance(value, str) or not value.strip():
        raise ValidationError("endereço de e-mail vazio")
    text = _strip_comments(value.strip())
    # Formato "Nome <local@dominio>": extrai o conteúdo entre < >.
    if "<" in text or ">" in text:
        match = re.fullmatch(r".*<\s*(.*?)\s*>", text, flags=re.DOTALL)
        if not match:
            raise ValidationError(f"endereço inválido: {value!r}")
        text = match.group(1)
    if text.count("@") < 1:
        raise ValidationError(f"endereço sem @: {value!r}")
    local, sep, domain = text.rpartition("@")
    if not sep or not local or not domain:
        raise ValidationError(f"endereço inválido: {value!r}")
    if len(text) > 254 or len(local) > 64:
        raise ValidationError("endereço acima do tamanho máximo")
    if local.startswith('"'):
        # Quoted-string: precisa fechar antes do @ e nada pode sobrar.
        end = 1
        while end < len(local):
            if local[end] == "\\":
                end += 2
                continue
            if local[end] == '"':
                break
            end += 1
        if end >= len(local) or local[end] != '"' or end != len(local) - 1:
            raise ValidationError(f"quoted-string inválida: {value!r}")
    elif not all(_ATEXT_RE.fullmatch(part) for part in local.split(".")) or local.startswith(".") or local.endswith(".") or ".." in local:
        raise ValidationError(f"local-part inválido: {value!r}")
    if domain.startswith("[") and domain.endswith("]"):
        # Literal de IP: [1.2.3.4] (só IPv4 válido).
        literal = domain[1:-1]
        try:
            address = ipaddress.ip_address(literal)
        except ValueError:
            raise ValidationError(f"literal de IP inválido: {value!r}") from None
        if not isinstance(address, ipaddress.IPv4Address):
            raise ValidationError(f"literal de IP inválido: {value!r}")
        clean_domain = literal
    else:
        clean_domain = _validate_domain(domain)
    return {"local": local, "domain": clean_domain, "normalized": f"{local.lower()}@{clean_domain}"}


# ---------------------------------------------------------------------------
# 2. Registros MX via DNS-over-HTTPS


def email_mx_records(domain: str, fetcher: Callable[..., FetchResult] = FETCH) -> list[dict[str, Any]]:
    """Lista os registros MX de um domínio via DNS-over-HTTPS (Cloudflare).

    Devolve ``[{exchange, preference}]`` ordenado por preferência crescente.
    Lista vazia quando o domínio não tem MX (ou não existe).
    """
    clean = _validate_domain(domain)
    url = f"{DOH_URL}?name={quote(clean, safe='')}&type=MX"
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
            records.append({"exchange": parts[1].rstrip("."), "preference": int(parts[0])})
    records.sort(key=lambda item: item["preference"])
    return records


# ---------------------------------------------------------------------------
# 3. Idade do domínio via RDAP


def email_domain_age(domain: str, fetcher: Callable[..., FetchResult] = FETCH) -> dict[str, Any]:
    """Idade de um domínio a partir dos eventos de registro do RDAP.

    Devolve ``{created, age_days, expires}`` com datas ISO (``YYYY-MM-DD``).
    ``created``/``age_days`` são ``None`` quando o RDAP não informa a data
    de registro; domínio inexistente devolve tudo ``None``.
    """
    clean = _validate_domain(domain)
    data, _result = _fetch_json(
        f"{RDAP_BOOTSTRAP}/domain/{clean}",
        hosts=("rdap.org",),
        fetcher=fetcher,
        headers={"Accept": "application/rdap+json, application/json"},
    )
    created: date | None = None
    expires: date | None = None
    if isinstance(data, dict):
        for event in data.get("events") or []:
            if not isinstance(event, dict):
                continue
            action = str(event.get("eventAction", "")).lower()
            if action == "registration":
                created = _parse_rdap_date(str(event.get("eventDate", "")))
            elif action == "expiration":
                expires = _parse_rdap_date(str(event.get("eventDate", "")))
    today = datetime.now(timezone.utc).date()
    return {
        "created": created.isoformat() if created else None,
        "age_days": (today - created).days if created else None,
        "expires": expires.isoformat() if expires else None,
    }


# ---------------------------------------------------------------------------
# 4. Permutações de endereço


def _slug_name(name: str) -> str:
    """Minúsculas, sem acento, só letras/números/hífen (para permutações)."""
    decomposed = unicodedata.normalize("NFKD", name.strip().lower())
    ascii_name = "".join(char for char in decomposed if not unicodedata.combining(char))
    return re.sub(r"[^a-z0-9-]+", "", ascii_name)


def email_pattern_candidates(first: str, last: str, domain: str) -> list[str]:
    """Gera endereços prováveis a partir de nome, sobrenome e domínio.

    Devolve as permutações mais comuns (``nome.sobrenome@``,
    ``n.sobrenome@``, ``nome_sobrenome@`` etc.), sem duplicatas e sem rede.
    """
    clean_domain = _validate_domain(domain)
    first_slug = _slug_name(first)
    last_slug = _slug_name(last)
    if not first_slug or not last_slug or not any(char.isalpha() for char in first_slug) or not any(char.isalpha() for char in last_slug):
        raise ValidationError("nome e sobrenome precisam ter ao menos uma letra")
    f, l = first_slug[0], last_slug[0]
    candidates = [
        f"{first_slug}.{last_slug}",
        f"{first_slug}{last_slug}",
        f"{f}.{last_slug}",
        f"{first_slug}.{l}",
        f"{f}{last_slug}",
        f"{first_slug}{l}",
        f"{first_slug}_{last_slug}",
        f"{first_slug}-{last_slug}",
        f"{first_slug}",
        f"{last_slug}",
        f"{last_slug}.{first_slug}",
        f"{last_slug}{first_slug}",
        f"{f}.{first_slug}",
        f"{l}.{first_slug}",
    ]
    seen: set[str] = set()
    result: list[str] = []
    for local in candidates:
        if local in seen:
            continue
        seen.add(local)
        result.append(f"{local}@{clean_domain}")
    return result


# ---------------------------------------------------------------------------
# 5. Domínio descartável


def email_disposable_check(domain: str) -> dict[str, Any]:
    """Checa se um domínio é de e-mail descartável/temporário.

    Compara contra a lista curada embutida (``DISPOSABLE_DOMAINS``), incluindo
    subdomínios dela. Devolve ``{disposable, matched_list}``.
    """
    clean = _validate_domain(domain)
    matched = clean in DISPOSABLE_DOMAINS or any(
        clean.endswith(f".{listed}") for listed in DISPOSABLE_DOMAINS
    )
    return {"disposable": matched, "matched_list": "curada-embutida" if matched else None}


# ---------------------------------------------------------------------------
# 6. HIBP Pwned Passwords (k-anonymity)


def pwned_password_range(prefix: str, fetcher: Callable[..., FetchResult] = FETCH) -> list[dict[str, Any]]:
    """Busca uma faixa k-anonymity do HIBP Pwned Passwords.

    Só os 5 primeiros caracteres hex do SHA-1 da senha saem da máquina; a
    resposta traz ``[{suffix, count}]`` (sufixo SHA-1 + nº de aparições).
    ``prefix`` deve ter exatamente 5 caracteres hexadecimais.
    """
    if not isinstance(prefix, str) or not re.fullmatch(r"[0-9A-Fa-f]{5}", prefix or ""):
        raise ValidationError("prefixo deve ter exatamente 5 caracteres hexadecimais")
    clean = prefix.upper()
    result = fetcher(
        f"{HIBP_RANGE_URL}/{clean}",
        headers={"Accept": "text/plain"},
        allowed_hosts=HIBP_HOSTS,
        max_bytes=2 * 1024 * 1024,
        timeout=15.0,
    )
    if result.status == 404:
        return []
    if result.status == 429:
        raise NetworkError("a fonte limitou a requisição (HTTP 429)")
    if result.status >= 400:
        raise NetworkError(f"a fonte respondeu HTTP {result.status}")
    entries: list[dict[str, Any]] = []
    for line in result.body.decode("utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line or ":" not in line:
            continue
        suffix, _, count = line.partition(":")
        suffix = suffix.strip().upper()
        if not re.fullmatch(r"[0-9A-F]{35}", suffix) or not count.strip().isdigit():
            continue
        entries.append({"suffix": suffix, "count": int(count)})
    return entries


# ---------------------------------------------------------------------------
# 7. Identificação de hash


_HASH_PATTERNS: list[tuple[str, re.Pattern[str], float]] = [
    ("bcrypt", re.compile(r"\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}"), 0.99),
    ("argon2", re.compile(r"\$argon2(?:i|d|id)\$(?:[^$]+\$)+[A-Za-z0-9+/=]+"), 0.99),
    ("scrypt", re.compile(r"\$scrypt\$[^$]+\$[^$]+\$[^$]+\$[A-Za-z0-9+/=]+"), 0.95),
    ("sha512crypt", re.compile(r"\$6\$[^$]+\$[./A-Za-z0-9]+"), 0.95),
    ("sha256crypt", re.compile(r"\$5\$[^$]+\$[./A-Za-z0-9]+"), 0.95),
    ("md5crypt", re.compile(r"\$1\$[^$]+\$[./A-Za-z0-9]+"), 0.95),
    ("phpass", re.compile(r"\$[PH]\$[./A-Za-z0-9]{31}"), 0.9),
    ("django-pbkdf2-sha256", re.compile(r"pbkdf2_sha256\$\d+\$[^$]+\$[A-Za-z0-9+/=]+"), 0.95),
    ("sha512", re.compile(r"[0-9a-fA-F]{128}"), 0.9),
    ("sha384", re.compile(r"[0-9a-fA-F]{96}"), 0.85),
    ("sha256", re.compile(r"[0-9a-fA-F]{64}"), 0.85),
    ("sha224", re.compile(r"[0-9a-fA-F]{56}"), 0.7),
    ("sha1", re.compile(r"[0-9a-fA-F]{40}"), 0.85),
    ("md5", re.compile(r"[0-9a-fA-F]{32}"), 0.8),
    ("ntlm", re.compile(r"[0-9a-fA-F]{32}"), 0.6),
    ("md4", re.compile(r"[0-9a-fA-F]{32}"), 0.3),
    ("mysql-old", re.compile(r"[0-9a-fA-F]{16}"), 0.5),
    ("crc32", re.compile(r"[0-9a-fA-F]{8}"), 0.5),
]


def password_hash_identify(value: str) -> list[dict[str, Any]]:
    """Identifica o tipo provável de um hash por padrão/comprimento.

    Estilo ``hashid``, offline. Um hash hex pode ser vários tipos (ex.:
    32 hex = MD5 ou NTLM), por isso devolve candidatos com ``confidence``,
    do mais provável ao menos provável. Lista vazia quando nada casa.
    """
    if not isinstance(value, str) or not value.strip():
        raise ValidationError("hash vazio")
    text = value.strip()
    matches: list[dict[str, Any]] = []
    for name, pattern, confidence in _HASH_PATTERNS:
        if pattern.fullmatch(text):
            matches.append({"type": name, "confidence": confidence})
    matches.sort(key=lambda item: item["confidence"], reverse=True)
    return matches


# ---------------------------------------------------------------------------
# 8. Linha do tempo de cabeçalhos Received


def email_header_timeline(raw_headers: str) -> list[dict[str, Any]]:
    """Monta a linha do tempo dos hops ``Received`` de cabeçalhos de e-mail.

    Os cabeçalhos ``Received`` vêm em ordem reversa (o mais recente primeiro).
    Devolve ``[{hop, from, by, date, delay_s, ip}]``; ``delay_s`` é o tempo
    entre este hop e o hop anterior na cadeia (``None`` no hop mais antigo).
    """
    if not isinstance(raw_headers, str) or not raw_headers.strip():
        raise ValidationError("cabeçalhos vazios")
    unfolded: list[str] = []
    for line in raw_headers.replace("\r\n", "\n").split("\n"):
        if line[:1] in (" ", "\t") and unfolded:
            unfolded[-1] += " " + line.strip()
        else:
            unfolded.append(line)
    received = [line for line in unfolded if line.lower().startswith("received:")]
    hops: list[dict[str, Any]] = []
    dates: list[datetime | None] = []
    for index, header in enumerate(received):
        body = header.split(":", 1)[1]
        from_match = re.search(r"\bfrom\s+(\S+)", body, flags=re.IGNORECASE)
        by_match = re.search(r"\bby\s+(\S+)", body, flags=re.IGNORECASE)
        ip_match = _IP_RE.search(body) or _IPV6_RE.search(body)
        parsed_date: datetime | None = None
        date_text = None
        if ";" in body:
            date_text = body.rsplit(";", 1)[1].strip()
            try:
                parsed_date = parsedate_to_datetime(date_text)
            except (TypeError, ValueError):
                parsed_date = None
        dates.append(parsed_date)
        hops.append(
            {
                "hop": index + 1,
                "from": from_match.group(1).strip("()") if from_match else None,
                "by": by_match.group(1).strip("()") if by_match else None,
                "date": parsed_date.isoformat() if parsed_date else None,
                "delay_s": None,
                "ip": ip_match.group(0) if ip_match else None,
            }
        )
    for index in range(len(hops) - 1):
        current, previous = dates[index], dates[index + 1]
        if current is not None and previous is not None:
            hops[index]["delay_s"] = int((current - previous).total_seconds())
    return hops


# ---------------------------------------------------------------------------
# 9. Usernames derivados do e-mail


def email_username_derivation(email: str) -> list[str]:
    """Gera usernames prováveis a partir do local-part de um e-mail.

    Divide o local-part em ``.``, ``_``, ``-`` e ``+`` e combina as partes
    (nome, sobrenome, iniciais, sem separador). Sem rede.
    """
    parsed = parse_email_address(email)
    local = parsed["local"]
    if local.startswith('"'):
        base = local.strip('"').replace("\\", "")
        parts = [base]
    else:
        base = local.split("+", 1)[0]
        parts = [part for part in re.split(r"[._\-+]", base) if part]
    if not parts:
        raise ValidationError("não foi possível derivar username do endereço")
    first, last = parts[0], parts[-1]
    candidates = [
        base,
        base.replace(".", "").replace("_", "").replace("-", ""),
        first,
        last,
        f"{first}.{last}",
        f"{first}_{last}",
        f"{first}-{last}",
        f"{first[0]}.{last}",
        f"{first}.{last[0]}",
        f"{first[0]}{last}",
        f"{first}{last[0]}",
        f"{last}.{first}",
        f"{last}{first}",
    ]
    seen: set[str] = set()
    result: list[str] = []
    for candidate in candidates:
        lowered = candidate.lower()
        if lowered and lowered not in seen:
            seen.add(lowered)
            result.append(lowered)
    return result


# ---------------------------------------------------------------------------
# 10. Gravatar


def gravatar_profile(email: str) -> dict[str, str]:
    """Hash MD5 e URLs públicas de perfil/avatar do Gravatar.

    O hash é o MD5 do endereço aparado e em minúsculas (regra pública do
    Gravatar). Não faz requisição: só monta as URLs públicas.
    """
    parsed = parse_email_address(email)
    digest = hashlib.md5(parsed["normalized"].encode("utf-8")).hexdigest()
    return {
        "hash": digest,
        "profile_url": f"https://gravatar.com/{digest}",
        "avatar_url": f"https://www.gravatar.com/avatar/{digest}",
    }
