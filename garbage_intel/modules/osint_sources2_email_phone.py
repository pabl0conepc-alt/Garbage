"""Conectores OSINT de e-mail e telefone (área 19.14 da expansão OSINT).

Cobre verificação de e-mail (Verifalia, ZeroBounce, QuickEmailVerification,
Abstract API, MailboxValidator e Bouncer) e validação de telefone
(Abstract API). Amplia a área 3 do projeto, que já tinha Hunter, EmailRep,
Veriphone e NumVerify.

Limitação LGPD: verificação de e-mail e de telefone só deve ser feita
sobre endereços e números que o operador já possui e tem finalidade
legítima para verificar (por exemplo, validar um cadastro recebido ou
higienizar uma lista própria). Nada de enumeração de endereços, nada de
adivinhar e-mails de terceiros e nada de busca de dados de pessoas: o
``zerobounce_guess_format`` só sugere o formato de e-mail de um domínio
quando o operador já conhece o nome e o domínio. Não use estas funções
para descobrir contatos de terceiros nem para alimentar prospecção em
massa. Nenhuma função aqui acessa contas ou serviços autenticados além
da chave de API do próprio operador; chaves e credenciais vêm sempre de
variáveis de ambiente, nunca fixas no código.

Regras de retorno: toda função pública devolve um ``dict`` com ``source``
e ``ok``. Erros remotos (HTTP 429/403/404, JSON inválido, timeout) não
levantam exceção: devolvem ``{"source": ..., "ok": False, "error": ...}``,
com ``rate_limited`` e ``retry_after`` quando o servidor sinaliza limite
de taxa. Entrada local inválida (e-mail malformado, telefone fora do
formato, domínio inválido, limite fora do intervalo) levanta
``ValidationError``.

Endpoints: host e caminho de cada fonte foram confirmados na documentação
pública de cada fornecedor em 2026-12-07 (Verifalia ``POST /v2.5/email-
validations`` com Basic Auth; ZeroBounce ``GET /v2/validate`` e
``GET /v2/getcredits``; QuickEmailVerification ``GET /v1/verify``;
Abstract ``GET /v1/`` nos hosts de e-mail e de telefone; MailboxValidator
``GET /v1/validation/single``; Bouncer ``GET /v1.1/email/verify`` e
``GET /v1.1/credits``). Duas ressalvas: a documentação atual da Verifalia
mostra a versão v2.7 da API, mas a v2.5 usada aqui é uma versão
documentada e estável do mesmo recurso; e o caminho
``/v2/guessformat`` do ZeroBounce segue a documentação v2 do Domain
Search (``guessFormat``) e não foi confirmado byte a byte — se o
fornecedor mudar o caminho, a função devolve ``ok: False`` com o HTTP
recebido em vez de levantar exceção.
"""

from __future__ import annotations

import base64
import json
import os
import re
from typing import Any, Callable
from urllib.parse import quote

from .. import net
from ..errors import ValidationError
from ..net import FetchResult, NetworkError

FETCH: Callable[..., FetchResult] = net.fetch

__all__ = [
    # Verifalia
    "verifalia_verify_email",
    "verifalia_job_status",
    # ZeroBounce
    "zerobounce_validate",
    "zerobounce_credits",
    "zerobounce_guess_format",
    # QuickEmailVerification
    "quickemailverification_verify",
    # Abstract API (e-mail)
    "abstract_email_validate",
    # MailboxValidator
    "mailboxvalidator_validate",
    # Bouncer
    "bouncer_verify_email",
    "bouncer_credits",
    # Abstract API (telefone)
    "abstract_phone_validate",
]

SOURCES: dict[str, dict[str, Any]] = {
    "verifalia": {
        "name": "Verifalia",
        "url": "https://verifalia.com",
        "needs_key": True,
        "free_tier": "25 créditos/dia grátis, p/ sempre",
        "functions": ["verifalia_verify_email", "verifalia_job_status"],
    },
    "zerobounce": {
        "name": "ZeroBounce",
        "url": "https://zerobounce.net",
        "needs_key": True,
        "free_tier": "100 verificações/mês grátis",
        "functions": [
            "zerobounce_validate",
            "zerobounce_credits",
            "zerobounce_guess_format",
        ],
    },
    "quickemailverification": {
        "name": "QuickEmailVerification",
        "url": "https://quickemailverification.com",
        "needs_key": True,
        "free_tier": "100 créditos/dia grátis (~3k/mês)",
        "functions": ["quickemailverification_verify"],
    },
    "abstract_email": {
        "name": "Abstract API (e-mail)",
        "url": "https://abstractapi.com",
        "needs_key": True,
        "free_tier": "100 req/mês grátis, uso não comercial",
        "functions": ["abstract_email_validate"],
    },
    "mailboxvalidator": {
        "name": "MailboxValidator",
        "url": "https://mailboxvalidator.com",
        "needs_key": True,
        "free_tier": "300 consultas/mês grátis",
        "functions": ["mailboxvalidator_validate"],
    },
    "bouncer": {
        "name": "Bouncer",
        "url": "https://usebouncer.com",
        "needs_key": True,
        "free_tier": "100 créditos grátis",
        "functions": ["bouncer_verify_email", "bouncer_credits"],
    },
    "abstract_phone": {
        "name": "Abstract API (telefone)",
        "url": "https://abstractapi.com",
        "needs_key": True,
        "free_tier": "free tier, chave grátis",
        "functions": ["abstract_phone_validate"],
    },
}

# Todas as 7 fontes da seção 19.14 foram ligadas; nenhuma ficou de fora.
NOT_LINKED: dict[str, str] = {}

# ---------------------------------------------------------------------------
# Constantes de rede / hosts
# ---------------------------------------------------------------------------

_VERIFALIA_API = "https://api.verifalia.com/v2.5"
_VERIFALIA_HOST = ("api.verifalia.com",)
_ZEROBOUNCE_API = "https://api.zerobounce.net/v2"
_ZEROBOUNCE_HOST = ("api.zerobounce.net",)
_QEV_API = "https://api.quickemailverification.com/v1"
_QEV_HOST = ("api.quickemailverification.com",)
_ABSTRACT_EMAIL_API = "https://emailvalidation.abstractapi.com/v1"
_ABSTRACT_EMAIL_HOST = ("emailvalidation.abstractapi.com",)
_MAILBOXVALIDATOR_API = "https://api.mailboxvalidator.com/v1"
_MAILBOXVALIDATOR_HOST = ("api.mailboxvalidator.com",)
_BOUNCER_API = "https://api.usebouncer.com/v1.1"
_BOUNCER_HOST = ("api.usebouncer.com",)
_ABSTRACT_PHONE_API = "https://phonevalidation.abstractapi.com/v1"
_ABSTRACT_PHONE_HOST = ("phonevalidation.abstractapi.com",)

_EMAIL_RE = re.compile(r"\A[^@\s]+@[^@\s]+\.[^@\s]+\Z")
_DOMAIN_RE = re.compile(r"\A(?:[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,}\Z")
_COUNTRY_RE = re.compile(r"\A[A-Za-z]{2}\Z")
_PHONE_RE = re.compile(r"\A\+?[\d\s\-().]{7,20}\Z")
_VERIFALIA_QUALITIES = {"standard", "high", "extreme"}
_ZEROBOUNCE_STATUSES = {"valid", "invalid", "catch-all", "unknown",
                        "spamtrap", "abuse", "do_not_mail"}

# ---------------------------------------------------------------------------
# Auxiliares de entrada e de HTTP
# ---------------------------------------------------------------------------

def _require_text(value: Any, name: str) -> str:
    """Exige texto não vazio; levanta ``ValidationError`` caso contrário."""
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"{name} deve ser um texto não vazio")
    return value.strip()


def _require_email(value: Any, name: str = "email") -> str:
    """Exige e-mail com formato válido; levanta ``ValidationError``."""
    email = _require_text(value, name)
    if not _EMAIL_RE.match(email):
        raise ValidationError(f"e-mail inválido: {email}")
    return email


def _require_domain(value: Any, name: str = "domain") -> str:
    """Exige domínio válido; levanta ``ValidationError`` caso contrário."""
    domain = _require_text(value, name).lower()
    if not _DOMAIN_RE.match(domain):
        raise ValidationError(f"domínio inválido: {domain}")
    return domain


def _require_phone(value: Any, name: str = "phone") -> str:
    """Exige telefone com 7 a 15 dígitos (E.164 ou nacional); levanta ``ValidationError``."""
    phone = _require_text(value, name)
    if not _PHONE_RE.match(phone):
        raise ValidationError(f"telefone inválido: {phone}")
    digits = re.sub(r"\D", "", phone)
    if not 7 <= len(digits) <= 15:
        raise ValidationError(f"telefone inválido: {phone}")
    return phone


def _require_limit(limit: Any, name: str = "limit", low: int = 1, high: int = 100) -> int:
    """Exige inteiro dentro do intervalo; levanta ``ValidationError``."""
    if isinstance(limit, bool) or not isinstance(limit, int) or not low <= limit <= high:
        raise ValidationError(f"{name} deve ser um inteiro entre {low} e {high}")
    return limit


def _api_key(env_name: str) -> str | None:
    """Lê chave de API do ambiente; ``None`` quando ausente."""
    key = os.environ.get(env_name)
    return key.strip() if key and key.strip() else None


def _header(headers: dict[str, str], name: str) -> str | None:
    """Busca cabeçalho sem diferenciar maiúsculas/minúsculas."""
    lowered = name.lower()
    for key, value in headers.items():
        if key.lower() == lowered:
            return value
    return None


def _rate_info(result: FetchResult) -> dict[str, Any]:
    """Extrai informações de rate limit dos cabeçalhos da resposta."""
    remaining = _header(result.headers, "x-ratelimit-remaining")
    reset = _header(result.headers, "x-ratelimit-reset")
    retry_after = _header(result.headers, "retry-after")
    return {
        "remaining": remaining,
        "reset": reset,
        "retry_after": retry_after,
        "credits_remaining": _header(result.headers, "x-qev-remaining-credits"),
    }


def _ok(source: str, rate: dict[str, Any] | None = None, **data: Any) -> dict[str, Any]:
    """Monta retorno de sucesso: ``source`` + ``ok`` + dados + rate limit."""
    out: dict[str, Any] = {"source": source, "ok": True}
    out.update(data)
    out["rate_limit"] = rate or {"remaining": None, "reset": None,
                                 "retry_after": None, "credits_remaining": None}
    return out


def _fail(source: str, error: str, rate: dict[str, Any] | None = None,
          status: int | None = None, rate_limited: bool = False,
          retry_after: str | None = None) -> dict[str, Any]:
    """Monta retorno de erro remoto: ``ok`` falso, sem levantar exceção."""
    out: dict[str, Any] = {"source": source, "ok": False, "error": error}
    if status is not None:
        out["status"] = status
    out["rate_limited"] = rate_limited
    out["retry_after"] = retry_after
    out["rate_limit"] = rate or {"remaining": None, "reset": None,
                                 "retry_after": retry_after,
                                 "credits_remaining": None}
    return out


def _fetch_json(
    source: str,
    url: str,
    hosts: tuple[str, ...],
    headers: dict[str, str] | None = None,
    method: str = "GET",
    body: bytes | None = None,
) -> tuple[Any | None, dict[str, Any] | None]:
    """GET/POST JSON via FETCH; erro remoto vira dict, nunca exceção.

    Retorna ``(dados, None)`` no sucesso ou ``(None, erro_dict)`` na falha.
    HTTP 404 devolve ``(None, None)`` com marcador: o chamador decide se
    404 significa "não encontrado" (``found: False``) ou erro.
    """
    request_headers = {"Accept": "application/json"}
    if headers:
        request_headers.update(headers)
    try:
        result = FETCH(
            url,
            method=method,
            headers=request_headers,
            body=body,
            allowed_hosts=hosts,
            timeout=20.0,
        )
    except (NetworkError, ValueError) as exc:
        return None, _fail(source, f"falha de rede ao consultar {source}: {exc}")
    rate = _rate_info(result)
    retry_after = _header(result.headers, "retry-after")
    if result.status == 404:
        return None, {"_not_found": True, "rate_limit": rate}
    if result.status == 429:
        return None, _fail(
            source,
            f"{source} limitou a requisição (HTTP 429); tente novamente após o intervalo informado",
            rate=rate, status=429, rate_limited=True, retry_after=retry_after,
        )
    if result.status in (401, 403):
        return None, _fail(
            source, f"{source} recusou a requisição (HTTP {result.status}); verifique a chave de API",
            rate=rate, status=result.status,
        )
    if result.status >= 400:
        return None, _fail(
            source, f"{source} respondeu HTTP {result.status}",
            rate=rate, status=result.status,
        )
    try:
        return json.loads(result.body.decode("utf-8")), None
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None, _fail(source, f"{source} retornou JSON inválido", rate=rate)


def _missing_key(source: str, env_name: str) -> dict[str, Any]:
    """Retorno de erro quando a chave de API não está configurada."""
    return _fail(
        source,
        f"chave de API não configurada: defina a variável de ambiente {env_name}",
    )


def _as_int(value: Any) -> int | None:
    """Converte int/str numérico para int; ``None`` quando impossível."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        try:
            return int(value)
        except ValueError:
            return None
    return None


def _as_float(value: Any) -> float | None:
    """Converte int/float/str numérico para float; ``None`` quando impossível."""
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        try:
            return float(value)
        except ValueError:
            return None
    return None


def _as_bool(value: Any) -> bool | None:
    """Converte bool ou string (``True``/``False``/``true``/``false``) para bool."""
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered in ("true", "1", "yes"):
            return True
        if lowered in ("false", "0", "no"):
            return False
    return None


def _nested_bool(data: Any, key: str) -> bool | None:
    """Extrai ``{"value": bool}`` (formato Abstract API) ou bool direto."""
    if not isinstance(data, dict):
        return None
    nested = data.get(key)
    if isinstance(nested, dict):
        return _as_bool(nested.get("value"))
    return _as_bool(nested)


def _error_field(data: Any) -> str | None:
    """Extrai mensagem de erro embutida no JSON (``error`` str ou dict)."""
    if not isinstance(data, dict):
        return None
    error = data.get("error")
    if isinstance(error, str) and error.strip():
        return error
    if isinstance(error, dict):
        message = error.get("message") or error.get("text")
        if isinstance(message, str) and message.strip():
            return message
    return None


# ---------------------------------------------------------------------------
# Verifalia (verificação de e-mail por job assíncrono)
# ---------------------------------------------------------------------------

def _verifalia_auth() -> dict[str, str] | None:
    """Cabeçalho Basic Auth da Verifalia; ``None`` quando sem credenciais."""
    username = _api_key("VERIFALIA_USERNAME")
    password = os.environ.get("VERIFALIA_PASSWORD")
    password = password.strip() if password and password.strip() else None
    if username is None and password is None:
        return None
    token = base64.b64encode(f"{username or ''}:{password or ''}".encode("utf-8")).decode("ascii")
    return {"Authorization": f"Basic {token}"}


def _verifalia_missing() -> dict[str, Any]:
    """Retorno de erro quando as credenciais Verifalia não estão configuradas."""
    return _fail(
        "verifalia",
        "credenciais não configuradas: defina as variáveis de ambiente "
        "VERIFALIA_USERNAME e VERIFALIA_PASSWORD",
    )


def _parse_verifalia_job(data: dict[str, Any], rate: dict[str, Any] | None) -> dict[str, Any]:
    """Converte um job da Verifalia (completo ou em andamento) em dict de retorno."""
    job_id = data.get("id")
    status = data.get("status")
    completed = status == "Completed"
    entries = data.get("entries")
    entry = entries[0] if isinstance(entries, list) and entries and isinstance(entries[0], dict) else {}
    classification = entry.get("classification")
    overview = data.get("overview") or {}
    out = _ok(
        "verifalia",
        rate=rate,
        job_id=job_id,
        job_status=status,
        completed=completed,
        email=entry.get("inputData"),
        classification=classification,
        deliverable=classification == "Deliverable",
        entry_status=entry.get("status"),
        is_disposable_email=_as_bool(entry.get("isDisposableEmailAddress")),
        is_role_account=_as_bool(entry.get("isRoleAccount")),
        is_free_email=_as_bool(entry.get("isFreeEmailAddress")),
        is_catch_all=_as_bool(entry.get("isCatchAll")),
        overview=overview if isinstance(overview, dict) else {},
    )
    return out


def verifalia_verify_email(email: str, quality: str = "standard") -> dict[str, Any]:
    """Verifica um e-mail na Verifalia (sintaxe, MX, SMTP, catch-all).

    A API é assíncrona por job: a chamada aguarda até 15 s pela conclusão
    (``waitTime``) e, se o job ainda estiver em andamento, devolve
    ``completed: False`` com o ``job_id`` — consulte depois com
    :func:`verifalia_job_status`. ``quality`` aceita ``standard`` (1
    crédito), ``high`` (2) ou ``extreme`` (4). Autenticação por Basic Auth
    com ``VERIFALIA_USERNAME`` e ``VERIFALIA_PASSWORD``. Levanta
    ``ValidationError`` para e-mail inválido ou qualidade desconhecida.
    """
    address = _require_email(email)
    level = _require_text(quality, "quality").lower()
    if level not in _VERIFALIA_QUALITIES:
        raise ValidationError(
            f"quality inválida: {quality} "
            f"(opções: {', '.join(sorted(_VERIFALIA_QUALITIES))})"
        )
    headers = _verifalia_auth()
    if headers is None:
        return _verifalia_missing()
    payload = json.dumps({
        "entries": [{"inputData": address}],
        "quality": level.capitalize(),
    }).encode("utf-8")
    data, err = _fetch_json(
        "verifalia",
        f"{_VERIFALIA_API}/email-validations?waitTime=15000",
        _VERIFALIA_HOST,
        headers={**headers, "Content-Type": "application/json"},
        method="POST",
        body=payload,
    )
    if err is not None:
        if err.get("_not_found"):
            return _fail("verifalia", "recurso não encontrado na Verifalia (HTTP 404)",
                         rate=err.get("rate_limit"))
        return err
    if not isinstance(data, dict):
        return _fail("verifalia", "resposta inesperada da Verifalia")
    problem = _error_field(data)
    if problem is not None:
        return _fail("verifalia", f"Verifalia respondeu: {problem}")
    return _parse_verifalia_job(data, None)


def verifalia_job_status(job_id: str) -> dict[str, Any]:
    """Consulta o resultado de um job de verificação da Verifalia.

    Recebe o ``job_id`` devolvido por :func:`verifalia_verify_email`
    quando o job ainda estava em andamento. Levanta ``ValidationError``
    para ``job_id`` vazio.
    """
    value = _require_text(job_id, "job_id")
    headers = _verifalia_auth()
    if headers is None:
        return _verifalia_missing()
    data, err = _fetch_json(
        "verifalia",
        f"{_VERIFALIA_API}/email-validations/{quote(value, safe='')}",
        _VERIFALIA_HOST,
        headers=headers,
    )
    if err is not None:
        if err.get("_not_found"):
            return _ok("verifalia", job_id=value, found=False, completed=False)
        return err
    if not isinstance(data, dict):
        return _fail("verifalia", "resposta inesperada da Verifalia")
    return _parse_verifalia_job(data, None)


# ---------------------------------------------------------------------------
# ZeroBounce (verificação de e-mail, créditos e busca de formato)
# ---------------------------------------------------------------------------

def zerobounce_validate(email: str, ip_address: str | None = None) -> dict[str, Any]:
    """Valida um e-mail no ZeroBounce (status, sub-status, MX, descartável).

    ``status`` pode ser ``valid``, ``invalid``, ``catch-all``, ``unknown``,
    ``spamtrap``, ``abuse`` ou ``do_not_mail``. ``ip_address`` é opcional
    (IP de origem do cadastro, quando conhecido). Chave em
    ``ZEROBOUNCE_API_KEY``. Levanta ``ValidationError`` para e-mail inválido.
    """
    address = _require_email(email)
    key = _api_key("ZEROBOUNCE_API_KEY")
    if key is None:
        return _missing_key("zerobounce", "ZEROBOUNCE_API_KEY")
    url = (f"{_ZEROBOUNCE_API}/validate?api_key={quote(key)}"
           f"&email={quote(address)}")
    if ip_address is not None:
        url += f"&ip_address={quote(_require_text(ip_address, 'ip_address'))}"
    data, err = _fetch_json("zerobounce", url, _ZEROBOUNCE_HOST)
    if err is not None:
        if err.get("_not_found"):
            return _fail("zerobounce", "recurso não encontrado no ZeroBounce (HTTP 404)",
                         rate=err.get("rate_limit"))
        return err
    if not isinstance(data, dict):
        return _fail("zerobounce", "resposta inesperada do ZeroBounce")
    problem = _error_field(data)
    if problem is not None:
        return _fail("zerobounce", f"ZeroBounce respondeu: {problem}")
    status = data.get("status")
    if not isinstance(status, str) or status not in _ZEROBOUNCE_STATUSES:
        return _fail("zerobounce", "resposta inesperada do ZeroBounce")
    return _ok(
        "zerobounce",
        email=data.get("address") or address,
        status=status,
        deliverable=status == "valid",
        sub_status=data.get("sub_status"),
        free_email=_as_bool(data.get("free_email")),
        did_you_mean=data.get("did_you_mean"),
        account=data.get("account"),
        domain=data.get("domain"),
        domain_age_days=_as_int(data.get("domain_age_days")),
        smtp_provider=data.get("smtp_provider"),
        mx_found=_as_bool(data.get("mx_found")),
        mx_record=data.get("mx_record"),
        firstname=data.get("firstname"),
        lastname=data.get("lastname"),
        gender=data.get("gender"),
        country=data.get("country"),
        region=data.get("region"),
        city=data.get("city"),
        zipcode=data.get("zipcode"),
        processed_at=data.get("processed_at"),
    )


def zerobounce_credits() -> dict[str, Any]:
    """Saldo de créditos do ZeroBounce (não consome crédito).

    Chave em ``ZEROBOUNCE_API_KEY``.
    """
    key = _api_key("ZEROBOUNCE_API_KEY")
    if key is None:
        return _missing_key("zerobounce", "ZEROBOUNCE_API_KEY")
    data, err = _fetch_json(
        "zerobounce", f"{_ZEROBOUNCE_API}/getcredits?api_key={quote(key)}",
        _ZEROBOUNCE_HOST,
    )
    if err is not None:
        if err.get("_not_found"):
            return _fail("zerobounce", "recurso não encontrado no ZeroBounce (HTTP 404)",
                         rate=err.get("rate_limit"))
        return err
    if not isinstance(data, dict):
        return _fail("zerobounce", "resposta inesperada do ZeroBounce")
    problem = _error_field(data)
    if problem is not None:
        return _fail("zerobounce", f"ZeroBounce respondeu: {problem}")
    credits = _as_int(data.get("Credits"))
    if credits is None:
        return _fail("zerobounce", "resposta inesperada do ZeroBounce")
    return _ok("zerobounce", credits=credits)


def zerobounce_guess_format(domain: str, first_name: str | None = None,
                            middle_name: str | None = None,
                            last_name: str | None = None) -> dict[str, Any]:
    """Sugere o formato de e-mail de um domínio (Domain Search / Email Finder).

    Dado um domínio e um nome já conhecido pelo operador, devolve o e-mail
    provável e o formato usado pelo domínio (ex.: ``first.last``). Use só
    com nome e domínio que o operador já possui e tem finalidade legítima
    para verificar — não é busca de contatos de terceiros. Caminho
    ``/v2/guessformat`` conforme a documentação v2 do Domain Search
    (``guessFormat``); não confirmado byte a byte. Chave em
    ``ZEROBOUNCE_API_KEY``. Levanta ``ValidationError`` para domínio inválido.
    """
    value = _require_domain(domain)
    key = _api_key("ZEROBOUNCE_API_KEY")
    if key is None:
        return _missing_key("zerobounce", "ZEROBOUNCE_API_KEY")
    url = (f"{_ZEROBOUNCE_API}/guessformat?api_key={quote(key)}"
           f"&domain={quote(value)}")
    if first_name is not None:
        url += f"&first_name={quote(_require_text(first_name, 'first_name'))}"
    if middle_name is not None:
        url += f"&middle_name={quote(_require_text(middle_name, 'middle_name'))}"
    if last_name is not None:
        url += f"&last_name={quote(_require_text(last_name, 'last_name'))}"
    data, err = _fetch_json("zerobounce", url, _ZEROBOUNCE_HOST)
    if err is not None:
        if err.get("_not_found"):
            return _fail("zerobounce", "recurso não encontrado no ZeroBounce (HTTP 404)",
                         rate=err.get("rate_limit"))
        return err
    if not isinstance(data, dict):
        return _fail("zerobounce", "resposta inesperada do ZeroBounce")
    problem = _error_field(data)
    if problem is not None:
        return _fail("zerobounce", f"ZeroBounce respondeu: {problem}")
    return _ok(
        "zerobounce",
        domain=data.get("domain") or value,
        email=data.get("email"),
        format=data.get("format"),
        status=data.get("status"),
        did_you_mean=data.get("did_you_mean"),
        other_domain_formats=data.get("other_domain_formats"),
    )


# ---------------------------------------------------------------------------
# QuickEmailVerification (verificação de e-mail em tempo real)
# ---------------------------------------------------------------------------

def quickemailverification_verify(email: str) -> dict[str, Any]:
    """Verifica um e-mail no QuickEmailVerification (tempo real).

    Retorna o veredito (``valid``/``invalid``/``unknown``), o motivo e os
    sinais (descartável, catch-all, função, gratuito). Os créditos
    restantes vêm no cabeçalho ``X-QEV-Remaining-Credits`` da resposta
    HTTP (não incluído no dict de retorno). Chave em
    ``QUICKEMAILVERIFICATION_API_KEY``. Levanta ``ValidationError`` para
    e-mail inválido.
    """
    address = _require_email(email)
    key = _api_key("QUICKEMAILVERIFICATION_API_KEY")
    if key is None:
        return _missing_key("quickemailverification", "QUICKEMAILVERIFICATION_API_KEY")
    url = (f"{_QEV_API}/verify?email={quote(address)}"
           f"&apikey={quote(key)}")
    data, err = _fetch_json("quickemailverification", url, _QEV_HOST)
    if err is not None:
        if err.get("_not_found"):
            return _fail("quickemailverification",
                         "recurso não encontrado no QuickEmailVerification (HTTP 404)",
                         rate=err.get("rate_limit"))
        return err
    if not isinstance(data, dict):
        return _fail("quickemailverification", "resposta inesperada do QuickEmailVerification")
    problem = _error_field(data)
    if problem is not None:
        return _fail("quickemailverification", f"QuickEmailVerification respondeu: {problem}")
    result = data.get("result")
    if not isinstance(result, str) or result not in ("valid", "invalid", "unknown"):
        return _fail("quickemailverification", "resposta inesperada do QuickEmailVerification")
    out = _ok(
        "quickemailverification",
        email=address,
        result=result,
        deliverable=result == "valid",
        reason=data.get("reason"),
        disposable=_as_bool(data.get("disposable")),
        accept_all=_as_bool(data.get("accept_all")),
        role=_as_bool(data.get("role")),
        free=_as_bool(data.get("free")),
        safe_to_send=_as_bool(data.get("safe_to_send")),
        did_you_mean=data.get("did_you_mean"),
    )
    return out


# ---------------------------------------------------------------------------
# Abstract API (e-mail)
# ---------------------------------------------------------------------------

def abstract_email_validate(email: str) -> dict[str, Any]:
    """Valida um e-mail na Abstract API (sintaxe, MX, SMTP, descartável).

    Retorna entregabilidade (``DELIVERABLE``/``UNDELIVERABLE``/``RISKY``/
    ``UNKNOWN``), score de qualidade e os sinais de formato, MX, SMTP,
    descartável, função e catch-all. Chave em ``ABSTRACT_EMAIL_API_KEY``
    (cada produto Abstract tem chave própria). Levanta ``ValidationError``
    para e-mail inválido.
    """
    address = _require_email(email)
    key = _api_key("ABSTRACT_EMAIL_API_KEY")
    if key is None:
        return _missing_key("abstract_email", "ABSTRACT_EMAIL_API_KEY")
    url = (f"{_ABSTRACT_EMAIL_API}/?api_key={quote(key)}"
           f"&email={quote(address)}")
    data, err = _fetch_json("abstract_email", url, _ABSTRACT_EMAIL_HOST)
    if err is not None:
        if err.get("_not_found"):
            return _fail("abstract_email", "recurso não encontrado na Abstract API (HTTP 404)",
                         rate=err.get("rate_limit"))
        return err
    if not isinstance(data, dict):
        return _fail("abstract_email", "resposta inesperada da Abstract API")
    problem = _error_field(data)
    if problem is not None:
        return _fail("abstract_email", f"Abstract API respondeu: {problem}")
    return _ok(
        "abstract_email",
        email=data.get("email") or address,
        autocorrect=data.get("autocorrect"),
        deliverability=data.get("deliverability"),
        quality_score=_as_float(data.get("quality_score")),
        is_valid_format=_nested_bool(data, "is_valid_format"),
        is_free_email=_nested_bool(data, "is_free_email"),
        is_disposable_email=_nested_bool(data, "is_disposable_email"),
        is_role_email=_nested_bool(data, "is_role_email"),
        is_catchall_email=_nested_bool(data, "is_catchall_email"),
        is_mx_found=_nested_bool(data, "is_mx_found"),
        is_smtp_valid=_nested_bool(data, "is_smtp_valid"),
    )


# ---------------------------------------------------------------------------
# MailboxValidator (validação de e-mail com score)
# ---------------------------------------------------------------------------

def mailboxvalidator_validate(email: str) -> dict[str, Any]:
    """Valida um e-mail no MailboxValidator (sintaxe, MX, SMTP, score).

    Retorna o score de qualidade (0 a 1), o status e os sinais (domínio,
    MX, SMTP, descartável, função, gratuito, catch-all, alto risco).
    Os booleanos da API vêm como strings ``"True"``/``"False"`` e são
    convertidos aqui. Chave em ``MAILBOXVALIDATOR_API_KEY``. Levanta
    ``ValidationError`` para e-mail inválido.
    """
    address = _require_email(email)
    key = _api_key("MAILBOXVALIDATOR_API_KEY")
    if key is None:
        return _missing_key("mailboxvalidator", "MAILBOXVALIDATOR_API_KEY")
    url = (f"{_MAILBOXVALIDATOR_API}/validation/single?email={quote(address)}"
           f"&key={quote(key)}&format=json")
    data, err = _fetch_json("mailboxvalidator", url, _MAILBOXVALIDATOR_HOST)
    if err is not None:
        if err.get("_not_found"):
            return _fail("mailboxvalidator",
                         "recurso não encontrado no MailboxValidator (HTTP 404)",
                         rate=err.get("rate_limit"))
        return err
    if not isinstance(data, dict):
        return _fail("mailboxvalidator", "resposta inesperada do MailboxValidator")
    error_code = data.get("error_code")
    if error_code is not None and str(error_code) not in ("0", "00"):
        message = data.get("error_message") or f"código de erro {error_code}"
        return _fail("mailboxvalidator", f"MailboxValidator respondeu: {message}")
    return _ok(
        "mailboxvalidator",
        email=data.get("email_address") or address,
        domain=data.get("domain"),
        status=data.get("status"),
        score=_as_float(data.get("mailboxvalidator_score")),
        is_verified=_as_bool(data.get("is_verified")),
        is_syntax=_as_bool(data.get("is_syntax")),
        is_domain=_as_bool(data.get("is_domain")),
        is_mx_found=_as_bool(data.get("mx_found")),
        is_smtp_valid=_as_bool(data.get("smtp_check")),
        is_disposable=_as_bool(data.get("is_disposable")),
        is_role=_as_bool(data.get("is_role")),
        is_free=_as_bool(data.get("is_free")),
        is_catchall=_as_bool(data.get("is_catchall")),
        is_high_risk=_as_bool(data.get("is_high_risk")),
        is_server_down=_as_bool(data.get("is_server_down")),
        is_greylisted=_as_bool(data.get("is_greylisted")),
        credits_available=_as_int(data.get("credits_available")),
    )


# ---------------------------------------------------------------------------
# Bouncer (verificação de e-mail em tempo real)
# ---------------------------------------------------------------------------

def bouncer_verify_email(email: str, timeout: int = 10) -> dict[str, Any]:
    """Verifica um e-mail no Bouncer (sintaxe, domínio, SMTP, em tempo real).

    ``status`` pode ser ``deliverable``, ``risky``, ``undeliverable`` ou
    ``unknown``. ``timeout`` é o máximo de segundos aguardados (1..30,
    padrão 10). A chave vai no cabeçalho ``x-api-key`` (``BOUNCER_API_KEY``).
    Levanta ``ValidationError`` para e-mail inválido ou timeout fora de 1..30.
    """
    address = _require_email(email)
    timeout = _require_limit(timeout, name="timeout", low=1, high=30)
    key = _api_key("BOUNCER_API_KEY")
    if key is None:
        return _missing_key("bouncer", "BOUNCER_API_KEY")
    url = (f"{_BOUNCER_API}/email/verify?email={quote(address)}"
           f"&timeout={timeout}")
    data, err = _fetch_json(
        "bouncer", url, _BOUNCER_HOST, headers={"x-api-key": key},
    )
    if err is not None:
        if err.get("_not_found"):
            return _fail("bouncer", "recurso não encontrado no Bouncer (HTTP 404)",
                         rate=err.get("rate_limit"))
        return err
    if not isinstance(data, dict):
        return _fail("bouncer", "resposta inesperada do Bouncer")
    problem = _error_field(data)
    if problem is not None:
        return _fail("bouncer", f"Bouncer respondeu: {problem}")
    status = data.get("status")
    if not isinstance(status, str) or status not in ("deliverable", "risky",
                                                     "undeliverable", "unknown"):
        return _fail("bouncer", "resposta inesperada do Bouncer")
    return _ok(
        "bouncer",
        email=data.get("email") or address,
        status=status,
        deliverable=status == "deliverable",
        reason=data.get("reason"),
        domain=data.get("domain"),
        mx_record=data.get("mxRecord") or data.get("mx_record"),
        disposable=_as_bool(data.get("disposable")),
        role_account=_as_bool(data.get("roleAccount")),
        free=_as_bool(data.get("free")),
        accept_all=_as_bool(data.get("acceptAll")),
    )


def bouncer_credits() -> dict[str, Any]:
    """Saldo de créditos do Bouncer (não consome crédito).

    Chave em ``BOUNCER_API_KEY`` (cabeçalho ``x-api-key``).
    """
    key = _api_key("BOUNCER_API_KEY")
    if key is None:
        return _missing_key("bouncer", "BOUNCER_API_KEY")
    data, err = _fetch_json(
        "bouncer", f"{_BOUNCER_API}/credits", _BOUNCER_HOST,
        headers={"x-api-key": key},
    )
    if err is not None:
        if err.get("_not_found"):
            return _fail("bouncer", "recurso não encontrado no Bouncer (HTTP 404)",
                         rate=err.get("rate_limit"))
        return err
    if not isinstance(data, dict):
        return _fail("bouncer", "resposta inesperada do Bouncer")
    problem = _error_field(data)
    if problem is not None:
        return _fail("bouncer", f"Bouncer respondeu: {problem}")
    credits = _as_int(data.get("credits"))
    if credits is None:
        return _fail("bouncer", "resposta inesperada do Bouncer")
    return _ok("bouncer", credits=credits)


# ---------------------------------------------------------------------------
# Abstract API (telefone)
# ---------------------------------------------------------------------------

def abstract_phone_validate(phone: str, country: str | None = None) -> dict[str, Any]:
    """Valida um telefone na Abstract API (válido, operadora, tipo de linha).

    Aceita número em formato internacional (E.164, ex.: ``+5521999999999``)
    ou nacional; ``country`` opcional é o código ISO de 2 letras do país
    (ex.: ``BR``) para desambiguar números sem DDI. Retorna validade,
    formatos internacional e local, país, localização, tipo de linha
    (``mobile``/``landline``/``voip``...) e operadora. Chave em
    ``ABSTRACT_PHONE_API_KEY`` (cada produto Abstract tem chave própria).
    Levanta ``ValidationError`` para telefone inválido ou país fora do
    formato ISO de 2 letras.
    """
    value = _require_phone(phone)
    key = _api_key("ABSTRACT_PHONE_API_KEY")
    if key is None:
        return _missing_key("abstract_phone", "ABSTRACT_PHONE_API_KEY")
    url = (f"{_ABSTRACT_PHONE_API}/?api_key={quote(key)}"
           f"&phone={quote(value)}")
    if country is not None:
        code = _require_text(country, "country").upper()
        if not _COUNTRY_RE.match(code):
            raise ValidationError(f"country deve ser um código ISO de 2 letras: {country}")
        url += f"&country={quote(code)}"
    data, err = _fetch_json("abstract_phone", url, _ABSTRACT_PHONE_HOST)
    if err is not None:
        if err.get("_not_found"):
            return _fail("abstract_phone", "recurso não encontrado na Abstract API (HTTP 404)",
                         rate=err.get("rate_limit"))
        return err
    if not isinstance(data, dict):
        return _fail("abstract_phone", "resposta inesperada da Abstract API")
    problem = _error_field(data)
    if problem is not None:
        return _fail("abstract_phone", f"Abstract API respondeu: {problem}")
    country_info = data.get("country") if isinstance(data.get("country"), dict) else {}
    format_info = data.get("format") if isinstance(data.get("format"), dict) else {}
    return _ok(
        "abstract_phone",
        phone=data.get("phone") or value,
        valid=_as_bool(data.get("valid")),
        format_international=format_info.get("international"),
        format_local=format_info.get("local"),
        country_code=country_info.get("code"),
        country_name=country_info.get("name"),
        country_prefix=country_info.get("prefix"),
        location=data.get("location"),
        line_type=data.get("type"),
        carrier=data.get("carrier"),
    )
