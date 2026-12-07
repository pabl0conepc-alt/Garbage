"""Conectores OSINT de identidade — username, e-mail e telefone (grupos G2/G3).

Fontes ligadas aqui (10):

- WhatsMyName — username em 700+ sites, via dataset ``wmn-data.json`` (CC BY-SA)
  carregado pelo operador.
- Blackbird — username/e-mail em 600+ plataformas (open source, usa o dataset
  WhatsMyName); aqui só a lógica de checagem equivalente, sem executar a
  ferramenta externa.
- Social Analyzer — username em ~1.000 sites; checagem por lista de sites.
- Holehe — e-mail registrado em 120+ sites (testa fluxos de recuperação);
  SÓ para alvos autorizados, exige ``confirm=True`` explícito.
- Hunter — e-mails de um domínio + formato de e-mail da empresa.
- EmailRep — reputação de e-mail (spam, descartável, vazamento).
- Veriphone — validação de telefone (válido, operadora, tipo, país).
- NumVerify — validação de telefone (operadora, linha, país).
- OpenCNAM — nome do chamador (CNAM) para números dos EUA.
- MXToolbox — diagnóstico MX/SPF/DKIM/DMARC e blacklist do domínio.

Limitação LGPD: username, e-mail e telefone são dados pessoais. As funções
deste módulo só tratam valores fornecidos pelo próprio operador (ou já
públicos) e só consultam fontes públicas; nada aqui faz doxxing, nada acessa
dado restrito e nada burla autenticação. O operador é responsável por ter
base legal para tratar cada valor que passar a estas funções. Em especial,
``holehe_check`` toca endpoints de recuperação de conta de terceiros e só
deve ser usada com alvo autorizado — sem ``confirm=True`` ela recusa.

Erros remotos (HTTP 429/403/404, JSON inválido, timeout) nunca levantam
exceção: devolvem ``{"source": ..., "ok": False, "error": ...}``. Entrada
local inválida levanta ``ValidationError``. Chaves de API só via variável
de ambiente, nunca fixas no código.
"""

from __future__ import annotations

import json
import os
import re
from typing import Any, Callable
from urllib.parse import quote, urlencode, urlsplit

from .. import net
from ..errors import ValidationError
from ..net import FetchResult, NetworkError

# Indireção para os testes poderem trocar por mock sem rede ao vivo.
FETCH: Callable[..., FetchResult] = net.fetch

# O dataset oficial do WhatsMyName (CC BY-SA): lista de sites com o modelo
# de URL de checagem e os marcadores de "existe"/"não existe" por site.
WHATS_MY_NAME_DATASET_URL = (
    "https://raw.githubusercontent.com/WebBreacher/WhatsMyName/main/wmn-data.json"
)
WHATS_MY_NAME_SITE_URL = "https://whatsmyname.app/"

HUNTER_API = "https://api.hunter.io/v2"
HUNTER_HOST = ("api.hunter.io",)
EMAILREP_API = "https://emailrep.io"
EMAILREP_HOST = ("emailrep.io",)
VERIPHONE_API = "https://api.veriphone.io/v2/verify"
VERIPHONE_HOST = ("api.veriphone.io",)
NUMVERIFY_API = "http://apilayer.net/api/validate"
NUMVERIFY_HOST = ("apilayer.net",)
OPENCNAM_API = "https://api.opencnam.com/v3/phone"
OPENCNAM_HOST = ("api.opencnam.com",)
MXTOOLBOX_HOST = ("mxtoolbox.com",)

_MAX_BODY_BYTES = 2 * 1024 * 1024
_MAX_SITES = 2000

_USERNAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_DOMAIN_LABEL_RE = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
_PHONE_RE = re.compile(r"^\+?[1-9]\d{6,14}$")
_NAME_RE = re.compile(r"^[A-Za-zÀ-ÿ'’\- ]{1,64}$")

# Comandos aceitos pelo SuperTool público do MXToolbox.
MXTOOLBOX_COMMANDS = (
    "mx",
    "spf",
    "dkim",
    "dmarc",
    "blacklist",
    "dns",
    "a",
    "txt",
    "ptr",
    "smtp",
    "soa",
)

SOURCES: dict[str, dict[str, Any]] = {
    "whatsmyname": {
        "name": "WhatsMyName",
        "url": "https://whatsmyname.app/",
        "needs_key": False,
        "free_tier": "Grátis, sem chave; dataset wmn-data.json (CC BY-SA) com 700+ sites.",
        "functions": ["whatsmyname_check", "whatsmyname_dataset_url"],
    },
    "blackbird": {
        "name": "Blackbird",
        "url": "https://github.com/p1ngul1n0/blackbird",
        "needs_key": False,
        "free_tier": "Grátis (open source); lógica de checagem equivalente, sem executar a ferramenta.",
        "functions": ["blackbird_check"],
    },
    "social-analyzer": {
        "name": "Social Analyzer",
        "url": "https://github.com/qeeqbox/social-analyzer",
        "needs_key": False,
        "free_tier": "Grátis (open source); checagem por lista de sites (~1.000 sites).",
        "functions": ["social_analyzer_check"],
    },
    "holehe": {
        "name": "Holehe",
        "url": "https://github.com/megadose/holehe",
        "needs_key": False,
        "free_tier": "Grátis (open source); SÓ para alvos autorizados (exige confirm=True).",
        "functions": ["holehe_check"],
    },
    "hunter": {
        "name": "Hunter",
        "url": "https://hunter.io",
        "needs_key": True,
        "free_tier": "Plano grátis com limite mensal pequeno; chave em HUNTER_API_KEY.",
        "functions": ["hunter_domain_search", "hunter_email_finder"],
    },
    "emailrep": {
        "name": "EmailRep",
        "url": "https://emailrep.io",
        "needs_key": True,
        "free_tier": "Chave grátis com limite diário; chave em EMAILREP_API_KEY.",
        "functions": ["emailrep_check"],
    },
    "veriphone": {
        "name": "Veriphone",
        "url": "https://veriphone.io",
        "needs_key": True,
        "free_tier": "1.000 req/mês grátis; chave em VERIPHONE_API_KEY.",
        "functions": ["veriphone_verify"],
    },
    "numverify": {
        "name": "NumVerify",
        "url": "https://numverify.com",
        "needs_key": True,
        "free_tier": "100 req/mês grátis (só HTTP no plano grátis); chave em NUMVERIFY_API_KEY.",
        "functions": ["numverify_validate"],
    },
    "opencnam": {
        "name": "OpenCNAM",
        "url": "https://www.opencnam.com",
        "needs_key": True,
        "free_tier": "15 consultas grátis; chave em OPENCNAM_API_KEY.",
        "functions": ["opencnam_lookup"],
    },
    "mxtoolbox": {
        "name": "MXToolbox",
        "url": "https://mxtoolbox.com",
        "needs_key": False,
        "free_tier": "Consultas grátis na web (monitoramento pago); sem chave.",
        "functions": ["mxtoolbox_check", "mxtoolbox_supertool_url"],
    },
}

__all__ = [
    "SOURCES",
    "whatsmyname_check",
    "whatsmyname_dataset_url",
    "blackbird_check",
    "social_analyzer_check",
    "holehe_check",
    "hunter_domain_search",
    "hunter_email_finder",
    "emailrep_check",
    "veriphone_verify",
    "numverify_validate",
    "opencnam_lookup",
    "mxtoolbox_check",
    "mxtoolbox_supertool_url",
]


# ---------------------------------------------------------------------------
# Validação de entrada (local: levanta ValidationError)


def _validate_username(username: str) -> str:
    """Valida e normaliza um username; levanta ValidationError se inválido."""
    if not isinstance(username, str):
        raise ValidationError("username deve ser uma string")
    value = username.strip().lstrip("@")
    if not value:
        raise ValidationError("username vazio")
    if not _USERNAME_RE.match(value):
        raise ValidationError(
            "username inválido: use só letras, dígitos, ponto, hífen e "
            "sublinhado (até 64 caracteres)"
        )
    return value


def _validate_email(email: str) -> str:
    """Valida um e-mail; devolve minúsculo e aparado."""
    if not isinstance(email, str) or not email.strip():
        raise ValidationError("e-mail vazio")
    value = email.strip().lower()
    if len(value) > 254 or not _EMAIL_RE.match(value):
        raise ValidationError(f"e-mail inválido: {email!r}")
    return value


def _validate_domain(domain: str) -> str:
    """Normaliza e valida um domínio; devolve minúsculo sem ponto final."""
    if not isinstance(domain, str) or not domain:
        raise ValidationError("domínio vazio ou inválido")
    clean = domain.strip().rstrip(".").lower()
    if not clean or len(clean) > 253:
        raise ValidationError(f"domínio inválido: {domain!r}")
    labels = clean.split(".")
    if len(labels) < 2 or not _DOMAIN_LABEL_RE.fullmatch(labels[-1]) or not labels[-1].isalpha():
        raise ValidationError(f"domínio inválido: {domain!r}")
    if any(not _DOMAIN_LABEL_RE.fullmatch(label) for label in labels):
        raise ValidationError(f"domínio inválido: {domain!r}")
    return clean


def _validate_phone(phone: str) -> str:
    """Valida um telefone em formato internacional (E.164).

    Aceita espaços, hífens e parênteses como separadores; devolve só
    dígitos com ``+`` opcional na frente.
    """
    if not isinstance(phone, str) or not phone.strip():
        raise ValidationError("telefone vazio")
    clean = re.sub(r"[\s\-().]", "", phone.strip())
    if not _PHONE_RE.match(clean):
        raise ValidationError(
            "telefone inválido: use o formato internacional, ex.: +5511999999999"
        )
    return clean


def _validate_us_phone(phone: str) -> str:
    """Valida um telefone dos EUA (10 dígitos, ou 11 com o ``1`` na frente)."""
    clean = _validate_phone(phone)
    digits = clean.lstrip("+")
    if digits.startswith("1"):
        digits = digits[1:]
    if len(digits) != 10:
        raise ValidationError("OpenCNAM cobre só números dos EUA (10 dígitos)")
    return f"+1{digits}"


def _validate_name(value: str, label: str) -> str:
    """Valida um nome próprio (só letras, hífen, apóstrofo e espaço)."""
    if not isinstance(value, str) or not _NAME_RE.match(value.strip()):
        raise ValidationError(f"{label} inválido")
    return value.strip()


def _validate_sites(
    sites: Any, *, url_key: str, placeholder: str, label: str
) -> list[dict[str, Any]]:
    """Valida uma lista de sites operada pelo operador.

    Cada entrada precisa de ``name`` (string não vazia) e da chave de URL
    (string contendo o placeholder, ex.: ``{account}``). Códigos HTTP, quando
    presentes, precisam ser inteiros entre 100 e 599.
    """
    if not isinstance(sites, (list, tuple)) or not sites:
        raise ValidationError(f"{label} deve ser uma lista não vazia de sites")
    if len(sites) > _MAX_SITES:
        raise ValidationError(f"{label} excede {_MAX_SITES} sites")
    cleaned: list[dict[str, Any]] = []
    for index, entry in enumerate(sites):
        if not isinstance(entry, dict):
            raise ValidationError(f"site #{index} de {label} deve ser um dicionário")
        name = entry.get("name")
        url = entry.get(url_key)
        if not isinstance(name, str) or not name.strip():
            raise ValidationError(f"site #{index} de {label} precisa de 'name'")
        if not isinstance(url, str) or placeholder not in url:
            raise ValidationError(
                f"site {name!r} precisa de '{url_key}' contendo {placeholder!r}"
            )
        for key in ("e_code", "m_code"):
            code = entry.get(key)
            if code is not None and (
                isinstance(code, bool) or not isinstance(code, int) or not 100 <= code <= 599
            ):
                raise ValidationError(f"site {name!r}: '{key}' deve ser um HTTP entre 100 e 599")
        cleaned.append(entry)
    return cleaned


# ---------------------------------------------------------------------------
# Utilidades de rede (remoto: nunca levanta exceção)


def _resolve_fetcher(fetcher: Callable[..., FetchResult] | None) -> Callable[..., FetchResult]:
    """Resolve o fetcher: o passado pelo chamador ou o FETCH do módulo."""
    return fetcher if fetcher is not None else FETCH


def _header(headers: dict[str, str], name: str) -> str | None:
    """Lê um cabeçalho sem depender da caixa (o cliente normaliza p/ minúsculas)."""
    for key, value in headers.items():
        if key.lower() == name.lower():
            return value
    return None


def _rate_limit_info(result: FetchResult) -> dict[str, Any]:
    """Extrai informações de rate limit dos cabeçalhos, quando presentes."""
    info: dict[str, Any] = {}
    remaining = _header(result.headers, "x-ratelimit-remaining")
    if remaining is not None:
        info["remaining"] = remaining
    reset = _header(result.headers, "x-ratelimit-reset")
    if reset is not None:
        info["reset"] = reset
    retry_after = _header(result.headers, "retry-after")
    if retry_after is not None:
        info["retry_after"] = retry_after
        try:
            info["retry_after_seconds"] = int(retry_after)
        except ValueError:
            pass
    return info


def _error(
    source: str,
    message: str,
    status: int | None = None,
    rate_limited: bool = False,
    rate_limit: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Monta o retorno de erro padrão: nunca levanta exceção p/ erro remoto."""
    out: dict[str, Any] = {"source": source, "ok": False, "error": message}
    if status is not None:
        out["status"] = status
    if rate_limited:
        out["rate_limited"] = True
    if rate_limit:
        out["rate_limit"] = rate_limit
    return out


def _text(value: Any, limit: int = 500) -> str:
    """Converte para texto curto, sem None."""
    return str(value)[:limit] if value not in (None, "") else ""


def _api_key(env_name: str, given: str | None, source: str) -> tuple[str | None, dict[str, Any] | None]:
    """Resolve a chave de API: parâmetro explícito ou variável de ambiente.

    Devolve ``(chave, None)`` ou ``(None, erro_dict)`` quando não há chave.
    """
    key = (given or "").strip() or os.environ.get(env_name)
    if not key:
        return None, _error(
            source,
            f"chave de API não configurada: defina a variável de ambiente {env_name}",
        )
    return key, None


def _fetch_json(
    url: str,
    hosts: tuple[str, ...],
    source: str,
    fetcher: Callable[..., FetchResult],
    *,
    headers: dict[str, str] | None = None,
    allow_http: bool = False,
) -> tuple[Any | None, dict[str, Any] | None]:
    """Busca JSON via ``fetcher``.

    Devolve ``(dados, None)`` em sucesso ou ``(None, erro_dict)`` quando a
    fonte falha (HTTP 429/403/404, JSON inválido, timeout). Nunca levanta
    exceção para erro remoto.
    """
    try:
        result = fetcher(
            url,
            headers={"Accept": "application/json", **(headers or {})},
            allowed_hosts=hosts,
            allow_http=allow_http,
            max_bytes=_MAX_BODY_BYTES,
            timeout=20.0,
        )
    except (NetworkError, ValueError, OSError) as exc:
        return None, _error(source, f"falha de rede ao consultar {source}: {exc}")
    rate_limit = _rate_limit_info(result)
    if result.status == 429:
        return None, _error(
            source,
            f"{source} limitou a taxa de requisições (HTTP 429)",
            status=429,
            rate_limited=True,
            rate_limit=rate_limit or None,
        )
    if result.status == 404:
        return None, _error(source, f"{source} respondeu HTTP 404 (não encontrado)", status=404)
    if result.status >= 400:
        return None, _error(source, f"{source} respondeu HTTP {result.status}", status=result.status)
    try:
        data = json.loads(result.body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None, _error(source, f"{source} devolveu JSON inválido", status=result.status)
    return data, None


def _fetch_raw(
    url: str,
    hosts: tuple[str, ...],
    source: str,
    fetcher: Callable[..., FetchResult],
    *,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
    max_bytes: int = 256 * 1024,
) -> tuple[FetchResult | None, dict[str, Any] | None]:
    """Busca o corpo bruto via ``fetcher`` (para HTML e endpoints genéricos)."""
    try:
        result = fetcher(
            url,
            method=method,
            headers=headers or {},
            body=body,
            allowed_hosts=hosts,
            max_bytes=max_bytes,
            timeout=20.0,
        )
    except (NetworkError, ValueError, OSError) as exc:
        return None, _error(source, f"falha de rede ao consultar {source}: {exc}")
    return result, None


def _check_url_host(url: str, label: str) -> str:
    """Extrai o host de uma URL de checagem (para o ``allowed_hosts``)."""
    host = urlsplit(url).hostname
    if not host:
        raise ValidationError(f"URL inválida no site {label!r}: {url!r}")
    return host


# ---------------------------------------------------------------------------
# Checagem genérica por lista de sites (WhatsMyName / Blackbird / Social Analyzer)


def _check_sites(
    source: str,
    target: str,
    sites: list[dict[str, Any]],
    fetcher: Callable[..., FetchResult],
    *,
    target_label: str = "username",
    note: str | None = None,
) -> dict[str, Any]:
    """Verifica um alvo em cada site da lista, por status HTTP e marcadores.

    Convenção do dataset WhatsMyName por site: ``uri_check`` com
    ``{account}``; ``e_code``/``e_string`` (status/texto quando existe) e
    ``m_code``/``m_string`` (status/texto quando não existe). ``exists`` é
    ``None`` quando a resposta não permite decidir (status inesperado,
    rate limit ou erro de rede) — o motivo vai em ``"error"``.
    """
    results: dict[str, dict[str, Any]] = {}
    found: list[str] = []
    not_found: list[str] = []
    unknown: list[dict[str, Any]] = []
    rate_limited = False
    for entry in sites:
        name = str(entry["name"]).strip()
        url = str(entry["uri_check"]).replace("{account}", quote(target, safe=""))
        e_code = entry.get("e_code", 200)
        m_code = entry.get("m_code", 404)
        e_string = entry.get("e_string")
        m_string = entry.get("m_string")
        host = _check_url_host(url, name)
        result, err = _fetch_raw(
            url, (host,), source, fetcher, headers={"Accept": "text/html,application/json"}
        )
        if err is not None or result is None:
            entry_out: dict[str, Any] = {
                "exists": None,
                "status": None,
                "url": url,
                "error": (err or {}).get("error", "falha de rede"),
            }
            results[name] = entry_out
            unknown.append({"name": name, "status": None, "error": entry_out["error"]})
            continue
        body = result.body.decode("utf-8", errors="replace").lower()
        rate_limit = _rate_limit_info(result)
        entry_out = {"exists": None, "status": result.status, "url": url}
        if rate_limit:
            entry_out["rate_limit"] = rate_limit
        if result.status == 429:
            rate_limited = True
            entry_out["error"] = "rate limit (HTTP 429)"
            if "retry_after_seconds" in rate_limit:
                entry_out["retry_after_seconds"] = rate_limit["retry_after_seconds"]
        elif result.status == e_code:
            if e_string is None or str(e_string).lower() in body:
                entry_out["exists"] = True
            elif m_string is not None and str(m_string).lower() in body:
                entry_out["exists"] = False
            else:
                entry_out["error"] = f"status {e_code} sem marcador conclusivo"
        elif result.status == m_code:
            if m_string is None or str(m_string).lower() in body:
                entry_out["exists"] = False
            elif e_string is not None and str(e_string).lower() in body:
                entry_out["exists"] = True
            else:
                entry_out["error"] = f"status {m_code} sem marcador conclusivo"
        else:
            entry_out["error"] = f"status HTTP inesperado: {result.status}"
        results[name] = entry_out
        if entry_out["exists"] is True:
            found.append(name)
        elif entry_out["exists"] is False:
            not_found.append(name)
        else:
            unknown.append(
                {
                    "name": name,
                    "status": result.status,
                    "error": entry_out.get("error", "inconclusivo"),
                }
            )
    out: dict[str, Any] = {
        "source": source,
        "ok": True,
        target_label: target,
        "checked": len(sites),
        "found": found,
        "not_found": not_found,
        "unknown": unknown,
        "results": results,
    }
    if rate_limited:
        out["rate_limited"] = True
    if note:
        out["note"] = note
    return out


# ---------------------------------------------------------------------------
# WhatsMyName


def whatsmyname_check(
    username: str,
    sites: list[dict[str, Any]],
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Verifica um username nos sites do dataset WhatsMyName.

    ``sites`` é a lista de sites do dataset ``wmn-data.json`` carregada pelo
    operador (cada entrada com ``name``, ``uri_check`` com ``{account}``,
    ``e_code``/``e_string`` e ``m_code``/``m_string``). Sem chave. O dataset
    oficial está em ``whatsmyname_dataset_url()``.
    """
    user = _validate_username(username)
    clean_sites = _validate_sites(sites, url_key="uri_check", placeholder="{account}", label="sites")
    return _check_sites("whatsmyname", user, clean_sites, _resolve_fetcher(fetcher))


def whatsmyname_dataset_url() -> dict[str, Any]:
    """Devolve a URL oficial do dataset WhatsMyName (sem rede).

    O dataset ``wmn-data.json`` é distribuído sob licença CC BY-SA e é o
    que alimenta ``whatsmyname_check`` (o operador baixa e passa a lista).
    """
    return {
        "source": "whatsmyname",
        "ok": True,
        "dataset_url": WHATS_MY_NAME_DATASET_URL,
        "site_url": WHATS_MY_NAME_SITE_URL,
        "license": "CC BY-SA",
        "note": "Baixe o wmn-data.json e passe a lista de sites para whatsmyname_check().",
    }


# ---------------------------------------------------------------------------
# Blackbird


def blackbird_check(
    target: str,
    sites: list[dict[str, Any]],
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Verifica um username (ou e-mail) em plataformas, lógica do Blackbird.

    O Blackbird é open source e usa o dataset do WhatsMyName para checar
    username/e-mail em 600+ plataformas. Aqui só a lógica de checagem
    equivalente é implementada (status HTTP + marcadores de página); a
    ferramenta externa não é executada. Sem chave.
    """
    if not isinstance(target, str) or not target.strip():
        raise ValidationError("alvo vazio")
    value = target.strip()
    if "@" in value:
        clean_target = _validate_email(value)
        label = "email"
    else:
        clean_target = _validate_username(value)
        label = "username"
    clean_sites = _validate_sites(sites, url_key="uri_check", placeholder="{account}", label="sites")
    return _check_sites(
        "blackbird",
        clean_target,
        clean_sites,
        _resolve_fetcher(fetcher),
        target_label=label,
        note="Lógica de checagem equivalente à do Blackbird; a ferramenta externa não é executada.",
    )


# ---------------------------------------------------------------------------
# Social Analyzer


def social_analyzer_check(
    username: str,
    sites: list[dict[str, Any]],
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Verifica um username em sites, com a lista do Social Analyzer.

    O Social Analyzer (open source) cobre ~1.000 sites e detecta perfis por
    status HTTP e conteúdo da página. Aqui a checagem usa a mesma convenção
    de lista do WhatsMyName (``uri_check`` com ``{account}``,
    ``e_code``/``e_string``, ``m_code``/``m_string``). Sem chave.
    """
    user = _validate_username(username)
    clean_sites = _validate_sites(sites, url_key="uri_check", placeholder="{account}", label="sites")
    return _check_sites(
        "social-analyzer",
        user,
        clean_sites,
        _resolve_fetcher(fetcher),
        note="Checagem por lista de sites, como referência ao Social Analyzer.",
    )


# ---------------------------------------------------------------------------
# Holehe (só para alvos autorizados)


def _replace_email(value: Any, email: str) -> Any:
    """Substitui o placeholder ``{email}`` em valores de payload (recursivo)."""
    if isinstance(value, str):
        return value.replace("{email}", email)
    if isinstance(value, dict):
        return {key: _replace_email(item, email) for key, item in value.items()}
    if isinstance(value, list):
        return [_replace_email(item, email) for item in value]
    return value


def holehe_check(
    email: str,
    sites: list[dict[str, Any]],
    *,
    confirm: bool = False,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Verifica se um e-mail está registrado em sites (fluxos de recuperação).

    ATENÇÃO — só para alvos autorizados: esta função toca endpoints de
    recuperação de senha/cadastro de terceiros, o que pode gerar e-mails
    de redefinição para o titular da conta e pode ser considerado abuso
    sem autorização. Exige ``confirm=True`` explícito; sem ele, recusa com
    ``ValidationError``. ``sites`` é a lista de endpoints fornecida pelo
    operador (cada entrada com ``name``, ``url`` com ``{email}``,
    ``method`` GET/POST, ``payload`` opcional e ``found_markers`` /
    ``not_found_markers`` opcionais). Sem chave.
    """
    clean_email = _validate_email(email)
    if not confirm:
        raise ValidationError(
            "holehe_check exige confirm=True: a função toca endpoints de "
            "recuperação de conta de terceiros e só deve ser usada com alvo "
            "autorizado (base legal e consentimento do titular ou da investigação)."
        )
    if not isinstance(sites, (list, tuple)) or not sites:
        raise ValidationError("sites deve ser uma lista não vazia de endpoints de recuperação")
    if len(sites) > _MAX_SITES:
        raise ValidationError(f"sites excede {_MAX_SITES} entradas")
    fetch = _resolve_fetcher(fetcher)
    results: dict[str, dict[str, Any]] = {}
    registered: list[str] = []
    not_registered: list[str] = []
    unknown: list[dict[str, Any]] = []
    rate_limited = False
    for index, entry in enumerate(sites):
        if not isinstance(entry, dict):
            raise ValidationError(f"site #{index} deve ser um dicionário")
        name = entry.get("name")
        url_template = entry.get("url")
        if not isinstance(name, str) or not name.strip():
            raise ValidationError(f"site #{index} precisa de 'name'")
        if not isinstance(url_template, str) or "{email}" not in url_template:
            raise ValidationError(f"site {name!r} precisa de 'url' contendo '{{email}}'")
        method = str(entry.get("method", "POST")).upper()
        if method not in ("GET", "POST"):
            raise ValidationError(f"site {name!r}: 'method' deve ser GET ou POST")
        payload = entry.get("payload") or {}
        if not isinstance(payload, dict):
            raise ValidationError(f"site {name!r}: 'payload' deve ser um dicionário")
        found_markers = entry.get("found_markers") or []
        not_found_markers = entry.get("not_found_markers") or []
        if not isinstance(found_markers, list) or not isinstance(not_found_markers, list):
            raise ValidationError(f"site {name!r}: marcadores devem ser listas")
        url = url_template.replace("{email}", quote(clean_email, safe=""))
        host = _check_url_host(url, name)
        headers: dict[str, str] = {"Accept": "application/json, text/html"}
        body: bytes | None = None
        if method == "POST":
            headers["Content-Type"] = "application/json"
            body = json.dumps(_replace_email(payload, clean_email)).encode("utf-8")
        extra_headers = entry.get("headers") or {}
        if not isinstance(extra_headers, dict):
            raise ValidationError(f"site {name!r}: 'headers' deve ser um dicionário")
        headers.update({str(k): str(v) for k, v in extra_headers.items()})
        result, err = _fetch_raw(
            url, (host,), "holehe", fetch, method=method, headers=headers, body=body
        )
        entry_out: dict[str, Any] = {"registered": None, "url": url}
        if err is not None or result is None:
            entry_out["status"] = None
            entry_out["error"] = (err or {}).get("error", "falha de rede")
            results[str(name).strip()] = entry_out
            unknown.append({"name": str(name).strip(), "status": None, "error": entry_out["error"]})
            continue
        entry_out["status"] = result.status
        rate_limit = _rate_limit_info(result)
        if rate_limit:
            entry_out["rate_limit"] = rate_limit
        body_text = result.body.decode("utf-8", errors="replace").lower()
        if result.status == 429:
            rate_limited = True
            entry_out["error"] = "rate limit (HTTP 429)"
            if "retry_after_seconds" in rate_limit:
                entry_out["retry_after_seconds"] = rate_limit["retry_after_seconds"]
        elif any(str(marker).lower() in body_text for marker in found_markers):
            entry_out["registered"] = True
        elif any(str(marker).lower() in body_text for marker in not_found_markers):
            entry_out["registered"] = False
        elif result.status >= 400:
            entry_out["error"] = f"status HTTP inesperado: {result.status}"
        else:
            entry_out["error"] = "resposta sem marcador conclusivo"
        results[str(name).strip()] = entry_out
        if entry_out["registered"] is True:
            registered.append(str(name).strip())
        elif entry_out["registered"] is False:
            not_registered.append(str(name).strip())
        else:
            unknown.append(
                {
                    "name": str(name).strip(),
                    "status": result.status,
                    "error": entry_out.get("error", "inconclusivo"),
                }
            )
    out: dict[str, Any] = {
        "source": "holehe",
        "ok": True,
        "email": clean_email,
        "checked": len(sites),
        "registered": registered,
        "not_registered": not_registered,
        "unknown": unknown,
        "results": results,
        "warning": (
            "Esta função toca endpoints de recuperação de conta; use somente "
            "com alvo autorizado e base legal."
        ),
    }
    if rate_limited:
        out["rate_limited"] = True
    return out


# ---------------------------------------------------------------------------
# Hunter


def hunter_domain_search(
    domain: str,
    api_key: str | None = None,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Lista os e-mails públicos de um domínio via Hunter.

    Devolve organização, padrão de e-mail da empresa (``pattern``) e a
    lista de e-mails encontrados com cargo e confiança. Chave grátis via
    variável de ambiente ``HUNTER_API_KEY`` (ou parâmetro ``api_key``).
    """
    clean_domain = _validate_domain(domain)
    key, err = _api_key("HUNTER_API_KEY", api_key, "hunter")
    if err is not None:
        return err
    params = {"domain": clean_domain, "api_key": key}
    data, fetch_err = _fetch_json(
        f"{HUNTER_API}/domain-search?{urlencode(params)}",
        HUNTER_HOST,
        "hunter",
        _resolve_fetcher(fetcher),
    )
    if fetch_err is not None:
        return fetch_err
    if not isinstance(data, dict):
        return _error("hunter", "Hunter devolveu JSON inválido")
    errors = data.get("errors") or []
    if errors:
        first = errors[0] if isinstance(errors[0], dict) else {}
        return _error(
            "hunter",
            f"Hunter: {_text(first.get('details'), 300) or 'erro da API'}",
        )
    payload = data.get("data") or {}
    if not isinstance(payload, dict):
        return _error("hunter", "Hunter devolveu JSON inválido")
    emails: list[dict[str, Any]] = []
    for item in payload.get("emails") or []:
        if not isinstance(item, dict):
            continue
        emails.append(
            {
                "value": _text(item.get("value"), 254),
                "type": _text(item.get("type"), 30),
                "confidence": item.get("confidence"),
                "first_name": _text(item.get("first_name"), 100),
                "last_name": _text(item.get("last_name"), 100),
                "position": _text(item.get("position"), 200),
                "seniority": _text(item.get("seniority"), 50),
                "department": _text(item.get("department"), 100),
                "phone_number": _text(item.get("phone_number"), 50),
                "linkedin": _text(item.get("linkedin"), 500),
            }
        )
    return {
        "source": "hunter",
        "ok": True,
        "domain": clean_domain,
        "organization": _text(payload.get("organization"), 200),
        "pattern": _text(payload.get("pattern"), 100),
        "disposable": bool(payload.get("disposable")),
        "webmail": bool(payload.get("webmail")),
        "emails_count": len(emails),
        "emails": emails,
    }


def hunter_email_finder(
    first_name: str,
    last_name: str,
    domain: str,
    api_key: str | None = None,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Adivinha o e-mail profissional de uma pessoa via Hunter.

    Recebe nome, sobrenome e domínio da empresa e devolve o e-mail mais
    provável com ``score`` de confiança e a posição, quando conhecida.
    Chave via ``HUNTER_API_KEY``.
    """
    first = _validate_name(first_name, "first_name")
    last = _validate_name(last_name, "last_name")
    clean_domain = _validate_domain(domain)
    key, err = _api_key("HUNTER_API_KEY", api_key, "hunter")
    if err is not None:
        return err
    params = {
        "domain": clean_domain,
        "first_name": first,
        "last_name": last,
        "api_key": key,
    }
    data, fetch_err = _fetch_json(
        f"{HUNTER_API}/email-finder?{urlencode(params)}",
        HUNTER_HOST,
        "hunter",
        _resolve_fetcher(fetcher),
    )
    if fetch_err is not None:
        return fetch_err
    if not isinstance(data, dict):
        return _error("hunter", "Hunter devolveu JSON inválido")
    errors = data.get("errors") or []
    if errors:
        first_error = errors[0] if isinstance(errors[0], dict) else {}
        return _error(
            "hunter",
            f"Hunter: {_text(first_error.get('details'), 300) or 'erro da API'}",
        )
    payload = data.get("data") or {}
    if not isinstance(payload, dict):
        return _error("hunter", "Hunter devolveu JSON inválido")
    return {
        "source": "hunter",
        "ok": True,
        "domain": clean_domain,
        "first_name": first,
        "last_name": last,
        "email": _text(payload.get("email"), 254),
        "score": payload.get("score"),
        "position": _text(payload.get("position"), 200),
        "company": _text(payload.get("company"), 200),
        "sources_count": len(payload.get("sources") or [])
        if isinstance(payload.get("sources"), list)
        else 0,
    }


# ---------------------------------------------------------------------------
# EmailRep


def emailrep_check(
    email: str,
    api_key: str | None = None,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Consulta a reputação de um e-mail via EmailRep.

    Devolve ``reputation`` (high/medium/low), ``suspicious``, se o e-mail
    está em blacklist, se houve atividade maliciosa ou credenciais vazadas,
    e as datas de primeira/última aparição. Chave grátis via ``EMAILREP_API_KEY``.
    """
    clean_email = _validate_email(email)
    key, err = _api_key("EMAILREP_API_KEY", api_key, "emailrep")
    if err is not None:
        return err
    data, fetch_err = _fetch_json(
        f"{EMAILREP_API}/{quote(clean_email, safe='')}",
        EMAILREP_HOST,
        "emailrep",
        _resolve_fetcher(fetcher),
        headers={"Key": key},
    )
    if fetch_err is not None:
        return fetch_err
    if not isinstance(data, dict):
        return _error("emailrep", "EmailRep devolveu JSON inválido")
    details = data.get("details") or {}
    if not isinstance(details, dict):
        details = {}
    return {
        "source": "emailrep",
        "ok": True,
        "email": _text(data.get("email"), 254) or clean_email,
        "reputation": _text(data.get("reputation"), 20),
        "suspicious": bool(data.get("suspicious")),
        "references": data.get("references"),
        "blacklisted": bool(details.get("blacklisted")),
        "malicious_activity": bool(details.get("malicious_activity")),
        "malicious_activity_recent": bool(details.get("malicious_activity_recent")),
        "credentials_leaked": bool(details.get("credentials_leaked")),
        "data_breach": bool(details.get("data_breach")),
        "first_seen": _text(details.get("first_seen"), 30),
        "last_seen": _text(details.get("last_seen"), 30),
        "domain_exists": details.get("domain_exists"),
        "domain_reputation": _text(details.get("domain_reputation"), 20),
        "days_since_domain_creation": details.get("days_since_domain_creation"),
        "profiles": data.get("profiles") if isinstance(data.get("profiles"), list) else [],
    }


# ---------------------------------------------------------------------------
# Veriphone


def veriphone_verify(
    phone: str,
    api_key: str | None = None,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Valida um telefone via Veriphone.

    Devolve se o número é válido (``phone_valid``), o tipo de linha
    (``phone_type``: mobile, fixed, voip...), a região, o país e a
    operadora (``carrier``). Plano grátis: 1.000 req/mês. Chave via
    ``VERIPHONE_API_KEY``.
    """
    clean_phone = _validate_phone(phone)
    key, err = _api_key("VERIPHONE_API_KEY", api_key, "veriphone")
    if err is not None:
        return err
    params = {"phone": clean_phone, "key": key}
    data, fetch_err = _fetch_json(
        f"{VERIPHONE_API}?{urlencode(params)}",
        VERIPHONE_HOST,
        "veriphone",
        _resolve_fetcher(fetcher),
    )
    if fetch_err is not None:
        return fetch_err
    if not isinstance(data, dict):
        return _error("veriphone", "Veriphone devolveu JSON inválido")
    if data.get("status") != "success":
        return _error(
            "veriphone",
            f"Veriphone: {_text(data.get('message'), 300) or 'erro da API'}",
        )
    return {
        "source": "veriphone",
        "ok": True,
        "phone": _text(data.get("phone"), 30),
        "phone_valid": bool(data.get("phone_valid")),
        "phone_type": _text(data.get("phone_type"), 30),
        "phone_region": _text(data.get("phone_region"), 100),
        "country": _text(data.get("country"), 100),
        "country_code": _text(data.get("country_code"), 10),
        "country_prefix": _text(data.get("country_prefix"), 10),
        "international_number": _text(data.get("international_number"), 30),
        "local_number": _text(data.get("local_number"), 30),
        "carrier": _text(data.get("carrier"), 200),
    }


# ---------------------------------------------------------------------------
# NumVerify


def numverify_validate(
    phone: str,
    api_key: str | None = None,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Valida um telefone via NumVerify (apilayer).

    Devolve se o número é válido (``valid``), os formatos local e
    internacional, país, localidade, operadora (``carrier``) e tipo de
    linha (``line_type``). Plano grátis: 100 req/mês e só HTTP — a chave
    viaja em texto claro no plano grátis, então prefira usá-la só em
    investigações de baixo risco. Chave via ``NUMVERIFY_API_KEY``.
    """
    clean_phone = _validate_phone(phone)
    key, err = _api_key("NUMVERIFY_API_KEY", api_key, "numverify")
    if err is not None:
        return err
    params = {"access_key": key, "number": clean_phone, "format": "1"}
    data, fetch_err = _fetch_json(
        f"{NUMVERIFY_API}?{urlencode(params)}",
        NUMVERIFY_HOST,
        "numverify",
        _resolve_fetcher(fetcher),
        allow_http=True,
    )
    if fetch_err is not None:
        return fetch_err
    if not isinstance(data, dict):
        return _error("numverify", "NumVerify devolveu JSON inválido")
    if data.get("success") is False:
        error = data.get("error") or {}
        info = _text(error.get("info"), 300) if isinstance(error, dict) else ""
        return _error("numverify", f"NumVerify: {info or 'erro da API'}")
    return {
        "source": "numverify",
        "ok": True,
        "valid": bool(data.get("valid")),
        "number": _text(data.get("number"), 30),
        "local_format": _text(data.get("local_format"), 30),
        "international_format": _text(data.get("international_format"), 30),
        "country_prefix": _text(data.get("country_prefix"), 10),
        "country_code": _text(data.get("country_code"), 10),
        "country_name": _text(data.get("country_name"), 100),
        "location": _text(data.get("location"), 100),
        "carrier": _text(data.get("carrier"), 200),
        "line_type": _text(data.get("line_type"), 30),
    }


# ---------------------------------------------------------------------------
# OpenCNAM


def opencnam_lookup(
    phone: str,
    api_key: str | None = None,
    account_sid: str | None = None,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Consulta o nome do chamador (CNAM) de um número dos EUA via OpenCNAM.

    Devolve ``name`` (nome do assinante, quando disponível) e ``found``
    (se a base tinha registro). Cobre só números dos EUA. Plano grátis:
    15 consultas. Chave (auth_token) via ``OPENCNAM_API_KEY`` e, quando o
    operador tiver, o SID da conta via ``OPENCNAM_ACCOUNT_SID``.
    """
    clean_phone = _validate_us_phone(phone)
    token, err = _api_key("OPENCNAM_API_KEY", api_key, "opencnam")
    if err is not None:
        return err
    sid = (account_sid or "").strip() or os.environ.get("OPENCNAM_ACCOUNT_SID")
    params: dict[str, str] = {"format": "json", "auth_token": token}
    if sid:
        params["account_sid"] = sid
    data, fetch_err = _fetch_json(
        f"{OPENCNAM_API}/{quote(clean_phone, safe='')}?{urlencode(params)}",
        OPENCNAM_HOST,
        "opencnam",
        _resolve_fetcher(fetcher),
    )
    if fetch_err is not None:
        return fetch_err
    if not isinstance(data, dict):
        return _error("opencnam", "OpenCNAM devolveu JSON inválido")
    name = _text(data.get("name"), 200)
    return {
        "source": "opencnam",
        "ok": True,
        "phone": clean_phone,
        "name": name or None,
        "found": bool(name),
        "number": _text(data.get("number"), 30) or clean_phone,
        "price": data.get("price"),
    }


# ---------------------------------------------------------------------------
# MXToolbox


def mxtoolbox_supertool_url(domain: str, command: str = "mx") -> dict[str, Any]:
    """Monta a URL pública de diagnóstico do MXToolbox (sem rede).

    ``command`` é um dos diagnósticos gratuitos (``mx``, ``spf``, ``dkim``,
    ``dmarc``, ``blacklist``, ``dns``, ``a``, ``txt``, ``ptr``, ``smtp``,
    ``soa``). O diagnóstico completo aparece na página pública.
    """
    clean_domain = _validate_domain(domain)
    if not isinstance(command, str) or command.strip().lower() not in MXTOOLBOX_COMMANDS:
        raise ValidationError(
            f"comando inválido: use um de {', '.join(MXTOOLBOX_COMMANDS)}"
        )
    clean_command = command.strip().lower()
    url = (
        "https://mxtoolbox.com/SuperTool.aspx"
        f"?action={clean_command}%3a{clean_domain}&run=toolpage"
    )
    return {
        "source": "mxtoolbox",
        "ok": True,
        "domain": clean_domain,
        "command": clean_command,
        "url": url,
    }


def mxtoolbox_check(
    domain: str,
    command: str = "mx",
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Consulta o diagnóstico público do MXToolbox para um domínio.

    Busca a página pública do SuperTool (sem chave) e devolve o status HTTP
    e um trecho do texto visível da página, além da URL do diagnóstico
    completo. O plano gratuito do MXToolbox não expõe API JSON sem chave,
    por isso o resultado estruturado (MX/SPF/DKIM/DMARC/blacklist) fica na
    página pública — esta função só confirma que o diagnóstico existe e
    está acessível. Se a página pedir verificação anti-robô, devolve
    ``ok: False`` com o motivo.
    """
    built = mxtoolbox_supertool_url(domain, command)
    url = built["url"]
    result, err = _fetch_raw(
        url,
        MXTOOLBOX_HOST,
        "mxtoolbox",
        _resolve_fetcher(fetcher),
        headers={"Accept": "text/html"},
        max_bytes=_MAX_BODY_BYTES,
    )
    if err is not None or result is None:
        return err or _error("mxtoolbox", "falha de rede ao consultar MXToolbox")
    rate_limit = _rate_limit_info(result)
    if result.status == 429:
        return _error(
            "mxtoolbox",
            "MXToolbox limitou a taxa de requisições (HTTP 429)",
            status=429,
            rate_limited=True,
            rate_limit=rate_limit or None,
        )
    if result.status >= 400:
        return _error(
            "mxtoolbox", f"MXToolbox respondeu HTTP {result.status}", status=result.status
        )
    body = result.body.decode("utf-8", errors="replace")
    lowered = body.lower()
    if "captcha" in lowered or "verify you are human" in lowered or "are you a robot" in lowered:
        return _error(
            "mxtoolbox",
            "MXToolbox pediu verificação anti-robô; o diagnóstico completo está na página pública",
            status=result.status,
        )
    text = re.sub(r"<[^>]+>", " ", body)
    text = re.sub(r"\s+", " ", text).strip()
    out: dict[str, Any] = {
        "source": "mxtoolbox",
        "ok": True,
        "domain": built["domain"],
        "command": built["command"],
        "lookup_url": url,
        "http_status": result.status,
        "page_snippet": text[:400],
        "note": (
            "O plano gratuito do MXToolbox não expõe API JSON sem chave; "
            "o diagnóstico estruturado (MX/SPF/DKIM/DMARC/blacklist) está "
            "na página pública indicada em lookup_url."
        ),
    }
    if rate_limit:
        out["rate_limit"] = rate_limit
    return out
